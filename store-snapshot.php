<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

final class SnapshotError extends RuntimeException {}
require __DIR__ . '/store-snapshot-config.php';
require __DIR__ . '/store-snapshot-mageos.php';
require __DIR__ . '/store-snapshot-tar.php';
require __DIR__ . '/store-snapshot-php.php';

final class StoreSnapshot
{
    private const TREES = ['app/code', 'app/design', 'app/i18n', 'lib', 'setup', 'vendor', 'phpserver', 'pub/errors'];
    private const REQUIRED = [
        'app/autoload.php', 'app/bootstrap.php', 'app/etc/NonComposerComponentRegistration.php',
        'app/etc/di.xml', 'app/etc/registration_globlist.php', 'app/etc/vendor_path.php',
        'bin/magento', 'composer.json', 'composer.lock', 'pub/index.php', 'vendor/autoload.php',
        'vendor/composer/ClassLoader.php', 'vendor/composer/autoload_real.php', 'vendor/composer/autoload_static.php',
        'vendor/composer/installed.json',
    ];
    private const OPTIONAL = [
        '.htaccess', 'app/.htaccess', 'app/etc/db_schema.xml', 'pub/.htaccess', 'pub/cron.php',
        'pub/get.php', 'pub/health_check.php', 'pub/static.php', 'pub/static/.htaccess', 'pub/media/.htaccess',
        'COPYING.txt', 'LICENSE.txt', 'LICENSE_AFL.txt',
    ];
    private const COMPOSER = ['composer.json', 'composer.lock', 'installed.json'];
    private const ASSETS = [
        'gif' => ['image/gif'], 'ico' => ['image/x-icon', 'image/vnd.microsoft.icon'],
        'jpeg' => ['image/jpeg'], 'jpg' => ['image/jpeg'], 'png' => ['image/png'], 'webp' => ['image/webp'],
        'otf' => ['font/otf', 'font/sfnt', 'application/vnd.ms-opentype'],
        'ttf' => ['font/ttf', 'font/sfnt', 'application/x-font-ttf', 'application/font-sfnt'],
        'woff' => ['font/woff', 'application/font-woff'], 'woff2' => ['font/woff2'],
        'eot' => ['application/vnd.ms-fontobject'],
    ];

    private array $entries = [];
    private array $omissions = [];
    private array $credentialFindings = [];
    private array $reviewedFindings = [];
    private array $caseInsensitivePaths = [];
    private int $bytes = 0;
    private int $visited = 0;
    private finfo $type;

    public function __construct(
        private string $root, private string $work, private string $scanner, private string $output,
        private ?string $recoveryKey = null,
    )
    {
        $this->type = new finfo(FILEINFO_MIME_TYPE);
        foreach (['payload', 'scan', 'result'] as $directory) {
            if (!mkdir($work . '/' . $directory, 0700)) {
                throw new SnapshotError('Cannot create private snapshot staging.');
            }
        }
    }

    public static function inside(string $path, string $directory): bool
    {
        return $path === $directory || str_starts_with($path, $directory . '/');
    }

    public static function lintedPhpPath(string $path): bool
    {
        return str_starts_with($path, 'app/code/') && preg_match('/\.(?:php|phtml)\z/iD', $path) === 1;
    }

    private static function url(string $url): array
    {
        $parts = parse_url($url);
        if (!$parts || !in_array($parts['scheme'] ?? '', ['https', 'http'], true)
            || !isset($parts['host']) || array_intersect(['user', 'pass', 'query', 'fragment'], array_keys($parts))
            || preg_match('/[\x00-\x20\x7f\\\\]/', $url) || strlen($url) > 2048) {
            throw new SnapshotError('Use absolute HTTP(S) storefront URLs without credentials, queries or fragments.');
        }
        $port = $parts['port'] ?? ($parts['scheme'] === 'https' ? 443 : 80);
        $path = $parts['path'] ?? '/';
        $decoded = rawurldecode($path);
        if (preg_match('~(?:^|/)\.{1,2}(?:/|$)|[\x00-\x20\x7f\\\\]~', $decoded) || str_starts_with($decoded, '//')) {
            throw new SnapshotError('Use canonical storefront URL paths.');
        }
        return [$parts['scheme'] . '://' . strtolower($parts['host']) . ':' . $port, rtrim($decoded, '/') ?: '/'];
    }

    private static function storefront(string $store, array $urls, bool $requiresStoreIdentity = false): array
    {
        $endpoints = array_map(self::url(...), $urls);
        if (count(array_unique(array_column($endpoints, 0))) !== 1 || count(array_unique(array_column($endpoints, 1))) !== 3) {
            throw new SnapshotError('Homepage, PDP and PLP must be three distinct pages on the same origin.');
        }
        $receipt = ['storefrontReachability' => [], 'storefrontChecks' => []];
        foreach ($urls as $page => $url) {
            $bytes = 0;
            $evidence = [];
            $readingHeaders = false;
            $curl = curl_init($url);
            curl_setopt_array($curl, [
                CURLOPT_PROTOCOLS_STR => 'HTTP,HTTPS', CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_PROXY => '',
                CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 15, CURLOPT_USERAGENT => 'MageLens Snapshot',
                CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$evidence, &$readingHeaders): int {
                    if (str_starts_with($line, 'HTTP/')) {
                        $evidence = [];
                        $readingHeaders = true;
                    } elseif (trim($line) === '') {
                        $readingHeaders = false;
                    } elseif ($readingHeaders && preg_match('/\A(x-magelens-store-code|x-magelens-page-type):([^\r\n]*)/i', $line, $match)) {
                        $header = strtolower($match[1]);
                        $evidence[$header] = isset($evidence[$header]) ? false : trim($match[2]);
                    }
                    return strlen($line);
                },
                CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$bytes): int {
                    $bytes += strlen($chunk);
                    return $bytes <= 8_000_000 ? strlen($chunk) : 0;
                },
            ]);
            $success = curl_exec($curl);
            $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
            $type = strtolower((string) curl_getinfo($curl, CURLINFO_CONTENT_TYPE));
            unset($curl);
            if ($success !== true || $status !== 200 || $bytes === 0 || !preg_match('~\Atext/html(?:\s*;|\z)~', $type)) {
                throw new SnapshotError("Storefront {$page} check failed (HTTP {$status}). Expected a nonempty HTTP 200 HTML response.");
            }
            $servedStore = $evidence['x-magelens-store-code'] ?? null;
            $servedPage = $evidence['x-magelens-page-type'] ?? null;
            if (($servedStore !== null && $servedStore !== $store) || ($servedPage !== null && $servedPage !== $page)) {
                throw new SnapshotError("Storefront {$page} response identified a different store or page type, or supplied ambiguous evidence.");
            }
            if ($requiresStoreIdentity && $servedStore === null) {
                throw new SnapshotError("Storefront {$page} requires store identity evidence. Verify the virtual host serves the selected view and returns X-MageLens-Store-Code from the resolved request.");
            }
            $receipt['storefrontReachability'][$page] = $status;
            if ($servedStore === $store && $servedPage === $page) {
                $receipt['storefrontChecks'][$page] = ['storeCode' => $store, 'pageType' => $page];
            }
        }
        if ($receipt['storefrontChecks'] === []) {
            unset($receipt['storefrontChecks']);
        }
        return $receipt;
    }

    private static function prohibited(string $part): bool
    {
        $name = strtolower($part);
        if ($name === '.htaccess') {
            return false;
        }
        return str_starts_with($name, '.') || in_array($part, ['var', 'logs', 'session', 'sessions'], true)
            || preg_match(
            '~\A(?:auth\.json(?:\..*)?|env(?:\..*)?|environment\.php(?:\..*)?|node_modules|backups?|dumps?'
            . '|secrets?|credentials?|tests?|testsuite|fixtures?|__tests__|git(?:dir)?)\z'
            . '|(?:\A|[._-])(?:secret|credentials?|id_rsa|id_ed25519)(?:[._-]|\z)'
            . '|\.(?:sql|sqlite[0-9]*|db|env|log|bak|backup|dump|pem|key|p8|p12|pfx|ppk|jks|kdbx|keystore|crt|cer|der|gpg|asc|sig'
            . '|zip|gz|bz2|xz|tar|tgz|rar|7z|phar|pdf|docx?|xlsx?|pptx?|exe|so|dll)(?:\.|\z)~D',
            $name,
        ) === 1;
    }

    private static function excludedPathPart(string $path): bool
    {
        return self::prohibited(basename($path)) && SnapshotMageOsArtifacts::runtimeKind($path) === null;
    }

    private function inspect(string $relative, bool $required): ?array
    {
        $path = $this->root;
        $parts = explode('/', $relative);
        foreach ($parts as $index => $part) {
            clearstatcache(true);
            if (!preg_match('~\A[A-Za-z0-9_@.+(), !\[\]$=-]{1,200}\z~D', $part)
                || preg_match('~(?:[. ]\z|\A(?:aux|con|nul|prn|com[1-9]|lpt[1-9])(?:\.|\z))~iD', $part)) {
                throw new SnapshotError('A source path cannot be safely represented in a portable archive.');
            }
            $path .= '/' . $part;
            $info = @lstat($path);
            if ($info === false) {
                if (!$required && is_readable(dirname($path)) && is_executable(dirname($path))) {
                    return null;
                }
                throw new SnapshotError('An installed Magento source path is missing or unreadable.');
            }
            $kind = $info['mode'] & 0170000;
            if ($kind === 0120000 && $index === array_key_last($parts)) {
                $target = match ($relative) {
                    SnapshotMageOsArtifacts::DOC_LINK => '../../README.md',
                    SnapshotMageOsArtifacts::LAUNCHER => '../n98/magerun2-dist/n98-magerun2',
                    default => null,
                };
                if ($target !== null && readlink($path) === $target) {
                    return $info;
                }
            }
            if (($kind !== 0040000 && ($kind !== 0100000 || $index !== array_key_last($parts)))
                || ($kind === 0100000 && $info['nlink'] !== 1) || realpath($path) !== $path) {
                throw new SnapshotError('A selected source path is a link, special file or indirect path. Use a self-contained installed build.');
            }
        }
        return $info;
    }

    private static function sameFile(array $expected, array|false|null $actual): bool
    {
        if (!$actual) {
            return false;
        }
        foreach (['dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime'] as $name) {
            if ($expected[$name] !== $actual[$name]) {
                return false;
            }
        }
        return true;
    }

    private function read(string $path, array $info): string
    {
        if (($info['mode'] & 0170000) !== 0100000 || $info['size'] > SnapshotTar::MAX_FILE) {
            throw new SnapshotError('A selected Magento file exceeds the file limit or is unreadable.');
        }
        $handle = @fopen($this->root . '/' . $path, 'rb');
        if ($handle === false) {
            throw new SnapshotError('Cannot open a selected Magento file.');
        }
        try {
            $before = fstat($handle);
            $bytes = self::sameFile($info, $before)
                ? stream_get_contents($handle, SnapshotTar::MAX_FILE + 1) : false;
            if ($bytes === false || strlen($bytes) !== $info['size'] || !self::sameFile($info, fstat($handle))
                || !self::sameFile($info, $this->inspect($path, true))) {
                throw new SnapshotError('A selected Magento file changed during export. Use a stable build.');
            }
            return $bytes;
        } finally {
            fclose($handle);
        }
    }

    private function checkCredentialLiterals(int $id, string $input, bool $filename): void
    {
        $patterns = <<<'REGEX'
~-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/]{20,}
|(?i:https?|ftp|redis|amqps?|mysql|postgres(?:ql)?|mongodb(?:\+srv)?)://[^\s/"'<>]+:[^\s/"'<>]+@
|(?<![\w-])(?i:db_password|database_password|aws_secret_access_key|api_secret|client_secret|api_key|access_token|refresh_token)["']?
  \s*(?:=>|=|:)\s*(["'])[a-zA-Z0-9._+/\~@=!?-]{6,}\1
~x
REGEX;
        $count = preg_match_all($patterns, $input, $matches, PREG_OFFSET_CAPTURE);
        if ($count === false) {
            throw new SnapshotError('The built-in credential check did not complete cleanly.');
        }
        foreach ($matches[0] as [, $offset]) {
            $line = 1 + substr_count($input, "\n", 0, $offset);
            $entry = $this->entries[$id];
            if (!$filename && SnapshotMageOsArtifacts::reviewed($entry['path'], $entry['sha256'], 'credential-literal', (string) $line)) {
                $this->reviewedFindings[] = ['path' => $entry['path'], 'line' => $line, 'rule' => 'credential-literal'];
                continue;
            }
            $this->credentialFindings[] = [$id, $line, 'credential-literal', $filename];
        }
    }

    private function checkComposerCredentials(int $id, string $bytes): void
    {
        // JSON has already been validated. Keep the token offsets so decoded strings have source lines.
        $strings = <<<'REGEX'
~"(?:[^"\\]++|\\.)*+"(\s*:\s*)?~
REGEX;
        $line = 1;
        $offset = 0;
        while (($found = preg_match($strings, $bytes, $match, PREG_OFFSET_CAPTURE, $offset)) === 1) {
            [$token, $start] = $match[0];
            $line += substr_count($bytes, "\n", $offset, $start - $offset);
            $offset = $start + strlen($token);
            if (isset($match[1])) {
                [$separator, $end] = $match[1];
                $key = json_decode(substr($bytes, $start, $end - $start), flags: JSON_THROW_ON_ERROR);
                if (preg_match('~\A(?:headers?|http-basic|bearer|github-oauth|gitlab-oauth|gitlab-token|bitbucket-oauth|authorization|proxy-authorization|x-api-key|cookie|password|api[-_]?key|client[-_]?secret|access[-_]?token|private[-_]?key)\z~iD', $key)
                    && preg_match('~\G(?:null|""|\[\s*\]|\{\s*\})~', $bytes, offset: $offset) !== 1) {
                    $this->credentialFindings[] = [$id, $line, 'composer-credential-field', false];
                }
                $line += substr_count($separator, "\n");
                continue;
            }
            $decoded = rawurldecode(json_decode($token, flags: JSON_THROW_ON_ERROR));
            if (preg_match('~(?:https?|ftp)://[^\s/"\'<>]+@|[?&#](?:access[_-]?token|auth|token|key|password|signature|secret|api[_-]?key)=|\A(?:authorization|proxy-authorization|x-api-key|cookie)\s*:~i', $decoded)) {
                $this->credentialFindings[] = [$id, $line, 'composer-credential-url-or-header', false];
            }
        }
        if ($found === false) {
            throw new SnapshotError('The Composer credential check did not complete cleanly.');
        }
    }

    private function stage(string $path, string $bytes, int $permissions): void
    {
        $id = count($this->entries) + 1;
        $this->bytes += strlen($bytes);
        $lower = strtolower($path);
        if ($id > SnapshotTar::MAX_ENTRIES || $this->bytes > SnapshotTar::MAX_BYTES || strlen($path) > 480
            || isset($this->caseInsensitivePaths[$lower])) {
            throw new SnapshotError('The selected source exceeds snapshot limits or contains conflicting archive paths.');
        }
        $this->caseInsensitivePaths[$lower] = $id;
        $mode = ($permissions & 0111) ? 0755 : 0644;
        $this->entries[$id] = ['path' => $path, 'bytes' => strlen($bytes), 'sha256' => hash('sha256', $bytes), 'mode' => $mode];
        $file = basename($path);
        if (in_array($file, self::COMPOSER, true)) {
            if (!is_array(json_decode($bytes, true, 128))) {
                throw new SnapshotError("Invalid Composer {$file} metadata.");
            }
            $this->checkComposerCredentials($id, $bytes);
        }
        $this->checkCredentialLiterals($id, $bytes, false);
        $this->checkCredentialLiterals($id, $path, true);
        if ($this->recoveryKey !== null) {
            $hex = bin2hex($this->recoveryKey);
            if (str_contains($bytes, $this->recoveryKey) || stripos($bytes, $hex) !== false || stripos($path, $hex) !== false) {
                throw new SnapshotError('The recovery key occurs in a selected snapshot entry. Move it outside the build.');
            }
        }
        $extension = strtolower(pathinfo($file, PATHINFO_EXTENSION));
        $utf8 = preg_match('//u', $bytes) === 1;
        $hasControls = preg_match('/[\x00-\x08\x0b\x0e-\x1f\x7f]/', $bytes) !== 0;
        $text = (!$hasControls && ($utf8 || ($extension === 'php' && str_starts_with($bytes, '<?php'))
                || $this->type->buffer($bytes) === 'text/plain'))
            || ($utf8 && $extension === 'js' && $this->type->buffer($bytes) === 'application/javascript');
        // HTML Purifier loads this serialized configuration schema at runtime. Scan it as bytes without decoding objects.
        $schema = $path === 'vendor/ezyang/htmlpurifier/library/HTMLPurifier/ConfigSchema/schema.ser'
            && $utf8 && str_starts_with($bytes, 'O:25:"HTMLPurifier_ConfigSchema":')
            && preg_match('/[\x01-\x08\x0b\x0e-\x1f\x7f]/', $bytes) === 0;
        $opaque = !$text && !$schema && !in_array($this->type->buffer($bytes), self::ASSETS[$extension] ?? [], true);
        if ($opaque) {
            $location = hash('sha256', $path);
            throw new SnapshotError("Unsupported binary content in snapshot entry {$id} (path SHA-256 {$location}).");
        }
        $this->write("payload/{$id}", $bytes);
        // Neutral names bypass filename allowlists. A prefix prevents binary-type filtering on the exported bytes.
        if ($bytes === '') {
            if (!link("{$this->work}/payload/{$id}", "{$this->work}/scan/{$id}.txt")) {
                throw new SnapshotError('Cannot stage an empty file for secret scanning.');
            }
        } elseif (file_put_contents("{$this->work}/scan/{$id}.txt", ["\n", $bytes]) !== strlen($bytes) + 1) {
            throw new SnapshotError('Cannot write private snapshot staging.');
        }
    }

    private function write(string $path, string $bytes): void
    {
        if (file_put_contents($this->work . '/' . $path, $bytes) !== strlen($bytes)) {
            throw new SnapshotError('Cannot write private snapshot staging.');
        }
    }

    private function walk(string $path, ?array $info, int $depth = 0): void
    {
        if ($info === null) {
            return;
        }
        if (++$this->visited > SnapshotTar::MAX_ENTRIES * 2 || $depth > 32) {
            throw new SnapshotError('The selected source exceeds traversal limits.');
        }
        $kind = $info['mode'] & 0170000;
        $expectedKind = SnapshotMageOsArtifacts::runtimeKind($path);
        if ($expectedKind !== null && $expectedKind !== $kind) {
            throw new SnapshotError('An installed runtime path has an unexpected file type.');
        }
        if (in_array($path, SnapshotMageOsArtifacts::NON_RUNTIME, true) || $path === SnapshotMageOsArtifacts::LAUNCHER) {
            $this->omissions[] = ['path' => $path, 'reason' => $path === SnapshotMageOsArtifacts::LAUNCHER
                ? 'Composer launcher for the MageRun CLI' : 'Documentation or development tooling'];
            return;
        }
        if ($kind === 0120000) {
            // Read only the independently inspected package-local README and archive it as a regular file.
            $target = SnapshotMageOsArtifacts::DOC_TARGET;
            $this->stage($path, $this->read($target, $this->inspect($target, true)), 0644);
            return;
        }
        if ($kind === 0100000) {
            $bytes = $this->read($path, $info);
            $digest = SnapshotMageOsArtifacts::binaryDigest($path);
            if ($digest !== null) {
                if (!hash_equals($digest, hash('sha256', $bytes))) {
                    throw new SnapshotError('Unsupported binary content (path SHA-256 ' . hash('sha256', $path) . ').');
                }
                $this->omissions[] = ['path' => $path, 'reason' => $path === SnapshotMageOsArtifacts::CLI
                    ? 'MageRun CLI PHAR' : 'Optional bundled WebP encoder'];
                return;
            }
            $this->stage($path, $bytes, $info['mode']);
            return;
        }
        $children = scandir($this->root . '/' . $path);
        if ($children === false) {
            throw new SnapshotError('Cannot list an allowlisted Magento directory.');
        }
        foreach ($children as $name) {
            $relative = $path . '/' . $name;
            if (!self::excludedPathPart($relative) || SnapshotMageOsArtifacts::binaryDigest($relative) !== null) {
                $this->walk($relative, $this->inspect($relative, true), $depth + 1);
            }
        }
    }

    private function scan(): void
    {
        $this->write('scan/paths.txt', implode("\n", array_column($this->entries, 'path')) . "\n");
        $this->write('scan.toml', "[extend]\nuseDefault = true\n");
        $this->write('ignore', '');
        $command = [$this->scanner, 'dir', 'scan', '--config', 'scan.toml', '--gitleaks-ignore-path', 'ignore',
            '--ignore-gitleaks-allow', '--redact=100', '--exit-code=42', '--log-level=warn', '--no-color', '--no-banner',
            '--timeout=600', '--max-decode-depth=2', '--report-format=template', '--report-template=report.tmpl', '--report-path=findings'];
        // Never write match text, excerpts or file contents to the report.
        $this->write('report.tmpl', '{{range .}}{{.File}}:{{.StartLine}}:{{.StartColumn}}:{{.EndLine}}:{{.EndColumn}}:{{.RuleID}}{{"\n"}}{{end}}');
        $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'],
            2 => ['file', $this->work . '/scanner.log', 'w']], $pipes, $this->work, ['HOME' => $this->work, 'TMPDIR' => $this->work, 'PATH' => '/usr/bin:/bin']);
        if (!is_resource($process)) {
            throw new SnapshotError('Cannot start the required secret scanner.');
        }
        $status = proc_close($process);
        $log = file_get_contents($this->work . '/scanner.log', false, null, 0, 4096);
        // Gitleaks can exit successfully after skipped-file warnings. Accept only its exact findings summary.
        $summary = $status === 42 && $log !== false
            && preg_match('~\A[0-9]{1,2}:[0-9]{2}(?:AM|PM) WRN leaks found: ([1-9][0-9]*)\n\z~D', $log, $match) === 1;
        if (($status !== 0 || $log !== '') && !$summary) {
            $message = 'Secret scanning did not complete cleanly.';
            // Report the hashed location for read failures without printing scanner log text or filenames.
            if ($log !== false && preg_match('~ WRN skipping file:[^\r\n]* path=(?:scan/)?([1-9][0-9]*|paths)\.txt(?:\n|\z)~', $log, $warning)) {
                $entry = $this->entries[(int) $warning[1]] ?? null;
                if ($entry !== null) {
                    $message .= " Gitleaks skipped snapshot entry {$warning[1]} (path SHA-256 " . hash('sha256', $entry['path']) . ').';
                } elseif ($warning[1] === 'paths') {
                    $message .= ' Gitleaks skipped the filename inventory.';
                }
            }
            throw new SnapshotError($message . ' Confirm the selected files can be read and rerun with the documented Gitleaks version.');
        }
        $findings = $summary ? $this->scannerFindings((int) $match[1]) : [];
        if ($findings !== [] || $this->credentialFindings !== []) {
            $report = $this->publishFindings([...$this->credentialFindings, ...$findings]);
            $message = $findings === [] ? 'Possible credential blocked the snapshot.' : 'Secret scanner blocked the snapshot.';
            throw new SnapshotError("$message Review $report. Replace any credentials in the export build with dummy values, then rerun.");
        }
    }

    private function scannerFindings(int $expectedRows): array
    {
        $report = @fopen($this->work . '/findings', 'rb');
        if ($report === false) {
            throw new SnapshotError('Secret scanner blocked the snapshot and did not provide a complete findings report.');
        }
        $findings = [];
        $rows = 0;
        try {
            while (($row = fgets($report)) !== false) {
                if (!preg_match('~\A(?:scan/)?([1-9][0-9]*|paths)\.txt:([1-9][0-9]*):([0-9]+):([1-9][0-9]*):([0-9]+):([a-z0-9-]+)\n\z~D', $row, $match)) {
                    throw new SnapshotError('Secret scanner blocked the snapshot and returned an invalid findings report.');
                }
                $rows++;
                [, $file, $first, $column, $last, $endColumn, $rule] = $match;
                if ($file === 'paths') {
                    if ($last > count($this->entries) || $first > $last) {
                        throw new SnapshotError('Secret scanner blocked the snapshot and returned an invalid filename finding.');
                    }
                    for ($id = (int) $first; $id <= (int) $last; $id++) {
                        $findings[] = [$id, 1, $rule, true];
                    }
                    continue;
                }
                $id = (int) $file;
                $entry = $this->entries[$id] ?? null;
                if ($entry === null || $first > $last) {
                    throw new SnapshotError('Secret scanner blocked the snapshot and returned an invalid source finding.');
                }
                $line = max(1, (int) $first - 1);
                $span = ((int) $first - 1) . ":{$column}:" . ((int) $last - 1) . ":{$endColumn}";
                if (SnapshotMageOsArtifacts::reviewed($entry['path'], $entry['sha256'], $rule, $span)) {
                    $this->reviewedFindings[] = ['path' => $entry['path'], 'line' => $line, 'rule' => $rule, 'span' => $span];
                    continue;
                }
                $findings[] = [$id, $line, $rule, false];
            }
            if (!feof($report) || $rows !== $expectedRows) {
                throw new SnapshotError('Secret scanner blocked the snapshot and did not provide a complete findings report.');
            }
        } finally {
            fclose($report);
        }
        return $findings;
    }

    private function publishFindings(array $findings): string
    {
        $sensitivePaths = [];
        foreach ($findings as [$id, , , $filename]) {
            if ($filename) {
                $sensitivePaths[$id] = true;
            }
        }
        $locations = [];
        $filenameLookup = [];
        foreach ($findings as [$id, $line, $rule, $filename]) {
            $path = $this->entries[$id]['path'];
            $row = ['rule' => $rule, 'line' => $line, 'entry' => $id,
                'pathSha256' => hash('sha256', $path), 'location' => $filename ? 'filename' : 'source'];
            if (!isset($sensitivePaths[$id])) {
                $row['path'] = $path;
            } else {
                $filenameLookup[$row['pathSha256']] = $path;
            }
            $locations[] = $row;
        }
        $staged = $this->work . '/diagnostics';
        if (!mkdir($staged, 0700)) {
            throw new SnapshotError('Secret scanning blocked the snapshot. Cannot stage the private findings report.');
        }
        $report = ['findings' => $locations];
        $format = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR;
        if ($filenameLookup !== []) {
            $report['privateFilenameLookup'] = 'private-filenames.json';
            $this->write('diagnostics/private-filenames.json', json_encode($filenameLookup, $format) . "\n");
        }
        $this->write('diagnostics/findings.json', json_encode($report, $format) . "\n");
        $directory = $this->output . '.findings-' . bin2hex(random_bytes(6));
        publishSnapshotDirectory($staged, $directory);
        return $directory . '/findings.json';
    }

    private function archive(array $receipt): array
    {
        removeSnapshotStage($this->work . '/scan');
        $directory = $this->work . '/result';
        $filename = 'snapshot.tar.gz';
        $archive = "$directory/$filename";
        SnapshotTar::create($archive, $this->work . '/payload', $this->entries);
        $count = 0;
        foreach (SnapshotTar::entries($archive) as $archived) {
            $entry = $this->entries[++$count] ?? null;
            if ($entry === null || $archived['directory'] || $archived['path'] !== $entry['path'] || $archived['mode'] !== $entry['mode']) {
                throw new SnapshotError('The finished TAR inventory differs from the scanned inventory.');
            }
            $hash = hash_init('sha256');
            foreach ($archived['contents'] as $chunk) {
                hash_update($hash, $chunk);
            }
            if ($archived['size'] !== $entry['bytes'] || hash_final($hash) !== $entry['sha256']) {
                throw new SnapshotError('The finished TAR bytes differ from the scanned files.');
            }
        }
        if ($count !== count($this->entries)) {
            throw new SnapshotError('The finished TAR inventory differs from the scanned inventory.');
        }
        $digest = hash_file('sha256', $archive);
        $size = filesize($archive);
        if ($digest === false || $size === false) {
            throw new SnapshotError('Cannot measure and hash the finished snapshot.');
        }
        $this->write("result/$filename.sha256", "$digest  $filename\n");
        $manifest = [...$receipt,
            'format' => 'tar.gz', 'archiveSha256' => $digest, 'archiveBytes' => $size, 'expandedBytes' => $this->bytes,
            'files' => array_values($this->entries)];
        if ($this->omissions !== []) {
            $manifest['omissions'] = $this->omissions;
        }
        if ($this->reviewedFindings !== []) {
            $manifest['reviewedFindings'] = $this->reviewedFindings;
        }
        $this->write('result/manifest.json', json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
        return ['directory' => $directory, 'filename' => $filename, 'sha256' => $digest];
    }

    private static function packagesByName(mixed $packages): array
    {
        if (!is_array($packages) || $packages === []) {
            throw new SnapshotError('Composer package metadata is missing or invalid.');
        }
        $byName = [];
        foreach ($packages as $package) {
            $name = $package['name'] ?? null;
            $version = $package['version'] ?? null;
            if (!is_string($name) || !is_string($version) || isset($byName[$name])) {
                throw new SnapshotError('Composer package metadata contains an invalid package record.');
            }
            $byName[$name] = $package;
        }
        return $byName;
    }

    private function stagedId(string $path): ?int
    {
        $id = $this->caseInsensitivePaths[strtolower($path)] ?? null;
        return ($this->entries[$id]['path'] ?? null) === $path ? $id : null;
    }

    private function stagedBytes(string $path): ?string
    {
        $id = $this->stagedId($path);
        if ($id === null) {
            return null;
        }
        $bytes = file_get_contents("{$this->work}/payload/{$id}");
        if ($bytes === false) {
            throw new SnapshotError('Cannot read staged Composer data.');
        }
        return $bytes;
    }

    private static function packageDirectory(array $package): string
    {
        $path = $package['install-path'] ?? '';
        if (!is_string($path) || !preg_match('~\A(\.\.?)/([a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*)?)\z~D', $path, $parts)) {
            throw new SnapshotError('A Composer package is installed outside the supported vendor layout.');
        }
        $relative = ($parts[1] === '.' ? 'vendor/composer/' : 'vendor/') . $parts[2];
        if (array_filter(explode('/', $relative), self::prohibited(...))) {
            throw new SnapshotError('A Composer package path is excluded by the snapshot policy.');
        }
        return $relative;
    }

    private function requireEagerFile(string $directory, mixed $file): string
    {
        if (!is_string($file) || $file === '' || str_starts_with($file, '/')) {
            throw new SnapshotError('Composer eager autoload entries must be relative file paths.');
        }
        $parts = [];
        foreach (explode('/', $directory . $file) as $part) {
            if ($part === '..') {
                if (array_pop($parts) === null) {
                    throw new SnapshotError('A Composer eager autoload path points outside the snapshot.');
                }
            } elseif ($part !== '' && $part !== '.') {
                $parts[] = $part;
            }
        }
        $path = implode('/', $parts);
        if ($this->stagedId($path) === null) {
            throw new SnapshotError('A Composer eager autoload file is missing from the snapshot (path SHA-256 '
                . hash('sha256', $path) . ').');
        }
        return $path;
    }

    private function declaredEagerFiles(array $package, string $directory): array
    {
        $files = $package['autoload']['files'] ?? [];
        if (!is_array($files) || !array_is_list($files)) {
            throw new SnapshotError('Invalid Composer autoload.files metadata.');
        }
        return array_map(fn ($file) => $this->requireEagerFile($directory, $file), $files);
    }

    private function checkComposerPlatformCheck(): void
    {
        if ($this->stagedId('vendor/composer/platform_check.php') !== null) {
            return;
        }
        // Composer can generate a loader without a platform check. Inspect the staged require expression.
        $tokens = token_get_all($this->stagedBytes('vendor/composer/autoload_real.php'));
        $tokens = array_values(array_filter($tokens, static fn ($token) =>
            !is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
        foreach ($tokens as $index => $token) {
            if (!is_array($token) || !in_array($token[0], [T_REQUIRE, T_REQUIRE_ONCE], true)) {
                continue;
            }
            $start = $index + 1;
            while (($tokens[$start] ?? null) === '(') {
                $start++;
            }
            if (($tokens[$start][0] ?? null) === T_DIR && ($tokens[$start + 1] ?? null) === '.'
                && in_array($tokens[$start + 2][1] ?? null, ["'/platform_check.php'", '"/platform_check.php"'], true)) {
                throw new SnapshotError('The Composer loader requires vendor/composer/platform_check.php. Rebuild the Composer autoloader before exporting.');
            }
        }
    }

    private function generatedEagerFiles(string $path, bool $static): array
    {
        $source = $this->stagedBytes($path);
        if ($source === null) {
            return [];
        }
        // Inspect Composer's generated literal map without including customer PHP.
        $code = '';
        foreach (token_get_all($source) as $token) {
            if (is_string($token)) {
                $code .= $token;
            } elseif (!in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true)) {
                $code .= $token[1];
            }
        }
        $start = $static ? 'public\s+static\s+\$files\s*=' : '\breturn\b';
        if ($static && !preg_match('~' . $start . '~', $code)) {
            return [];
        }
        if (!preg_match('~^\h*' . $start . '\s*array\s*\(\h*\R(.*?)^\h*\);\h*$~ms', $code, $map)) {
            throw new SnapshotError('Unsupported generated Composer eager autoload map.');
        }
        $locations = $static ? ["__DIR__ . '/..'" => 'vendor/', "__DIR__ . '/../..'" => '']
            : ['$vendorDir' => 'vendor/', '$baseDir' => ''];
        $files = [];
        foreach (explode("\n", trim($map[1])) as $line) {
            $line = trim($line);
            if (!preg_match("~\A'([a-f0-9]{32})' => (.+) \. '/([^']+)',\z~", $line, $row)
                || !array_key_exists($row[2], $locations) || isset($files[$row[1]])) {
                throw new SnapshotError('Unsupported generated Composer eager autoload entry.');
            }
            $files[$row[1]] = $this->requireEagerFile($locations[$row[2]], $row[3]);
        }
        return $files;
    }

    private function checkComposer(): array
    {
        $this->checkComposerPlatformCheck();
        $root = json_decode($this->stagedBytes('composer.json'), true, 128, JSON_THROW_ON_ERROR);
        $lock = json_decode($this->stagedBytes('composer.lock'), true, 128, JSON_THROW_ON_ERROR);
        $inventory = json_decode($this->stagedBytes('vendor/composer/installed.json'), true, 128, JSON_THROW_ON_ERROR);
        $locked = self::packagesByName($lock['packages'] ?? null);
        $installed = self::packagesByName($inventory['packages'] ?? null);
        foreach ($locked as $name => $package) {
            if (($installed[$name]['version'] ?? null) !== $package['version']
                || ($installed[$name]['type'] ?? 'library') !== ($package['type'] ?? 'library')) {
                throw new SnapshotError('Installed Composer packages do not match the production package versions and types in composer.lock.');
            }
        }
        $directories = [];
        foreach ($this->entries as $entry) {
            $path = $entry['path'];
            while (str_starts_with($directory = dirname($path), 'vendor/') && !isset($directories[$directory])) {
                $directories[$directory] = true;
                $path = $directory;
            }
        }
        $declared = $this->declaredEagerFiles($root, '');
        $packageDirectories = [];
        foreach ($installed as $name => $package) {
            if (($package['type'] ?? null) === 'metapackage') {
                continue;
            }
            $directory = self::packageDirectory($package);
            if (isset($packageDirectories[$directory])) {
                throw new SnapshotError('More than one installed Composer package uses the same vendor directory.');
            }
            $packageDirectories[$directory] = true;
            if (!isset($directories[$directory])) {
                throw new SnapshotError('A Composer package has no staged files (path SHA-256 '
                    . hash('sha256', $directory) . '). Prepare the complete installed build.');
            }
            // A production autoload dump can leave development packages installed.
            if (isset($locked[$name])) {
                array_push($declared, ...$this->declaredEagerFiles($package, $directory . '/'));
                array_push($declared, ...$this->declaredEagerFiles($locked[$name], $directory . '/'));
            }
        }
        $generated = $this->generatedEagerFiles('vendor/composer/autoload_files.php', false);
        if ($generated !== $this->generatedEagerFiles('vendor/composer/autoload_static.php', true)) {
            throw new SnapshotError('Generated Composer eager autoload maps disagree. Rebuild the Composer autoloader before exporting.');
        }
        foreach (array_diff($declared, $generated) as $path) {
            throw new SnapshotError('A declared eager autoload file is missing from the generated Composer maps (path SHA-256 '
                . hash('sha256', $path) . '). Rebuild the Composer autoloader before exporting.');
        }
        return [$root, $lock, $locked];
    }

    private function checkPhpCompatibility(array $composer, ?string $target, array $substituted = []): void
    {
        // The secret scan has already cleared the paths and bytes in this final inventory.
        $php = new SnapshotPhpCompatibility($this->work . '/payload', $this->entries, $this->root, $target);
        if ($substituted !== []) {
            $php->validateSyntax($substituted);
        }
        $report = $php->report(...$composer);
        $bytes = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
        if (!in_array('blocker', array_column($report['findings'], 'severity'), true)) {
            $this->write('result/php-compatibility.json', $bytes);
            return;
        }
        if (!mkdir($this->work . '/compatibility', 0700)) {
            throw new SnapshotError('PHP compatibility blocked the snapshot. Cannot stage the private report.');
        }
        $this->write('compatibility/php-compatibility.json', $bytes);
        $directory = $this->output . '.php-compatibility-' . bin2hex(random_bytes(6));
        publishSnapshotDirectory($this->work . '/compatibility', $directory);
        throw new SnapshotError("PHP compatibility blocked the snapshot. Review $directory/php-compatibility.json and rerun.");
    }

    public function export(?string $store, ?string $home, ?array $urls, ?SnapshotNames $names, bool $preview): ?array
    {
        foreach (self::REQUIRED as $path) {
            $info = $this->inspect($path, true);
            if (($info['mode'] & 0170000) !== 0100000) {
                throw new SnapshotError('Run the exporter at the root of a complete installed Magento build.');
            }
        }
        $configPath = 'app/etc/config.php';
        $configInfo = $this->inspect($configPath, true);
        $probes = $urls === null ? null : self::storefront($store, $urls);
        $config = $this->read($configPath, $configInfo);
        $scopes = null;
        $requiresStoreIdentity = false;
        if ($urls === null) {
            require __DIR__ . '/store-snapshot-catalog.php';
            $environment = 'app/etc/env.php';
            [$store, $urls, $scopes, $requiresStoreIdentity] = SnapshotCatalog::discover(
                $this->read($environment, $this->inspect($environment, true)), $config, $store, $home,
            );
        }
        $exportConfig = SnapshotConfig::export($config, $store, $scopes);
        $probes ??= self::storefront($store, $urls, $requiresStoreIdentity);
        $this->stage($configPath, $exportConfig, 0644);
        foreach (array_unique([...self::REQUIRED, ...self::OPTIONAL, ...self::TREES]) as $path) {
            if (str_starts_with($path, 'vendor/')) {
                continue; // Required above and included by the vendor tree.
            }
            $this->walk($path, $this->inspect($path, in_array($path, self::REQUIRED, true)));
        }
        foreach (self::REQUIRED as $path) {
            if ($this->stagedId($path) === null) {
                throw new SnapshotError('A required Magento or Composer file was not staged. Use a stable, complete installed build.');
            }
        }
        $target = SnapshotPhpCompatibility::targetPhp();
        $receipt = ['version' => 2, 'storeCode' => $store, 'phpVersion' => PHP_VERSION, ...$probes];
        if ($target !== null && $target !== PHP_VERSION) {
            $receipt['targetPhp'] = $target;
        }
        $this->stage('magelens-snapshot.json', json_encode($receipt, JSON_THROW_ON_ERROR) . "\n", 0644);
        $this->scan();
        $composerMetadata = $this->checkComposer();
        if ($names === null) {
            $this->checkPhpCompatibility($composerMetadata, $target);
            return $this->archive($receipt);
        }

        unset($composerMetadata);
        // The original scan has passed. Keep the two inventories separate and release the original bytes as we go.
        removeSnapshotStage($this->work . '/scan');
        $maskedWork = $this->work . '/masked';
        if (!mkdir($maskedWork, 0700)) {
            throw new SnapshotError('Cannot create private masking staging.');
        }
        $masked = new self($this->root, $maskedWork, $this->scanner, $this->output, $this->recoveryKey);
        $masked->omissions = array_map(static fn (array $entry) => [
            'pathSha256' => hash('sha256', $entry['path']), 'reason' => $entry['reason'],
        ], $this->omissions);
        $paths = new SnapshotPortablePaths();
        $substituted = [];
        $composer = $this->stagedBytes('composer.json');
        foreach ($this->entries as $id => $entry) {
            $original = $this->work . '/payload/' . $id;
            $bytes = file_get_contents($original);
            if ($bytes === false) {
                throw new SnapshotError('Cannot read staged snapshot bytes for masking.');
            }
            if ($entry['path'] === 'composer.lock') {
                $maskedComposer = $masked->stagedBytes('composer.json');
                if ($maskedComposer === null) {
                    throw new SnapshotError('The masking rules change a required snapshot path.');
                }
                [$path, $bytes] = $names->maskComposerLock($bytes, $composer, $maskedComposer);
            } else {
                [$path, $maskedBytes] = $names->mask($entry['path'], $bytes);
                if ($maskedBytes !== $bytes && SnapshotNames::phpPath($path) && !self::lintedPhpPath($path)) {
                    $substituted[] = $id;
                }
                $bytes = $maskedBytes;
                unset($maskedBytes);
            }
            if ($entry['path'] === 'magelens-snapshot.json') {
                $maskedReceipt = self::checkedMaskedReceipt($receipt, $bytes);
                $bytes = json_encode($maskedReceipt, JSON_THROW_ON_ERROR) . "\n";
            }
            $paths->add($path);
            $prefix = '';
            foreach (explode('/', $path) as $part) {
                $prefix .= $part;
                if (self::excludedPathPart($prefix)) {
                    throw new SnapshotError('A masking alias produced a path excluded by the snapshot policy.');
                }
                $prefix .= '/';
            }
            $masked->stage($path, $bytes, $entry['mode']);
            unset($bytes);
            if (!unlink($original)) {
                throw new SnapshotError('Cannot discard original private staging bytes.');
            }
        }
        foreach ([...self::REQUIRED, 'app/etc/config.php', 'magelens-snapshot.json'] as $path) {
            if ($masked->stagedId($path) === null) {
                throw new SnapshotError('The masking rules change a required snapshot path.');
            }
        }
        $masked->scan();
        $maskedComposerMetadata = $masked->checkComposer();
        $maskedConfig = $masked->stagedBytes('app/etc/config.php');
        if (SnapshotConfig::export($maskedConfig, $maskedReceipt['storeCode']) !== $maskedConfig) {
            throw new SnapshotError('The masking rules change the snapshot configuration schema or its supported settings.');
        }
        $names->preview();
        $masked->checkPhpCompatibility($maskedComposerMetadata, $target, $substituted);
        return $preview ? null : $masked->archive($maskedReceipt);
    }

    private static function checkedMaskedReceipt(array $receipt, string $bytes): array
    {
        $masked = json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
        $store = $masked['storeCode'] ?? '';
        if (!SnapshotConfig::storeCode($store)) {
            throw new SnapshotError('The masking rules produced an invalid store code.');
        }
        $storeChanged = $receipt['storeCode'] !== $store;
        $receipt['storeCode'] = $store;
        foreach (array_keys($receipt['storefrontChecks'] ?? []) as $page) {
            $receipt['storefrontChecks'][$page]['storeCode'] = $store;
        }
        if ($receipt !== $masked) {
            throw new SnapshotError('The masking rules change the snapshot receipt protocol.');
        }
        if ($storeChanged) {
            // The probe established identity for the original store code only.
            unset($masked['storefrontChecks']);
        }
        return $masked;
    }
}

function removeSnapshotStage(string $stage): void
{
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($stage, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) {
        $file->isDir() && !$file->isLink() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
    }
    @rmdir($stage);
}

function snapshotNewPath(string $destination): string
{
    $parent = realpath(dirname($destination));
    if (!$parent || !is_dir($parent) || !str_starts_with($destination, '/')
        || !preg_match('/\A[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}\z/D', basename($destination))) {
        throw new SnapshotError('Use a new absolute output path with an existing parent directory.');
    }
    $output = rtrim($parent, '/') . '/' . basename($destination);
    if (file_exists($output) || is_link($output)) {
        throw new SnapshotError('The output path already exists. Use a new path.');
    }
    return $output;
}

function publishSnapshotDirectory(string $staged, string $output): void
{
    if (!@mkdir($output, 0700)) {
        throw new SnapshotError('Cannot reserve the new output directory.');
    }
    if (!rename($staged, $output)) {
        @rmdir($output);
        throw new SnapshotError('Cannot publish to the new output directory.');
    }
}

function snapshotUsagePrefix(string $entry): string
{
    return 'Usage: php ' . escapeshellarg($entry) . ' ';
}

function snapshotAutomaticOutput(string $root): string
{
    $parent = null;
    foreach ([getenv('HOME'), sys_get_temp_dir()] as $folder) {
        $candidate = $folder ? realpath($folder) : false;
        if ($candidate && is_dir($candidate) && is_writable($candidate) && !StoreSnapshot::inside($candidate, $root)) {
            $parent = $candidate;
            break;
        }
    }
    if ($parent === null) {
        throw new SnapshotError('Choose an explicit output directory outside the Magento build.');
    }

    return rtrim($parent, '/') . '/securedelegate-' . bin2hex(random_bytes(6));
}

function snapshotLinuxArchitecture(): ?string
{
    return PHP_OS_FAMILY === 'Linux' ? match (php_uname('m')) {
        'x86_64' => 'x64',
        'aarch64' => 'arm64',
        default => null,
    } : null;
}

function snapshotExtractBundledExecutable(string $entry, string $output, string $name, bool $gzip = false): void
{
    $input = @fopen($entry, 'rb');
    $file = @fopen($output, 'xb');
    try {
        if ($input === false || $file === false
            || ($gzip && stream_filter_append($input, 'zlib.inflate', STREAM_FILTER_READ, ['window' => 31]) === false)
            || !stream_copy_to_stream($input, $file) || !chmod($output, 0700)) {
            throw new SnapshotError("Cannot unpack bundled $name into private staging.");
        }
    } finally {
        if ($input !== false) {
            fclose($input);
        }
        if ($file !== false) {
            fclose($file);
        }
    }
}

function snapshotBundledScanner(string $stage): string
{
    $architecture = snapshotLinuxArchitecture();
    if ($architecture === null) {
        throw new SnapshotError('Bundled Gitleaks supports Linux x86-64 and ARM64. Supply an absolute Gitleaks path on this platform.');
    }
    $scanner = $stage . '/gitleaks';
    snapshotExtractBundledExecutable(__DIR__ . '/gitleaks/gitleaks-linux-' . $architecture, $scanner, 'Gitleaks');
    return $scanner;
}

function snapshotMain(array $arguments): void
{
    $command = $arguments[1] ?? '';
    if (in_array($command, ['restore-snapshot', 'restore-kit'], true)) {
        require __DIR__ . '/store-snapshot-names.php';
        require __DIR__ . '/store-snapshot-restore.php';
        SnapshotRestore::run($arguments);
        return;
    }

    $packaged = str_starts_with(__DIR__, 'phar://');
    $automatic = $packaged && count($arguments) === 1;
    $root = realpath(getcwd() ?: '');
    if (!$root || $root === '/') {
        throw new SnapshotError('Run SecureDelegate from the root of the installed Magento build.');
    }
    $urls = null;
    $home = null;
    $options = array_slice($arguments, 3);
    if (isset($options[0]) && !str_starts_with($options[0], '/') && !str_starts_with($options[0], '--')) {
        $home = array_shift($options);
        if (isset($options[1]) && !str_starts_with($options[0], '/') && !str_starts_with($options[0], '--')
            && !str_starts_with($options[1], '--')) {
            $urls = ['homepage' => $home, 'pdp' => array_shift($options), 'plp' => array_shift($options)];
        }
    }
    $scannerPath = isset($options[0]) && !str_starts_with($options[0], '--') ? array_shift($options) : null;
    $preview = ($options[0] ?? '') === '--preview-names';
    $mask = ($options[0] ?? '') === '--mask-names';
    if ((!$automatic && count($arguments) < 3) || (!$packaged && $scannerPath === null)
        || count($options) !== ($preview ? 2 : ($mask ? 3 : 0))) {
        $scannerUsage = $packaged ? '[/absolute/path/to/gitleaks]' : '/absolute/path/to/gitleaks';
        throw new SnapshotError(snapshotUsagePrefix($arguments[0]) . 'STORE_CODE /new/output-dir [HOMEPAGE_URL] '
            . $scannerUsage . ' [--preview-names /rules.json | --mask-names /rules.json /mapping]'
            . "\nExports write snapshot.tar.gz. --mask-names also writes a recovery file."
            . ($packaged ? "\nRun from the installed Magento root with no arguments for automatic export." : ''));
    }
    $store = $automatic ? null : $arguments[1];
    $destination = $automatic ? snapshotAutomaticOutput($root) : $arguments[2];
    if (PHP_VERSION_ID < 80300 || PHP_VERSION_ID >= 80700
        || !class_exists(finfo::class) || !function_exists('curl_init') || !defined('CURLOPT_PROTOCOLS_STR')
        || !function_exists('token_get_all') || !function_exists('proc_open')) {
        throw new SnapshotError('Use PHP CLI 8.3–8.6 with curl, fileinfo, tokenizer and proc_open enabled.');
    }
    $output = snapshotNewPath($destination);
    $parent = dirname($output);
    if (($store !== null && !SnapshotConfig::storeCode($store)) || StoreSnapshot::inside($parent, $root)) {
        throw new SnapshotError('Use a valid store code and a new absolute output directory outside the Magento root.');
    }
    $scanner = null;
    if ($scannerPath !== null) {
        $scanner = realpath($scannerPath);
        if (!$scanner || !str_starts_with($scannerPath, '/') || !is_file($scanner) || !is_executable($scanner)
            || StoreSnapshot::inside($scanner, $root)) {
            throw new SnapshotError('Supply the absolute path to a trusted Gitleaks executable outside the Magento build.');
        }
    }
    if ($preview || $mask) {
        require __DIR__ . '/store-snapshot-names.php';
    }
    $mapping = $mask ? snapshotNewPath($options[2]) : null;
    if ($mapping !== null && ($mapping === $output || StoreSnapshot::inside($mapping, $root))) {
        throw new SnapshotError('Keep the recovery file outside both the Magento build and the snapshot output.');
    }
    $stage = $parent . '/.magelens-snapshot-' . bin2hex(random_bytes(16));
    umask(0077);
    if (!mkdir($stage, 0700)) {
        throw new SnapshotError('Cannot create private snapshot staging.');
    }
    $sealed = false;
    try {
        $scanner ??= snapshotBundledScanner($stage);
        $key = $preview || $mask ? SnapshotNames::key() : null;
        $names = $key !== null ? SnapshotNames::fromFile($options[1], $key) : null;
        if ($names !== null && StoreSnapshot::inside(realpath($options[1]) ?: $root, $root)) {
            throw new SnapshotError('Keep the masking rules outside the Magento build.');
        }
        $result = (new StoreSnapshot($root, $stage, $scanner, $output, $key))->export(
            $store, $home, $urls, $names, $preview,
        );
        if ($result === null) {
            return;
        }
        if ($mapping !== null) {
            $names->seal($mapping, $key, $result['sha256'], SnapshotPhpCompatibility::targetPhp());
            $sealed = true;
        }
        publishSnapshotDirectory($result['directory'], $output);
        $sealed = false;
    } finally {
        if (isset($key)) {
            sodium_memzero($key);
        }
        if ($sealed) {
            @unlink($mapping);
        }
        removeSnapshotStage($stage);
    }
    $filename = $result['filename'];
    fwrite(STDOUT, "Review $output/$filename before sharing. See manifest.json, php-compatibility.json and $filename.sha256.\n");
}

ini_set('display_errors', '0');
ini_set('log_errors', '0');
try {
    snapshotMain($argv);
} catch (SnapshotError $error) {
    fwrite(STDERR, $error->getMessage() . "\n");
    exit(1);
} catch (Throwable) {
    fwrite(STDERR, "Snapshot failed while reading, scanning or packaging Magento. No export was published.\n");
    exit(1);
}
