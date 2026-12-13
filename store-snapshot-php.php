<?php
// Copyright (c) MageLens

declare(strict_types=1);

use Composer\Semver\Constraint\Constraint;
use Composer\Semver\Constraint\ConstraintInterface;
use Composer\Semver\Constraint\MatchAllConstraint;
use Composer\Semver\Constraint\MultiConstraint;
use Composer\Semver\VersionParser;

final class SnapshotPhpCompatibility
{
    // The hosted launcher selects the MageLens release independently of the exporting CLI.
    private const HOSTED_PHP = '8.4.28';
    // Reference releases for standalone Composer checks without a native linter.
    private const RELEASES = ['8.3' => '8.3.37', '8.4' => '8.4.28', '8.5' => '8.5.13', '8.6' => '8.6.0'];
    public const RELEASE = '/\A[1-9][0-9]?\.(?:0|[1-9][0-9]?)\.(?:0|[1-9][0-9]{0,2})\z/D';
    private const CLI_VERSION = '/\A(\d+\.\d+\.\d+)(?:[-+](?!RC|alpha|beta|dev)[A-Za-z0-9][A-Za-z0-9.+~_-]{0,95})?\z/iD';
    private const NULLABLE_FIX = 'Add an explicit nullable type such as ?T or T|null. '
        . 'If a required parameter follows, remove the default to preserve argument order, '
        . 'or move the required parameter first and update callers.';
    private const ORDER_FIX = 'Remove the earlier default to preserve argument order, '
        . 'or move required parameters first and update callers. Preserve explicit nullable types where needed.';

    private string $lintBinary;
    private array $linters;
    private array $findings = [];
    private int $linted = 0;

    public function __construct(private string $payload, private array $entries, string $magentoRoot, private ?string $target,
        bool $targetOnly = false, ?string $legacyPhp = null)
    {
        if (!$targetOnly) {
            $this->linters = $this->loadLinters($magentoRoot, array_keys(self::RELEASES));
            return;
        }

        // A legacy receipt identifies the exporting CLI. Only a recorded or explicit target pins the patch.
        $release = self::release($legacyPhp ?? '');
        if ($target === null && isset(self::RELEASES[self::minor($release)])) {
            $this->target = $release;
        }
        $minor = self::minor($this->target ?? PHP_VERSION);
        $this->linters = $this->loadLinters($magentoRoot, [$minor]);
        if ($target === null) {
            // Prefer a linter from the original PHP line. Without one, retain the old local CLI behavior.
            $this->target = isset($this->linters[$minor]) ? self::release($this->linters[$minor][1]) : null;
        }
    }

    public static function targetPhp(?string $default = self::HOSTED_PHP): ?string
    {
        if (!preg_match(self::CLI_VERSION, PHP_VERSION)) {
            throw new SnapshotError('Run SecureDelegate with a stable PHP release from 8.3 through 8.6.');
        }
        $target = getenv('MAGELENS_SNAPSHOT_TARGET_PHP');
        if ($target === false || $target === '') {
            return $default;
        }
        if ($target === 'unknown') {
            return null;
        }
        if (!preg_match(self::RELEASE, $target)) {
            throw new SnapshotError('Set MAGELENS_SNAPSHOT_TARGET_PHP to the exact MageLens PHP version or unknown.');
        }
        return $target;
    }

    private function platform(): array
    {
        $extensions = self::targetExtensions();
        $profiles = json_decode(file_get_contents(__DIR__ . '/magelens-php-platform.json'), true, flags: JSON_THROW_ON_ERROR);
        foreach ($profiles as $profile) {
            $packages = $profile['packages'];
            if ($this->target !== $packages['php']) {
                continue;
            }
            unset($profile['packages']);
            if ($extensions !== null) {
                // A custom inventory replaces every extension, including those in the release image.
                $packages = array_filter($packages, static fn ($name) => !str_starts_with($name, 'ext-'), ARRAY_FILTER_USE_KEY);
                $packages += $extensions;
            }
            return [$packages, $extensions === null, $profile];
        }
        // The exporting CLI cannot establish which extensions the generation image loads.
        return [$extensions ?? [], false, null];
    }

    private static function release(string $version): string
    {
        return preg_match(self::CLI_VERSION, $version, $match) ? $match[1] : '';
    }

    private static function minor(string $version): string
    {
        return implode('.', array_slice(explode('.', $version), 0, 2));
    }

    private function loadLinters(string $magentoRoot, array $minors): array
    {
        $linters = [self::minor(PHP_VERSION) => [PHP_BINARY, PHP_VERSION]];
        $architecture = snapshotLinuxArchitecture();
        $packaged = str_starts_with(__DIR__, 'phar://');
        if ($packaged && $architecture !== null) {
            foreach ($minors as $minor) {
                if (isset($linters[$minor]) && ($this->target === null || $this->target === self::release(PHP_VERSION))) {
                    // Keep the exact client patch even when the PHAR bundles a different release.
                    continue;
                }
                $name = "php-$minor-linux-$architecture";
                $entry = __DIR__ . '/php-linters/' . $name . '.gz';
                if (!is_file($entry)) {
                    throw new SnapshotError("The SecureDelegate PHAR is missing its PHP $minor linter. Rebuild or replace it.");
                }
                $binary = dirname($this->payload) . '/' . $name;
                snapshotExtractBundledExecutable($entry, $binary, "PHP $minor linter", gzip: true);
                $linters[$minor] = [$binary, $this->probeLinter($binary, $minor)];
            }
        } elseif (!$packaged) {
            foreach ($minors as $minor) {
                $binary = "/usr/bin/php$minor";
                $resolved = realpath($binary);
                if (!isset($linters[$minor]) && $resolved && is_file($resolved) && is_executable($resolved)
                    && !StoreSnapshot::inside($resolved, $magentoRoot)) {
                    $linters[$minor] = [$resolved, $this->probeLinter($resolved, $minor)];
                }
            }
        }
        $override = getenv('MAGELENS_SNAPSHOT_LINT_PHP');
        if ($override !== false && $override !== '') {
            $binary = realpath($override);
            if (!str_starts_with($override, '/') || !$binary || !is_file($binary) || !is_executable($binary)
                || StoreSnapshot::inside($binary, $magentoRoot) || StoreSnapshot::inside($override, $magentoRoot)) {
                throw new SnapshotError('Set MAGELENS_SNAPSHOT_LINT_PHP to a trusted absolute PHP CLI path outside Magento.');
            }
            $version = $this->probeLinter($binary);
            $linters[self::minor($version)] = [$binary, $version];
        }
        return $linters;
    }

    private function probeLinter(string $binary, ?string $minor = null): string
    {
        [$status, $version, $errors] = $this->run($binary, ['-r', 'echo PHP_SAPI === "cli" ? PHP_VERSION : "";']);
        if ($status !== 0 || $errors !== '' || self::release($version) === ''
            || version_compare($version, '8.3.0', '<') || ($minor !== null && self::minor($version) !== $minor)) {
            throw new SnapshotError($minor === null
                ? 'MAGELENS_SNAPSHOT_LINT_PHP must run PHP CLI 8.3 or later.'
                : "Cannot run the PHP $minor linter. Check that the CLI is executable on this system.");
        }
        return $version;
    }

    private static function targetExtensions(): ?array
    {
        $input = getenv('MAGELENS_SNAPSHOT_TARGET_EXTENSIONS');
        if ($input === false || $input === '') {
            return null;
        }
        $message = 'Set MAGELENS_SNAPSHOT_TARGET_EXTENSIONS to a JSON object of extension names and versions, true or false.';
        $extensions = json_decode($input);
        if (!$extensions instanceof stdClass) {
            throw new SnapshotError($message);
        }
        $result = [];
        foreach ($extensions as $name => $version) {
            if (!preg_match('/\A[a-z0-9][a-z0-9_-]*\z/iD', $name)
                || (!is_bool($version) && !(is_string($version) && preg_match('/\A[0-9][a-z0-9.+-]{0,62}\z/iD', $version)))) {
                throw new SnapshotError($message);
            }
            $result['ext-' . strtolower($name)] = $version;
        }
        return $result;
    }

    private function run(string $binary, array $arguments): array
    {
        $stdout = tmpfile();
        $stderr = tmpfile();
        if ($stdout === false || $stderr === false) {
            throw new SnapshotError('Cannot capture private PHP lint output.');
        }
        try {
            // A clean CLI configuration avoids local startup hooks and duplicate log output.
            $process = @proc_open([$binary, '-n', '-d', 'error_reporting=-1', '-d', 'display_errors=stderr',
                '-d', 'log_errors=0', '-d', 'fatal_error_backtraces=0',
                '-d', 'short_open_tag=' . (int) (bool) ini_get('short_open_tag'), ...$arguments],
                [0 => ['file', '/dev/null', 'r'], 1 => $stdout, 2 => $stderr], $pipes, $this->payload);
            $status = is_resource($process) ? proc_close($process) : -1;
            rewind($stdout);
            rewind($stderr);
            // Bound raw diagnostics in memory and flag a truncated transcript even at a line boundary.
            $limit = 1024 * 1024;
            $out = stream_get_contents($stdout, $limit + 1);
            $err = stream_get_contents($stderr, $limit + 1);
            if ($out === false || $err === false) {
                return [-1, '', '', true];
            }
            if (strlen($out) > $limit || strlen($err) > $limit) {
                return [-1, substr($out, 0, $limit), substr($err, 0, $limit), true];
            }
            return [$status, $out, $err, false];
        } finally {
            fclose($stdout);
            fclose($stderr);
        }
    }

    // Restore has no export report. Reject invalid substitutions before publishing the restored tree.
    public function validateSyntax(array $ids): void
    {
        $minor = self::minor($this->target ?? PHP_VERSION);
        $linter = $this->linters[$minor] ?? null;
        if ($linter === null || ($this->target !== null && self::release($linter[1]) !== $this->target)) {
            throw new SnapshotError("Name substitution requires the target PHP $minor CLI. Set MAGELENS_SNAPSHOT_LINT_PHP.");
        }
        $this->lintBinary = $linter[0];
        foreach (array_chunk($ids, 128) as $batch) {
            $this->findings = [];
            $this->lint($batch, syntaxOnly: true);
            foreach ($this->findings as $finding) {
                if ($finding['rule'] === 'php-lint-incomplete') {
                    throw new SnapshotError('Cannot verify PHP syntax after name substitution.');
                }
                if (in_array($finding['rule'], ['php-syntax', 'php-compile-error'], true)) {
                    throw new SnapshotError("Name substitution produced invalid source syntax (path SHA-256 {$finding['pathSha256']}).");
                }
            }
        }
        $this->findings = [];
    }

    public function report(array $root, array $lock, array $packages, array $substituted = []): array
    {
        $targetMinor = $this->target === null ? null : self::minor($this->target);
        $minors = array_keys(self::RELEASES);
        if ($targetMinor !== null && !in_array($targetMinor, $minors, true)) {
            $minors[] = $targetMinor;
        }
        $files = [];
        foreach ($this->entries as $id => $entry) {
            if (StoreSnapshot::lintedPhpPath($entry['path'])) {
                $files[] = (string) $id;
            }
        }

        $fileCount = count($files) + count($substituted);
        [$platform, $complete, $profile] = $this->platform();
        $versions = $findings = $phpVersions = [];
        $static = null;
        foreach ($minors as $minor) {
            $this->findings = [];
            $this->linted = 0;
            $linter = $this->linters[$minor] ?? null;
            $phpVersions[$minor] = $minor === $targetMinor ? $this->target
                : (isset($linter) ? self::release($linter[1]) : self::RELEASES[$minor]);
            $coverage = $linter === null ? 'unavailable' : 'native';
            $selected = $targetMinor === null || $targetMinor === $minor;
            if ($linter !== null) {
                $this->lintBinary = $linter[0];
                foreach (array_chunk($files, 128) as $batch) {
                    $this->lint($batch);
                }
                // Outside app/code only syntax and compile failures from changed PHP are in scope.
                foreach (array_chunk($substituted, 128) as $batch) {
                    $this->lint($batch, syntaxOnly: true);
                }
            } elseif (version_compare($minor, '8.4', '>=')) {
                if ($static === null) {
                    foreach ($files as $id) {
                        $this->staticNullable((int) $id);
                    }
                    $static = $this->findings;
                } else {
                    $this->findings = $static;
                }
                $coverage = 'static-nullability';
            }

            $incomplete = in_array('php-lint-incomplete', array_column($this->findings, 'rule'), true);
            $missingTarget = $targetMinor === $minor && $fileCount > 0
                && self::release($linter[1] ?? '') !== $this->target;
            $status = match (true) {
                $incomplete, $missingTarget => 'unverified',
                $this->findings !== [] => 'failed',
                $fileCount === 0 => 'not-required',
                $linter !== null && $this->linted === $fileCount => 'passed',
                default => 'unverified',
            };
            $versions[$minor] = [
                'lintPhp' => $linter[1] ?? null,
                'coverage' => $coverage,
                'linted' => $this->linted,
                'status' => $status,
            ];
            if (!isset(self::RELEASES[$minor])) {
                $this->finding(null, 0, 'unsupported-target-php', 'Select a supported PHP release from 8.3 through 8.6.');
            } elseif ($missingTarget) {
                $this->finding(null, 0, 'target-lint-unavailable',
                    "Use the bundled PHAR or set MAGELENS_SNAPSHOT_LINT_PHP to a trusted local PHP {$this->target} executable and rerun.");
            }
            foreach ($this->findings as $finding) {
                $key = serialize($finding);
                $findings[$key] ??= $finding + ['severity' => 'warning', 'phpVersions' => []];
                $findings[$key]['phpVersions'][] = $minor;
                if ($selected || $finding['rule'] === 'php-lint-incomplete') {
                    $findings[$key]['severity'] = 'blocker';
                }
            }
        }

        $platformChecked = (new SnapshotPhpPlatform($platform, $complete))->check($root, $lock, $packages, $phpVersions, $targetMinor);
        $unverified = [];
        if ($targetMinor === null) {
            $unverified[] = 'Set MAGELENS_SNAPSHOT_TARGET_PHP to the MageLens generation runtime version and rerun.';
        } elseif (self::release($versions[$targetMinor]['lintPhp'] ?? '') !== $this->target) {
            $unverified[] = 'Exact target compile coverage requires its PHP patch version. Set MAGELENS_SNAPSHOT_LINT_PHP '
                . 'to its trusted local executable and rerun.';
        }
        return [
            'exporterPhp' => PHP_VERSION,
            'targetPhp' => $this->target,
            'targetPhpSource' => $this->target === null ? null
                : (getenv('MAGELENS_SNAPSHOT_TARGET_PHP') ? 'MAGELENS_SNAPSHOT_TARGET_PHP' : $profile['release']),
            'source' => [
                'files' => $fileCount,
                'versions' => $versions,
                'unverified' => $unverified,
            ],
            'platform' => [
                'profile' => $profile,
                'completeExtensionInventory' => $complete,
                'versions' => $platformChecked['versions'],
                'checked' => $platformChecked['checked'],
                'unverified' => $platformChecked['unverified'],
            ],
            'findings' => [...array_values($findings), ...$platformChecked['findings']],
        ];
    }

    private function lint(array $batch, bool $syntaxOnly = false): void
    {
        // Private numeric paths prevent the child command and its output from exposing source filenames.
        [$status, $stdout, $stderr, $truncated] = $this->run($this->lintBinary, ['-l', ...$batch]);
        $pending = array_fill_keys($batch, true);
        $completed = [];
        $failures = [];
        $unattributed = false;
        foreach (explode("\n", $stdout . "\n" . $stderr) as $line) {
            if (preg_match('/\A(No syntax errors detected in|Errors parsing) ([1-9][0-9]*)\r?\z/D', $line, $match)
                && isset($pending[$match[2]])) {
                $completed[$match[2]] = $match[1] === 'No syntax errors detected in';
                continue;
            }
            if (preg_match('/\A(?:PHP )?(Parse error|Fatal error|Warning|Deprecated|Notice): (.*) in ([1-9][0-9]*) on line ([0-9]+)\r?\z/D', $line, $match)
                && isset($pending[$match[3]])) {
                [, $level, $diagnostic, $id, $number] = $match;
                $fatal = $level === 'Parse error' || $level === 'Fatal error';
                if ($fatal) {
                    $failures[$id] = true;
                } elseif ($syntaxOnly) {
                    continue;
                }
                $this->diagnostic((int) $id, (int) $number, $level, $diagnostic);
                continue;
            }
            if (trim($line) !== '') {
                $unattributed = true;
            }
        }
        $this->linted += count($completed);
        foreach ($completed as $id => $clean) {
            if (!$clean && !isset($failures[$id])) {
                $this->finding($id, 0, 'php-compile-error', 'Lint this file locally and fix the compile error.');
                $failures[$id] = true;
            }
        }
        $remaining = array_keys(array_diff_key($pending, $completed));
        // Some CLI builds stop at an error. Re-run only the files for which no result was emitted.
        if ($remaining !== [] && $completed !== [] && $failures !== []) {
            $this->lint($remaining, $syntaxOnly);
            $remaining = [];
        }
        if ($remaining !== [] || $truncated || $unattributed || ($status !== 0) !== ($failures !== [])) {
            $this->finding(null, 0, 'php-lint-incomplete',
                'Check the local PHP CLI and run the export again. Lint did not return a complete result.');
        }
    }

    private function diagnostic(int $id, int $line, string $level, string $message): void
    {
        if (preg_match('/Implicitly marking parameter (\S+) as nullable is deprecated/', $message, $parameter)) {
            $this->finding($id, $line, 'implicit-nullable',
                self::NULLABLE_FIX, $parameter[1]);
        } elseif (preg_match('/Optional parameter (\S+) declared before required parameter/', $message, $parameter)) {
            $this->finding($id, $line, 'optional-before-required', self::ORDER_FIX, $parameter[1]);
        } elseif ($level === 'Parse error' || $level === 'Fatal error') {
            $this->finding($id, $line, $level === 'Parse error' ? 'php-syntax' : 'php-compile-error',
                'Run php -l on this file with the MageLens PHP version and fix the error at the reported line.');
        } elseif (str_contains($message, 'in strings is deprecated') && str_starts_with($message, 'Using ${')) {
            $this->finding($id, $line, 'deprecated-string-interpolation',
                'Use {$name} for simple variable interpolation. For dynamic names, use {${expression}}.');
        } else {
            // Magento converts source warnings, notices and deprecations under E_ALL into exceptions.
            $rule = $level === 'Deprecated' ? 'magento-compile-deprecation' : 'magento-compile-warning';
            $this->finding($id, $line, $rule,
                'Run php -d error_reporting=-1 -l on this file with the reported PHP version and fix the diagnostic.');
        }
    }

    private function staticNullable(int $id): void
    {
        $bytes = file_get_contents($this->payload . '/' . $id);
        if ($bytes === false) {
            $this->finding($id, 0, 'php-lint-incomplete', 'Check the staged file and rerun the export.');
            return;
        }
        if (stripos($bytes, 'null') === false) {
            return;
        }
        $tokens = array_values(array_filter(PhpToken::tokenize($bytes), static fn (PhpToken $token) => !$token->isIgnorable()));
        for ($index = 0; isset($tokens[$index]); $index++) {
            if (!$tokens[$index]->is([T_FN, T_FUNCTION])) {
                continue;
            }
            $next = $index + 1;
            if (($tokens[$next]->text ?? '') === '&') {
                $next++;
            }
            // Method names can be keywords. A named declaration has one token before the opening parenthesis.
            if (($tokens[$next]->text ?? '') !== '(') {
                $next++;
            }
            if (($tokens[$next]->text ?? '') === '(') {
                $this->nullableParameters($id, $tokens, $next + 1);
                $index = $next;
            }
        }
    }

    private function nullableParameters(int $id, array $tokens, int $start): void
    {
        $depth = 0;
        $inAttribute = false;
        $type = '';
        $default = '';
        $parameter = null;
        $hasDefault = false;
        for ($i = $start; isset($tokens[$i]); $i++) {
            $token = $tokens[$i];
            $text = $token->text;
            if ($depth === 0 && ($text === ',' || $text === ')')) {
                // PHP treats parenthesized and fully qualified null defaults as null.
                if ($parameter !== null && in_array(strtolower(trim($default, '()')), ['null', '\\null'], true)) {
                    $type = preg_replace('/(?:&|\.\.\.)\z/', '', $type);
                    if ($type !== '' && !preg_match('/\?|(?:\A|\|)(?:null|mixed)(?:\||\z)/iD', $type)) {
                        $this->finding($id, $parameter->line, 'implicit-nullable', self::NULLABLE_FIX, $parameter->text);
                    }
                }
                if ($text === ')') {
                    return;
                }
                $type = $default = '';
                $parameter = null;
                $hasDefault = false;
                continue;
            }
            if ($depth === 0 && $token->id === T_ATTRIBUTE) {
                $inAttribute = true;
            }
            if ($depth === 0 && $token->id === T_VARIABLE && $parameter === null) {
                $parameter = $token;
            } elseif ($parameter === null && !$inAttribute && !$token->is([T_PUBLIC, T_PROTECTED, T_PRIVATE, T_READONLY])) {
                $type .= $text;
            } elseif ($depth === 0 && $parameter !== null && !$hasDefault && $text === '=') {
                $hasDefault = true;
            } elseif ($hasDefault) {
                $default .= $text;
            }
            if (in_array($text, ['(', '[', '{'], true) || $token->is([T_ATTRIBUTE, T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) {
                $depth++;
            } elseif (in_array($text, [')', ']', '}'], true)) {
                if (--$depth === 0) {
                    $inAttribute = false;
                }
            }
        }
    }

    private function finding(?int $id, int $line, string $rule, string $correction, ?string $parameter = null): void
    {
        $row = ['rule' => $rule, 'correction' => $correction];
        if ($id !== null) {
            $path = $this->entries[$id]['path'];
            $row += ['entry' => $id, 'path' => $path, 'pathSha256' => hash('sha256', $path)];
        }
        if ($line > 0) {
            $row['line'] = $line;
        }
        if ($parameter !== null && preg_match('/\A\$[a-zA-Z_][a-zA-Z0-9_]*\z/D', $parameter)) {
            $row['parameter'] = $parameter;
        }
        $this->findings[] = $row;
    }
}

final class SnapshotPhpPlatform
{
    private VersionParser $parser;
    private array $providers = [];
    private const PLATFORM = '/\A(?:php(?:-(?:64bit|ipv6|zts|debug))?|hhvm|(?:ext|lib)-[a-z0-9_.-]+|composer(?:-runtime-api|-plugin-api)?)\z/iD';

    public function __construct(private array $platform, private bool $completeExtensions)
    {
        $directory = __DIR__ . '/third-party/composer-semver';
        require_once $directory . '/Constraint/ConstraintInterface.php';
        foreach (['Bound', 'Constraint', 'MatchAllConstraint', 'MultiConstraint'] as $name) {
            require_once $directory . '/Constraint/' . $name . '.php';
        }
        require_once $directory . '/VersionParser.php';
        $this->parser = new VersionParser();
    }

    public function check(array $root, array $lock, array $packages, array $phpVersions, ?string $targetMinor): array
    {
        foreach ([$root, ...array_values($packages)] as $package) {
            foreach (['provide', 'replace'] as $kind) {
                foreach ((array) ($package[$kind] ?? []) as $name => $constraint) {
                    if (is_string($name) && str_starts_with(strtolower($name), 'ext-')) {
                        $this->providers[strtolower($name)][] = $constraint === 'self.version' ? ($package['version'] ?? null) : $constraint;
                    }
                }
            }
        }
        $versions = [];
        foreach ($phpVersions as $minor => $version) {
            $versions[$minor] = ['php' => $version, 'checked' => 0, 'unverified' => 0, 'status' => 'not-required'];
        }
        $checked = $unverified = 0;
        $phpConstraints = [];
        $findings = [];
        foreach ([['composer.json', null, $root], ['composer.lock', null, ['require' => $lock['platform'] ?? []]],
            ...array_map(static fn ($name, $package) => ['composer.lock', $name, $package],
                array_keys($packages), array_values($packages))] as [$path, $package, $metadata]) {
            foreach (['require', 'conflict'] as $kind) {
                foreach ((array) ($metadata[$kind] ?? []) as $name => $constraint) {
                    if (!is_string($name) || !preg_match(self::PLATFORM, $name)) {
                        continue;
                    }
                    $platform = strtolower($name);
                    $parsed = $this->constraint($constraint);
                    // The generation images use 64-bit, IPv6-enabled, non-debug, non-thread-safe PHP-FPM.
                    // Composer versions each present PHP feature with the exact PHP release.
                    if (in_array($platform, ['php', 'php-64bit', 'php-ipv6'], true)) {
                        $candidates = $phpVersions;
                        if ($targetMinor === null && $parsed !== null) {
                            $phpConstraints[$kind . ':' . $parsed] = [$parsed, $kind === 'conflict'];
                        }
                    } elseif (in_array($platform, ['php-debug', 'php-zts'], true)) {
                        $candidates = array_fill_keys(array_keys($phpVersions), false);
                    } else {
                        $candidates = ['' => $this->available($platform)];
                    }
                    foreach ($candidates as $minor => $available) {
                        $result = $this->evaluate($platform, $parsed, $kind === 'conflict', $available);
                        // A missing feature such as php-zts is absent on every patch.
                        $selected = $minor === '' || $minor === $targetMinor
                            || ($targetMinor === null && $available === false);
                        if ($selected) {
                            if ($result === null) {
                                $unverified++;
                            } else {
                                $checked++;
                            }
                        }
                        if ($minor !== '') {
                            $versions[$minor][$result === null ? 'unverified' : 'checked']++;
                            $versions[$minor]['status'] = match (true) {
                                $result === false, $versions[$minor]['status'] === 'failed' => 'failed',
                                $versions[$minor]['unverified'] > 0 => 'unverified',
                                default => 'passed',
                            };
                        }
                        if ($result === true) {
                            continue;
                        }
                        $row = [
                            'rule' => $kind === 'require' ? 'platform-requirement' : 'platform-conflict',
                            'severity' => $result === null ? 'unverified' : ($selected ? 'blocker' : 'warning'),
                            'path' => $path,
                            'platform' => $platform,
                            'correction' => $result === false
                                ? 'Review this Composer constraint. Use a compatible package or generation runtime.'
                                : 'Verify this constraint with Composer on the generation runtime and supply known extension versions.',
                        ];
                        if ($minor !== '') {
                            $row['phpVersions'] = [$minor];
                        }
                        if ($available !== null) {
                            $row['available'] = $available;
                        }
                        if ($package !== null && preg_match('~\A[a-z0-9_.-]+/[a-z0-9_.-]+\z~iD', $package)) {
                            $row['package'] = $package;
                        }
                        $findings[] = $row;
                    }
                }
            }
        }
        // A failing representative for every minor does not exclude other stable patches.
        if ($targetMinor === null && array_unique(array_column($versions, 'status')) === ['failed']
            && !self::hasCompatiblePatch(array_keys($phpVersions), $phpConstraints)) {
            foreach ($findings as $index => $finding) {
                if ($finding['severity'] === 'warning') {
                    $findings[$index]['severity'] = 'blocker';
                }
            }
        }
        return compact('checked', 'unverified', 'versions', 'findings');
    }

    private static function hasCompatiblePatch(array $minors, array $constraints): bool
    {
        // Between Composer comparison boundaries every stable patch has the same result.
        // Test the first patch, each boundary itself and its successor (strict bounds and exclusions).
        $patches = array_fill_keys($minors, [0 => true]);
        foreach ($constraints as [$constraint]) {
            self::addPatchBoundaries($constraint, $patches);
        }
        foreach ($patches as $minor => $numbers) {
            foreach ($numbers as $patch => $_) {
                $version = new Constraint('==', "$minor.$patch.0");
                foreach ($constraints as [$constraint, $conflict]) {
                    if ($constraint->matches($version) === $conflict) {
                        continue 2;
                    }
                }
                return true;
            }
        }
        return false;
    }

    private static function addPatchBoundaries(ConstraintInterface $constraint, array &$patches): void
    {
        if ($constraint instanceof MultiConstraint) {
            foreach ($constraint->getConstraints() as $part) {
                self::addPatchBoundaries($part, $patches);
            }
        } elseif ($constraint instanceof Constraint
            && preg_match('/\A(\d+\.\d+)\.(\d+)\./', $constraint->getVersion(), $match)
            && isset($patches[$match[1]])) {
            $minor = $match[1];
            $patch = (int) $match[2];
            foreach ([$patch, $patch + 1] as $candidate) {
                if (preg_match(SnapshotPhpCompatibility::RELEASE, "$minor.$candidate")) {
                    $patches[$minor][$candidate] = true;
                }
            }
        }
    }

    private function available(string $name): string|bool|null
    {
        return $this->platform[$name] ?? ($this->completeExtensions && str_starts_with($name, 'ext-') ? false : null);
    }

    private function evaluate(string $name, ?ConstraintInterface $constraint, bool $conflict, string|bool|null $available): ?bool
    {
        if ($constraint === null) {
            return null;
        }
        try {
            if (is_string($available)) {
                $matches = $constraint->matches(new Constraint('==', $this->parser->normalize($available)));
            } else {
                $matches = match ($available) {
                    false => false,
                    true => $constraint instanceof MatchAllConstraint ? true : null,
                    default => null,
                };
            }
        } catch (UnexpectedValueException) {
            $matches = null;
        }
        if ($conflict) {
            return $matches === null ? null : !$matches;
        }
        if ($matches !== true) {
            foreach ($this->providers[$name] ?? [] as $provided) {
                $provider = $this->constraint($provided);
                if ($provider === null) {
                    $matches = null;
                } elseif ($constraint->matches($provider)) {
                    return true;
                }
            }
        }
        return $matches;
    }

    private function constraint(mixed $value): ?ConstraintInterface
    {
        try {
            return is_string($value) ? $this->parser->parseConstraints($value) : null;
        } catch (UnexpectedValueException) {
            return null;
        }
    }
}
