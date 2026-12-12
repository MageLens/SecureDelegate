<?php
// Copyright (c) MageLens

declare(strict_types=1);

use Composer\Semver\Constraint\Constraint;
use Composer\Semver\Constraint\ConstraintInterface;
use Composer\Semver\Constraint\MatchAllConstraint;
use Composer\Semver\VersionParser;

final class SnapshotPhpCompatibility
{
    private const MINORS = ['8.3', '8.4', '8.5', '8.6'];
    private const VERSION = '/\A[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}(?:[-+.]?[A-Za-z0-9]+(?:[.+-][A-Za-z0-9]+)*)?\z/D';
    private const NULLABLE_FIX = 'Add an explicit nullable type such as ?T or T|null. '
        . 'If a required parameter follows, remove the default to preserve argument order, '
        . 'or move the required parameter first and update callers.';
    private const ORDER_FIX = 'Remove the earlier default to preserve argument order, '
        . 'or move required parameters first and update callers. Preserve explicit nullable types where needed.';

    private string $lintBinary;
    private array $linters;
    private ?string $target;
    private ?array $profile = null;
    private array $platform;
    private array $findings = [];
    private int $linted = 0;

    public function __construct(private string $payload, private array $entries, string $magentoRoot)
    {
        $target = getenv('MAGELENS_SNAPSHOT_TARGET_PHP');
        $platform = [];
        if ($target === false || $target === '') {
            $profile = json_decode(file_get_contents(__DIR__ . '/magelens-php-platform.json'), true, flags: JSON_THROW_ON_ERROR);
            $platform = $profile['packages'];
            unset($profile['packages']);
            $this->profile = $profile;
            $target = $platform['php'];
        }
        $this->target = $target === 'unknown' ? null : $target;
        if ($this->target !== null && !preg_match(self::VERSION, $this->target)) {
            throw new SnapshotError('Set MAGELENS_SNAPSHOT_TARGET_PHP to the exact MageLens PHP version or unknown.');
        }
        $this->linters = $this->loadLinters($magentoRoot);
        $this->platform = [...$platform, ...self::targetExtensions(), 'php' => $this->target];
    }

    private static function minor(string $version): string
    {
        return implode('.', array_slice(explode('.', $version), 0, 2));
    }

    private function loadLinters(string $magentoRoot): array
    {
        $linters = [self::minor(PHP_VERSION) => [PHP_BINARY, PHP_VERSION]];
        $architecture = snapshotLinuxArchitecture();
        $packaged = str_starts_with(__DIR__, 'phar://');
        if ($packaged && $architecture !== null) {
            foreach (self::MINORS as $minor) {
                $name = "php-$minor-linux-$architecture";
                $entry = __DIR__ . '/php-linters/' . $name;
                if (!is_file($entry)) {
                    throw new SnapshotError("The SecureDelegate PHAR is missing its PHP $minor linter. Rebuild or replace it.");
                }
                $binary = dirname($this->payload) . '/' . $name;
                snapshotExtractBundledExecutable($entry, $binary, "PHP $minor linter");
                $linters[$minor] = [$binary, $this->probeLinter($binary, $minor)];
            }
        } elseif (!$packaged) {
            foreach (self::MINORS as $minor) {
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
        if ($status !== 0 || $errors !== '' || !preg_match(self::VERSION, $version)
            || version_compare($version, '8.3.0', '<') || ($minor !== null && self::minor($version) !== $minor)) {
            throw new SnapshotError($minor === null
                ? 'MAGELENS_SNAPSHOT_LINT_PHP must run PHP CLI 8.3 or later.'
                : "Cannot run the PHP $minor linter. Check that the CLI is executable on this system.");
        }
        return $version;
    }

    private static function targetExtensions(): array
    {
        $input = getenv('MAGELENS_SNAPSHOT_TARGET_EXTENSIONS');
        if ($input === false || $input === '') {
            return [];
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
                '-d', 'log_errors=0', '-d', 'short_open_tag=' . (int) (bool) ini_get('short_open_tag'), ...$arguments],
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

    public function report(array $root, array $lock, array $packages): array
    {
        $targetMinor = $this->target === null ? null : self::minor($this->target);
        $minors = self::MINORS;
        if ($targetMinor !== null && !in_array($targetMinor, $minors, true)) {
            $minors[] = $targetMinor;
        }
        $files = [];
        foreach ($this->entries as $id => $entry) {
            if (str_starts_with($entry['path'], 'app/code/') && preg_match('/\.(?:php|phtml)\z/iD', $entry['path'])) {
                $files[] = (string) $id;
            }
        }

        $versions = $findings = [];
        $static = null;
        foreach ($minors as $minor) {
            $this->findings = [];
            $this->linted = 0;
            $linter = $this->linters[$minor] ?? null;
            $coverage = $linter === null ? 'unavailable' : 'native';
            $selected = $targetMinor === null || $targetMinor === $minor;
            if ($linter !== null) {
                $this->lintBinary = $linter[0];
                foreach (array_chunk($files, 128) as $batch) {
                    $this->lint($batch);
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
            $status = match (true) {
                $incomplete => 'unverified',
                $this->findings !== [] => 'failed',
                $linter !== null => 'passed',
                default => 'unverified',
            };
            $versions[$minor] = [
                'lintPhp' => $linter[1] ?? null,
                'coverage' => $coverage,
                'linted' => $this->linted,
                'status' => $status,
            ];
            if ($linter === null && $targetMinor === $minor && $files !== []) {
                $this->finding(null, 0, 'target-lint-unavailable',
                    "Use the bundled PHAR or set MAGELENS_SNAPSHOT_LINT_PHP to a trusted local PHP $minor executable and rerun.");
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

        $platformChecked = (new SnapshotPhpPlatform($this->platform, $this->profile !== null))->check($root, $lock, $packages);
        $unverified = [];
        if ($targetMinor === null) {
            $unverified[] = 'Set MAGELENS_SNAPSHOT_TARGET_PHP to the MageLens generation runtime version and rerun.';
        } elseif (($versions[$targetMinor]['lintPhp'] ?? null) !== $this->target) {
            $unverified[] = 'Exact target compile coverage requires its PHP patch version. Set MAGELENS_SNAPSHOT_LINT_PHP '
                . 'to its trusted local executable and rerun.';
        }
        return [
            'exporterPhp' => PHP_VERSION,
            'targetPhp' => $this->target,
            'targetPhpSource' => $this->profile['release'] ?? ($this->target === null ? null : 'MAGELENS_SNAPSHOT_TARGET_PHP'),
            'source' => [
                'files' => count($files),
                'versions' => $versions,
                'unverified' => $unverified,
            ],
            'platform' => [
                'profile' => $this->profile,
                'completeExtensionInventory' => $this->profile !== null,
                'checked' => $platformChecked['checked'],
                'unverified' => $platformChecked['unverified'],
            ],
            'findings' => [...array_values($findings), ...$platformChecked['findings']],
        ];
    }

    private function lint(array $batch): void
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
            $this->lint($remaining);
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

    public function check(array $root, array $lock, array $packages): array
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
        $checked = $unverified = 0;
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
                    $result = $this->evaluate($platform, $constraint, $kind === 'conflict');
                    if ($result === null) {
                        $unverified++;
                    } else {
                        $checked++;
                    }
                    if ($result === true) {
                        continue;
                    }
                    $correction = $result === false
                        ? 'Review this Composer constraint. Use a compatible package or ask MageLens for a compatible runtime.'
                        : 'Verify this constraint with Composer on the MageLens runtime. Supply the target PHP version '
                            . 'and any known extension versions, then rerun the export.';
                    $row = [
                        'rule' => $kind === 'require' ? 'platform-requirement' : 'platform-conflict',
                        'severity' => $result === false ? 'blocker' : 'unverified',
                        'path' => $path,
                        'platform' => $platform,
                        'correction' => $correction,
                    ];
                    $available = $this->available($platform);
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
        return ['checked' => $checked, 'unverified' => $unverified, 'findings' => $findings];
    }

    private function available(string $name): string|bool|null
    {
        return $this->platform[$name] ?? ($this->completeExtensions && str_starts_with($name, 'ext-') ? false : null);
    }

    private function evaluate(string $name, mixed $rawConstraint, bool $conflict): ?bool
    {
        $constraint = $this->constraint($rawConstraint);
        if ($constraint === null) {
            return null;
        }
        $available = $this->available($name);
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
