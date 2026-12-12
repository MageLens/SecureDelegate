<?php
// Copyright (c) MageLens

declare(strict_types=1);

use Composer\Semver\Constraint\Constraint;
use Composer\Semver\Constraint\ConstraintInterface;
use Composer\Semver\Constraint\MatchAllConstraint;
use Composer\Semver\VersionParser;

final class SnapshotPhpCompatibility
{
    private const VERSION = '/\A[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}(?:[-+.]?[A-Za-z0-9]+(?:[.+-][A-Za-z0-9]+)*)?\z/D';
    private const NULLABLE_FIX = 'Add an explicit nullable type such as ?T or T|null. '
        . 'If a required parameter follows, remove the default to preserve argument order, '
        . 'or move the required parameter first and update callers.';
    private const ORDER_FIX = 'Remove the earlier default to preserve argument order, '
        . 'or move required parameters first and update callers. Preserve explicit nullable types where needed.';

    private string $lintBinary;
    private string $lintVersion;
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
        $this->lintBinary = PHP_BINARY;
        $this->lintVersion = PHP_VERSION;
        $lint = getenv('MAGELENS_SNAPSHOT_LINT_PHP');
        if ($lint !== false && $lint !== '') {
            $binary = realpath($lint);
            if (!str_starts_with($lint, '/') || !$binary || !is_file($binary) || !is_executable($binary)
                || StoreSnapshot::inside($binary, $magentoRoot) || StoreSnapshot::inside($lint, $magentoRoot)) {
                throw new SnapshotError('Set MAGELENS_SNAPSHOT_LINT_PHP to a trusted absolute PHP CLI path outside Magento.');
            }
            $this->lintBinary = $binary;
            [$status, $version, $errors] = $this->run(['-r', 'echo PHP_SAPI === "cli" ? PHP_VERSION : "";']);
            if ($status !== 0 || $errors !== '' || !preg_match(self::VERSION, $version)
                || version_compare($version, '8.3.0', '<')) {
                throw new SnapshotError('MAGELENS_SNAPSHOT_LINT_PHP must run PHP CLI 8.3 or later.');
            }
            $this->lintVersion = $version;
        }
        $this->platform = [...$platform, ...self::targetExtensions(), 'php' => $this->target];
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

    private function run(array $arguments): array
    {
        $stdout = tmpfile();
        $stderr = tmpfile();
        if ($stdout === false || $stderr === false) {
            throw new SnapshotError('Cannot capture private PHP lint output.');
        }
        try {
            // A clean CLI configuration avoids local startup hooks and duplicate log output.
            $process = @proc_open([$this->lintBinary, '-n', '-d', 'error_reporting=-1', '-d', 'display_errors=stderr',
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
        $nativeNullable = version_compare($this->lintVersion, '8.4.0-dev', '>=');
        $checkNullable = $this->target === null || version_compare($this->target, '8.4.0-dev', '>=');
        $staticNullable = $checkNullable && !$nativeNullable;
        $files = [];
        foreach ($this->entries as $id => $entry) {
            if (str_starts_with($entry['path'], 'app/code/') && preg_match('/\.(?:php|phtml)\z/iD', $entry['path'])) {
                $files[] = (string) $id;
            }
        }
        foreach (array_chunk($files, 128) as $batch) {
            $this->lint($batch, $checkNullable, $staticNullable);
        }

        $platformChecked = (new SnapshotPhpPlatform($this->platform))->check($root, $lock, $packages);
        $unverified = [];
        if ($this->target === null) {
            $unverified[] = 'Set MAGELENS_SNAPSHOT_TARGET_PHP to the MageLens generation runtime version and rerun.';
        }
        if ($this->target !== $this->lintVersion) {
            $unverified[] = 'Target compile coverage requires its PHP version. Run the exporter with that CLI '
                . 'or set MAGELENS_SNAPSHOT_LINT_PHP to its trusted local executable and rerun.';
        }
        if ($this->linted !== count($files)) {
            $unverified[] = 'Lint did not finish for every staged PHP file. Check the CLI and rerun.';
        }
        return [
            'exporterPhp' => PHP_VERSION,
            'lintPhp' => $this->lintVersion,
            'targetPhp' => $this->target,
            'targetPhpSource' => $this->profile['release'] ?? ($this->target === null ? null : 'MAGELENS_SNAPSHOT_TARGET_PHP'),
            'source' => [
                'files' => count($files),
                'linted' => $this->linted,
                'implicitNullable' => $checkNullable ? ($nativeNullable ? 'native' : 'static') : 'outside-target-rule',
                'unverified' => $unverified,
            ],
            'platform' => [
                'profile' => $this->profile,
                'checked' => $platformChecked['checked'],
                'unverified' => $platformChecked['unverified'],
            ],
            'findings' => [...$this->findings, ...$platformChecked['findings']],
        ];
    }

    private function lint(array $batch, bool $checkNullable, bool $staticNullable): void
    {
        // Private numeric paths prevent the child command and its output from exposing source filenames.
        [$status, $stdout, $stderr, $truncated] = $this->run(['-l', ...$batch]);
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
                $this->diagnostic((int) $id, (int) $number, $level, $diagnostic, $checkNullable);
                continue;
            }
            if (trim($line) !== '') {
                $unattributed = true;
            }
        }
        $this->linted += count($completed);
        foreach ($completed as $id => $clean) {
            if (!$clean && !isset($failures[$id])) {
                $this->finding($id, 0, 'php-compile-error', 'blocker', 'Lint this file locally and fix the compile error.');
                $failures[$id] = true;
            }
            if ($clean && $staticNullable) {
                $this->staticNullable($id);
            }
        }
        $remaining = array_keys(array_diff_key($pending, $completed));
        // Some CLI builds stop at an error. Re-run only the files for which no result was emitted.
        if ($remaining !== [] && $completed !== [] && $failures !== []) {
            $this->lint($remaining, $checkNullable, $staticNullable);
            $remaining = [];
        }
        if ($remaining !== [] || $truncated || $unattributed || ($status !== 0) !== ($failures !== [])) {
            $this->finding(null, 0, 'php-lint-incomplete', 'blocker',
                'Check the local PHP CLI and run the export again. Lint did not return a complete result.');
        }
    }

    private function diagnostic(int $id, int $line, string $level, string $message, bool $checkNullable): void
    {
        if (preg_match('/Implicitly marking parameter (\S+) as nullable is deprecated/', $message, $parameter)) {
            $this->finding($id, $line, 'implicit-nullable', $checkNullable ? 'blocker' : 'warning',
                self::NULLABLE_FIX, $parameter[1]);
        } elseif (preg_match('/Optional parameter (\S+) declared before required parameter/', $message, $parameter)) {
            $this->finding($id, $line, 'optional-before-required', 'blocker', self::ORDER_FIX, $parameter[1]);
        } elseif ($level === 'Parse error' || $level === 'Fatal error') {
            $this->finding($id, $line, $level === 'Parse error' ? 'php-syntax' : 'php-compile-error', 'blocker',
                'Run php -l on this file with the MageLens PHP version and fix the error at the reported line.');
        } elseif ($level === 'Warning' && (str_contains($message, 'targeting switch is equivalent to')
            || str_contains($message, 'must have public visibility')
            || str_contains($message, 'Private methods cannot be final'))) {
            $this->finding($id, $line, 'magento-compile-warning', 'blocker',
                'Run php -d error_reporting=-1 -l on this file and correct the compile-time warning.');
        } else {
            $this->finding($id, $line, 'php-compile-advisory', 'warning',
                'Run php -d error_reporting=-1 -l on this file to inspect the diagnostic locally.');
        }
    }

    private function staticNullable(int $id): void
    {
        $bytes = file_get_contents($this->payload . '/' . $id);
        if ($bytes === false) {
            $this->finding($id, 0, 'php-lint-incomplete', 'blocker', 'Check the staged file and rerun the export.');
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
                // Parentheses around a null default are equivalent to a bare null.
                if ($parameter !== null && strcasecmp(trim($default, '()'), 'null') === 0) {
                    $type = preg_replace('/(?:&|\.\.\.)\z/', '', $type);
                    if ($type !== '' && !preg_match('/\?|(?:\A|\|)(?:null|mixed)(?:\||\z)/iD', $type)) {
                        $this->finding($id, $parameter->line, 'implicit-nullable', 'blocker', self::NULLABLE_FIX, $parameter->text);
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

    private function finding(?int $id, int $line, string $rule, string $severity, string $correction, ?string $parameter = null): void
    {
        $row = ['rule' => $rule, 'severity' => $severity, 'correction' => $correction];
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

    public function __construct(private array $platform)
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
                    $available = $this->platform[$platform] ?? null;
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

    private function evaluate(string $name, mixed $rawConstraint, bool $conflict): ?bool
    {
        $constraint = $this->constraint($rawConstraint);
        if ($constraint === null) {
            return null;
        }
        $available = $this->platform[$name] ?? null;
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
