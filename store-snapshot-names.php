<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotNames
{
    private const TEXT = ['php', 'phtml', 'js', 'mjs', 'cjs', 'ts', 'jsx', 'tsx', 'vue', 'less', 'css',
        'html', 'htm', 'xml', 'svg', 'json', 'lock', 'yaml', 'yml', 'csv', 'txt', 'md', 'graphql',
        'graphqls', 'ini', 'conf', 'properties', 'feature', 'snap', 'sh'];
    private const MAPPING_LIMIT = 65536;
    private const HEADER = "SecureDelegate name mapping v1\n";
    private const HASH_PLACEHOLDER = '00000000000000000000000000000000';

    private array $forward = [];
    private array $reverse = [];
    private array $ruleIds = [];
    private array $counts = [];
    private string $originals;
    private string $aliases;
    private ?string $originalComposerHash = null;

    public function __construct(private array $rules)
    {
        if (!array_is_list($rules) || $rules === [] || count($rules) > 64) {
            throw new SnapshotError('Declare one to 64 masking rules in a JSON list.');
        }
        $originals = [];
        $aliases = [];
        foreach ($rules as $index => $rule) {
            if (!is_array($rule) || array_diff(array_keys($rule), ['name', 'alias', 'variants'])
                || !is_string($name = $rule['name'] ?? null) || !is_string($alias = $rule['alias'] ?? null)
                || !preg_match('/\A[A-Za-z][A-Za-z0-9]{3,63}\z/D', $name)
                || !preg_match('/\A[A-Za-z][A-Za-z0-9]{3,63}\z/D', $alias)) {
                throw new SnapshotError('Each masking rule needs an ASCII name and alias of 4 to 64 letters or digits, starting with a letter.');
            }
            $originals[] = strtolower($name);
            $aliases[] = strtolower($alias);
            $this->counts[$index] = ['alias' => $alias, 'paths' => 0, 'contents' => 0];
        }
        self::disjoint($originals, 'Selected masking names overlap.');
        self::disjoint($aliases, 'A masking alias collision or overlap was found.');
        foreach ($aliases as $alias) {
            foreach ($originals as $name) {
                if (str_contains($alias, $name) || str_contains($name, $alias)) {
                    throw new SnapshotError('A masking alias overlaps a selected name.');
                }
            }
        }
        foreach ($rules as $index => $rule) {
            $name = $rule['name'];
            $alias = $rule['alias'];
            if (strlen($name) !== strlen($alias) || $name[0] !== $alias[0]
                || preg_replace('/[a-z]/i', 'x', $name) !== preg_replace('/[a-z]/i', 'x', $alias)
                || self::caseLike($alias, $name) !== $alias) {
                throw new SnapshotError('Each alias must preserve its name’s length, first letter, digits and letter case.');
            }
            $variants = $rule['variants'] ?? [];
            if (!is_array($variants) || !array_is_list($variants) || count($variants) > 16) {
                throw new SnapshotError('Declare up to 16 additional case variants per name.');
            }
            foreach (array_unique([$name, strtolower($name), strtoupper($name), ucfirst(strtolower($name)), ...$variants],
                SORT_REGULAR) as $variant) {
                if (!is_string($variant) || strtolower($variant) !== strtolower($name)) {
                    throw new SnapshotError('An additional case variant must use the same letters and digits as its rule name.');
                }
                $replacement = self::caseLike($alias, $variant);
                $this->forward[$variant] = $replacement;
                $this->reverse[$replacement] = $variant;
                $this->ruleIds[$variant] = $index;
            }
        }
        $this->originals = '/(?:' . implode('|', $originals) . ')/i';
        $this->aliases = '/(?:' . implode('|', $aliases) . ')/i';
    }

    private static function disjoint(array $names, string $message): void
    {
        foreach ($names as $index => $name) {
            foreach (array_slice($names, $index + 1) as $other) {
                if (str_contains($name, $other) || str_contains($other, $name)) {
                    throw new SnapshotError($message);
                }
            }
        }
    }

    private static function caseLike(string $alias, string $name): string
    {
        $alias = strtolower($alias);
        for ($offset = 0; $offset < strlen($name); $offset++) {
            if ($name[$offset] >= 'A' && $name[$offset] <= 'Z') {
                $alias[$offset] = strtoupper($alias[$offset]);
            }
        }
        return $alias;
    }

    private static function readLocalFile(string $path): string
    {
        if (!is_file($path) || is_link($path)) {
            throw new SnapshotError('Supply a readable local rules or recovery file.');
        }
        $bytes = @file_get_contents($path, false, null, 0, self::MAPPING_LIMIT + 1);
        if ($bytes === false || strlen($bytes) > self::MAPPING_LIMIT) {
            throw new SnapshotError('The local rules or recovery file is unreadable or exceeds its size limit.');
        }
        return $bytes;
    }

    public static function fromFile(string $path, string $key): self
    {
        $selection = json_decode(self::readLocalFile($path), false, 16);
        if (!is_array($selection) || count($selection) > 64) {
            throw new SnapshotError('The local masking rules must be a JSON list.');
        }
        $rules = [];
        foreach ($selection as $spellings) {
            if (!is_array($spellings) || !is_string($name = $spellings[0] ?? null)
                || !preg_match('/\A[A-Za-z][A-Za-z0-9]{3,63}\z/D', $name)
                || preg_match_all('/[a-z]/i', $name) < 4) {
                throw new SnapshotError('Each rule is a list of name spellings. Start with a name of 4 to 64 ASCII letters or digits, including at least four letters.');
            }
            // Same initial and byte length keep Composer's generated PSR-4 buckets and prefix lengths valid.
            $digest = hash_hmac('sha512', "SecureDelegate name alias v1\0" . strtolower($name), $key, true);
            $alias = $name;
            for ($offset = 1; $offset < strlen($name); $offset++) {
                if (!str_contains('0123456789', $name[$offset])) {
                    $alias[$offset] = chr(ord('a') + ord($digest[$offset]) % 26);
                }
            }
            $rules[] = ['name' => $name, 'alias' => self::caseLike($alias, $name), 'variants' => array_slice($spellings, 1)];
        }
        return new self($rules);
    }

    public static function key(): string
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            throw new SnapshotError('Name masking and restore require PHP sodium.');
        }
        if (stream_isatty(STDIN)) {
            throw new SnapshotError('Redirect a private key file to standard input.');
        }
        $key = stream_get_contents(STDIN, 67) ?: '';
        if (!preg_match('/\A[0-9a-f]{64}(?:\r?\n)?\z/Di', $key)) {
            throw new SnapshotError('Supply a 32-byte random key as 64 hex digits through standard input.');
        }
        return hex2bin(substr($key, 0, 64));
    }

    public function seal(string $path, string $key, string $digest): void
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $body = json_encode(['version' => 1, 'snapshotSha256' => $digest, 'rules' => $this->rules,
            'composerLockContentHash' => $this->originalComposerHash], JSON_THROW_ON_ERROR);
        $bytes = self::HEADER . $nonce . sodium_crypto_secretbox($body, $nonce, $key);
        sodium_memzero($body);
        if (strlen($bytes) > self::MAPPING_LIMIT) {
            throw new SnapshotError('The encrypted mapping exceeds the supported size limit.');
        }
        $handle = @fopen($path, 'xb');
        if ($handle === false) {
            throw new SnapshotError('Use a new local recovery filename outside the snapshot output.');
        }
        $complete = false;
        try {
            $complete = fwrite($handle, $bytes) === strlen($bytes) && fflush($handle);
        } finally {
            fclose($handle);
            if (!$complete) {
                @unlink($path);
            }
        }
        if (!$complete) {
            throw new SnapshotError('Cannot write the encrypted local recovery file.');
        }
    }

    public static function open(string $path, string $key): array
    {
        $bytes = self::readLocalFile($path);
        $header = strlen(self::HEADER);
        $nonceLength = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        $plain = strlen($bytes) > $header + $nonceLength + SODIUM_CRYPTO_SECRETBOX_MACBYTES
            && str_starts_with($bytes, self::HEADER)
            ? sodium_crypto_secretbox_open(substr($bytes, $header + $nonceLength),
                substr($bytes, $header, $nonceLength), $key)
            : false;
        if ($plain === false) {
            throw new SnapshotError('Cannot authenticate the recovery file. Check the key and mapping.');
        }
        $data = json_decode($plain, true, 16);
        sodium_memzero($plain);
        $composerHash = $data['composerLockContentHash'] ?? null;
        if (($data['version'] ?? null) !== 1 || !is_array($data['rules'] ?? null)
            || !is_string($data['snapshotSha256'] ?? null) || !preg_match('/\A[0-9a-f]{64}\z/D', $data['snapshotSha256'])
            || ($composerHash !== null && (!is_string($composerHash) || !preg_match('/\A[0-9a-f]{32}\z/D', $composerHash)))) {
            throw new SnapshotError('The authenticated recovery file has an unsupported format.');
        }
        $names = new self($data['rules']);
        $names->originalComposerHash = $composerHash;
        return [$names, $data['snapshotSha256']];
    }

    private static function decodedMatch(string $pattern, string $value): bool
    {
        if (strpbrk($value, '\\%&') === false) {
            return false;
        }
        for ($layer = 0; $layer < 2; $layer++) {
            $decoded = html_entity_decode(rawurldecode($value), ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $decoded = preg_replace_callback('/\\\\(?:x([a-f0-9]{2})|u(?:00([a-f0-9]{2})|\{(?:0{0,4})([a-f0-9]{2})\}))/i',
                static fn ($match) => chr(hexdec(($match[1] ?: ($match[2] ?? '')) ?: $match[3])), $decoded);
            if ($decoded === $value) {
                return false;
            }
            if (preg_match($pattern, $decoded) !== 0) {
                return true;
            }
            $value = $decoded;
        }
        return false;
    }

    private static function supports(string $path, string $value): bool
    {
        return preg_match('//u', $value) === 1 && preg_match('/[\x00-\x08\x0b\x0e-\x1f\x7f]/', $value) === 0
            && (in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), self::TEXT, true)
                || basename($path) === '.htaccess' || str_starts_with($value, '#!'));
    }

    private static function validateSyntax(string $path, string $value, string $location): void
    {
        try {
            $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
            if (in_array($extension, ['php', 'phtml'], true) || $path === 'bin/magento') {
                token_get_all($value, TOKEN_PARSE);
            } elseif (in_array($extension, ['json', 'lock'], true)) {
                json_decode($value, true, 512, JSON_THROW_ON_ERROR);
            }
        } catch (ParseError | JsonException) {
            throw new SnapshotError("Name substitution produced invalid source syntax ({$location}).");
        }
    }

    private function substitute(string $value, string $path, bool $isPath, bool $restore): string
    {
        $source = $restore ? $this->aliases : $this->originals;
        $destination = $restore ? $this->originals : $this->aliases;
        $map = $restore ? $this->reverse : $this->forward;
        $inverse = $restore ? $this->forward : $this->reverse;
        $matched = preg_match($source, $value);
        if ($restore && !$matched && strpbrk($value, '\\%&') === false) {
            return $value;
        }
        $location = 'path SHA-256 ' . hash('sha256', $path);
        if (!$restore && (preg_match($destination, $value) || self::decodedMatch($destination, $value))) {
            throw new SnapshotError("A masking alias already occurs in the snapshot input ({$location}).");
        }
        if ($matched && !$isPath && !self::supports($path, $value)) {
            throw new SnapshotError("A selected name or alias occurs in an unsupported file ({$location}).");
        }
        $field = $isPath ? 'paths' : 'contents';
        $result = preg_replace_callback($source, function ($match) use ($map, $restore, $field, $location) {
            $name = $match[0];
            if (!isset($map[$name])) {
                throw new SnapshotError("An undeclared case variant of a name or alias remains ({$location}).");
            }
            if (!$restore) {
                $this->counts[$this->ruleIds[$name]][$field]++;
            }
            return $map[$name];
        }, $value);
        if (preg_match($source, $result) || self::decodedMatch($source, $result)) {
            throw new SnapshotError("A selected name or alias remains in an encoded or unsupported form ({$location}).");
        }
        if (!$restore && preg_replace_callback($destination, static fn ($match) => $inverse[$match[0]] ?? '',
            $result) !== $value) {
            throw new SnapshotError("Name substitution introduced an ambiguous alias ({$location}).");
        }
        if ($result !== $value && !$isPath) {
            self::validateSyntax($path, $result, $location);
        }
        return $result;
    }

    public function mask(string $path, string $bytes): array
    {
        $maskedPath = $this->substitute($path, $path, true, false);
        if (pathinfo($path, PATHINFO_EXTENSION) !== pathinfo($maskedPath, PATHINFO_EXTENSION)) {
            throw new SnapshotError('A masking rule would change a file extension (path SHA-256 ' . hash('sha256', $path) . ').');
        }
        return [$maskedPath, $this->substitute($bytes, $path, false, false)];
    }

    public function maskComposerLock(string $bytes, string $composer, string $maskedComposer): array
    {
        $originalHash = SnapshotComposerLock::readHash($bytes);
        if ($originalHash === null) {
            return $this->mask('composer.lock', $bytes);
        }
        $hash = SnapshotComposerLock::maskedHash($composer, $maskedComposer, $originalHash);
        // A digest is protocol data. Keep it out of the name substitution in both directions.
        [$path, $masked] = $this->mask('composer.lock', SnapshotComposerLock::replaceHash($bytes, self::HASH_PLACEHOLDER));
        $this->originalComposerHash = $originalHash;
        return [$path, SnapshotComposerLock::replaceHash($masked, $hash)];
    }

    public function restoreComposerLock(string $path, string $bytes, ?string $maskedComposer): array
    {
        if ($this->originalComposerHash === null) {
            return $this->restore($path, $bytes);
        }
        if ($maskedComposer !== null) {
            $hash = SnapshotComposerLock::readHash($bytes);
            if ($hash === null || SnapshotComposerLock::hashIncludesPolicy($maskedComposer, $hash) === null) {
                throw new SnapshotError('The generated kit contains a stale Composer lock. Supply the reviewed source pair.');
            }
        }
        [$path, $restored] = $this->restore($path, SnapshotComposerLock::replaceHash($bytes, self::HASH_PLACEHOLDER));
        return [$path, SnapshotComposerLock::replaceHash($restored, $this->originalComposerHash)];
    }

    public function restore(string $path, string $bytes): array
    {
        return [$this->substitute($path, $path, true, true), $this->substitute($bytes, $path, false, true)];
    }

    public function restoreKitMetadata(mixed $value, string $path): mixed
    {
        // Metadata keys and digests belong to the kit format. Restore its text values.
        if (is_string($value) && !preg_match('/\A(?:[a-f0-9]{32}|[a-f0-9]{40}|(?:sha256:)?[a-f0-9]{64})\z/iD', $value)) {
            return $this->substitute($value, $path, true, true);
        }
        if (is_array($value)) {
            foreach ($value as &$item) {
                $item = $this->restoreKitMetadata($item, $path);
            }
        } elseif ($value instanceof stdClass) {
            foreach ($value as $key => $item) {
                $value->{$key} = $this->restoreKitMetadata($item, $path);
            }
        }
        return $value;
    }

    public function preview(): void
    {
        foreach ($this->counts as $index => $counts) {
            fwrite(STDOUT, sprintf("Rule %d → %s (%d path and %d content occurrences)\n",
                $index + 1, $counts['alias'], $counts['paths'], $counts['contents']));
        }
    }
}

final class SnapshotComposerLock
{
    public static function readHash(string $lock): ?string
    {
        $data = json_decode($lock, true, 128, JSON_THROW_ON_ERROR);
        if (!array_key_exists('content-hash', $data)) {
            return null;
        }
        $hash = $data['content-hash'];
        if (!is_string($hash) || !preg_match('/\A[0-9a-f]{32}\z/D', $hash)) {
            throw new SnapshotError('The Composer lock content hash is invalid.');
        }
        return $hash;
    }

    public static function replaceHash(string $lock, string $hash): string
    {
        $old = self::readHash($lock);
        $tokens = <<<'REGEX'
~"(?:[^"\\]++|\\.)*"|[{}\[\]]~s
REGEX;
        $depth = 0;
        $offset = 0;
        while (preg_match($tokens, $lock, $match, PREG_OFFSET_CAPTURE, $offset) === 1) {
            [$token, $position] = $match[0];
            $offset = $position + strlen($token);
            if ($token === '{' || $token === '[') {
                $depth++;
            } elseif ($token === '}' || $token === ']') {
                $depth--;
            } elseif ($depth === 1 && $token === '"content-hash"'
                && preg_match('/\G\s*:\s*"\K[0-9a-f]{32}(?=")/', $lock, $value, PREG_OFFSET_CAPTURE, $offset)
                && $value[0][0] === $old) {
                $updated = substr_replace($lock, $hash, $value[0][1], 32);
                if (self::readHash($updated) === $hash) {
                    return $updated;
                }
                break;
            }
        }
        throw new SnapshotError('Cannot update the top-level Composer lock content hash.');
    }

    private static function hashManifest(array $manifest, bool $includePolicy): string
    {
        // Match Composer's lock input fields, top-level sorting and default JSON encoding.
        $fields = ['name', 'version', 'require', 'require-dev', 'conflict', 'replace', 'provide',
            'minimum-stability', 'prefer-stable', 'repositories', 'extra'];
        $content = array_intersect_key($manifest, array_fill_keys($fields, true));
        foreach ($includePolicy ? ['platform', 'policy'] : ['platform'] as $setting) {
            if (isset($manifest['config'][$setting])) {
                $content['config'][$setting] = $manifest['config'][$setting];
            }
        }
        ksort($content);
        return md5(json_encode($content, JSON_THROW_ON_ERROR));
    }

    public static function hashIncludesPolicy(string $composer, string $hash): ?bool
    {
        $manifest = json_decode($composer, true, 128, JSON_THROW_ON_ERROR);
        if (hash_equals(self::hashManifest($manifest, true), $hash)) {
            return true;
        }
        // Older Composer releases omit config.policy.
        if (isset($manifest['config']['policy']) && hash_equals(self::hashManifest($manifest, false), $hash)) {
            return false;
        }
        return null;
    }

    public static function maskedHash(string $composer, string $maskedComposer, string $originalHash): string
    {
        $includePolicy = self::hashIncludesPolicy($composer, $originalHash);
        if ($includePolicy === null) {
            throw new SnapshotError('The source has a stale Composer lock. Use an installed build with an up-to-date composer.lock.');
        }
        return self::hashManifest(json_decode($maskedComposer, true, 128, JSON_THROW_ON_ERROR), $includePolicy);
    }
}

final class SnapshotPortablePaths
{
    private array $paths = [];

    public function add(string $path, bool $directory = false): void
    {
        $parts = explode('/', $path);
        if (strlen($path) > 480 || count($parts) > 33) {
            throw new SnapshotError('The masked or restored archive contains an unsafe path.');
        }
        $prefix = '';
        foreach ($parts as $index => $part) {
            if (!preg_match('/\A[A-Za-z0-9_@.+(), !\[\]$=-]{1,200}\z/D', $part)
                || in_array(strtolower($part), ['.', '..', '.git', '.hg', '.svn'], true)
                || preg_match('/(?:[. ]\z|\A(?:aux|con|nul|prn|com[1-9]|lpt[1-9])(?:\.|\z))/iD', $part)) {
                throw new SnapshotError('The masked or restored archive contains an unsafe path.');
            }
            $prefix .= ($index === 0 ? '' : '/') . $part;
            $key = strtolower($prefix);
            $file = $index === array_key_last($parts) && !$directory;
            $previous = $this->paths[$key] ?? null;
            if ($previous !== null && ($file || $previous !== $prefix)) {
                throw new SnapshotError('The masked or restored archive contains a conflicting path.');
            }
            $this->paths[$key] = $file ? false : $prefix;
        }
    }
}
