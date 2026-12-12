<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotRestore
{
    public static function run(array $arguments): void
    {
        $kit = $arguments[1] === 'restore-kit';
        if (count($arguments) !== ($kit ? 6 : 5)) {
            throw new SnapshotError(snapshotUsagePrefix($arguments[0]) . ($kit
                ? 'restore-kit /mapping /reviewed/snapshot.tar.gz /reviewed/kit.zip /new/output-dir'
                : 'restore-snapshot /mapping /reviewed/snapshot.tar.gz /new/output-dir'));
        }
        [, , $mapping, $snapshot] = $arguments;
        $output = snapshotNewPath($arguments[array_key_last($arguments)]);
        $key = SnapshotNames::key();
        try {
            [$names, $digest] = SnapshotNames::open($mapping, $key);
        } finally {
            sodium_memzero($key);
        }
        self::checkArchiveFile($snapshot, SnapshotTar::MAX_GZIP_BYTES);
        if ($kit) {
            self::checkArchiveFile($arguments[4], SnapshotTar::MAX_BYTES);
        }
        umask(0077);
        $stage = dirname($output) . '/.magelens-snapshot-' . bin2hex(random_bytes(16));
        if (!mkdir($stage, 0700)) {
            throw new SnapshotError('Cannot create private restore staging.');
        }
        try {
            $result = $stage . '/result';
            if (!mkdir($result, 0700)) {
                throw new SnapshotError('Cannot create private restore staging.');
            }
            if ($kit) {
                $copy = $stage . '/kit';
                self::copyArchive($arguments[4], $copy, SnapshotTar::MAX_BYTES);
                self::unpackKit($copy, $names, $result, $snapshot, $digest);
            } else {
                $reviewed = $stage . '/snapshot';
                $signature = self::stageSnapshot($snapshot, $reviewed, $digest);
                self::restoreEntries(self::snapshotEntries($reviewed, $signature), $names, $result, 'composer.lock');
            }
            publishSnapshotDirectory($result, $output);
        } finally {
            removeSnapshotStage($stage);
        }
        fwrite(STDOUT, "Restored files are ready for inspection in the new output directory.\n");
    }

    private static function checkArchiveFile(string $archive, int $limit): void
    {
        $size = is_file($archive) && !is_link($archive) ? filesize($archive) : false;
        if ($size === false || $size > $limit) {
            throw new SnapshotError('Supply regular, local archive files within the size limit.');
        }
    }

    private static function copyArchive(string $input, string $copy, int $limit): void
    {
        $source = fopen($input, 'rb');
        $target = fopen($copy, 'xb');
        try {
            $size = $source ? (fstat($source)['size'] ?? null) : null;
            $copied = $source && $target ? stream_copy_to_stream($source, $target, $limit + 1) : false;
            if ($copied === false || $copied !== $size || $copied > $limit
                || (fstat($source)['size'] ?? null) !== $size || !fflush($target)) {
                throw new SnapshotError('Cannot copy the reviewed archive to private staging within the size limit.');
            }
        } finally {
            if ($source) {
                fclose($source);
            }
            if ($target) {
                fclose($target);
            }
        }
    }

    private static function readArchiveFile(ZipArchive $zip, string $path): ?string
    {
        $entry = $zip->statName($path);
        if ($entry === false) {
            return null;
        }
        if ($entry['size'] < 1 || $entry['size'] > SnapshotTar::MAX_FILE || ($entry['encryption_method'] ?? 0) !== 0) {
            throw new SnapshotError('The reviewed ZIP contains unreadable or oversized metadata.');
        }
        return self::readEntry($zip, $entry, false);
    }

    private static function readKit(ZipArchive $zip, string $digest): SnapshotRestoredKit
    {
        // TestLibrary uses the current customer layout when both manifest paths exist.
        $folder = $zip->statName('magelens/manifest.json') === false ? 'delivery' : 'magelens';
        $bytes = self::readArchiveFile($zip, "$folder/manifest.json");
        $manifest = $bytes === null ? null : json_decode($bytes, false, 128);
        $source = $manifest->sourceSnapshotSha256 ?? null;
        if (!is_string($source) || !preg_match('/\A[0-9a-f]{64}\z/D', $source)) {
            throw new SnapshotError('The generated kit must record its source snapshot digest in magelens/manifest.json or delivery/manifest.json.');
        }
        if (!hash_equals($digest, $source)) {
            throw new SnapshotError('The generated kit source snapshot digest does not match the authenticated recovery mapping.');
        }
        $index = self::readArchiveFile($zip, "$folder/files.json");
        return new SnapshotRestoredKit($folder, $manifest, $index);
    }

    private static function verifyKitSnapshot(string $snapshot, string $signature, ?ZipArchive $kit): void
    {
        $gzip = str_starts_with($signature, SnapshotTar::GZIP_MAGIC);
        if ($kit === null && !$gzip) {
            return;
        }
        $remaining = $kit === null ? [] : ['composer.json' => true, 'composer.lock' => true];
        foreach (self::snapshotEntries($snapshot, $signature) as $entry) {
            $path = $entry['path'];
            if (!$entry['directory'] && isset($remaining[$path])) {
                if (self::readContents($entry['contents']) !== self::readArchiveFile($kit, "src/$path")) {
                    break;
                }
                unset($remaining[$path]);
                if ($remaining === [] && !$gzip) {
                    return;
                }
            }
            unset($entry);
        }
        if ($remaining !== []) {
            throw new SnapshotError('The generated kit Composer files differ from the reviewed snapshot.');
        }
    }

    private static function readEntry(ZipArchive $zip, array $entry, bool $directory): string
    {
        $bytes = $directory ? '' : $zip->getFromIndex($entry['index'], $entry['size'] + 1);
        if ($bytes === false || strlen($bytes) !== $entry['size']
            || hash('crc32b', $bytes) !== sprintf('%08x', $entry['crc'])) {
            throw new SnapshotError('The reviewed ZIP contains an inconsistent entry.');
        }
        return $bytes;
    }

    private static function openZip(string $archive): ZipArchive
    {
        if (!class_exists(ZipArchive::class)) {
            throw new SnapshotError('Restoring generated ZIP kits and older ZIP snapshots requires PHP zip.');
        }
        $zip = new ZipArchive();
        if ($zip->open($archive, ZipArchive::RDONLY | ZipArchive::CHECKCONS) !== true) {
            throw new SnapshotError('The reviewed input is not a consistent ZIP archive.');
        }
        return $zip;
    }

    private static function stageSnapshot(string $input, string $reviewed, string $digest): string
    {
        self::copyArchive($input, $reviewed, SnapshotTar::MAX_GZIP_BYTES);
        $signature = file_get_contents($reviewed, false, null, 0, 4) ?: '';
        if (!str_starts_with($signature, SnapshotTar::GZIP_MAGIC)) {
            self::checkArchiveFile($reviewed, SnapshotTar::MAX_ARCHIVE_BYTES);
        }
        if (hash_file('sha256', $reviewed) !== $digest) {
            throw new SnapshotError('The reviewed snapshot does not match the authenticated recovery mapping.');
        }
        return $signature;
    }

    private static function verifyUncompressedSnapshot(string $snapshot, string $digest): bool
    {
        $source = fopen($snapshot, 'rb');
        if ($source === false) {
            throw new SnapshotError('Cannot open the reviewed snapshot.');
        }
        try {
            $size = fstat($source)['size'] ?? null;
            $signature = fread($source, 4);
            if ($signature === false) {
                throw new SnapshotError('Cannot read the reviewed snapshot.');
            }
            if (str_starts_with($signature, SnapshotTar::GZIP_MAGIC)) {
                // Gzip snapshots must also be read through the trailer.
                return false;
            }
            $limit = SnapshotTar::MAX_ARCHIVE_BYTES;
            if ($size === null || $size > $limit) {
                throw new SnapshotError('Supply regular, local archive files within the size limit.');
            }
            // Hash the same bytes whose signature selected digest-only verification.
            $hash = hash_init('sha256');
            hash_update($hash, $signature);
            if (hash_update_stream($hash, $source, $limit + 1 - strlen($signature)) !== $size - strlen($signature)
                || hash_final($hash) !== $digest) {
                throw new SnapshotError('The reviewed snapshot does not match the authenticated recovery mapping.');
            }
            return true;
        } finally {
            fclose($source);
        }
    }

    private static function unpackKit(string $archive, SnapshotNames $names, string $result, string $snapshot, string $digest): void
    {
        $zip = self::openZip($archive);
        try {
            $bundlesComposer = $zip->locateName('src/composer.json') !== false && $zip->locateName('src/composer.lock') !== false;
            $kit = self::readKit($zip, $digest);
            if ($bundlesComposer || !self::verifyUncompressedSnapshot($snapshot, $digest)) {
                $reviewed = dirname($archive) . '/snapshot';
                $signature = self::stageSnapshot($snapshot, $reviewed, $digest);
                self::verifyKitSnapshot($reviewed, $signature, $bundlesComposer ? $zip : null);
                unlink($reviewed);
            }
            self::restoreEntries(self::zipEntries($zip), $names, $result, $bundlesComposer ? 'src/composer.lock' : null, $kit);
            $kit->finish($result, $names);
        } finally {
            $zip->close();
        }
    }

    private static function snapshotEntries(string $archive, string $signature): Generator
    {
        if (!in_array($signature, ["PK\x03\x04", "PK\x05\x06"], true)) {
            yield from SnapshotTar::entries($archive, str_starts_with($signature, SnapshotTar::GZIP_MAGIC));
            return;
        }
        $zip = self::openZip($archive);
        try {
            yield from self::zipEntries($zip);
        } finally {
            $zip->close();
        }
    }

    private static function zipEntries(ZipArchive $zip): Generator
    {
        if ($zip->numFiles < 1 || $zip->numFiles > SnapshotTar::MAX_ENTRIES) {
            throw new SnapshotError('The reviewed ZIP exceeds the supported bounds or is empty.');
        }
        $total = 0;
        for ($index = 0; $index < $zip->numFiles; $index++) {
            $entry = $zip->statIndex($index);
            if ($entry === false || $entry['size'] < 0 || $entry['size'] > SnapshotTar::MAX_FILE
                || ($total += $entry['size']) > SnapshotTar::MAX_BYTES || ($entry['encryption_method'] ?? 0) !== 0
                || !$zip->getExternalAttributesIndex($index, $os, $attributes)) {
                throw new SnapshotError('The reviewed ZIP contains an unreadable or oversized entry.');
            }
            $directory = str_ends_with($entry['name'], '/');
            $path = $directory ? substr($entry['name'], 0, -1) : $entry['name'];
            $mode = $os === ZipArchive::OPSYS_UNIX ? $attributes >> 16 : 0;
            $type = $mode & 0170000;
            if (($type !== 0 && $type !== ($directory ? 0040000 : 0100000)) || ($directory && $entry['size'] !== 0)) {
                throw new SnapshotError('The reviewed ZIP contains a link, special file or invalid directory.');
            }
            yield ['path' => $path, 'contents' => [self::readEntry($zip, $entry, $directory)],
                'mode' => $mode, 'directory' => $directory];
        }
    }

    private static function readContents(iterable $chunks): string
    {
        $bytes = '';
        foreach ($chunks as $chunk) {
            $bytes .= $chunk;
        }
        return $bytes;
    }

    private static function restoreEntries(iterable $entries, SnapshotNames $names, string $result, ?string $lockPath,
        ?SnapshotRestoredKit $kit = null): void
    {
        $inputPaths = new SnapshotPortablePaths();
        $outputPaths = new SnapshotPortablePaths();
        $kit?->reservePaths($outputPaths);
        $seen = [];
        foreach ($entries as ['path' => $originalPath, 'contents' => $contents, 'mode' => $mode, 'directory' => $directory]) {
            if (isset($seen[$originalPath])) {
                throw new SnapshotError('The reviewed archive contains a duplicate path.');
            }
            $seen[$originalPath] = true;
            $inputPaths->add($originalPath, $directory);
            $originalBytes = self::readContents($contents);
            [$path, $bytes] = [$originalPath, $originalBytes];
            if (!$kit?->preserves($path, $directory)) {
                [$path, $bytes] = !$directory && $path === $lockPath
                    ? $names->restoreComposerLock($path, $bytes) : $names->restore($path, $bytes);
            }
            $outputPaths->add($path, $directory);
            $mode = ($mode & 0111) ? 0700 : 0600;
            if (!$directory) {
                $kit?->record($originalPath, $originalBytes, $path, $bytes, $mode);
            }
            $target = $result . '/' . $path;
            $parent = $directory ? $target : dirname($target);
            if (!is_dir($parent) && !mkdir($parent, 0700, true)) {
                throw new SnapshotError('Cannot create a restored directory.');
            }
            if (!$directory && (file_put_contents($target, $bytes) !== strlen($bytes) || !chmod($target, $mode))) {
                throw new SnapshotError('Cannot write a restored file.');
            }
            unset($originalBytes, $bytes);
        }
    }
}

final class SnapshotRestoredKit
{
    private ?stdClass $originalIndex;
    private array $unindexedDigests = [];
    private array $index = [];

    public function __construct(private string $folder, private stdClass $manifest, ?string $indexBytes)
    {
        $digest = $manifest->payloadDigest ?? null;
        $this->originalIndex = $indexBytes === null ? null : self::jsonObject($indexBytes);
        if (($indexBytes === null && property_exists($manifest, 'payloadDigest'))
            || ($indexBytes !== null && (!is_string($digest) || !hash_equals(hash('sha256', $indexBytes), $digest)))) {
            throw new SnapshotError('The generated kit inventory differs from its manifest.');
        }
    }

    public function reservePaths(SnapshotPortablePaths $paths): void
    {
        if ($this->originalIndex === null) {
            $paths->add("{$this->folder}/files.json");
        }
    }

    private static function isOriginalReport(string $path): bool
    {
        return str_starts_with($path, 'verified-report/') || str_starts_with($path, 'execution-report/')
            || str_starts_with($path, 'coverage/');
    }

    public function preserves(string $path, bool $directory): bool
    {
        return self::isOriginalReport($directory ? "$path/" : $path) || $path === $this->folder
            || in_array($path, ["{$this->folder}/manifest.json", "{$this->folder}/files.json",
                "{$this->folder}/case-map.json", "{$this->folder}/shard-plan.json"], true);
    }

    public function record(string $original, string $originalBytes, string $path, string $bytes, int $mode): void
    {
        $metadata = $original === "{$this->folder}/manifest.json" || $original === "{$this->folder}/files.json";
        $listed = $this->originalIndex !== null && property_exists($this->originalIndex, $original);
        if (!$listed) {
            if ($metadata || self::isOriginalReport($original)) {
                return;
            }
            if ($this->originalIndex !== null) {
                throw new SnapshotError('The generated kit contains an unlisted file outside its recorded inventory.');
            }
        }
        $originalDigest = hash('sha256', $originalBytes);
        if ($listed) {
            $entry = $this->originalIndex->{$original};
            if (!is_array($entry) || !array_is_list($entry) || count($entry) !== 2
                || !is_int($entry[0]) || !is_string($entry[1]) || (bool) ($entry[0] & 0111) !== (bool) ($mode & 0111)
                || !hash_equals($originalDigest, $entry[1])
                || $metadata) {
                throw new SnapshotError('The generated kit contains a file that differs from its recorded inventory.');
            }
        } else {
            $this->unindexedDigests[$original] = $originalDigest;
        }
        $this->index[$path] = [$mode, $bytes === $originalBytes ? $originalDigest : hash('sha256', $bytes)];
    }

    private static function jsonObject(string $bytes): stdClass
    {
        $data = json_decode($bytes, false, 128);
        if (!$data instanceof stdClass) {
            throw new SnapshotError('The generated kit contains invalid JSON metadata.');
        }
        return $data;
    }

    private static function writeJson(string $target, stdClass $data): string
    {
        $bytes = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (file_put_contents($target, $bytes) !== strlen($bytes)) {
            throw new SnapshotError('Cannot write the restored kit metadata.');
        }
        return hash('sha256', $bytes);
    }

    private function localDigest(string $path): string
    {
        return $this->index[$path][1] ?? throw new SnapshotError('The generated kit metadata references a missing inventory file.');
    }

    private function checkOriginalDigest(string $path, mixed $digest): void
    {
        $actual = $this->originalIndex->{$path}[1] ?? $this->unindexedDigests[$path] ?? null;
        if (!is_string($digest) || !preg_match('/\A[0-9a-f]{64}\z/D', $digest) || $actual !== $digest) {
            throw new SnapshotError('A generated kit file differs from the digest recorded in its metadata.');
        }
    }

    private function restoreCaseMap(string $result, SnapshotNames $names): void
    {
        $path = "{$this->folder}/case-map.json";
        if (!isset($this->index[$path])) {
            if (!empty($this->manifest->externalCaseMapping) || !empty($this->manifest->customerCi)) {
                throw new SnapshotError('The generated kit is missing its case file bindings.');
            }
            return;
        }
        $caseMap = self::jsonObject(file_get_contents("$result/$path"));
        if (!is_array($caseMap->files ?? null)) {
            throw new SnapshotError('The generated kit is missing its case file bindings.');
        }
        foreach ($caseMap->files as $file) {
            if (!is_string($file->file ?? null) || !is_string($file->sha256 ?? null)) {
                throw new SnapshotError('The generated kit contains an invalid case file binding.');
            }
            $this->checkOriginalDigest($file->file, $file->sha256);
        }
        $names->restoreKitMetadata($caseMap, $path);
        foreach ($caseMap->files as $file) {
            $file->sha256 = $this->localDigest($file->file);
        }
        $this->index[$path][1] = self::writeJson("$result/$path", $caseMap);
    }

    public function finish(string $result, SnapshotNames $names): void
    {
        if ($this->originalIndex !== null && count($this->index) !== count(get_object_vars($this->originalIndex))) {
            throw new SnapshotError('The generated kit is missing a file from its recorded inventory.');
        }
        $this->restoreCaseMap($result, $names);
        $shards = "{$this->folder}/shard-plan.json";
        if (isset($this->index[$shards])) {
            $plan = self::jsonObject(file_get_contents("$result/$shards"));
            $names->restoreKitMetadata($plan, $shards);
            // TestLibrary requires these lists in the order of the restored paths and IDs.
            foreach ($plan->shards ?? [] as $shard) {
                if (isset($shard->specs)) {
                    sort($shard->specs, SORT_STRING);
                }
                foreach ($shard->domains ?? [] as $domain) {
                    sort($domain->caseIds, SORT_STRING);
                }
            }
            $this->index[$shards][1] = self::writeJson("$result/$shards", $plan);
        }

        $manifestPath = "{$this->folder}/manifest.json";
        $names->restoreKitMetadata($this->manifest, $manifestPath);
        if (isset($this->manifest->files)) {
            if (!$this->manifest->files instanceof stdClass && $this->manifest->files !== []) {
                throw new SnapshotError('The generated kit contains an invalid application file inventory.');
            }
            $files = new stdClass();
            foreach ($this->manifest->files as $path => $digest) {
                $this->checkOriginalDigest((string) $path, $digest);
                [$restored] = $names->restore((string) $path, '');
                $files->{$restored} = $this->localDigest($restored);
            }
            $this->manifest->files = $files;
        }
        if (isset($this->manifest->shardPlanDigest)) {
            $this->checkOriginalDigest($shards, $this->manifest->shardPlanDigest);
            $this->manifest->shardPlanDigest = $this->localDigest($shards);
        }
        if (isset($this->manifest->configDigest)) {
            $runner = $this->manifest->runner ?? null;
            if ($this->folder === 'magelens' && !in_array($runner, ['cypress', 'playwright'], true)) {
                throw new SnapshotError('The generated kit does not specify a supported browser runner.');
            }
            $selection = $this->folder === 'magelens' ? "$runner/fixtures/selection" : 'functional-tests';
            $this->checkOriginalDigest("$selection/store-extract.json", $this->manifest->configDigest);
            $this->manifest->configDigest = $this->localDigest("$selection/store-extract.json");
        }
        ksort($this->index, SORT_STRING);
        $this->manifest->payloadDigest = self::writeJson("$result/{$this->folder}/files.json", (object) $this->index);
        self::writeJson("$result/$manifestPath", $this->manifest);
    }
}
