<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotRestore
{
    private const MAX_ENTRIES = 150_000;
    private const MAX_FILE = 24_000_000;
    private const MAX_BYTES = 2_000_000_000;
    private const KIT_MANIFEST = 'delivery/manifest.json';

    public static function run(array $arguments): void
    {
        $kit = $arguments[1] === 'restore-kit';
        if (count($arguments) !== ($kit ? 6 : 5)) {
            throw new SnapshotError('Usage: php store-snapshot.php restore-snapshot /mapping /reviewed/snapshot.zip /new/output-dir'
                . ' or restore-kit /mapping /reviewed/snapshot.zip /reviewed/kit.zip /new/output-dir');
        }
        if (!class_exists(ZipArchive::class)) {
            throw new SnapshotError('Restore requires PHP zip.');
        }
        [, , $mapping, $snapshot, $input] = $arguments;
        $output = snapshotNewPath($arguments[array_key_last($arguments)]);
        $input = $kit ? $input : $snapshot;
        $key = SnapshotNames::key();
        try {
            [$names, $digest] = SnapshotNames::open($mapping, $key);
        } finally {
            sodium_memzero($key);
        }
        foreach (array_unique([$snapshot, $input]) as $archive) {
            if (!is_file($archive) || is_link($archive) || filesize($archive) > self::MAX_BYTES) {
                throw new SnapshotError('Supply regular, local ZIP files within the archive size limit.');
            }
        }
        umask(0077);
        $stage = dirname($output) . '/.magelens-snapshot-' . bin2hex(random_bytes(16));
        if (!mkdir($stage, 0700)) {
            throw new SnapshotError('Cannot create private restore staging.');
        }
        try {
            $copy = $stage . '/input.zip';
            $source = fopen($input, 'rb');
            $target = fopen($copy, 'xb');
            try {
                $size = $source ? (fstat($source)['size'] ?? null) : null;
                $copied = $source && $target ? stream_copy_to_stream($source, $target, self::MAX_BYTES + 1) : false;
                if ($copied === false || $copied !== $size || $copied > self::MAX_BYTES
                    || (fstat($source)['size'] ?? null) !== $size || !fflush($target)) {
                    throw new SnapshotError('Cannot copy the reviewed ZIP to private staging within the archive size limit.');
                }
            } finally {
                if ($source) {
                    fclose($source);
                }
                if ($target) {
                    fclose($target);
                }
            }
            if (hash_file('sha256', $kit ? $snapshot : $copy) !== $digest) {
                throw new SnapshotError('The reviewed snapshot does not match the authenticated recovery mapping.');
            }
            $result = $stage . '/result';
            if (!mkdir($result, 0700)) {
                throw new SnapshotError('Cannot create private restore staging.');
            }
            self::unpack($copy, $names, $result, $kit ? $digest : null);
            publishSnapshotDirectory($result, $output);
        } finally {
            removeSnapshotStage($stage);
        }
        fwrite(STDOUT, "Restored files are ready for inspection in the new output directory.\n");
    }

    private static function verifyKitSource(ZipArchive $zip, string $digest): void
    {
        $entry = $zip->statName(self::KIT_MANIFEST);
        $bytes = $entry && $entry['size'] > 0 && $entry['size'] <= self::MAX_FILE
            && ($entry['encryption_method'] ?? 0) === 0
            ? $zip->getFromIndex($entry['index'], $entry['size'] + 1) : false;
        $manifest = $bytes !== false && strlen($bytes) === $entry['size']
            ? json_decode($bytes, true, 128) : null;
        $source = $manifest['sourceSnapshotSha256'] ?? null;
        if (!is_string($source) || !preg_match('/\A[0-9a-f]{64}\z/D', $source)) {
            throw new SnapshotError('The generated kit must record its source snapshot digest in delivery/manifest.json.');
        }
        if (!hash_equals($digest, $source)) {
            throw new SnapshotError('The generated kit source snapshot digest does not match the authenticated recovery mapping.');
        }
    }

    private static function unpack(string $archive, SnapshotNames $names, string $result, ?string $kitDigest): void
    {
        $zip = new ZipArchive();
        if ($zip->open($archive, ZipArchive::RDONLY | ZipArchive::CHECKCONS) !== true) {
            throw new SnapshotError('The reviewed input is not a consistent ZIP archive.');
        }
        try {
            if ($zip->numFiles < 1 || $zip->numFiles > self::MAX_ENTRIES) {
                throw new SnapshotError('The reviewed ZIP exceeds the supported bounds or is empty.');
            }
            if ($kitDigest !== null) {
                self::verifyKitSource($zip, $kitDigest);
            }
            $inputPaths = new SnapshotPortablePaths();
            $outputPaths = new SnapshotPortablePaths();
            $seen = [];
            $total = 0;
            for ($index = 0; $index < $zip->numFiles; $index++) {
                $entry = $zip->statIndex($index);
                if ($entry === false || $entry['size'] < 0 || $entry['size'] > self::MAX_FILE
                    || ($total += $entry['size']) > self::MAX_BYTES || ($entry['encryption_method'] ?? 0) !== 0
                    || !$zip->getExternalAttributesIndex($index, $os, $attributes)) {
                    throw new SnapshotError('The reviewed ZIP contains an unreadable or oversized entry.');
                }
                $directory = str_ends_with($entry['name'], '/');
                $path = $directory ? substr($entry['name'], 0, -1) : $entry['name'];
                if (isset($seen[$path])) {
                    throw new SnapshotError('The reviewed ZIP contains a duplicate path.');
                }
                $seen[$path] = true;
                $inputPaths->add($path, $directory);
                $type = $os === ZipArchive::OPSYS_UNIX ? ($attributes >> 16) & 0170000 : 0;
                if (($type !== 0 && $type !== ($directory ? 0040000 : 0100000)) || ($directory && $entry['size'] !== 0)) {
                    throw new SnapshotError('The reviewed ZIP contains a link, special file or invalid directory.');
                }
                $bytes = $directory ? '' : $zip->getFromIndex($index, $entry['size'] + 1);
                if ($bytes === false || strlen($bytes) !== $entry['size']
                    || hash('crc32b', $bytes) !== sprintf('%08x', $entry['crc'])) {
                    throw new SnapshotError('The reviewed ZIP contains an inconsistent entry.');
                }
                [$path, $bytes] = $names->restore($path, $bytes, $kitDigest === null);
                $outputPaths->add($path, $directory);
                $target = $result . '/' . $path;
                $parent = $directory ? $target : dirname($target);
                if (!is_dir($parent) && !mkdir($parent, 0700, true)) {
                    throw new SnapshotError('Cannot create a restored directory.');
                }
                if (!$directory && (file_put_contents($target, $bytes) !== strlen($bytes)
                    || !chmod($target, $os === ZipArchive::OPSYS_UNIX && ($attributes & (0111 << 16)) ? 0700 : 0600))) {
                    throw new SnapshotError('Cannot write a restored file.');
                }
            }
        } finally {
            $zip->close();
        }
    }
}
