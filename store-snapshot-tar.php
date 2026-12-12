<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotTar
{
    public const MAX_ENTRIES = 150_000;
    public const MAX_FILE = 24_000_000;
    public const MAX_BYTES = 2_000_000_000;

    private const BLOCK = 512;
    private const MAX_PATH = 480;
    private const USTAR = "ustar\0" . '00';
    private const GNU = "ustar  \0";
    private const LONG_NAME = '././@LongLink';
    // Each file can use four blocks for its header, padding and GNU long name. Allow a final tar record.
    public const MAX_ARCHIVE_BYTES = PHP_INT_SIZE >= 8
        ? self::MAX_BYTES + self::MAX_ENTRIES * 4 * self::BLOCK + 10_240 : PHP_INT_MAX - 1;
    // Allow room for zlib's framing and overhead on incompressible data.
    public const MAX_GZIP_BYTES = PHP_INT_SIZE >= 8
        ? self::MAX_ARCHIVE_BYTES + 2_400_000 : PHP_INT_MAX - 1;
    public const GZIP_MAGIC = "\x1f\x8b";

    private string $buffer = '';
    private int $offset = 0;
    private int $compressedBytes = 0;
    private int $tarBytes = 0;
    private bool $gzipEnded = false;

    /** @param resource $stream */
    private function __construct(private $stream, private ?InflateContext $inflater)
    {
    }

    public static function create(string $archive, string $payload, array $entries, bool $gzip): void
    {
        $target = fopen($archive, 'xb');
        if ($target === false) {
            throw new SnapshotError('Cannot create the snapshot TAR.');
        }
        try {
            $filter = null;
            if ($gzip) {
                if (!defined('ZLIB_ENCODING_GZIP')) {
                    throw new SnapshotError('Creating a gzip snapshot requires PHP zlib.');
                }
                $filter = stream_filter_append($target, 'zlib.deflate', STREAM_FILTER_WRITE, [
                    'window' => ZLIB_ENCODING_GZIP, 'level' => 6,
                ]);
                if ($filter === false) {
                    throw new SnapshotError('Cannot start gzip compression. Enable PHP zlib.');
                }
            }
            foreach ($entries as $id => $entry) {
                $path = $entry['path'];
                if (strlen($path) > 100) {
                    // GNU long names preserve the full portable path, including a basename over 100 bytes.
                    $name = $path . "\0";
                    self::write($target, self::header(self::LONG_NAME, 0644, strlen($name), 'L') . str_pad($name, self::BLOCK, "\0"));
                    $path = substr($path, 0, 100);
                }
                self::write($target, self::header($path, $entry['mode'], $entry['bytes'], '0'));
                $source = fopen("$payload/$id", 'rb');
                if ($source === false) {
                    throw new SnapshotError('Cannot read staged input for the snapshot TAR.');
                }
                try {
                    if (stream_copy_to_stream($source, $target, $entry['bytes'] + 1) !== $entry['bytes']) {
                        throw new SnapshotError('Cannot copy the verified input to the snapshot TAR.');
                    }
                } finally {
                    fclose($source);
                }
                self::write($target, str_repeat("\0", self::padding($entry['bytes'])));
            }
            self::write($target, str_repeat("\0", 2 * self::BLOCK));
            if (($filter !== null && !stream_filter_remove($filter)) || !fflush($target)) {
                throw new SnapshotError('Cannot finish the snapshot TAR.');
            }
        } finally {
            fclose($target);
        }
    }

    private static function header(string $name, int $mode, int $size, string $type): string
    {
        // Store numeric root ownership and a fixed timestamp without recording build host metadata.
        $header = str_pad($name, 100, "\0") . sprintf("%07o\0%07o\0%07o\0%011o\0%011o\0", $mode, 0, 0, $size, 315532800)
            . '        ' . $type . str_repeat("\0", 100) . self::USTAR;
        return str_pad(substr_replace($header, sprintf("%06o\0 ", self::checksum($header)), 148, 8), self::BLOCK, "\0");
    }

    private static function checksum(string $header): int
    {
        return array_sum(unpack('C*', substr_replace($header, '        ', 148, 8)));
    }

    private static function padding(int $size): int
    {
        return (self::BLOCK - $size % self::BLOCK) % self::BLOCK;
    }

    private static function write($stream, string $bytes): void
    {
        if (fwrite($stream, $bytes) !== strlen($bytes)) {
            throw new SnapshotError('Cannot write the snapshot TAR.');
        }
    }

    /**
     * Read regular files and directories without extracting any archive paths.
     * Consume each entry's contents before advancing the archive iterator.
     * @return Generator<array{path: string, size: int, contents: Generator<int, string>, mode: int, directory: bool}>
     */
    public static function entries(string $archive, bool $gzip): Generator
    {
        $stream = fopen($archive, 'rb');
        if ($stream === false) {
            throw new SnapshotError('Cannot open the snapshot TAR.');
        }
        try {
            $limit = $gzip ? self::MAX_GZIP_BYTES : self::MAX_ARCHIVE_BYTES;
            if (($size = fstat($stream)['size'] ?? null) === null || $size > $limit) {
                throw new SnapshotError('The snapshot archive exceeds the supported bounds.');
            }
            if ($gzip && !function_exists('inflate_init')) {
                throw new SnapshotError('Reading a gzip snapshot requires PHP zlib.');
            }
            $inflater = $gzip ? inflate_init(ZLIB_ENCODING_GZIP) : null;
            if ($inflater === false) {
                throw new SnapshotError('Cannot start gzip decompression.');
            }
            yield from (new self($stream, $inflater))->readEntries();
        } finally {
            fclose($stream);
        }
    }

    private function readEntries(): Generator
    {
        $longName = null;
        $count = $total = 0;
        $end = str_repeat("\0", self::BLOCK);
        while (($header = $this->read(self::BLOCK)) !== $end) {
            $format = substr($header, 257, 8);
            if (!in_array($format, [self::USTAR, self::GNU], true)
                || self::checksum($header) !== self::octal(substr($header, 148, 8))) {
                throw new SnapshotError('The snapshot TAR contains an invalid header.');
            }
            $size = self::octal(substr($header, 124, 12));
            $type = $header[156];
            $name = self::field(substr($header, 0, 100));
            if ($type === 'L') {
                if ($longName !== null || $name !== self::LONG_NAME || $size < 2 || $size > self::MAX_PATH + 1) {
                    throw new SnapshotError('The snapshot TAR contains an invalid long path.');
                }
                $bytes = $this->readBody($size);
                $longName = self::field($bytes);
                if (strlen($longName) !== $size - 1) {
                    throw new SnapshotError('The snapshot TAR contains an invalid long path.');
                }
                continue;
            }
            $directory = $type === '5';
            if ((!in_array($type, ['0', "\0"], true) && !$directory) || ($directory && $size !== 0)) {
                throw new SnapshotError('The snapshot TAR contains a link, special file or invalid directory.');
            }
            if (++$count > self::MAX_ENTRIES || $size > self::MAX_FILE || ($total += $size) > self::MAX_BYTES) {
                throw new SnapshotError('The snapshot TAR exceeds the supported bounds.');
            }
            $prefix = $format === self::USTAR ? self::field(substr($header, 345, 155)) : '';
            $path = $longName ?? ($prefix === '' ? $name : "$prefix/$name");
            $longName = null;
            if ($directory && str_ends_with($path, '/')) {
                $path = substr($path, 0, -1);
            }
            $contents = $this->bodyChunks($size);
            yield ['path' => $path, 'size' => $size, 'contents' => $contents,
                'mode' => self::octal(substr($header, 100, 8)), 'directory' => $directory];
            // A reader may skip file contents. Still consume the body and validate its padding.
            while ($contents->valid()) {
                $contents->next();
            }
        }
        if ($count === 0 || $longName !== null || $this->read(self::BLOCK) !== $end) {
            throw new SnapshotError('The snapshot TAR is empty or has an invalid end marker.');
        }
        while (($padding = $this->read(8192, false)) !== '') {
            if (strspn($padding, "\0") !== strlen($padding)) {
                throw new SnapshotError('The snapshot TAR has invalid trailing data.');
            }
        }
    }

    private static function octal(string $field): int
    {
        $value = trim($field, " \0");
        if ($value === '' || strspn($value, '01234567') !== strlen($value)) {
            throw new SnapshotError('The snapshot TAR contains invalid numeric metadata.');
        }
        $number = octdec($value);
        if ($number > PHP_INT_MAX) {
            throw new SnapshotError('The snapshot TAR exceeds the supported bounds.');
        }
        return (int) $number;
    }

    private static function field(string $bytes): string
    {
        return substr($bytes, 0, strcspn($bytes, "\0"));
    }

    private function readBody(int $size): string
    {
        $bytes = $this->read($size);
        $this->readPadding($size);
        return $bytes;
    }

    private function bodyChunks(int $size): Generator
    {
        for ($remaining = $size; $remaining > 0; $remaining -= $length) {
            $length = min($remaining, 64 * 1024);
            yield $this->read($length);
        }
        $this->readPadding($size);
    }

    private function readPadding(int $size): void
    {
        $padding = self::padding($size);
        if ($this->read($padding) !== str_repeat("\0", $padding)) {
            throw new SnapshotError('The snapshot TAR contains invalid entry padding.');
        }
    }

    private function read(int $size, bool $exact = true): string
    {
        if ($size === 0) {
            return '';
        }
        if ($this->inflater === null) {
            $bytes = stream_get_contents($this->stream, $size);
        } else {
            // Assemble the requested bytes while keeping at most one inflate chunk in the buffer.
            $bytes = '';
            $remaining = $size;
            while ($remaining > 0) {
                if ($this->offset === strlen($this->buffer)) {
                    if ($this->gzipEnded) {
                        break;
                    }
                    $this->buffer = '';
                    $this->offset = 0;
                    $this->buffer = $this->inflateChunk();
                }
                $length = min($remaining, strlen($this->buffer) - $this->offset);
                $bytes .= substr($this->buffer, $this->offset, $length);
                $this->offset += $length;
                $remaining -= $length;
            }
        }
        if ($bytes === false || ($exact && strlen($bytes) !== $size)) {
            throw new SnapshotError('The snapshot TAR is truncated.');
        }
        return $bytes;
    }

    private function inflateChunk(): string
    {
        // Bound each inflate call even when the input consists of highly compressible data.
        $chunk = fread($this->stream, 4096);
        if ($chunk === false || $chunk === '') {
            throw new SnapshotError('The snapshot gzip stream is truncated.');
        }
        $this->compressedBytes += strlen($chunk);
        $bytes = inflate_add($this->inflater, $chunk, ZLIB_NO_FLUSH);
        if ($bytes === false) {
            throw new SnapshotError('The snapshot gzip stream is corrupt.');
        }
        $this->tarBytes += strlen($bytes);
        if ($this->tarBytes > self::MAX_ARCHIVE_BYTES) {
            throw new SnapshotError('The decompressed snapshot TAR exceeds the supported bounds.');
        }
        // zlib verifies the gzip CRC and length before reporting the end of the member.
        if (inflate_get_status($this->inflater) === ZLIB_STREAM_END) {
            if (inflate_get_read_len($this->inflater) !== $this->compressedBytes
                || fread($this->stream, 1) !== '' || !feof($this->stream)) {
                throw new SnapshotError('The snapshot gzip stream has trailing data.');
            }
            $this->gzipEnded = true;
        }
        return $bytes;
    }
}
