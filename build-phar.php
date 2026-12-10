<?php
// Copyright (c) MageLens

declare(strict_types=1);

if ($argc !== 2 || !str_ends_with($argv[1], '.phar')) {
    fwrite(STDERR, "Usage: php -d phar.readonly=0 build-phar.php /path/to/securedelegate-VERSION.phar\n");
    exit(2);
}

$output = $argv[1];
if (file_exists($output) || is_link($output)) {
    fwrite(STDERR, "Choose a new PHAR output path.\n");
    exit(1);
}

$archive = new Phar($output);
$archive->startBuffering();
foreach (['store-snapshot.php', 'store-snapshot-config.php', 'store-snapshot-names.php', 'store-snapshot-restore.php'] as $file) {
    $archive->addFile(__DIR__ . '/' . $file, $file);
}
$archive->setStub(<<<'PHP'
<?php
Phar::mapPhar();
require 'phar://' . __FILE__ . '/store-snapshot.php';
__HALT_COMPILER();
PHP);
$archive->setSignatureAlgorithm(Phar::SHA256);
$archive->stopBuffering();
