<?php
// Copyright (c) MageLens

declare(strict_types=1);

if ($argc !== 3 || !str_ends_with($argv[1], '.phar') || !is_dir($argv[2])) {
    fwrite(STDERR, "Usage: php -d phar.readonly=0 build-phar.php /path/to/securedelegate-VERSION.phar /path/to/gitleaks-bundle\n");
    exit(2);
}

$output = $argv[1];
if (file_exists($output) || is_link($output)) {
    fwrite(STDERR, "Choose a new PHAR output path.\n");
    exit(1);
}

$bundle = rtrim($argv[2], '/');
$binaries = ['gitleaks-linux-x64', 'gitleaks-linux-arm64'];
foreach ([...$binaries, 'LICENSE'] as $file) {
    if (!is_file("$bundle/$file") || !is_readable("$bundle/$file")) {
        fwrite(STDERR, "Gitleaks bundle is missing $file. Run bash download-gitleaks.sh.\n");
        exit(1);
    }
}

$archive = new Phar($output);
$archive->startBuffering();
foreach (['magelens-php-platform.json', 'store-snapshot.php', 'store-snapshot-config.php', 'store-snapshot-catalog.php', 'store-snapshot-mageos.php',
    'store-snapshot-names.php', 'store-snapshot-php.php', 'store-snapshot-restore.php', 'store-snapshot-tar.php'] as $file) {
    $archive->addFile(__DIR__ . '/' . $file, $file);
}
$semver = 'third-party/composer-semver';
foreach (['LICENSE', 'README.md', 'VersionParser.php', 'Constraint/Bound.php', 'Constraint/Constraint.php',
    'Constraint/ConstraintInterface.php', 'Constraint/MatchAllConstraint.php', 'Constraint/MultiConstraint.php'] as $file) {
    $archive->addFile(__DIR__ . "/$semver/$file", "$semver/$file");
}
foreach ($binaries as $file) {
    $archive->addFile("$bundle/$file", "gitleaks/$file");
    $archive["gitleaks/$file"]->compress(Phar::GZ);
}
$archive->addFile(__DIR__ . '/LICENSE', 'LICENSE');
$archive->addFile("$bundle/LICENSE", 'gitleaks/LICENSE');
$archive->setStub(<<<'PHP'
<?php
Phar::mapPhar();
require 'phar://' . __FILE__ . '/store-snapshot.php';
__HALT_COMPILER();
PHP);
$archive->setSignatureAlgorithm(Phar::SHA256);
$archive->stopBuffering();
