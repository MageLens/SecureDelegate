<?php
// Copyright (c) MageLens

declare(strict_types=1);

if (!in_array($argc, [4, 5], true) || !str_ends_with($argv[1], '.phar') || !is_dir($argv[2]) || !is_dir($argv[3])
    || (isset($argv[4]) && !in_array($argv[4], ['x64', 'arm64'], true))) {
    fwrite(STDERR, "Usage: php -d phar.readonly=0 build-phar.php /path/to/securedelegate-VERSION.phar "
        . "/path/to/gitleaks-bundle /path/to/php-linter-bundle [x64|arm64]\n");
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

$linters = rtrim($argv[3], '/');
$linterFiles = [];
foreach (isset($argv[4]) ? [$argv[4]] : ['x64', 'arm64'] as $architecture) {
    foreach (['8.3', '8.4', '8.5', '8.6'] as $minor) {
        $name = "php-$minor-linux-$architecture";
        foreach ([$name, "$name-LICENSE"] as $file) {
            if (!is_file("$linters/$file") || !is_readable("$linters/$file")) {
                fwrite(STDERR, "PHP linter bundle is missing $file. Run bash build-php-linter.sh on $architecture.\n");
                exit(1);
            }
            $linterFiles[] = $file;
        }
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
foreach ($linterFiles as $file) {
    if (str_ends_with($file, '-LICENSE')) {
        $archive->addFile("$linters/$file", "php-linters/$file");
        continue;
    }
    // Compress the payload inside an uncompressed PHAR entry so extraction can stream it.
    $archive->addFromString("php-linters/$file.gz", gzencode(file_get_contents("$linters/$file"), 9));
}
$archive->addFile(__DIR__ . '/third-party/musl/COPYRIGHT', 'php-linters/musl-COPYRIGHT');
foreach (['10.42', '10.44'] as $version) {
    $archive->addFile(__DIR__ . "/third-party/pcre2/LICENCE-$version", "php-linters/pcre2-LICENCE-$version");
}
$archive->addFile(__DIR__ . '/LICENSE', 'LICENSE');
$archive->addFile("$bundle/LICENSE", 'gitleaks/LICENSE');
$archive->setStub(<<<'PHP'
<?php
Phar::mapPhar();
// The CLI keeps the entire PHAR in its main script buffer until the stub returns.
// Start the exporter once that buffer has been released, before masking large files.
register_shutdown_function(static function (): void {
    global $argv;
    require 'phar://' . __FILE__ . '/store-snapshot.php';
});
__HALT_COMPILER();
PHP);
$archive->setSignatureAlgorithm(Phar::SHA256);
$archive->stopBuffering();
