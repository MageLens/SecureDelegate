<!--
Copyright (c)  MageLens
-->

# SecureDelegate Magento snapshot exporter

SecureDelegate is a local tool for preparing an installed Magento build for MageLens test generation. Run the PHP PHAR to create a snapshot with the code and runtime files needed for the selected store view. You can mask selected company, brand or project names in the exported code. The snapshot excludes Git metadata and history, Composer `auth.json`, private keys and database dumps. Masking rules, keys and recovery files stay with you. Review the archive locally before sharing it.

## Quick start

Download the latest public PHAR and run it from the root of your installed Magento build. Use the filename of the PHAR you downloaded. [Latest SecureDelegate release](https://github.com/MageLens/SecureDelegate/releases/latest)

```sh
php /path/to/securedelegate.phar
```

SecureDelegate selects the default active storefront, tests the homepage, a product detail page and a category listing page, then prints the path to the snapshot. Use the checksum command for your PHAR version from the output directory.

### v1.4.0

The command writes `snapshot.tar.gz`. Verify it with `sha256sum -c snapshot.tar.gz.sha256`. To try gzip-only exports before the release, build the PHAR from this checkout. [PHAR build instructions](#focused-local-verification)

### v1.3.0

The command writes `snapshot.tar` by default. Verify it with `sha256sum -c snapshot.tar.sha256`. For an optional gzip export, run `php /path/to/securedelegate-1.3.0.phar --gzip` and verify it with `sha256sum -c snapshot.tar.gz.sha256`. [v1.3.0 release notes](https://github.com/MageLens/SecureDelegate/releases/tag/v1.3.0)

Use the v1.3.0 default export for hosted uploads while gzip support rolls out. [Rollout tracker](https://github.com/MageLens/SecureDelegate/issues/9)

## Prerequisites

Use Linux and PHP CLI 8.3–8.6 with `curl`, `fileinfo`, `pdo_mysql`, `phar`, `tokenizer`, `zlib` and `proc_open` enabled. Masking and restore also require PHP sodium. Restoring generated test kits requires PHP zip. The PHAR bundles Gitleaks for Linux x86-64 and ARM64. It extracts the scanner and PHP linters into private staging and deletes them after the run. The automatic export creates a private directory under your home directory or the system temporary directory if home is unavailable or inside Magento. The PHAR needs an output filesystem that permits executing the bundled PHP linters. [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)

The public download requires no GitHub account, Composer credentials or SecureDelegate source checkout. Keep the PHAR for masking and restore. Set `$phar` to its absolute path for the examples below.

Use an installed development or CI build of the store view you want to test. Keep its source stable during export and serve it with synthetic data. Install private Composer dependencies and apply required patches in your environment before exporting. A production dependency install with `composer install --no-dev` avoids exporting development-only tools from `vendor/`.

Automatic discovery uses the default MySQL connection in `app/etc/env.php` in a read-only transaction. Run it where that connection and the storefront are reachable. SecureDelegate resolves the storefront base URL from the deployed configuration and selects a random enabled product and category for the store view. It prefers entities without rewrite records and uses direct Magento routes whose request paths have no rewrite. Each page must return nonempty HTML with HTTP 200 on the same origin. The probes send anonymous GET requests, verify HTTPS certificates and discard response bodies. [Adobe Commerce deployment configuration](https://experienceleague.adobe.com/en/docs/commerce-operations/configuration-guide/files/config-reference-envphp)

For CI, a different store view or a custom output location, pass the store code and a new directory outside the build. An optional homepage override can point the probes to a reachable storefront. The previous form with three explicit page URLs remains available for existing scripts.

```sh
php "$phar" default /path/to/new-snapshot
php "$phar" default /path/to/new-snapshot https://shop.example.test/
```

To use a different scanner, add the absolute path to a trusted Gitleaks executable outside Magento after the output directory or the optional URL arguments. The standalone PHP source requires the scanner path. It uses its own PHP CLI and any versioned CLIs at `/usr/bin/php8.3` through `/usr/bin/php8.6`. When the generation target lacks a CLI, the report can still identify implicit nullable parameters. Exporting custom PHP with a known target requires a linter for the exact release.

The version 2 receipt records HTTP statuses in `storefrontReachability`. SecureDelegate adds the selected store code when Magento supports store codes in URLs. Each automatic probe must return `X-MageLens-Store-Code` for the selected view if active views span multiple websites or store groups, or if multiple views are active and store codes are disabled. This applies to homepage overrides as well. The application can also supply `X-MageLens-Page-Type` with `homepage`, `pdp` or `plp` to record the page's identity in `storefrontChecks`. Supply these headers from the resolved storefront request, including correctly scoped cache hits. Conflicting or duplicate evidence blocks export. The receipt omits URLs and response content. Booting the archive with disposable services requires a separate rehearsal.

The exporter collects installed runtime files from `vendor/` and the allowlisted Magento code, theme, entry point and setup paths. It checks production package versions against the lockfile. Both generated Composer maps must agree, register the eager autoload files declared by the root and production packages, and reference only staged files. Production maps generated by `composer dump-autoload --no-dev` are supported when development packages are still installed. If the generated loader requires `platform_check.php`, the archive must include it. [Composer autoload command](https://getcomposer.org/doc/03-cli.md#dump-autoload-dumpautoload)

The exporter reconstructs `app/etc/config.php` from literal module flags, routing IDs and codes, and a limited set of typed shopping settings. Automatic discovery can supply routing scopes from the database when they are missing from the deployed config. Supply any other effective shopping settings through the reviewed store profile. The export excludes the database connection, storefront URLs, Git metadata, `auth.json`, `env.php`, dotenv files, dumps, logs, sessions, test fixtures, cache, generated output and media uploads. SecureDelegate reads deployment files as data and performs all scanning locally.

SecureDelegate omits known non-runtime documentation and development files with example credentials, the MageRun CLI and its launcher, and verified optional WebP encoders. A restored store that uses WebP conversion needs a system encoder or another configured converter. The exporter materializes the known phpDB documentation link as a regular file. It retains reviewed runtime source byte for byte and validates each harmless finding against the specific file digest, rule and location. Other links and unsupported binary content block the export. [Mage-OS 4 findings and upstream references](https://github.com/MageLens/SecureDelegate/issues/6)

Review `manifest.json` for the file list, hashes, omissions and reviewed findings before sharing the snapshot. The manifest records the archive's `format` (`tar` or `tar.gz`), its size on disk in `archiveBytes` and the SHA-256 of those same bytes in `archiveSha256`. `expandedBytes` is the sum of the sizes of the archived files. The store code and probe results are in the archive's `magelens-snapshot.json`. Keep the manifest and checksum files for local review.

Unresolved findings block publication and produce a redacted `findings.json` inside a private directory next to the intended output. It lists every location, rule, source line and SHA-256 of the relative path. The report leaves out matched text and source excerpts. If a filename is flagged, use `private-filenames.json` in the same directory to look up its path by SHA-256. Keep that lookup local because it contains the flagged filenames. Review the reported files, replace any credentials with dummy values in the export build and rerun. Secret scanning detects known patterns. Review custom source and assets before transfer.

## PHP compatibility before export

SecureDelegate defaults to **PHP 8.4.28**, the generation runtime in [MageLens v1.10.0](https://github.com/MageLens/MageLens/releases/tag/v1.10.0). The hosted launcher selects its MageLens release independently of the exporter. For example, an export on PHP 8.3.37 blocks a constructor that triggers an implicit-nullability deprecation on PHP 8.4.28. The archive's `magelens-snapshot.json` records the full exporting CLI version in `phpVersion` and adds `targetPhp` when the selected release differs.

If your generation environment runs a different release, set `MAGELENS_SNAPSHOT_TARGET_PHP` to that exact version. This setting changes the local checks and the archive metadata. It cannot change the hosted launcher's runtime. Custom PHP source requires an exact match for the selected release. When the PHAR lacks a matching linter, set `MAGELENS_SNAPSHOT_LINT_PHP` to a trusted absolute PHP CLI path outside Magento.

With `MAGELENS_SNAPSHOT_TARGET_PHP=unknown`, source diagnostics on any checked version block publication. The Composer report shows a representative patch for each PHP line. If all representatives fail, SecureDelegate checks whether any stable patch in the supported range satisfies the combined PHP requirements and conflicts. An exact constraint such as `8.4.27` can still pass even when the bundled PHP 8.4 linter is 8.4.28. This does not confirm that the hosted runtime supports the project.

The PHAR checks every final staged `.php` and `.phtml` file under `app/code` on PHP 8.3, 8.4, 8.5 and 8.6. It uses the running CLI when it matches the target and bundled linters for the other versions. Each linter compiles files with all diagnostic levels enabled. The report gives a separate result and the exact lint version for each PHP line. Syntax errors and source diagnostics that Magento raises as exceptions block publication for the selected target. For masked exports, each available linter also checks PHP files changed by masking outside `app/code` for syntax and compile errors. A version passes only after its linter has checked every file in scope. The report shows `not-required` when there are no files to check. [PHP CLI lint](https://www.php.net/releases/8.3/en.php) · [Mage-OS error handler](https://github.com/mage-os/mageos-magento2/blob/4.0.0/lib/internal/Magento/Framework/App/ErrorHandler.php)

SecureDelegate checks Composer requirements and conflicts in the root project and locked production packages for every supported PHP release. This includes `php`, `php-64bit`, `php-ipv6`, `php-debug` and `php-zts`. The generation images use 64-bit PHP-FPM with IPv6 enabled, without debug or thread safety.

Extension checks use the generation image inventory for the exact target, whether detected or set explicitly. SecureDelegate includes inventories for PHP 8.4.28 ([MageLens v1.10.0](https://github.com/MageLens/MageLens/releases/tag/v1.10.0)) and PHP 8.5.13 (MageLens build using Mark Shust 53.2.0). For other releases, extensions remain unverified unless you supply an inventory. Extensions absent from a complete inventory are treated as missing unless satisfied by a production package that provides or replaces the extension. The check runs offline, reads staged metadata directly and ignores `config.platform` overrides. [Composer platform requirements](https://getcomposer.org/doc/articles/composer-platform-dependencies.md)

If MageLens provides a custom extension inventory, pass it in `MAGELENS_SNAPSHOT_TARGET_EXTENSIONS` as a JSON object keyed by extension name without the `ext-` prefix. Use a version string for a known version, `true` for presence with an unknown version, and `false` for absence. Missing entries in a custom profile are unverified. SecureDelegate maintains the bundled profiles in `magelens-php-platform.json` using `composer show --platform --format=json` from each generation image.

Review the private `php-compatibility.json` alongside a successful archive. A blocked export prints the path to its separate private report and produces no archive, checksum or recovery file. Each source finding gives the staged relative path, line and parameter where available, with a suggested fix. For a masked path, run `--preview-names` with the same rules and key to locate the corresponding original. Use an explicit nullable type such as `?T` or `T|null`. If a required parameter follows, remove the earlier default to preserve argument order, or move the required parameter first and update callers. For a platform blocker, review the indicated Composer requirement and use a compatible dependency or generation profile.

Keep the report local and upload only the reviewed archive. Rehearsing Magento's `setup:di:compile` in a disposable build can verify runtime behavior beyond compile-only linting.

## Mask selected names locally

Keep the rules, key and recovery file in a private local directory outside Magento and the export directory. The rules file contains the original names. Each list starts with one name and can include additional spellings that differ only by letter case.

```json
[["Acmeline", "AcmeLine"], ["DistinctBrand"]]
```

Use a separate list for each distinct spelling family. Each name takes four to 64 ASCII letters or digits, starts with a letter, and contains at least four letters. The exporter handles the supplied case, uppercase, lowercase and initial-capital case. Use the same key and rules for preview and export. The derived aliases preserve the original length, initial, digits and letter case so Composer's generated PSR-4 data can still resolve the renamed namespaces. The TAR carries the aliases through execution and retry. Generate a fresh random key for an independent export.

```sh
umask 077
php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;' > /private/snapshot.key
```

From the Magento root, run the usual export command with `--preview-names` and redirect the private key from disk. The preview scans both inventories, prints each rule's alias and replacement counts, and runs the same PHP and Composer checks as export.

```sh
php "$phar" default /path/to/new-snapshot \
  --preview-names /private/names.json < /private/snapshot.key
```

Repeat with `--mask-names /private/names.json /private/snapshot.recovery`. This always writes `snapshot.tar.gz` and a separate authenticated, encrypted recovery file bound to the SHA-256 of the compressed archive.

```sh
php "$phar" default /path/to/new-snapshot \
  --mask-names /private/names.json /private/snapshot.recovery < /private/snapshot.key
```

Keep the original gzip archive, recovery file and key for restoring generated tests. When hosted gzip uploads are available, share only the reviewed archive. If an earlier masked export produced `snapshot.tar`, export again to create a gzip archive and matching recovery file. The old recovery file authenticates the original TAR bytes.

Matching applies to literal occurrences in filenames and in supported UTF-8 source, layout, configuration, style, fixture and snapshot files. It also checks for residual names visible in common percent, HTML, and JavaScript-style hex escapes. Overlapping names, existing aliases, undeclared case variants, file extension changes and recognized occurrences in unsupported formats stop the export. When the root Composer lockfile has a content hash, masking verifies it against the original manifest before updating it for the masked manifest. The encrypted mapping records the original hash for source restoration. Names assembled at runtime, stored outside the snapshot, hidden in other encodings or rendered into images require local review. Probe results describe the original build. When a store code is masked, the receipt retains reachability and drops the original store's identity evidence. Rehearse the masked build in a disposable Magento environment before upload.

## Restore locally

Both restore commands require the original gzip-compressed TAR snapshot, its recovery file and the original key. The recovery file records the selected PHP release so restore can check changed PHP files with the same parser. If you used a separate CLI for export, keep it available through `MAGELENS_SNAPSHOT_LINT_PHP`.

For older recovery files without a target, restore uses the original snapshot’s `phpVersion` to select a linter from the same PHP line. If the version is missing or that PHP line is unavailable, restore uses the local CLI. You can set `MAGELENS_SNAPSHOT_TARGET_PHP` to specify an exact release for these older files.

To restore a Cypress or Playwright suite, also supply the reviewed generated kit ZIP. Each command writes to a new directory for inspection and leaves the input archives intact.

```sh
php "$phar" restore-snapshot /private/snapshot.recovery \
  /path/to/new-snapshot/snapshot.tar.gz /path/to/restored-source < /private/snapshot.key

php "$phar" restore-kit /private/snapshot.recovery \
  /path/to/new-snapshot/snapshot.tar.gz /path/to/generated-kit.zip /path/to/restored-tests < /private/snapshot.key
```

Use a kit whose generation pipeline records the lowercase SHA-256 of the original compressed upload as `sourceSnapshotSha256` in `magelens/manifest.json`. Use the digest from `snapshot.tar.gz.sha256`. Restore also accepts the earlier `delivery/manifest.json` layout. It checks the source digest against the authenticated recovery mapping and validates the kit's ZIP entries and any supplied inventory before publishing local files. Kits missing the source digest must be regenerated by a pipeline that records it.

When the input kit supplies an inventory, restore requires every file to be listed except the manifest, the inventory itself and the original verification reports. Restore checks supplied file digests against the input bytes in either layout, including kits without an inventory. If the kit bundles the Composer manifest and lockfile under `src/`, both must match the reviewed snapshot before restore recovers the original lock hash. The restored kit records the same source snapshot digest and a fresh inventory for its local paths and hashes. The original verification reports still describe the masked kit and are preserved byte for byte. Review the restored tests before running them against the unmasked checkout.

## Focused local verification

Use Python 3 and the PHP and Gitleaks prerequisites above, including sodium for masking and PHP zip for the ZIP restore tests. Run from the root of a clean SecureDelegate checkout or the extracted source archive. For standalone tests with another CLI, set `MAGELENS_SNAPSHOT_LINT_PHP` to the absolute path of a PHP 8.4.28 executable. The suite uses a loopback HTTP fixture and a small Magento-shaped installed tree with a synthetic private Composer package. It exercises storefront failures, credential exclusions, archive integrity, masked module loading, test restoration, and wrong-key or tampered recovery files. With Node installed, it also runs the restored test fixture against the original fixture markup.

```sh
MAGELENS_SNAPSHOT_PHP=/absolute/path/to/php \
MAGELENS_SNAPSHOT_GITLEAKS=/absolute/path/to/gitleaks \
python3 store-snapshot.test.py -v
```

Run the same suite with PHP 8.3, 8.4, 8.5 and 8.6 when qualifying a change to the exporter. To rehearse the exported build, extract the reviewed archive with `tar -xf snapshot.tar` for an uncompressed snapshot or `tar -xzf snapshot.tar.gz` for a gzip snapshot. Supply a local `app/etc/env.php` for disposable services with synthetic fixtures. Run `php bin/magento app:config:import --no-interaction` to synchronize the exported configuration before checking the homepage, product detail page and category listing page.

CI runs the additional storefront discovery tests against a disposable MariaDB database and checks the Mage-OS cases with pinned upstream fixture files. For the same tests locally, set `MAGELENS_SNAPSHOT_TEST_MYSQL_HOST` to a disposable server with the `snapshot` test database and `snapshot` test user with password `snapshot-test`. Set `MAGELENS_SNAPSHOT_UPSTREAM_FIXTURE` to an installed Mage-OS 4 build matching issue #6 or a fixture directory with the pinned files fetched by the release workflow.

To build and test the PHAR locally, use `bash`, `curl`, `tar` and `sha256sum` to verify the Gitleaks binaries. Build the PHP linters on an Alpine Linux host with `binutils`, `build-base`, `bison`, `linux-headers`, `re2c` and `xz` installed. The release workflow combines the x86-64 and ARM64 build outputs. For a single-architecture local build, specify `x64` or `arm64` in the PHAR command and use the matching Gitleaks executable.

```sh
work=$(mktemp -d) && bash download-gitleaks.sh "$work/gitleaks"
for minor in 8.3 8.4 8.5 8.6; do
  bash build-php-linter.sh "$minor" "$work/linters"
done
php -d phar.readonly=0 build-phar.php "$work/securedelegate.phar" "$work/gitleaks" "$work/linters" x64
MAGELENS_SNAPSHOT_GITLEAKS="$work/gitleaks/gitleaks-linux-x64" \
  MAGELENS_SNAPSHOT_PHAR="$work/securedelegate.phar" python3 store-snapshot.test.py -v
```

The [synthetic gzip fixture](fixtures/gzip/) contains a masked snapshot from the packaged PHAR with a GNU long path, an executable and a store receipt. Verify it from the fixture directory with `sha256sum -c snapshot.tar.gz.sha256`. For a restore smoke test, use `snapshot.recovery` and the public test key produced by `python3 -c 'print("a1" * 32)'`. The executable path and its contents should restore `Acmeline`. The fixture uses a Magento-shaped test tree for archive and handoff checks.

## Publishing

Publish a GitHub Release from a tag such as `v1.0.0` or `v1.1.0-rc.1`. The release workflow builds from that tag's commit, tests the PHAR, publishes it as an OCI artifact at `ghcr.io/magelens/securedelegate:<tag>` in GitHub Packages, and attaches the same PHAR to the release.
