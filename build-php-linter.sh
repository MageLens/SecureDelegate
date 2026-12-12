#!/usr/bin/env bash
# Copyright (c) MageLens

set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash build-php-linter.sh 8.3|8.4|8.5|8.6 /path/to/linter-bundle" >&2
    exit 2
fi

minor=$1
case "$minor" in
    8.3) version=8.3.37; sha256=0237af84478b7a7649d3964153f1b8653d622550b846f56d63062de683fb86bb ;;
    8.4) version=8.4.28; sha256=0c8ec360e5dd8154f270b2fd50cd44ecc824e6ee39c85f911312b80d4daecd72 ;;
    8.5) version=8.5.13; sha256=607602acaf0c3061818e9916ec44a058e8b3d43959a83862b9cd3ec7bf5b785f ;;
    8.6) version=8.6.0; sha256=5f84beaa3d763aee1e4feed99bf54ec692c383b322e25626807b589238c3a087 ;;
    *) echo "Unsupported PHP linter version: $minor" >&2; exit 2 ;;
esac
case "$(uname -m)" in
    x86_64) arch=x64 ;;
    aarch64) arch=arm64 ;;
    *) echo 'Build the linters on Linux x86-64 or ARM64.' >&2; exit 2 ;;
esac

mkdir -p "$2"
bundle=$(cd "$2" && pwd)
name="php-$minor-linux-$arch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
source="php-$version.tar.xz"
curl --fail --silent --show-error --location --retry 3 "https://www.php.net/distributions/$source" -o "$source"
printf '%s  %s\n' "$sha256" "$source" | sha256sum -c -
tar -xJf "$source"
cd "php-$version"

# Build only a CLI. The exporter uses this binary in compile-only mode with no ini files.
CFLAGS='-Os' ./configure --disable-all --enable-cli --disable-cgi --disable-phpdbg --without-pear
make -s -j "${MAGELENS_PHP_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN)}" LDFLAGS=-all-static
strip sapi/cli/php
headers=$(readelf -l sapi/cli/php)
if [[ $headers == *INTERP* ]]; then
    echo 'The bundled PHP linter must be statically linked.' >&2
    exit 1
fi
test "$(sapi/cli/php -n -r 'echo PHP_VERSION;')" = "$version"
printf '%s\n' '<?php exit(31);' > lint-probe.php
sapi/cli/php -n -d error_reporting=-1 -l lint-probe.php
install -m 755 sapi/cli/php "$bundle/$name"
install -m 644 LICENSE "$bundle/$name-LICENSE"
for notice in Zend/LICENSE Zend/asm/LICENSE TSRM/LICENSE ext/date/lib/LICENSE.rst \
    ext/standard/libavifinfo/LICENSE ext/lexbor/LICENSE ext/uri/uriparser/COPYING.BSD-3-Clause; do
    if [[ -f $notice ]]; then
        printf '\n--- %s ---\n\n' "$notice" >> "$bundle/$name-LICENSE"
        cat "$notice" >> "$bundle/$name-LICENSE"
    fi
done
