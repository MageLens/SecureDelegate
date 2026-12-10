#!/usr/bin/env bash
# Copyright (c) MageLens

set -euo pipefail

if [[ $# != 1 || $1 != *.jar ]]; then
    echo 'Usage: build-jar.sh /path/to/securedelegate-VERSION.jar' >&2
    exit 2
fi

source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

mkdir -- "$stage/php"
cp -- "$source_dir"/store-snapshot{,-config,-names,-restore}.php "$stage/php/"
javac --release 17 -d "$stage" "$source_dir/launcher/SecureDelegate.java"
jar --create --file "$1" --main-class SecureDelegate -C "$stage" .
