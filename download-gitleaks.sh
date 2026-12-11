#!/usr/bin/env bash
# Copyright (c) MageLens

set -euo pipefail

if [[ $# != 1 ]]; then
  echo 'Usage: bash download-gitleaks.sh /path/to/new-gitleaks-bundle' >&2
  exit 2
fi

bundle=$1
umask 077
mkdir -- "$bundle"

download() {
  local arch=$1 expected=$2 archive="gitleaks_8.30.1_linux_$1.tar.gz"
  curl --fail --silent --show-error --location --retry 3 \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/$archive" \
    --output "$bundle/$archive"
  printf '%s  %s\n' "$expected" "$bundle/$archive" | sha256sum --check
  tar -xOzf "$bundle/$archive" gitleaks > "$bundle/gitleaks-linux-$arch"
  chmod 700 "$bundle/gitleaks-linux-$arch"
}

download x64 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
download arm64 e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
tar -xOzf "$bundle/gitleaks_8.30.1_linux_x64.tar.gz" LICENSE > "$bundle/LICENSE"
