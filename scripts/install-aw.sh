#!/usr/bin/env bash
# Install the aw release this repository tests against.
#
# Usage: scripts/install-aw.sh <directory>   installs <directory>/aw
#        scripts/install-aw.sh --version     prints the release version
#
# The archive is the published release asset, checked against the sha256
# recorded here, so a changed asset fails instead of installing.
set -euo pipefail

version=1.36.60

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <directory> | --version" >&2
  exit 2
fi
if [ "$1" = --version ]; then
  echo "$version"
  exit 0
fi
destination=$1

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) platform=linux_amd64 sha256=217a182aab9b75cb2d89e28642896ba816463a5e7819ec880d8b1ce2d29f644c ;;
  Linux/aarch64 | Linux/arm64) platform=linux_arm64 sha256=96131a131779261c01c87e8635a098443d19839f1487146e3684d56993eda9eb ;;
  Darwin/arm64) platform=darwin_arm64 sha256=2cfb346c7a50d17257c6346ce4e5cad3462c9d7c8cb4f119d6be0e6fa4f43b22 ;;
  Darwin/x86_64) platform=darwin_amd64 sha256=67bae1445c9a92b08f3ff5f2533f4daa7b42877aae2f8ae870ae296862c97e4b ;;
  *)
    echo "no aw $version release for $(uname -s)/$(uname -m)" >&2
    exit 1
    ;;
esac

archive=aw_${version}_${platform}.tar.gz
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

curl -fsSL --retry 3 -o "$work/$archive" \
  "https://github.com/awebai/aw/releases/download/v$version/$archive"
actual=$(openssl dgst -sha256 -r "$work/$archive" | cut -d ' ' -f 1)
if [ "$actual" != "$sha256" ]; then
  echo "$archive has sha256 $actual, expected $sha256" >&2
  exit 1
fi
tar -xzf "$work/$archive" -C "$work" aw
mkdir -p "$destination"
install -m 0755 "$work/aw" "$destination/aw"
