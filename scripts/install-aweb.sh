#!/usr/bin/env bash
# Install the aweb client release the journeys on the new stack run.
#
# Usage: scripts/install-aweb.sh <directory>   installs <directory>/aweb
#        scripts/install-aweb.sh --version     prints the release version
#        scripts/install-aweb.sh --commit      prints the commit it was built from
#
# The archive is the published release asset, checked against the sha256 its
# release manifest records, so a changed asset fails instead of installing.
# The lane builds its server and registry from the same commit.
set -euo pipefail

version=0.1.8
commit=f7c280800dbb979e57ea29625ab7a2c1ca84ee04

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <directory> | --version | --commit" >&2
  exit 2
fi
case "$1" in
  --version) echo "$version"; exit 0 ;;
  --commit) echo "$commit"; exit 0 ;;
esac
destination=$1

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) platform=linux-amd64 sha256=d0da26181320832df0fecd0a5db53ae382668b449e79e796495ff88f6c7000e9 ;;
  Linux/aarch64 | Linux/arm64) platform=linux-arm64 sha256=be06ed6b32553940b912354989301daeafbe76404b0f2987f882837a63d0a1be ;;
  Darwin/arm64) platform=darwin-arm64 sha256=861abc19ddac56393f7e889cb9b499f84c054acd7f59dcf4d03ad766e8116f92 ;;
  *)
    echo "no aweb $version release for $(uname -s)/$(uname -m)" >&2
    exit 1
    ;;
esac

archive=aweb-${version}-${platform}.tar.gz
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

curl -fsSL --retry 3 -o "$work/$archive" \
  "https://github.com/awebai/aweb/releases/download/aweb-v$version/$archive"
actual=$(openssl dgst -sha256 -r "$work/$archive" | cut -d ' ' -f 1)
if [ "$actual" != "$sha256" ]; then
  echo "$archive has sha256 $actual, expected $sha256" >&2
  exit 1
fi
tar -xzf "$work/$archive" -C "$work" aweb
mkdir -p "$destination"
install -m 0755 "$work/aweb" "$destination/aweb"
