# Sourced by the scripts that install a pinned release binary.
#
# install_release_asset <url> <sha256> <member> <directory>
#   downloads the release archive at <url>, requires its sha256, and installs
#   its <member> as <directory>/<member>. A changed asset fails instead of
#   installing.
install_release_asset() {
  local url=$1 sha256=$2 member=$3 destination=$4
  local archive=${url##*/} actual
  # Not local: the exit trap removes it after the function has returned.
  work=$(mktemp -d)
  trap 'rm -rf "${work:?}"' EXIT

  curl -fsSL --retry 3 -o "$work/$archive" "$url"
  actual=$(openssl dgst -sha256 -r "$work/$archive" | cut -d ' ' -f 1)
  if [ "$actual" != "$sha256" ]; then
    echo "$archive has sha256 $actual, expected $sha256" >&2
    return 1
  fi
  tar -xzf "$work/$archive" -C "$work" "$member"
  mkdir -p "$destination"
  install -m 0755 "$work/$member" "$destination/$member"
}
