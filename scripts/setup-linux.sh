#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: bash scripts/setup-linux.sh [--dry-run | --check]'
  printf '%s\n' 'Supported package managers: pacman, apt-get and dnf.'
}

mode=${1:-install}
if (( $# > 1 )); then
  usage >&2
  exit 2
fi
case "$mode" in
  -h|--help) usage; exit 0 ;;
  install|--dry-run|--check) ;;
  *) usage >&2; exit 2 ;;
esac

if [[ "$(uname -s)" != Linux ]]; then
  printf '%s\n' 'Run this installer on Linux.' >&2
  exit 2
fi

check_tools() {
  local tool path missing=0 archive=7z
  if command -v 7zz >/dev/null; then archive=7zz; fi
  for tool in python3 git file strings rg jq sqlite3 exiftool tshark "$archive"; do
    if path=$(command -v "$tool"); then
      printf 'OK      %s %s\n' "$tool" "$path"
    else
      printf 'MISSING %s\n' "$tool"
      missing=1
    fi
  done
  return "$missing"
}

if [[ "$mode" == --check ]]; then
  check_tools
  exit
fi

privilege=()
if (( EUID != 0 )); then privilege=(sudo); fi

run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  if [[ "$mode" == install ]]; then "$@"; fi
}

if command -v pacman >/dev/null; then
  run "${privilege[@]}" pacman -S --needed python git file binutils \
    ripgrep jq sqlite perl-image-exiftool wireshark-cli 7zip
elif command -v apt-get >/dev/null; then
  run "${privilege[@]}" apt-get update
  run "${privilege[@]}" env DEBIAN_FRONTEND=noninteractive \
    apt-get install --no-install-recommends python3 git file binutils \
    ripgrep jq sqlite3 libimage-exiftool-perl tshark 7zip
elif command -v dnf >/dev/null; then
  run "${privilege[@]}" dnf install python3 git file binutils \
    ripgrep jq sqlite perl-Image-ExifTool wireshark-cli 7zip
else
  usage >&2
  exit 2
fi

if [[ "$mode" == install ]]; then check_tools; fi
