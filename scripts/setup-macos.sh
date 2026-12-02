#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: bash scripts/setup-macos.sh [--dry-run | --check]'
  printf '%s\n' 'Installation requires Homebrew. See https://brew.sh/.'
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

if [[ "$(uname -s)" != Darwin ]]; then
  printf '%s\n' 'Run this installer on macOS.' >&2
  exit 2
fi

brew_bin=$(command -v brew || true)
if [[ -z "$brew_bin" ]]; then
  for candidate in /opt/homebrew/bin/brew /usr/local/bin/brew; do
    if [[ -x "$candidate" ]]; then
      brew_bin=$candidate
      break
    fi
  done
fi

check_tools() {
  local tool path sqlite_bin missing=0 archive=7z
  if [[ -n "$brew_bin" ]]; then
    export PATH="${brew_bin%/*}:$PATH"
    if sqlite_bin=$("$brew_bin" --prefix sqlite 2>/dev/null) && [[ -x "$sqlite_bin/bin/sqlite3" ]]; then
      export PATH="$sqlite_bin/bin:$PATH"
    fi
  fi
  if command -v 7zz >/dev/null; then archive=7zz; fi
  for tool in python3 git file strings rg jq sqlite3 exiftool tshark "$archive"; do
    if path=$(command -v "$tool"); then
      printf 'OK      %s %s\n' "$tool" "$path"
    else
      printf 'MISSING %s\n' "$tool"
      missing=1
    fi
  done
  if command -v sqlite3 >/dev/null && ! sqlite3 -safe -init /dev/null :memory: 'SELECT 1;' >/dev/null 2>&1; then
    printf '%s\n' 'MISSING sqlite3 with -safe support. Use the Homebrew SQLite binary.'
    missing=1
  fi
  return "$missing"
}

if [[ "$mode" == --check ]]; then
  check_tools
  exit
fi

packages=(python git ripgrep jq sqlite exiftool wireshark sevenzip)
if [[ "$mode" == --dry-run ]]; then
  printf '+ HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_UPGRADE=1'
  printf ' %q' "${brew_bin:-brew}" install "${packages[@]}"
  printf '\n'
  exit
fi

if [[ -z "$brew_bin" ]]; then
  usage >&2
  exit 2
fi

HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_UPGRADE=1 \
  "$brew_bin" install "${packages[@]}"
check_tools
