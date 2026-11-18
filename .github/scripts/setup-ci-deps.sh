#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
vcpkg_root="$HOME/.vcpkg"
overlay="${VCPKG_OVERLAY_PORTS:-$HOME/.local/vcpkg}"

mkdir -p -- "${CCACHE_DIR:-$HOME/.cache/ccache}" "${VCPKG_DEFAULT_BINARY_CACHE:-$HOME/.cache/vcpkg/archives}"

if [[ ! -x "$vcpkg_root/vcpkg" ]]; then
  if [[ -e "$vcpkg_root" || -L "$vcpkg_root" ]]; then
    if [[ ! -d "$vcpkg_root" || -L "$vcpkg_root" ]]; then
      printf 'Cannot bootstrap vcpkg into %s\n' "$vcpkg_root" >&2
      exit 1
    fi
    existing="$(ls -A -- "$vcpkg_root")"
    if [[ -n "$existing" ]]; then
      printf 'Cannot bootstrap vcpkg: %s is populated and has no executable vcpkg\n' "$vcpkg_root" >&2
      exit 1
    fi
  fi

  git clone --filter=blob:none https://github.com/microsoft/vcpkg.git "$vcpkg_root"
  git -C "$vcpkg_root" checkout --detach 2273a28f34ce5aac8be50b3b6b44da7fc1722e06
  "$vcpkg_root/bootstrap-vcpkg.sh" -disableMetrics
fi

for port in uarch clapp glaze; do
  dest="$overlay/$port"
  if [[ -L "$dest" ]]; then
    continue
  fi
  if [[ -d "$dest" ]]; then
    existing="$(ls -A -- "$dest")"
    [[ -n "$existing" ]] && continue
  fi
  mkdir -p -- "$dest"
  cp -R -- "$repo_root/.github/ci-ports/$port/." "$dest/"
done
