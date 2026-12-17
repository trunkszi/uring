#!/usr/bin/env bash
# Provision vcpkg and an isolated overlay directory for uring CI.
# The local overlay checkout is only used as a read-only source.
set -euo pipefail

vcpkg_root="${VCPKG_ROOT:-$HOME/.vcpkg}"
vcpkg_baseline="aa40adda5352e87655b8583cfb2451d5e9e276fd"
default_overlay_ref="b8cfd4b96924dab2cfd8844246d87daa967da383"

cache_root="${TRUNKSZI_CI_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/trunkszi-ci}"
mirror_dir="${TRUNKSZI_VCPKG_OVERLAY_DIR:-$HOME/.local/trunkszi/vcpkg}"
overlay_ref="${TRUNKSZI_VCPKG_OVERLAY_REF:-$default_overlay_ref}"
overlay_url="${TRUNKSZI_VCPKG_OVERLAY_URL:-https://github.com/trunkszi/vcpkg.git}"
ccache_dir="${CCACHE_DIR:-$HOME/.cache/ccache}"
vcpkg_archives="${VCPKG_DEFAULT_BINARY_CACHE:-$HOME/.cache/vcpkg/archives}"
vcpkg_downloads="${VCPKG_DOWNLOADS:-$HOME/.vcpkg/downloads}"
toolchain_root="${TOOLCHAIN_ROOT:-$HOME/.local/toolchain}"

mkdir -p -- "$cache_root" "$ccache_dir" "$vcpkg_archives" "$toolchain_root"

if [[ ! -x "$vcpkg_root/vcpkg" ]]; then
  if [[ ! -d "$vcpkg_root" || -z "$(find "$vcpkg_root" -mindepth 1 -maxdepth 1 ! -name downloads 2>/dev/null)" ]]; then
    tmp_vcpkg="$(mktemp -d "${TMPDIR:-/tmp}/vcpkg-clone.XXXXXX")"
    git clone --filter=blob:none https://github.com/microsoft/vcpkg.git "$tmp_vcpkg"
    git -C "$tmp_vcpkg" fetch --depth 1 origin "$vcpkg_baseline"
    git -C "$tmp_vcpkg" checkout --detach "$vcpkg_baseline"
    mkdir -p -- "$vcpkg_root"
    cp -a -- "$tmp_vcpkg/." "$vcpkg_root/"
    rm -rf -- "$tmp_vcpkg"
    "$vcpkg_root/bootstrap-vcpkg.sh" -disableMetrics
  elif [[ -d "$vcpkg_root/.git" || -f "$vcpkg_root/bootstrap-vcpkg.sh" ]]; then
    "$vcpkg_root/bootstrap-vcpkg.sh" -disableMetrics
  else
    printf 'Cannot bootstrap vcpkg: %s is populated and has no executable vcpkg\n' "$vcpkg_root" >&2
    exit 1
  fi
fi
mkdir -p -- "$vcpkg_downloads"

resolve_overlay_ports() (
  if [[ ! "$overlay_ref" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'TRUNKSZI_VCPKG_OVERLAY_REF must be a full commit SHA\n' >&2
    exit 1
  fi

  mkdir -p "$cache_root/vcpkg" || exit 1
  exec 9>"$cache_root/vcpkg-overlay.lock" || exit 1
  flock 9 || exit 1
  local snap="$cache_root/vcpkg/$overlay_ref"
  if [[ -e "$snap/.git" ]] \
      && [[ "$(git -C "$snap" rev-parse --verify HEAD 2>/dev/null)" == "$overlay_ref" ]] \
      && [[ -z "$(git -C "$snap" status --porcelain)" ]]; then
    printf '%s\n' "$snap"
    exit 0
  fi

  local tmp_snap source
  tmp_snap="$(mktemp -d "$cache_root/vcpkg/.snap-${overlay_ref:0:12}.XXXXXX")" || exit 1
  trap 'rm -rf -- "$tmp_snap"' EXIT
  git -C "$tmp_snap" init --quiet || exit 1
  local -a sources=() git_env=(GIT_TERMINAL_PROMPT=0)
  if [[ -e "$mirror_dir/.git" ]] && git -C "$mirror_dir" cat-file -e "${overlay_ref}^{commit}" 2>/dev/null; then
    sources+=("$mirror_dir")
  fi
  if [[ -n "${VCPKG_DEPLOY_KEY:-}" ]]; then
    (umask 077; mkdir -p "$HOME/.ssh")
    local key_path="$HOME/.ssh/id_ci_vcpkg"
    (umask 077; printf '%s\n' "${VCPKG_DEPLOY_KEY%$'\n'}" > "$key_path")
    if [[ ! -s "$HOME/.ssh/known_hosts" ]] || ! grep -q "github.com" "$HOME/.ssh/known_hosts" 2>/dev/null; then
      ssh-keyscan -t ed25519,rsa github.com >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
    fi
    chmod 600 "$HOME/.ssh/known_hosts" 2>/dev/null || true
    touch "$HOME/.ssh/config"
    chmod 600 "$HOME/.ssh/config"
    if ! grep -q "^Host github-ci-vcpkg$" "$HOME/.ssh/config" 2>/dev/null; then
      cat >> "$HOME/.ssh/config" <<EOF

Host github-ci-vcpkg
  HostName github.com
  User git
  IdentityFile ${key_path}
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new
EOF
    fi
    git_env+=("GIT_SSH_COMMAND=ssh -F $HOME/.ssh/config -o UserKnownHostsFile=$HOME/.ssh/known_hosts -o BatchMode=yes -o ConnectTimeout=15")
    sources+=("git@github-ci-vcpkg:trunkszi/vcpkg.git")
  else
    git_env+=(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null)
  fi
  sources+=("$overlay_url")
  for source in "${sources[@]}"; do
    if env "${git_env[@]}" \
        git -C "$tmp_snap" -c credential.helper= -c http.extraHeader= \
            fetch --quiet --depth 1 "$source" "$overlay_ref"; then
      git -C "$tmp_snap" checkout --quiet --detach "$overlay_ref" || exit 1
      rm -rf -- "$snap" || exit 1
      mv -T -- "$tmp_snap" "$snap" || exit 1
      printf '%s\n' "$snap"
      exit 0
    fi
  done
  printf 'Cannot fetch trunkszi/vcpkg overlay commit %s\n' "$overlay_ref" >&2
  exit 1
)

resolved_overlay="$(resolve_overlay_ports)"
echo "Resolved vcpkg overlay ports: ${resolved_overlay}"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    echo "TRUNKSZI_CI_CACHE_DIR=$cache_root"
    echo "CCACHE_DIR=$ccache_dir"
    echo "CCACHE_NOHASHDIR=${CCACHE_NOHASHDIR:-1}"
    echo "TOOLCHAIN_ROOT=$toolchain_root"
    echo "VCPKG_DEFAULT_BINARY_CACHE=$vcpkg_archives"
    echo "VCPKG_BINARY_SOURCES=${VCPKG_BINARY_SOURCES:-clear;files,${vcpkg_archives},readwrite}"
    echo "VCPKG_DOWNLOADS=$vcpkg_downloads"
    echo "VCPKG_OVERLAY_PORTS=$resolved_overlay"
  } >> "$GITHUB_ENV"
fi
if [[ -n "${VCPKG_OVERLAY_PORTS_FILE:-}" ]]; then
  printf '%s\n' "$resolved_overlay" > "$VCPKG_OVERLAY_PORTS_FILE"
fi
