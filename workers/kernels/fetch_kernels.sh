#!/usr/bin/env bash
# APATE Local User-Executed Generic Rehosting Kernel & Static BusyBox Fetcher
# Upstream licenses: Linux kernel v4.1 (GPL-2.0), BusyBox (GPL-2.0) via pr0v3rbs/FirmAE releases.
# Never redistributed inside APATE's Apache-2.0 source package; downloaded locally on demand.
set -euo pipefail

OUT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
mkdir -p "$OUT_DIR"

fetch_if_missing() {
  local name="$1"
  local url="$2"
  local dst="$OUT_DIR/$name"
  if [[ -s "$dst" ]]; then
    echo "[OK] Already present: $dst ($(stat -c%s "$dst") bytes)"
    return 0
  fi
  echo "[FETCH] $name <- $url"
  curl -fsSL --retry 3 "$url" -o "$dst.tmp"
  mv "$dst.tmp" "$dst"
  chmod 0755 "$dst"
  echo "[OK] Downloaded $dst ($(stat -c%s "$dst") bytes)"
}

fetch_if_missing "vmlinux.mipseb.4" "https://github.com/pr0v3rbs/FirmAE_kernel-v4.1/releases/download/v1.0/vmlinux.mipseb.4"
fetch_if_missing "vmlinux.mipsel.4" "https://github.com/pr0v3rbs/FirmAE_kernel-v4.1/releases/download/v1.0/vmlinux.mipsel.4"
fetch_if_missing "zImage.armel"     "https://downloads.openwrt.org/releases/23.05.5/targets/armsr/armv7/openwrt-23.05.5-armsr-armv7-generic-kernel.bin"
fetch_if_missing "Image.aarch64"    "https://downloads.openwrt.org/releases/23.05.5/targets/armsr/armv8/openwrt-23.05.5-armsr-armv8-generic-kernel.bin"
fetch_if_missing "busybox.mipseb"   "https://github.com/pr0v3rbs/FirmAE/releases/download/v1.0/busybox.mipseb"
fetch_if_missing "busybox.mipsel"   "https://github.com/pr0v3rbs/FirmAE/releases/download/v1.0/busybox.mipsel"
fetch_if_missing "busybox.armel"    "https://github.com/pr0v3rbs/FirmAE/releases/download/v1.0/busybox.armel"
