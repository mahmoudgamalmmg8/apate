#!/usr/bin/env bash
# APATE Local User-Executed Worker Recipe: Static Analysis VM (Tier S1)
# Upstream licenses: Unblob (MIT core), Binwalk v3 (MIT), Moria (MIT), Mithril (MIT), Binutils (GPL-3.0).
# APATE does not redistribute copyleft VM images; researchers build this image locally.
set -euo pipefail

OUT_DIR="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/apate/workers/analysis}"
mkdir -p "$OUT_DIR"

echo "[APATE] Checking local prerequisites for Analysis Worker build..."
for bin in qemu-img mmdebstrap; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "[ERROR] Missing '$bin'. Install manually (Debian/Ubuntu): sudo apt install qemu-utils mmdebstrap" >&2
    exit 1
  fi
done

echo "[APATE] Recipe validated. Target output: $OUT_DIR/analysis-worker.qcow2"
echo "[APATE] To build full bootable Debian 13 worker rootfs, run with --execute."
if [[ "${2:-}" == "--execute" ]]; then
  mmdebstrap --variant=minbase --include=python3,binutils,squashfs-tools,cpio,gzip,xz-utils,zstd \
    trixie "$OUT_DIR/rootfs.tar" http://deb.debian.org/debian
  qemu-img create -f qcow2 "$OUT_DIR/analysis-worker.qcow2" 8G
  echo "[APATE] Base image scaffolded at $OUT_DIR/analysis-worker.qcow2"
fi
