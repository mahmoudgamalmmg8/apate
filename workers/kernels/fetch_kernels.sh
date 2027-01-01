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
  curl -fsSL --connect-timeout 10 --max-time 60 --retry 3 "$url" -o "$dst.tmp"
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

# Fetch official static aarch64 BusyBox from Debian pool (GPL-2.0, local only, <10KB directory index)
if [[ ! -s "$OUT_DIR/busybox.aarch64" ]]; then
  echo "[FETCH] busybox.aarch64 <- Debian official busybox-static arm64"
  DEB_BASE="https://deb.debian.org/debian/pool/main/b/busybox"
  DEB_NAME="$(curl -fsSL --connect-timeout 10 --max-time 20 "$DEB_BASE/" | grep -oE 'busybox-static_[0-9][^\"]*_arm64\.deb' | sort -V | tail -n 1 || true)"
  if [[ -n "$DEB_NAME" ]]; then
    curl -fsSL --connect-timeout 10 --max-time 45 --retry 2 "$DEB_BASE/$DEB_NAME" -o "$OUT_DIR/busybox.aarch64.deb"
    python3 - "$OUT_DIR/busybox.aarch64.deb" "$OUT_DIR/busybox.aarch64.tmp" <<'PY'
import io, lzma, sys, tarfile
deb = open(sys.argv[1], "rb").read()
pos = 8
data_tar = None
while pos + 60 <= len(deb):
    name = deb[pos:pos+16].decode("ascii", "replace").strip()
    size = int(deb[pos+48:pos+58].decode("ascii", "replace").strip())
    body = deb[pos+60:pos+60+size]
    if name.startswith("data.tar"):
        data_tar = (name, body)
        break
    pos += 60 + size + (size & 1)
if data_tar:
    tf = tarfile.open(fileobj=io.BytesIO(data_tar[1]), mode="r:*")
    for m in tf.getmembers():
        if m.name.endswith("/busybox") or m.name.endswith("bin/busybox"):
            fh = tf.extractfile(m)
            if fh:
                open(sys.argv[2], "wb").write(fh.read())
                break
PY
    rm -f "$OUT_DIR/busybox.aarch64.deb"
    if [[ -s "$OUT_DIR/busybox.aarch64.tmp" ]]; then
      mv "$OUT_DIR/busybox.aarch64.tmp" "$OUT_DIR/busybox.aarch64"
      chmod 0755 "$OUT_DIR/busybox.aarch64"
      echo "[OK] Downloaded $OUT_DIR/busybox.aarch64 ($(stat -c%s "$OUT_DIR/busybox.aarch64") bytes)"
    else
      rm -f "$OUT_DIR/busybox.aarch64.tmp"
      echo "[WARN] Could not extract static aarch64 busybox (native firmware busybox will be used)"
    fi
  else
    echo "[WARN] Could not locate Debian arm64 busybox-static package"
  fi
else
  echo "[OK] Already present: $OUT_DIR/busybox.aarch64 ($(stat -c%s "$OUT_DIR/busybox.aarch64") bytes)"
fi
