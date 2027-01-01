#!/usr/bin/env bash
# APATE Easy One-Command Installer (Host Non-Invasive by Default: Zero Implicit sudo)
# Usage:
#   ./install.sh                    # Install Python env + APATE + generic rehosting kernels
#   ./install.sh --with-system-deps # Also install OS packages (QEMU, squashfs-tools, e2fsprogs) via sudo prompt
#   ./install.sh --dev              # Also install developer/testing tools (pytest, ruff, mypy)
#   ./install.sh --skip-kernels     # Offline/Python-only install (skip kernel downloads)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WITH_SYSTEM_DEPS=0
WITH_DEV=0
SKIP_KERNELS=0

for arg in "$@"; do
  case "$arg" in
    --with-system-deps) WITH_SYSTEM_DEPS=1 ;;
    --dev)              WITH_DEV=1 ;;
    --skip-kernels)     SKIP_KERNELS=1 ;;
    -h|--help)
      sed -n '2,7p' "$0" | sed 's/^# //'
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $arg (try --help)" >&2
      exit 1
      ;;
  esac
done

echo "============================================================"
echo "  APATE — Sandboxed Firmware Analyzer & Emulator Installer"
echo "============================================================"

# 1. Check required host system tools (never runs implicit sudo)
REQUIRED_BINS=(
  python3
  qemu-system-mips
  qemu-system-mipsel
  qemu-system-arm
  qemu-system-aarch64
  qemu-system-x86_64
  qemu-img
  unsquashfs
  curl
)
MISSING_BINS=()
for b in "${REQUIRED_BINS[@]}"; do
  if ! command -v "$b" >/dev/null 2>&1; then
    MISSING_BINS+=("$b")
  fi
done
if ! command -v mke2fs >/dev/null 2>&1 && [[ ! -x /sbin/mke2fs ]] && [[ ! -x "$HOME/Android/Sdk/platform-tools/mke2fs" ]]; then
  MISSING_BINS+=("mke2fs")
fi

install_hint() {
  if command -v apt-get >/dev/null 2>&1; then
    echo "sudo apt-get update && sudo apt-get install -y python3-venv python3-pip qemu-system-mips qemu-system-arm qemu-system-x86 qemu-user-static qemu-utils squashfs-tools e2fsprogs curl"
  elif command -v dnf >/dev/null 2>&1; then
    echo "sudo dnf install -y python3-pip qemu-system-mips qemu-system-arm qemu-system-aarch64 qemu-system-x86 qemu-img squashfs-tools e2fsprogs curl"
  elif command -v pacman >/dev/null 2>&1; then
    echo "sudo pacman -S --needed python-pip qemu-full squashfs-tools e2fsprogs curl"
  else
    echo "Install: python3, qemu-system-{mips,mipsel,arm,aarch64,x86_64}, qemu-img, squashfs-tools (unsquashfs), e2fsprogs (mke2fs), curl"
  fi
}

if [[ ${#MISSING_BINS[@]} -gt 0 ]]; then
  echo "[WARN] Missing system tools: ${MISSING_BINS[*]}"
  HINT="$(install_hint)"
  if [[ "$WITH_SYSTEM_DEPS" -eq 1 ]]; then
    echo "[STEP] Installing system packages (--with-system-deps explicitly requested):"
    echo "       $HINT"
    bash -c "$HINT"
  else
    echo "       To install them on your OS, run:"
    echo "         $HINT"
    echo "       (or re-run: ./install.sh --with-system-deps)"
  fi
else
  echo "[OK] All host system tools detected (QEMU MIPS/ARM/ARM64/x86_64, unsquashfs, mke2fs)."
fi

# 2. Set up isolated Python virtual environment & install requirements.txt
VENV_DIR="${ROOT_DIR}/.venv"
if [[ ! -x "${VENV_DIR}/bin/python" || ! -x "${VENV_DIR}/bin/pip" ]]; then
  echo "[STEP] Creating/repairing local virtual environment at ${VENV_DIR}..."
  rm -rf "${VENV_DIR}"
  if ! python3 -m venv "${VENV_DIR}"; then
    echo "[ERROR] Failed to create local Python venv (required on Debian/Ubuntu PEP 668 systems)." >&2
    echo "        Install python3-venv first: sudo apt-get install -y python3-venv python3-full" >&2
    exit 1
  fi
fi

echo "[STEP] Installing Python dependencies from requirements.txt into .venv..."
"${VENV_DIR}/bin/pip" install --quiet --upgrade pip setuptools wheel
if [[ "$WITH_DEV" -eq 1 ]]; then
  "${VENV_DIR}/bin/pip" install --quiet -r "${ROOT_DIR}/requirements-dev.txt"
else
  "${VENV_DIR}/bin/pip" install --quiet -r "${ROOT_DIR}/requirements.txt"
fi
"${VENV_DIR}/bin/pip" install --quiet --no-build-isolation --no-deps -e "${ROOT_DIR}"
echo "[OK] Installed APATE into ${VENV_DIR} (run via ./apate or ${VENV_DIR}/bin/apate)"

# 3. Fetch generic open-source rehosting kernels & static BusyBox helpers (GPL-2.0, kept outside git)
if [[ "$SKIP_KERNELS" -eq 0 ]]; then
  echo "[STEP] Checking/fetching generic local rehosting kernels (MIPS/MIPSEL/ARM32/ARM64)..."
  bash "${ROOT_DIR}/workers/kernels/fetch_kernels.sh" "${ROOT_DIR}/workers/kernels"
else
  echo "[INFO] Skipped kernel download (--skip-kernels). Fetch later via: ./apate setup --kernels"
fi

# 4. Run read-only preflight audit
echo ""
echo "[STEP] Running APATE preflight verification..."
"${ROOT_DIR}/apate" preflight
echo ""
echo "[DONE] APATE is ready! Quick start:"
echo "  ./apate <firmware.bin>                       # Unpack, boot isolated VM & report"
echo "  ./apate <firmware.bin> --triage --shell      # Static triage + live VM root shell"
echo "  ./apate cve sync                             # Optional: sync offline CVE DB (Debian + OSV CVSS + CISA KEV)"
echo "  ./apate <firmware.bin> --dynamic-cve         # Dynamic reachability-aware CVE analysis"
echo "  ./apate --help                               # View grouped command menu"
