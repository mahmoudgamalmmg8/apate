"""Fault-Driven NVRAM & Pseudofile Stub Engine + Runtime Security Sentinel.

Injects writable NVRAM/board stubs (with explicit SYNTHESIZED provenance) and an optional
lightweight in-VM runtime sentinel (`--watch-sinks`) that monitors target services for
unexpected child shells, sensitive file reads, and outbound network attempts.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

DEFAULT_NVRAM_SEED: dict[str, str] = {
    "lan_ipaddr": "192.168.1.1",
    "lan_netmask": "255.255.255.0",
    "lan_ifname": "br0",
    "lan_hwaddr": "00:11:22:33:44:55",
    "wan_ipaddr": "10.0.0.2",
    "wan_ifname": "eth0",
    "http_lanport": "80",
    "http_enable": "1",
    "http_username": "admin",
    "http_passwd": "apate_test_only",
    "board_id": "APATE_GENERIC",
    "model_name": "APATE_REHOST",
    "restore_defaults": "0",
    "os_name": "linux",
}

_MISS_PATTERNS = [
    re.compile(r"\[APATE-NVRAM-MISS\]\s+key=([A-Za-z0-9_.-]+)"),
    re.compile(r"nvram_get\([^)]*[\"']([A-Za-z0-9_.-]+)[\"']"),
    re.compile(r"can't open '([^']+)': No such file or directory", re.I),
    re.compile(r"Could not open '([^']+)'", re.I),
    re.compile(r"failed to open (/dev/[A-Za-z0-9_/-]+|/proc/[A-Za-z0-9_/-]+|/etc/[A-Za-z0-9_./-]+)", re.I),
]
_SENTINEL_RE = re.compile(r"\[APATE-SENTINEL\]\s+type=([A-Z0-9_]+)\s+detail=(.+)")


def install_nvram_stubs_and_radar(
    root_dir: Path,
    nvram_overrides: dict[str, Any] | None = None,
    bb_cmd: str = "/.apate/busybox",
) -> tuple[dict[str, str], list[str]]:
    """Install writable NVRAM key-value store, nvram CLI shim (if absent), and board seeds."""
    seeded = dict(DEFAULT_NVRAM_SEED)
    for k, v in (nvram_overrides or {}).items():
        seeded[str(k)] = str(v)

    nv_dir = root_dir / ".apate" / "nvram_seed"
    nv_dir.mkdir(parents=True, exist_ok=True)
    for k, v in seeded.items():
        safe_k = re.sub(r"[^A-Za-z0-9_.-]", "_", k)
        (nv_dir / safe_k).write_text(v, encoding="utf-8")

    # Install a fault-logging nvram helper at /.apate/nvram (and /usr/sbin/nvram only if absent)
    nvram_helper = root_dir / ".apate" / "nvram"
    nvram_helper.write_text(
        f"""#!{bb_cmd} sh
STORE="/tmp/apate_nvram"
mkdir -p "$STORE" 2>/dev/null
cmd="$1"
key="$2"
val="$3"
case "$cmd" in
  get)
    if [ -f "$STORE/$key" ]; then
      cat "$STORE/$key"
      exit 0
    elif [ -f "/.apate/nvram_seed/$key" ]; then
      cat "/.apate/nvram_seed/$key"
      exit 0
    else
      echo "[APATE-NVRAM-MISS] key=$key" >&2
      exit 1
    fi
    ;;
  set)
    k="${{key%%=*}}"
    v="${{key#*=}}"
    if [ "$k" != "$key" ]; then
      printf '%s' "$v" > "$STORE/$k"
    elif [ -n "$key" ]; then
      printf '%s' "$val" > "$STORE/$key"
    fi
    exit 0
    ;;
  unset)
    rm -f "$STORE/$key" 2>/dev/null
    exit 0
    ;;
  show)
    for f in /.apate/nvram_seed/* "$STORE"/*; do
      [ -f "$f" ] && echo "$(basename "$f")=$(cat "$f")"
    done
    exit 0
    ;;
  commit)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
""",
        encoding="utf-8",
    )
    nvram_helper.chmod(0o755)

    notes = [f"SYNTHESIZED(nvram): seeded {len(seeded)} defaults in /.apate/nvram_seed"]
    return seeded, notes


def install_runtime_sentinel(
    root_dir: Path,
    bb_cmd: str = "/.apate/busybox",
    service_name: str = "httpd",
) -> Path:
    """Install lightweight in-VM runtime security sentinel (`/.apate/sentinel.sh`).

    Monitors /proc for:
      1. Unexpected child shells / downloaders spawned by the target network daemon
      2. Open file descriptors referencing sensitive targets (/etc/shadow, private keys)
      3. Non-loopback outbound TCP connections observed in /proc/net/tcp
    """
    sentinel_path = root_dir / ".apate" / "sentinel.sh"
    sentinel_path.parent.mkdir(parents=True, exist_ok=True)
    sentinel_path.write_text(
        f"""#!{bb_cmd} sh
# APATE Defensive Runtime Security Sentinel (in-VM, zero kernel module dependency)
SVC_NAME="{service_name}"
ALERT_LOG="/tmp/apate_sentinel.log"
: > "$ALERT_LOG"

check_once() {{
  SVC_PIDS=$({bb_cmd} pidof "$SVC_NAME" 2>/dev/null || true)
  for spid in $SVC_PIDS; do
    # 1. Check child processes spawned by target service for shell/exec indicators
    for pdir in /proc/[0-9]*; do
      [ -r "$pdir/stat" ] || continue
      ppid=$({bb_cmd} awk '{{print $4}}' "$pdir/stat" 2>/dev/null || true)
      if [ "$ppid" = "$spid" ]; then
        cmd=$({bb_cmd} tr '\\0' ' ' < "$pdir/cmdline" 2>/dev/null || true)
        case "$cmd" in
          *sh*|*ash*|*bash*|*nc*|*wget*|*curl*|*tftp*|*id*|*cat*)
            msg="[APATE-SENTINEL] type=UNEXPECTED_CHILD_EXEC detail=parent=$SVC_NAME($spid) child_cmd=$cmd"
            echo "$msg"
            echo "$msg" >> "$ALERT_LOG"
            ;;
        esac
      fi
    done

    # 2. Check open file descriptors of target service for sensitive files
    for fd in /proc/$spid/fd/*; do
      [ -L "$fd" ] || continue
      tgt=$({bb_cmd} readlink "$fd" 2>/dev/null || true)
      case "$tgt" in
        */etc/shadow*|*.key*|*private*|*/.apate/*)
          msg="[APATE-SENTINEL] type=SENSITIVE_FILE_ACCESS detail=pid=$spid target=$tgt"
          echo "$msg"
          echo "$msg" >> "$ALERT_LOG"
          ;;
      esac
    done
  done

  # 3. Check /proc/net/tcp for non-loopback established/syn-sent outbound sockets
  if [ -r /proc/net/tcp ]; then
    $({bb_cmd} awk 'NR>1 && $4=="02" && $3 !~ /^0100007F:/ && $3 !~ /^00000000:/ {{print $3}}' /proc/net/tcp 2>/dev/null) | while read -r rem; do
      [ -n "$rem" ] || continue
      msg="[APATE-SENTINEL] type=OUTBOUND_SOCKET_ATTEMPT detail=remote_hex=$rem"
      echo "$msg"
      echo "$msg" >> "$ALERT_LOG"
    done
  fi
}}

i=0
while [ $i -lt 30 ]; do
  check_once
  {bb_cmd} sleep 1
  i=$((i + 1))
done
""",
        encoding="utf-8",
    )
    sentinel_path.chmod(0o755)
    return sentinel_path


def parse_radar_and_sentinel_from_console(console_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse Missing Dependency Radar hits and Runtime Sentinel alerts from VM console output."""
    radar_seen: set[str] = set()
    radar: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []

    for line in console_text.splitlines():
        for pat in _MISS_PATTERNS:
            for m in pat.finditer(line):
                item = m.group(1)
                if item not in radar_seen:
                    radar_seen.add(item)
                    radar.append(
                        {
                            "missing_dependency": item,
                            "kind": "NVRAM_KEY" if "NVRAM" in pat.pattern or "nvram" in pat.pattern else "FILE_OR_DEVICE",
                            "raw_line": line.strip()[:180],
                        }
                    )
        sm = _SENTINEL_RE.search(line)
        if sm:
            alerts.append(
                {
                    "alert_type": sm.group(1),
                    "detail": sm.group(2).strip()[:200],
                }
            )

    return radar, alerts
