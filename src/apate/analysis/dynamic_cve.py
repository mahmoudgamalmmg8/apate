"""Dynamic Reachability-Aware CVE Analysis Engine (Level 1 /proc Join + Level 2 Safe Probes).

Separates static SBOM version-string guesses (HEURISTIC) from runtime-observed exposure:
  - Stage 1: Static SBOM + offline SQLite CVE candidate list (HEURISTIC)
  - Stage 2: In-VM read-only `/proc` inventory (PIDs, listening sockets, mapped `.so` libs, banners)
  - Stage 3: Level 1 Reachability Join -> EXPOSED_NETWORK_SERVICE | RUNNING_LOCAL_ONLY |
             DORMANT_ON_DISK | INDETERMINATE_NO_BOOT
  - Stage 4: Optional Level 2 safe non-destructive declarative HTTP/TCP probes ->
             VERIFIED_BEHAVIOR | LIKELY_BACKPORTED_FIXED | PROBE_INCONCLUSIVE
  - Stage 5: Prioritized HTML & JSON Dynamic CVE Triage Report with full provenance
"""

from __future__ import annotations

import html
import re
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

from apate.models.domain import utc_now_iso
from apate.models.enums import EvidenceStatus

_PROC_RE = re.compile(r"\[APATE-RT-PROC\]\s+pid=(\d+)\s+exe=(\S+)\s+cmd=(.*)")
_LISTEN_RE = re.compile(
    r"\[APATE-RT-LISTEN\]\s+proto=(tcp|udp)\s+port=(\d+)\s+bind=(\S+)\s+pid=(\S+)\s+exe=(\S+)"
)
_MAP_RE = re.compile(r"\[APATE-RT-MAP\]\s+pid=(\d+)\s+lib=(\S+)")
_BANNER_RE = re.compile(r"\[APATE-RT-BANNER\]\s+proto=(\S+)\s+port=(\d+)\s+server=(.*)")

_DEFAULT_CVE_PROBES_DIR = Path(__file__).resolve().parents[3] / "kb" / "general" / "cve_probes"


def install_runtime_inventory_collector(
    root_dir: Path,
    bb_cmd: str = "/.apate/busybox",
) -> Path:
    """Install read-only in-VM `/proc` collector (`/.apate/runtime_inventory.sh`).

    Collects running PIDs, listening TCP/UDP sockets mapped to owning PIDs, loaded `.so`
    shared libraries from `/proc/<pid>/maps`, and local HTTP `Server:` banner.
    """
    script_path = root_dir / ".apate" / "runtime_inventory.sh"
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(
        f"""#!{bb_cmd} sh
# APATE Read-Only Runtime Surface Collector (for Dynamic CVE Reachability)
echo "[APATE-RT-START]"

# 1. Running processes & loaded shared libraries (/proc/<pid>/exe + maps)
for pdir in /proc/[0-9]*; do
  pid="${{pdir#/proc/}}"
  [ -r "$pdir/cmdline" ] || continue
  exe=$({bb_cmd} readlink "$pdir/exe" 2>/dev/null || echo "unknown")
  cmd=$({bb_cmd} tr '\\0' ' ' < "$pdir/cmdline" 2>/dev/null | {bb_cmd} head -c 140 || true)
  [ -n "$cmd" ] || continue
  case "$exe" in
    */.apate/*) continue ;;
  esac
  echo "[APATE-RT-PROC] pid=$pid exe=$exe cmd=$cmd"
  if [ -r "$pdir/maps" ]; then
    {bb_cmd} awk '$6 ~ /\\.so/ {{print $6}}' "$pdir/maps" 2>/dev/null | {bb_cmd} sort -u | while read -r lib; do
      [ -n "$lib" ] && echo "[APATE-RT-MAP] pid=$pid lib=$lib"
    done
  fi
done

# 2. Listening TCP/TCP6/UDP sockets matched to owning PID via fd socket inode
_scan_proc_net() {{
  proto="$1"
  pfile="$2"
  want_state="$3"
  [ -r "$pfile" ] || return 0
  {bb_cmd} awk -v st="$want_state" 'NR>1 && $4==st {{print $2, $10}}' "$pfile" 2>/dev/null | while read -r local_hex inode; do
    ip_hex="${{local_hex%:*}}"
    port_hex="${{local_hex#*:}}"
    port=$({bb_cmd} printf '%d' "0x$port_hex" 2>/dev/null || echo $((0x$port_hex)) 2>/dev/null || echo 0)
    [ "$port" -gt 0 ] 2>/dev/null || continue
    owner_pid="unknown"
    owner_exe="unknown"
    for pdir in /proc/[0-9]*; do
      pid="${{pdir#/proc/}}"
      for fd in "$pdir"/fd/*; do
        [ -L "$fd" ] || continue
        tgt=$({bb_cmd} readlink "$fd" 2>/dev/null || true)
        if [ "$tgt" = "socket:[$inode]" ]; then
          owner_pid="$pid"
          owner_exe=$({bb_cmd} readlink "$pdir/exe" 2>/dev/null || echo "unknown")
          break 2
        fi
      done
    done
    echo "[APATE-RT-LISTEN] proto=$proto port=$port bind=$ip_hex pid=$owner_pid exe=$owner_exe"
  done
}}
_scan_proc_net tcp /proc/net/tcp 0A
_scan_proc_net tcp /proc/net/tcp6 0A
_scan_proc_net udp /proc/net/udp 07

# 3. Local HTTP Server banner probe (127.0.0.1:80, strictly internal)
HDR=$({bb_cmd} wget -S --spider -T 2 http://127.0.0.1:80/ 2>&1 | {bb_cmd} grep -i '^ *Server:' | {bb_cmd} head -n 1 || true)
if [ -n "$HDR" ]; then
  echo "[APATE-RT-BANNER] proto=http port=80 server=$HDR"
fi
echo "[APATE-RT-END]"
""",
        encoding="utf-8",
    )
    script_path.chmod(0o755)
    return script_path


def parse_runtime_inventory_from_console(console_text: str) -> dict[str, Any]:
    """Parse `[APATE-RT-*]` markers from VM serial console into structured runtime inventory."""
    processes: list[dict[str, Any]] = []
    listening: list[dict[str, Any]] = []
    libs_by_pid: dict[str, set[str]] = {}
    banners: list[dict[str, Any]] = []
    collected = "[APATE-RT-START]" in console_text

    for line in console_text.splitlines():
        m_p = _PROC_RE.search(line)
        if m_p:
            processes.append(
                {
                    "pid": m_p.group(1),
                    "exe": m_p.group(2),
                    "cmd": m_p.group(3).strip(),
                }
            )
            continue
        m_l = _LISTEN_RE.search(line)
        if m_l:
            listening.append(
                {
                    "proto": m_l.group(1),
                    "port": int(m_l.group(2)),
                    "bind_hex": m_l.group(3),
                    "pid": m_l.group(4),
                    "exe": m_l.group(5),
                }
            )
            continue
        m_m = _MAP_RE.search(line)
        if m_m:
            libs_by_pid.setdefault(m_m.group(1), set()).add(m_m.group(2))
            continue
        m_b = _BANNER_RE.search(line)
        if m_b:
            banners.append(
                {
                    "proto": m_b.group(1),
                    "port": int(m_b.group(2)),
                    "server": m_b.group(3).strip(),
                }
            )

    return {
        "collected": collected,
        "processes": processes,
        "listening_sockets": listening,
        "loaded_libs_by_pid": {pid: sorted(libs) for pid, libs in libs_by_pid.items()},
        "banners": banners,
    }


def _path_matches(candidate_path: str, runtime_path: str) -> bool:
    if not candidate_path or not runtime_path or runtime_path == "unknown":
        return False
    c_norm = candidate_path.strip()
    r_norm = runtime_path.strip()
    if c_norm == r_norm:
        return True
    c_base = Path(c_norm).name
    r_base = Path(r_norm).name
    if c_base == r_base:
        return True
    # Match versioned .so symlinks (e.g. libssl.so.1.0.0 vs libssl.so.1.0)
    if ".so" in c_base and ".so" in r_base:
        return c_base.split(".so", 1)[0] == r_base.split(".so", 1)[0]
    return False


def run_safe_cve_probes(
    exposed_cves: list[dict[str, Any]],
    live_base_url: str | None,
    proxy_url: str | None = None,
    probe_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Run optional safe non-destructive YAML probes for exposed CVEs over local 127.0.0.1."""
    if not live_base_url or not exposed_cves:
        return {}
    pdir = probe_dir or _DEFAULT_CVE_PROBES_DIR
    if not pdir.is_dir():
        return {}

    outcomes: dict[str, dict[str, Any]] = {}
    client_kwargs: dict[str, Any] = {
        "base_url": live_base_url,
        "timeout": 4.0,
        "follow_redirects": False,
        "headers": {"Connection": "close", "User-Agent": "APATE-SafeProbe/0.2"},
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url

    # Pre-load component-scoped safe probes (strictly read-only header/status checks)
    comp_probes: dict[str, list[tuple[Path, dict[str, Any]]]] = {}
    for yf in sorted(pdir.glob("*.yaml")):
        if yf.name.startswith("CVE-"):
            continue
        try:
            spec = yaml.safe_load(yf.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        for c in spec.get("applies_to_components", []):
            comp_probes.setdefault(str(c).lower(), []).append((yf, spec))

    with httpx.Client(**client_kwargs) as client:
        cached_resp: dict[tuple[str, str], tuple[int, str, str] | str] = {}

        def _exec_spec(spec: dict[str, Any], pfile_name: str) -> dict[str, Any]:
            method = str(spec.get("method", "GET")).upper()
            if method not in {"GET", "HEAD", "OPTIONS"}:
                return {
                    "classification": "PROBE_INCONCLUSIVE",
                    "error": f"Refused non-read-only HTTP method {method}",
                    "probe_file": pfile_name,
                    "evidence_status": EvidenceStatus.UNKNOWN.value,
                }
            path = str(spec.get("path", "/"))
            expect_status = spec.get("vulnerable_status", [])
            expect_body = spec.get("vulnerable_body_contains", "")
            expect_header = spec.get("vulnerable_header_contains", "")
            req_key = (method, path)
            if req_key not in cached_resp:
                try:
                    resp = client.request(method, path)
                    hdr_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    cached_resp[req_key] = (resp.status_code, resp.text[:4096], hdr_blob)
                except httpx.HTTPError as exc:
                    cached_resp[req_key] = str(exc)

            res = cached_resp[req_key]
            if isinstance(res, str):
                return {
                    "classification": "PROBE_INCONCLUSIVE",
                    "error": res,
                    "probe_file": pfile_name,
                    "evidence_status": EvidenceStatus.UNKNOWN.value,
                }
            status_code, body_text, hdr_blob = res
            matched_status = (not expect_status) or (status_code in expect_status)
            matched_body = (not expect_body) or (expect_body in body_text)
            matched_hdr = (not expect_header) or (expect_header.lower() in hdr_blob.lower())

            if matched_status and matched_body and matched_hdr:
                return {
                    "classification": "VERIFIED_BEHAVIOR",
                    "http_status": status_code,
                    "probe_file": pfile_name,
                    "evidence_status": EvidenceStatus.OBSERVED.value,
                }
            # Banner-only probes (`can_prove_fixed: false`) must NOT falsely claim a CVE is
            # patched when a daemon simply hides its Server header — report PROBE_INCONCLUSIVE.
            if spec.get("can_prove_fixed", True) is False:
                return {
                    "classification": "PROBE_INCONCLUSIVE",
                    "http_status": status_code,
                    "probe_file": pfile_name,
                    "evidence_status": EvidenceStatus.UNKNOWN.value,
                }
            return {
                "classification": "LIKELY_BACKPORTED_FIXED",
                "http_status": status_code,
                "probe_file": pfile_name,
                "evidence_status": EvidenceStatus.OBSERVED.value,
            }

        for item in exposed_cves:
            cid = item["cve_id"]
            pfile = pdir / f"{cid}.yaml"
            if pfile.is_file():
                spec = yaml.safe_load(pfile.read_text(encoding="utf-8")) or {}
                outcomes[cid] = _exec_spec(spec, pfile.name)
                continue
            comp = str(item.get("component", "")).lower()
            if comp in comp_probes:
                pf, spec = comp_probes[comp][0]
                outcomes[cid] = _exec_spec(spec, pf.name)
    return outcomes


def run_live_bridge_verification(
    exposed_cves: list[dict[str, Any]],
    live_base_url: str,
    proxy_url: str | None = None,
    probe_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify live guest service over the zero-SLIRP 127.0.0.1 bridge and run safe Level 2 probes."""
    t0 = time.monotonic()
    client_kwargs: dict[str, Any] = {
        "base_url": live_base_url,
        "timeout": 4.0,
        "follow_redirects": False,
        "headers": {"Connection": "close", "User-Agent": "APATE-SafeProbe/0.2"},
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url

    bridge_ver: dict[str, Any] = {
        "target_url": live_base_url,
        "via_proxy": proxy_url,
        "reachable": False,
        "http_status": None,
        "server_header": None,
        "content_type": None,
        "body_bytes": 0,
        "latency_ms": 0.0,
        "probes_evaluated": 0,
        "evidence_status": EvidenceStatus.UNKNOWN.value,
    }

    try:
        with httpx.Client(**client_kwargs) as client:
            resp = client.get("/")
        bridge_ver.update(
            {
                "reachable": True,
                "http_status": resp.status_code,
                "server_header": resp.headers.get("server"),
                "content_type": resp.headers.get("content-type"),
                "body_bytes": len(resp.content),
                "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
                "evidence_status": EvidenceStatus.OBSERVED.value,
            }
        )
    except httpx.HTTPError as exc:
        bridge_ver["error"] = str(exc)
        bridge_ver["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 1)

    outcomes: dict[str, dict[str, Any]] = {}
    if bridge_ver["reachable"] and exposed_cves:
        outcomes = run_safe_cve_probes(
            exposed_cves=exposed_cves,
            live_base_url=live_base_url,
            proxy_url=proxy_url,
            probe_dir=probe_dir,
        )
        bridge_ver["probes_evaluated"] = len(outcomes)

    return {
        "bridge_verification": bridge_ver,
        "probe_outcomes": outcomes,
    }


def correlate_dynamic_cves(
    package_meta: dict[str, Any],
    sbom_cves: list[dict[str, Any]],
    runtime_inventory: dict[str, Any],
    milestones: list[str],
    probe_outcomes: dict[str, dict[str, Any]] | None = None,
    bridge_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Join static SBOM candidate CVEs against live VM `/proc` runtime inventory & probes."""
    collected = bool(runtime_inventory.get("collected"))
    booted = "M4_INIT_RUNNING" in milestones and collected
    processes = runtime_inventory.get("processes", [])
    listening = runtime_inventory.get("listening_sockets", [])
    libs_by_pid = runtime_inventory.get("loaded_libs_by_pid", {})
    probe_map = probe_outcomes or {}

    listening_by_pid: dict[str, list[int]] = {}
    for s in listening:
        listening_by_pid.setdefault(str(s["pid"]), []).append(int(s["port"]))
    listening_exes: dict[str, list[int]] = {}
    for s in listening:
        listening_exes.setdefault(str(s["exe"]), []).append(int(s["port"]))

    classified: list[dict[str, Any]] = []
    bucket_rank = {
        "VERIFIED_BEHAVIOR": 0,
        "EXPOSED_NETWORK_SERVICE": 1,
        "PROBE_INCONCLUSIVE": 2,
        "RUNNING_LOCAL_ONLY": 3,
        "LIKELY_BACKPORTED_FIXED": 4,
        "INDETERMINATE_NO_BOOT": 5,
        "DORMANT_ON_DISK": 6,
    }
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    for cve in sbom_cves:
        ev_path = str(cve.get("evidence_path", ""))
        comp = str(cve.get("component", "")).lower()
        cid = str(cve["cve_id"])

        reachability = "INDETERMINATE_NO_BOOT"
        matched_pids: list[str] = []
        exposed_ports: list[int] = []
        owning_services: list[str] = []
        runtime_ev_status = EvidenceStatus.HEURISTIC.value

        if booted:
            reachability = "DORMANT_ON_DISK"
            runtime_ev_status = EvidenceStatus.OBSERVED.value

            # Check every running process (exe + cmdline + mapped .so libs)
            for p in processes:
                pid = str(p["pid"])
                exe = str(p["exe"])
                cmd = str(p["cmd"])
                mapped_libs = libs_by_pid.get(pid, [])

                direct_hit = _path_matches(ev_path, exe) or (comp and comp in Path(exe).name.lower())
                cmd_hit = bool(ev_path and ev_path in cmd)
                lib_hit = any(_path_matches(ev_path, lb) for lb in mapped_libs)

                if direct_hit or cmd_hit or lib_hit:
                    matched_pids.append(pid)
                    owning_services.append(exe)
                    ports = listening_by_pid.get(pid, []) or listening_exes.get(exe, [])
                    if ports:
                        exposed_ports.extend(ports)

            # Also check listening sockets directly (in case process exited/renamed)
            for s in listening:
                if _path_matches(ev_path, str(s["exe"])) or (comp and comp in Path(str(s["exe"])).name.lower()):
                    exposed_ports.append(int(s["port"]))
                    if str(s["exe"]) not in owning_services:
                        owning_services.append(str(s["exe"]))

            if exposed_ports:
                reachability = "EXPOSED_NETWORK_SERVICE"
            elif matched_pids:
                reachability = "RUNNING_LOCAL_ONLY"

        probe_detail = probe_map.get(cid)
        if probe_detail and reachability == "EXPOSED_NETWORK_SERVICE":
            reachability = probe_detail["classification"]

        classified.append(
            {
                **cve,
                "reachability": reachability,
                "runtime_evidence_status": runtime_ev_status,
                "live_pids": sorted(set(matched_pids)),
                "exposed_ports": sorted(set(exposed_ports)),
                "owning_services": sorted(set(owning_services)),
                "probe_result": probe_detail,
            }
        )

    def _cve_year_desc(cve_id: str) -> int:
        parts = cve_id.split("-")
        return -int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0

    classified.sort(
        key=lambda x: (
            bucket_rank.get(x["reachability"], 9),
            not x.get("in_kev", False),
            sev_rank.get(x.get("severity", "MEDIUM"), 9),
            -(float(x["cvss_score"]) if x.get("cvss_score") is not None else 0.0),
            _cve_year_desc(x["cve_id"]),
            x["cve_id"],
        )
    )

    counts = {k: sum(1 for x in classified if x["reachability"] == k) for k in bucket_rank}
    summary = {
        "static_candidates_total": len(classified),
        "verified_behavior": counts["VERIFIED_BEHAVIOR"],
        "exposed_network_service": counts["EXPOSED_NETWORK_SERVICE"],
        "running_local_only": counts["RUNNING_LOCAL_ONLY"],
        "likely_backported_fixed": counts["LIKELY_BACKPORTED_FIXED"],
        "dormant_on_disk": counts["DORMANT_ON_DISK"],
        "indeterminate_no_boot": counts["INDETERMINATE_NO_BOOT"],
        "noise_filtered_dormant_or_fixed": counts["DORMANT_ON_DISK"] + counts["LIKELY_BACKPORTED_FIXED"],
        "live_processes_observed": len(processes),
        "listening_ports_observed": sorted({int(s["port"]) for s in listening}),
    }

    return {
        "dynamic_cve_schema_version": "1.0.0",
        "created_at": utc_now_iso(),
        "package": {
            "package_id": package_meta.get("package_id"),
            "filename": package_meta.get("original_filename") or package_meta.get("filename"),
            "sha256": package_meta.get("sha256"),
        },
        "milestones_reached": milestones,
        "summary": summary,
        "runtime_inventory": runtime_inventory,
        "bridge_verification": bridge_verification,
        "cves": classified,
        "evidential_limit_note": (
            "Level 1 Reachability proves whether a binary or shared library is actively running/mapped "
            "inside a listening daemon at boot. Silent vendor backports require Level 2 behavioral "
            "probes or binary CFG patch-presence verification."
        ),
    }


def render_dynamic_cve_html(report: dict[str, Any]) -> str:
    """Render a self-contained HTML Dynamic Reachability-Aware CVE Report."""
    s = report["summary"]
    pkg = report["package"]
    rt = report["runtime_inventory"]

    color_map = {
        "VERIFIED_BEHAVIOR": "#dc2626",
        "EXPOSED_NETWORK_SERVICE": "#ea580c",
        "RUNNING_LOCAL_ONLY": "#ca8a04",
        "LIKELY_BACKPORTED_FIXED": "#16a34a",
        "DORMANT_ON_DISK": "#6b7280",
        "INDETERMINATE_NO_BOOT": "#4b5563",
        "PROBE_INCONCLUSIVE": "#7c3aed",
    }

    cve_rows = "".join(
        f"<tr><td><strong>{html.escape(c['cve_id'])}</strong>"
        f"{' <span style=\"color:#dc2626\">[KEV]</span>' if c.get('in_kev') else ''}</td>"
        f"<td style='color:{color_map.get(c['reachability'], '#111')};font-weight:bold'>{html.escape(c['reachability'])}</td>"
        f"<td>{html.escape(c['severity'])}"
        + (f" ({c['cvss_score']:.1f})" if c.get("cvss_score") is not None else "")
        + "</td>"
        f"<td>{html.escape(c['component'])} {html.escape(c['version'])}</td>"
        f"<td><code>{html.escape(c.get('evidence_path') or '-')}</code></td>"
        f"<td>{html.escape(', '.join(map(str, c['exposed_ports'])) or '-')}</td>"
        f"<td>{html.escape(', '.join(c['owning_services'][:2]) or '-')}</td>"
        f"<td>{html.escape(str(c.get('summary') or '')[:120])}</td></tr>"
        for c in report["cves"][:120]
    )

    listen_rows = "".join(
        f"<tr><td>{html.escape(l['proto'].upper())}</td><td>{l['port']}</td>"
        f"<td>{html.escape(str(l['pid']))}</td><td><code>{html.escape(l['exe'])}</code></td></tr>"
        for l in rt.get("listening_sockets", [])
    )
    bv = report.get("bridge_verification") or {}
    bv_html = ""
    if bv:
        bv_status = (
            f"REACHABLE (HTTP {bv.get('http_status')}, {bv.get('body_bytes')} B, {bv.get('latency_ms')} ms, "
            f"Server={html.escape(str(bv.get('server_header') or 'none'))}, probes={bv.get('probes_evaluated', 0)})"
            if bv.get("reachable")
            else f"NOT REACHABLE ({html.escape(str(bv.get('error') or 'no HTTP listener'))})"
        )
        bv_html = f"<div class='note' style='background:#eff6ff;border-color:#93c5fd'><strong>Live Zero-SLIRP Local Bridge Verification ({html.escape(str(bv.get('target_url')))}):</strong> {bv_status}</div>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>APATE Dynamic CVE Analysis — {html.escape(str(pkg.get('filename')))}</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:1200px;margin:1.5rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem;font-size:.88rem}}
th,td{{border:1px solid #d1d5db;padding:.45rem .6rem;text-align:left}}
th{{background:#f3f4f6}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:.75rem;margin:1rem 0}}
.card{{border:1px solid #d1d5db;border-radius:8px;padding:.75rem;background:#f9fafb}}
.num{{font-size:1.5rem;font-weight:700}}
.note{{background:#fefce8;border:1px solid #fde047;padding:.75rem;border-radius:6px;margin:1rem 0;font-size:.9rem}}
</style></head><body>
<h1>APATE Dynamic Reachability-Aware CVE Report</h1>
<p><strong>Firmware:</strong> {html.escape(str(pkg.get('filename')))} |
<strong>SHA-256:</strong> <code>{html.escape(str(pkg.get('sha256')))}</code> |
<strong>Generated:</strong> {html.escape(report['created_at'])}</p>
<div class="grid">
  <div class="card"><div class="num" style="color:#ea580c">{s['verified_behavior'] + s['exposed_network_service']}</div>Exposed / Verified CVEs</div>
  <div class="card"><div class="num" style="color:#ca8a04">{s['running_local_only']}</div>Running Local-Only</div>
  <div class="card"><div class="num" style="color:#6b7280">{s['dormant_on_disk']}</div>Dormant on Disk (Filtered)</div>
  <div class="card"><div class="num">{s['static_candidates_total']}</div>Total Static Candidates</div>
</div>
<div class="note"><strong>Epistemic Note:</strong> {html.escape(report['evidential_limit_note'])}</div>
{bv_html}
<h2>1. Live Listening Network Services Observed in VM</h2>
<table><tr><th>Proto</th><th>Port</th><th>PID</th><th>Executable</th></tr>
{listen_rows or '<tr><td colspan="4">No listening sockets observed</td></tr>'}</table>
<h2>2. Prioritized Dynamic CVE Reachability Matrix</h2>
<table><tr><th>CVE ID</th><th>Reachability</th><th>Severity</th><th>Component</th><th>Evidence Path</th><th>Live Port(s)</th><th>Owning Daemon</th><th>Summary</th></tr>
{cve_rows or '<tr><td colspan="8">No candidate CVEs matched (sync local DB via `apate cve sync`)</td></tr>'}</table>
</body></html>"""
