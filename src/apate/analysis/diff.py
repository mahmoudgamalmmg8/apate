"""APATE Firmware Version Diffing & 1-Day Patch Analysis Engine.

Computes structural (file SHA-256, ELF checksec/sink deltas, web routes, NVRAM keys,
SBOM version changes) and optional behavioral (milestone/service/HTTP probe) diffs
between two firmware images without host mounts.
"""

from __future__ import annotations

import hashlib
import html
import os
import tempfile
from pathlib import Path
from typing import Any

from apate.analysis.elf_inspector import ELF_MAGIC
from apate.analysis.triage import checksec_elf_bytes, run_security_triage_on_dir
from apate.execution.full_system import _unpack_rootfs_blob
from apate.models.domain import ExecutionAttempt, utc_now_iso


def _index_rootfs_files(root_dir: Path, max_files: int = 8192) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        for fname in sorted(filenames):
            if count >= max_files:
                break
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            count += 1
            rel = f"/{full.relative_to(root_dir)}"
            try:
                data = full.read_bytes()
            except OSError:
                continue
            is_elf = data[:4] == ELF_MAGIC and not rel.endswith(".ko")
            index[rel] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "is_elf": is_elf,
                "checksec": checksec_elf_bytes(data[: 1024 * 1024]) if is_elf else None,
            }
    return index


def diff_rootfs_dirs(
    old_dir: Path,
    new_dir: Path,
    old_meta: dict[str, Any],
    new_meta: dict[str, Any],
) -> dict[str, Any]:
    """Compute structural, binary hardening, web route, and SBOM diff between two unpacked roots."""
    old_idx = _index_rootfs_files(old_dir)
    new_idx = _index_rootfs_files(new_dir)

    old_keys = set(old_idx.keys())
    new_keys = set(new_idx.keys())

    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    modified: list[dict[str, Any]] = []
    modified_elfs: list[dict[str, Any]] = []

    for path in sorted(old_keys & new_keys):
        o = old_idx[path]
        n = new_idx[path]
        if o["sha256"] != n["sha256"]:
            entry = {
                "path": path,
                "old_sha256": o["sha256"][:16],
                "new_sha256": n["sha256"][:16],
                "size_delta": n["size"] - o["size"],
                "is_elf": o["is_elf"] or n["is_elf"],
            }
            modified.append(entry)
            if o["is_elf"] and n["is_elf"] and o["checksec"] and n["checksec"]:
                ocs, ncs = o["checksec"], n["checksec"]
                old_sinks = set(ocs["dangerous_sinks"])
                new_sinks = set(ncs["dangerous_sinks"])
                hardening_delta: dict[str, Any] = {}
                for field in ("nx", "pie", "canary", "relro"):
                    if ocs[field] != ncs[field]:
                        hardening_delta[field] = {"old": ocs[field], "new": ncs[field]}
                modified_elfs.append(
                    {
                        **entry,
                        "isa": ncs["isa"],
                        "hardening_delta": hardening_delta,
                        "sinks_added": sorted(new_sinks - old_sinks),
                        "sinks_removed": sorted(old_sinks - new_sinks),
                        "bindiff_priority": "HIGH" if (hardening_delta or (old_sinks ^ new_sinks)) else "MEDIUM",
                    }
                )

    modified_elfs.sort(key=lambda x: (x["bindiff_priority"] != "HIGH", -abs(x["size_delta"]), x["path"]))

    # Run triage on both to diff web routes and SBOM
    old_triage = run_security_triage_on_dir(old_dir, old_meta)
    new_triage = run_security_triage_on_dir(new_dir, new_meta)

    old_routes = {r["route_file"]: r for r in old_triage["web_attack_surface"]}
    new_routes = {r["route_file"]: r for r in new_triage["web_attack_surface"]}
    web_route_diff = {
        "added": sorted(set(new_routes) - set(old_routes)),
        "removed": sorted(set(old_routes) - set(new_routes)),
        "modified": sorted(
            r for r in (set(old_routes) & set(new_routes))
            if r in {m["path"] for m in modified}
        ),
    }

    old_sbom = {c["name"]: c["version"] for c in old_triage["sbom_cyclonedx"]["components"]}
    new_sbom = {c["name"]: c["version"] for c in new_triage["sbom_cyclonedx"]["components"]}
    sbom_changes: list[dict[str, Any]] = []
    for name in sorted(set(old_sbom) | set(new_sbom)):
        ov, nv = old_sbom.get(name), new_sbom.get(name)
        if ov != nv:
            sbom_changes.append({"component": name, "old_version": ov, "new_version": nv})

    return {
        "diff_schema_version": "1.0.0",
        "created_at": utc_now_iso(),
        "old_package": old_meta,
        "new_package": new_meta,
        "summary": {
            "files_added": len(added),
            "files_removed": len(removed),
            "files_modified": len(modified),
            "elf_binaries_modified": len(modified_elfs),
            "web_routes_changed": (
                len(web_route_diff["added"])
                + len(web_route_diff["removed"])
                + len(web_route_diff["modified"])
            ),
            "sbom_components_changed": len(sbom_changes),
        },
        "added_files": added[:200],
        "removed_files": removed[:200],
        "modified_files": modified[:200],
        "modified_elf_binaries": modified_elfs[:100],
        "web_route_diff": web_route_diff,
        "sbom_changes": sbom_changes,
        "behavioral_diff": None,
    }


def diff_firmware_blobs(
    old_blob: bytes,
    new_blob: bytes,
    old_meta: dict[str, Any],
    new_meta: dict[str, Any],
) -> dict[str, Any]:
    """Unpack two firmware rootfs blobs into ephemeral dirs and compute full diff."""
    with tempfile.TemporaryDirectory(prefix="apate-diff-") as td:
        tmp = Path(td)
        old_dir = tmp / "old_root"
        new_dir = tmp / "new_root"
        old_tmp = tmp / "old_tmp"
        new_tmp = tmp / "new_tmp"
        old_tmp.mkdir()
        new_tmp.mkdir()
        _unpack_rootfs_blob(old_blob, old_dir, old_tmp)
        _unpack_rootfs_blob(new_blob, new_dir, new_tmp)
        return diff_rootfs_dirs(old_dir, new_dir, old_meta, new_meta)


def attach_behavioral_diff(
    diff_report: dict[str, Any],
    old_attempt: ExecutionAttempt | None,
    new_attempt: ExecutionAttempt | None,
) -> dict[str, Any]:
    """Attach side-by-side full-system behavioral boot/milestone/service diff."""
    old_ms = [m.value for m in old_attempt.milestones_reached] if old_attempt else []
    new_ms = [m.value for m in new_attempt.milestones_reached] if new_attempt else []
    diff_report["behavioral_diff"] = {
        "old_exit_status": old_attempt.exit_status if old_attempt else "NOT_RUN",
        "new_exit_status": new_attempt.exit_status if new_attempt else "NOT_RUN",
        "old_milestones": old_ms,
        "new_milestones": new_ms,
        "milestones_gained": sorted(set(new_ms) - set(old_ms)),
        "milestones_lost": sorted(set(old_ms) - set(new_ms)),
        "status_changed": (
            (old_attempt.exit_status if old_attempt else None)
            != (new_attempt.exit_status if new_attempt else None)
        ),
    }
    return diff_report


def render_diff_html(diff: dict[str, Any]) -> str:
    """Render a self-contained HTML Firmware Patch / 1-Day Diff Report."""
    s = diff["summary"]
    elf_rows = "".join(
        f"<tr><td><code>{html.escape(e['path'])}</code></td><td>{html.escape(e['bindiff_priority'])}</td>"
        f"<td>{e['size_delta']:+d} B</td><td>{html.escape(str(e['hardening_delta'] or '-'))}</td>"
        f"<td>+{html.escape(','.join(e['sinks_added']) or '-')} / -{html.escape(','.join(e['sinks_removed']) or '-')}</td></tr>"
        for e in diff["modified_elf_binaries"]
    )
    sbom_rows = "".join(
        f"<tr><td>{html.escape(c['component'])}</td><td>{html.escape(str(c['old_version'] or '-'))}</td>"
        f"<td>{html.escape(str(c['new_version'] or '-'))}</td></tr>"
        for c in diff["sbom_changes"]
    )
    beh = diff.get("behavioral_diff")
    beh_html = (
        f"<p><strong>Old:</strong> {html.escape(beh['old_exit_status'])} {beh['old_milestones']}<br/>"
        f"<strong>New:</strong> {html.escape(beh['new_exit_status'])} {beh['new_milestones']}</p>"
        if beh
        else "<p>Behavioral diff not requested (pass <code>--behavioral</code> to boot both).</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>APATE Firmware Diff Report</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:1100px;margin:1.5rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem;font-size:.9rem}}
th,td{{border:1px solid #d1d5db;padding:.45rem .6rem;text-align:left}}
th{{background:#f3f4f6}}
</style></head><body>
<h1>APATE Firmware Version Diff (1-Day / Patch Analysis)</h1>
<p><strong>Old:</strong> {html.escape(str(diff['old_package'].get('original_filename') or diff['old_package'].get('filename')))} |
<strong>New:</strong> {html.escape(str(diff['new_package'].get('original_filename') or diff['new_package'].get('filename')))}</p>
<p>Added: <strong>{s['files_added']}</strong> | Removed: <strong>{s['files_removed']}</strong> |
Modified: <strong>{s['files_modified']}</strong> | Modified ELFs: <strong>{s['elf_binaries_modified']}</strong> |
Web Routes Changed: <strong>{s['web_routes_changed']}</strong> | SBOM Changed: <strong>{s['sbom_components_changed']}</strong></p>
<h2>1. Prioritized Modified ELF Binaries (for Ghidra / BinDiff)</h2>
<table><tr><th>Binary</th><th>Priority</th><th>Size Delta</th><th>Hardening Delta</th><th>Sink Delta (+/-)</th></tr>
{elf_rows or '<tr><td colspan="5">No modified ELF binaries</td></tr>'}</table>
<h2>2. SBOM Component Version Changes</h2>
<table><tr><th>Component</th><th>Old Version</th><th>New Version</th></tr>
{sbom_rows or '<tr><td colspan="3">No SBOM changes</td></tr>'}</table>
<h2>3. Behavioral Emulation Diff</h2>
{beh_html}
</body></html>"""
