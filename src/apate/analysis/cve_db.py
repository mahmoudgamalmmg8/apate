"""Local Offline SQLite CVE Database Manager for APATE.

Syncs real official vulnerability metadata from public defensive feeds into a local
SQLite database (~/.local/share/apate/cve_db.sqlite3) so all firmware analysis runs
100% offline with zero external API calls during experiments.

Supported official sources (user-invoked via `apate cve sync`):
- Debian Security Tracker JSON (https://security-tracker.debian.org/tracker/data/json)
- CISA Known Exploited Vulnerabilities (KEV) Catalog (cisa.gov)
- Custom local JSON / CSV import (`apate cve import`)
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import sqlite3
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from apate.models.domain import utc_now_iso
from apate.models.enums import EvidenceStatus

DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_DEBIAN_ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip"

# Map Debian source package names -> APATE SBOM component names
_DEBIAN_PKG_MAP: dict[str, str] = {
    "openssl": "openssl",
    "openssl1.0": "openssl",
    "busybox": "busybox",
    "dropbear": "dropbear",
    "dnsmasq": "dnsmasq",
    "curl": "curl",
    "lighttpd": "lighttpd",
    "mini-httpd": "mini_httpd",
    "lua5.1": "lua",
    "lua5.2": "lua",
    "lua5.3": "lua",
    "lua5.4": "lua",
    "sqlite3": "sqlite",
    "musl": "musl",
    "wpa": "hostapd",
    "miniupnpd": "miniupnpd",
    "openvpn": "openvpn",
    "mbedtls": "mbedtls",
    "polarssl": "polarssl",
    "wolfssl": "wolfssl",
    "libxml2": "libxml2",
    "zlib": "zlib",
    "expat": "expat",
    "libpng1.6": "libpng",
    "libgcrypt20": "libgcrypt",
    "gnutls28": "gnutls",
    "libssh": "libssh",
    "libssh2": "libssh2",
    "nginx": "nginx",
    "mosquitto": "mosquitto",
    "net-snmp": "net-snmp",
    "samba": "samba",
    "vsftpd": "vsftpd",
    "avahi": "avahi",
    "ntp": "ntp",
    "ppp": "pppd",
    "tcpdump": "tcpdump",
    "openssh": "openssh",
    "glibc": "glibc",
}

_VER_TOKEN_RE = re.compile(r"(\d+)|([a-zA-Z]+)")


def compute_cvss3_base_score(vector: str) -> float | None:
    """Compute exact FIRST.org CVSS v3.0/v3.1 Base Score from a CVSS vector string."""
    if not vector or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        scope_changed = metrics["S"] == "C"
        pr_map = (
            {"N": 0.85, "L": 0.68, "H": 0.50}
            if scope_changed
            else {"N": 0.85, "L": 0.62, "H": 0.27}
        )
        pr = pr_map[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        cia = {"N": 0.0, "L": 0.22, "H": 0.56}
        c, i, a = cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    impact = (
        7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        if scope_changed
        else 6.42 * iss
    )
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (
        min(1.08 * (impact + exploitability), 10.0)
        if scope_changed
        else min(impact + exploitability, 10.0)
    )
    # FIRST.org Roundup: smallest number to 1 decimal >= raw
    return math.ceil(round(raw * 100000) / 10000.0) / 10.0


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def parse_version_tuple(ver: str) -> tuple[tuple[int, int | str], ...]:
    """Convert an upstream version string (e.g. '1.0.2u', '2.83', '2019.78') into a sortable tuple."""
    clean = ver.strip()
    # Strip Debian epoch (e.g. "1:1.30.1-4") and Debian revision ("-4+deb11u1", "~dfsg")
    if ":" in clean:
        clean = clean.split(":", 1)[1]
    clean = re.split(r"[-+~]", clean, maxsplit=1)[0]
    parts: list[tuple[int, int | str]] = []
    for num, alpha in _VER_TOKEN_RE.findall(clean):
        if num:
            parts.append((0, int(num)))
        elif alpha:
            parts.append((1, alpha.lower()))
    return tuple(parts)


def is_version_vulnerable(
    observed_version: str,
    version_prefix: str = "",
    fixed_version: str = "",
) -> bool:
    """Return True if observed_version matches prefix or is strictly older than fixed_version."""
    obs = observed_version.strip()
    if not obs:
        return False
    if version_prefix:
        if not obs.startswith(version_prefix):
            return False
        if not fixed_version:
            return True
    if fixed_version and fixed_version not in {"0", "unfixed", "not-affected", "end-of-life"}:
        obs_t = parse_version_tuple(obs)
        fix_t = parse_version_tuple(fixed_version)
        if not obs_t or not fix_t:
            return False
        # Require same major version family unless prefix was empty and major differs safely
        return obs_t < fix_t
    return bool(version_prefix)


def default_cve_db_path(workspace_data_dir: Path | None = None) -> Path:
    if workspace_data_dir is not None:
        return workspace_data_dir / "cve_db.sqlite3"
    return Path.home() / ".local" / "share" / "apate" / "cve_db.sqlite3"


def init_cve_db(db_path: Path) -> sqlite3.Connection:
    """Create or open the APATE offline CVE SQLite database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cves (
            cve_id TEXT NOT NULL,
            product TEXT NOT NULL,
            version_prefix TEXT NOT NULL DEFAULT '',
            fixed_version TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'MEDIUM',
            cvss_score REAL DEFAULT NULL,
            in_kev INTEGER NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'local',
            PRIMARY KEY (cve_id, product, version_prefix, fixed_version)
        )
        """
    )
    # Gracefully migrate existing databases created prior to cvss_score column
    cols = {r[1] for r in conn.execute("PRAGMA table_info(cves)").fetchall()}
    if "cvss_score" not in cols:
        conn.execute("ALTER TABLE cves ADD COLUMN cvss_score REAL DEFAULT NULL")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cves_product ON cves(product)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cve_db_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def sync_cve_db(
    db_path: Path,
    include_debian: bool = True,
    include_kev: bool = True,
    include_osv: bool = True,
    all_packages: bool = False,
    timeout_sec: int = 45,
) -> dict[str, Any]:
    """Download real official vulnerability feeds into the local offline SQLite CVE database."""
    conn = init_cve_db(db_path)
    kev_set: set[str] = set()
    kev_rows: list[tuple[Any, ...]] = []
    deb_rows: list[tuple[Any, ...]] = []
    osv_cvss: dict[str, float] = {}

    if include_kev:
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "apate-cve-sync/0.2"})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            kev_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        for v in kev_data.get("vulnerabilities", []):
            cid = str(v.get("cveID", "")).strip()
            if not cid:
                continue
            kev_set.add(cid)
            prod_raw = f"{v.get('vendorProject', '')} {v.get('product', '')}".lower()
            for apate_prod in sorted(set(_DEBIAN_PKG_MAP.values())):
                if apate_prod in prod_raw:
                    kev_rows.append(
                        (
                            cid,
                            apate_prod,
                            "",
                            "",
                            "CRITICAL",
                            1,
                            str(v.get("shortDescription", ""))[:260],
                            "cisa-kev",
                        )
                    )

    if include_debian:
        req = urllib.request.Request(DEBIAN_TRACKER_URL, headers={"User-Agent": "apate-cve-sync/0.2"})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            deb_data = json.loads(resp.read().decode("utf-8", errors="replace"))

        sev_map = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "unimportant": "LOW"}
        pkg_items = (
            [(p, _DEBIAN_PKG_MAP.get(p, p.lower())) for p in deb_data.keys()]
            if all_packages
            else list(_DEBIAN_PKG_MAP.items())
        )
        for deb_pkg, apate_prod in pkg_items:
            pkg_cves = deb_data.get(deb_pkg)
            if not isinstance(pkg_cves, dict):
                continue
            for cve_id, entry in pkg_cves.items():
                if not cve_id.startswith("CVE-") or not isinstance(entry, dict):
                    continue
                desc = str(entry.get("description", "")).strip()[:260]
                releases = entry.get("releases", {})
                if not isinstance(releases, dict):
                    continue

                # Pick earliest clean upstream fixed version across Debian releases + highest urgency
                fixed_candidates: list[str] = []
                best_sev = ""
                sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
                for rel_info in releases.values():
                    if not isinstance(rel_info, dict):
                        continue
                    urg = str(rel_info.get("urgency", "")).lower().replace("**", "")
                    mapped = sev_map.get(urg, "")
                    if mapped and sev_rank.get(mapped, 0) > sev_rank.get(best_sev, 0):
                        best_sev = mapped
                    fver = str(rel_info.get("fixed_version", "")).strip()
                    if fver and fver != "0":
                        fixed_candidates.append(fver)

                if not best_sev:
                    best_sev = "MEDIUM"
                if not fixed_candidates:
                    continue
                # Use minimum fixed version so older versions are flagged conservatively
                fixed_candidates.sort(key=parse_version_tuple)
                min_fixed = fixed_candidates[0]
                in_kev = 1 if cve_id in kev_set else 0
                if in_kev:
                    best_sev = "CRITICAL"

                # Extract clean major.minor prefix if major version is pinned (e.g. openssl 1.0 vs 1.1 vs 3.x)
                ver_prefix = ""
                if deb_pkg == "openssl1.0":
                    ver_prefix = "1.0."
                elif deb_pkg == "lua5.1":
                    ver_prefix = "5.1"

                deb_rows.append(
                    (
                        cve_id,
                        apate_prod,
                        ver_prefix,
                        min_fixed,
                        best_sev,
                        in_kev,
                        desc,
                        "debian-security-tracker",
                    )
                )

    if include_osv:
        wanted_cves = {r[0] for r in deb_rows}
        if not wanted_cves:
            wanted_cves = {r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM cves").fetchall()}
        if wanted_cves:
            req = urllib.request.Request(OSV_DEBIAN_ZIP_URL, headers={"User-Agent": "apate-cve-sync/0.2"})
            with urllib.request.urlopen(req, timeout=max(timeout_sec, 60)) as resp:
                zbytes = resp.read()
            with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                for name in zf.namelist():
                    if not name.endswith(".json"):
                        continue
                    # Fast filename pre-filter (OSV Debian IDs are DEBIAN-CVE-YYYY-NNNNN.json)
                    cid_guess = name.rsplit("/", 1)[-1].removesuffix(".json").removeprefix("DEBIAN-")
                    if cid_guess not in wanted_cves:
                        continue
                    try:
                        obj = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    scores: list[float] = []
                    for sev_item in obj.get("severity", []) or []:
                        sc = compute_cvss3_base_score(str(sev_item.get("score", "")))
                        if sc is not None:
                            scores.append(sc)
                    if scores:
                        osv_cvss[cid_guess] = max(scores)

    with conn:
        if deb_rows:
            conn.executemany(
                """
                INSERT OR REPLACE INTO cves
                (cve_id, product, version_prefix, fixed_version, severity, in_kev, summary, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                deb_rows,
            )
        if osv_cvss:
            for cid, sc in osv_cvss.items():
                sev_lbl = severity_from_cvss(sc)
                conn.execute(
                    "UPDATE cves SET cvss_score=?, severity=CASE WHEN in_kev=1 THEN 'CRITICAL' ELSE ? END WHERE cve_id=?",
                    (sc, sev_lbl, cid),
                )
        if kev_rows:
            # Update in_kev flag for matching existing CVEs without creating wildcard false positives
            for cid in kev_set:
                conn.execute("UPDATE cves SET in_kev=1, severity='CRITICAL' WHERE cve_id=?", (cid,))
        conn.execute(
            "INSERT OR REPLACE INTO cve_db_meta (key, value) VALUES ('synced_at', ?)",
            (utc_now_iso(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO cve_db_meta (key, value) VALUES ('kev_count', ?)",
            (str(len(kev_set)),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO cve_db_meta (key, value) VALUES ('cvss_enriched', ?)",
            (str(len(osv_cvss)),),
        )

    total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    products = conn.execute("SELECT COUNT(DISTINCT product) FROM cves").fetchone()[0]
    kev_matched = conn.execute("SELECT COUNT(*) FROM cves WHERE in_kev=1").fetchone()[0]
    cvss_total = conn.execute("SELECT COUNT(*) FROM cves WHERE cvss_score IS NOT NULL").fetchone()[0]
    conn.close()
    return {
        "db_path": str(db_path),
        "total_cves": total,
        "products_covered": products,
        "kev_flagged": kev_matched,
        "cvss_enriched": cvss_total,
        "synced_at": utc_now_iso(),
    }


def import_cves_from_file(db_path: Path, src_file: Path) -> int:
    """Import local custom CVE records from JSON (list of dicts) or CSV."""
    conn = init_cve_db(db_path)
    rows: list[tuple[Any, ...]] = []
    if src_file.suffix.lower() == ".json":
        data = json.loads(src_file.read_text(encoding="utf-8"))
        for item in data:
            rows.append(
                (
                    item["cve_id"],
                    item["product"].lower(),
                    item.get("version_prefix", ""),
                    item.get("fixed_version", ""),
                    item.get("severity", "MEDIUM").upper(),
                    int(bool(item.get("in_kev", False))),
                    item.get("summary", ""),
                    f"import:{src_file.name}",
                )
            )
    else:
        with src_file.open("r", encoding="utf-8", newline="") as fh:
            for item in csv.DictReader(fh):
                rows.append(
                    (
                        item["cve_id"],
                        item["product"].lower(),
                        item.get("version_prefix", ""),
                        item.get("fixed_version", ""),
                        item.get("severity", "MEDIUM").upper(),
                        int(bool(item.get("in_kev", "0") in {"1", "true", "True"})),
                        item.get("summary", ""),
                        f"import:{src_file.name}",
                    )
                )
    with conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO cves
            (cve_id, product, version_prefix, fixed_version, severity, in_kev, summary, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    conn.close()
    return len(rows)


def get_cve_db_info(db_path: Path) -> dict[str, Any]:
    """Return summary stats for an offline APATE CVE SQLite database."""
    if not db_path.is_file():
        return {"exists": False, "db_path": str(db_path)}
    conn = sqlite3.connect(str(db_path))
    try:
        total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        by_prod = dict(
            conn.execute(
                "SELECT product, COUNT(*) FROM cves GROUP BY product ORDER BY COUNT(*) DESC"
            ).fetchall()
        )
        kev = 0
        cols = {r[1] for r in conn.execute("PRAGMA table_info(cves)").fetchall()}
        if "in_kev" in cols:
            kev = conn.execute("SELECT COUNT(*) FROM cves WHERE in_kev=1").fetchone()[0]
        meta = {}
        try:
            meta = dict(conn.execute("SELECT key, value FROM cve_db_meta").fetchall())
        except sqlite3.Error:
            pass
        return {
            "exists": True,
            "db_path": str(db_path),
            "size_bytes": db_path.stat().st_size,
            "total_cves": total,
            "kev_flagged": kev,
            "products": by_prod,
            "meta": meta,
        }
    finally:
        conn.close()


def match_sbom_against_cve_db(
    db_path: Path | None,
    sbom_components: list[dict[str, Any]],
    max_per_component: int = 30,
) -> list[dict[str, Any]]:
    """Match CycloneDX SBOM components against a local offline SQLite CVE database.

    Supports both full APATE schema (with fixed_version, in_kev, source) and minimal
    5-column SQLite tables (cve_id, product, version_prefix, severity, summary).
    """
    if db_path is None or not db_path.is_file():
        return []
    conn = sqlite3.connect(str(db_path))
    hits: list[dict[str, Any]] = []
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(cves)").fetchall()}
        has_fixed = "fixed_version" in cols
        has_kev = "in_kev" in cols
        has_src = "source" in cols
        has_cvss = "cvss_score" in cols

        fixed_col = "fixed_version" if has_fixed else "''"
        kev_col = "in_kev" if has_kev else "0"
        src_col = "source" if has_src else "'local'"
        cvss_col = "cvss_score" if has_cvss else "NULL"
        sel = (
            f"SELECT cve_id, version_prefix, {fixed_col}, severity, {cvss_col}, {kev_col}, summary, {src_col} "
            "FROM cves WHERE lower(product)=?"
        )
        for comp in sbom_components:
            prod = str(comp.get("name", "")).lower()
            ver = str(comp.get("version", "")).strip()
            ev_path = str(comp.get("evidence_path", ""))
            if not prod or not ver:
                continue
            comp_hits: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            for cve_id, vpref, fver, sev, cvss_sc, in_kev, summary, src in conn.execute(sel, (prod,)).fetchall():
                if cve_id in seen_ids:
                    continue
                # Avoid cross-branch false positives for OpenSSL (1.0 vs 1.1 vs 3.x)
                if prod == "openssl" and not vpref:
                    if ver.startswith("1.") and fver.startswith("3."):
                        continue
                    if ver.startswith("1.0.") and fver.startswith("1.1.0"):
                        continue
                if is_version_vulnerable(ver, version_prefix=vpref, fixed_version=fver):
                    seen_ids.add(cve_id)
                    comp_hits.append(
                        {
                            "cve_id": cve_id,
                            "component": prod,
                            "version": ver,
                            "evidence_path": ev_path,
                            "fixed_version": fver or None,
                            "severity": str(sev).upper(),
                            "cvss_score": float(cvss_sc) if cvss_sc is not None else None,
                            "in_kev": bool(in_kev),
                            "summary": summary,
                            "source": src,
                            "evidence_status": EvidenceStatus.HEURISTIC.value,
                        }
                    )
            comp_hits.sort(
                key=lambda x: (
                    not x["in_kev"],
                    sev_order.get(x["severity"], 9),
                    -(x["cvss_score"] or 0.0),
                    x["cve_id"],
                ),
            )
            hits.extend(comp_hits[:max_per_component])
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return hits
