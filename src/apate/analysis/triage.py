"""APATE Security Analyst Triage, Binary Hardening (checksec), Web Route Mapper & SBOM Engine.

Operates on unpacked guest rootfs trees (never host mounts) in pure Python with zero
external dependencies. Every finding carries an explicit APATE EvidenceStatus
(OBSERVED for structural ELF/config facts vs. HEURISTIC for pattern/version matches).
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import struct
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from apate.analysis.elf_inspector import ELF_MAGIC, inspect_elf_bytes
from apate.execution.full_system import _unpack_rootfs_blob
from apate.models.domain import utc_now_iso
from apate.models.enums import EvidenceStatus

_DANGEROUS_C_SINKS = (
    b"system",
    b"popen",
    b"strcpy",
    b"strcat",
    b"sprintf",
    b"vsprintf",
    b"gets",
    b"memcpy",
)
_SCRIPT_SINK_RE = re.compile(
    r"\b(os\.execute|io\.popen|luci\.sys\.call|luci\.sys\.exec|fork_exec|system|passthru|shell_exec|popen)\s*\("
)
_NETWORK_BIN_RE = re.compile(
    r"(?:^|/)(httpd|uhttpd|lighttpd|mini_httpd|boa|goahead|nginx|dnsmasq|dropbear|sshd|telnetd|upnpd|miniupnpd|cwmp|tr069|snmpd|hostapd|mosquitto|rtspd|prudynt|.*cgi.*)$",
    re.I,
)
_PRIVATE_KEY_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_HARDCODED_CRED_RE = re.compile(
    rb"(?i)(admin_pass|http_passwd|root_pass|telnet_pass|api_secret|default_password|wpa_psk)\s*[:=]\s*['\"]?([A-Za-z0-9!@#$%^&*._-]{3,48})['\"]?"
)
_LOCALE_PATH_RE = re.compile(r"(?:^|/)(?:locale|locales|i18n|lang|langs|translations)/", re.I)
_CRED_PLACEHOLDER_VALS = {"true", "false", "null", "none", "undefined", "string", "object", "password", "passwd"}
_WEB_ROOT_CANDIDATES = (
    "www",
    "var/www",
    "usr/www",
    "www/cgi-bin",
    "JNAP",
    "usr/share/www",
    "usr/lib/lua/luci",
)
_SERVER_SIDE_WEB_EXTS = {".cgi", ".lua", ".asp", ".php", ".sh", ".py"}
_WEB_EXTS = _SERVER_SIDE_WEB_EXTS | {".htm", ".html", ".js"}

_VERSION_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("busybox", re.compile(rb"BusyBox v([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("openssl", re.compile(rb"OpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)")),
    ("wolfssl", re.compile(rb"wolfSSL[/ ]([0-9]+\.[0-9]+\.[0-9]+)")),
    ("mbedtls", re.compile(rb"mbed TLS ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("dropbear", re.compile(rb"dropbear_([0-9]{4}\.[0-9]+)")),
    ("dnsmasq", re.compile(rb"dnsmasq-([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("hostapd", re.compile(rb"hostapd v([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("miniupnpd", re.compile(rb"MiniUPnPd/([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("openvpn", re.compile(rb"OpenVPN ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("nginx", re.compile(rb"nginx/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("lighttpd", re.compile(rb"lighttpd/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("mini_httpd", re.compile(rb"mini_httpd/([0-9]+\.[0-9]+[a-z]?)")),
    ("curl", re.compile(rb"libcurl/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("lua", re.compile(rb"Lua ([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("sqlite", re.compile(rb"SQLite ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("libxml2", re.compile(rb"libxml2(?:\.so\.|[/ ])([0-9]+\.[0-9]+\.[0-9]+)")),
    ("zlib", re.compile(rb"(?:inflate|deflate) ([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?) Copyright")),
    ("expat", re.compile(rb"expat_([0-9]+\.[0-9]+\.[0-9]+)")),
    ("openssh", re.compile(rb"OpenSSH_([0-9]+\.[0-9]+(?:p[0-9]+)?)")),
    ("mosquitto", re.compile(rb"mosquitto version ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("vsftpd", re.compile(rb"vsFTPd ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("samba", re.compile(rb"Samba ([0-9]+\.[0-9]+\.[0-9]+)")),
    ("glibc", re.compile(rb"GNU C Library .*? release version ([0-9]+\.[0-9]+)")),
    ("musl", re.compile(rb"musl libc \(([a-z0-9_-]+)\)")),
    ("uclibc", re.compile(rb"ld-uClibc-([0-9]+\.[0-9]+\.[0-9]+)")),
]

_SO_FILENAME_VERSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("libxml2", re.compile(r"^libxml2\.so\.([0-9]+\.[0-9]+\.[0-9]+)$")),
    ("zlib", re.compile(r"^libz\.so\.([0-9]+\.[0-9]+\.[0-9]+)$")),
]


def checksec_elf_bytes(data: bytes) -> dict[str, Any] | None:
    """Pure-Python ELF32/ELF64 hardening & dangerous-sink analyzer."""
    info = inspect_elf_bytes(data)
    if info is None:
        return None

    endian = "<" if info.endianness == "le" else ">"
    is64 = info.bitness == 64

    if is64:
        if len(data) < 64:
            return None
        e_type, _em, _ev, _ep, e_phoff, e_shoff, _ef, _eh, e_phent, e_phnum, e_shent, e_shnum = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHH", data, 16)
        )
    else:
        e_type, _em, _ev, _ep, e_phoff, e_shoff, _ef, _eh, e_phent, e_phnum, e_shent, e_shnum = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHH", data, 16)
        )

    nx_enabled: bool | None = None
    relro = "NONE"
    has_dynamic = False
    dyn_off = 0
    dyn_sz = 0

    if e_phoff and e_phent and e_phnum < 256:
        for i in range(e_phnum):
            off = e_phoff + i * e_phent
            if off + e_phent > len(data):
                break
            if is64:
                p_type, p_flags, p_offset, _v, _p, p_filesz = struct.unpack_from(
                    f"{endian}IIQQQQ", data, off
                )
            else:
                p_type, p_offset, _v, _p, p_filesz, _m, p_flags = struct.unpack_from(
                    f"{endian}IIIIIII", data, off
                )
            if p_type == 0x6474E551:  # PT_GNU_STACK
                nx_enabled = not bool(p_flags & 0x1)  # PF_X == 1 means executable stack
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                relro = "PARTIAL"
            elif p_type == 2:  # PT_DYNAMIC
                has_dynamic = True
                dyn_off = p_offset
                dyn_sz = p_filesz

    has_rpath = False
    bind_now = False
    if has_dynamic and dyn_off and dyn_sz and dyn_off + dyn_sz <= len(data):
        step = 16 if is64 else 8
        fmt = f"{endian}qQ" if is64 else f"{endian}iI"
        for off in range(dyn_off, min(dyn_off + dyn_sz, len(data) - step + 1), step):
            d_tag, d_val = struct.unpack_from(fmt, data, off)
            if d_tag == 0:
                break
            if d_tag in (15, 29):  # DT_RPATH / DT_RUNPATH
                has_rpath = True
            elif d_tag == 24:  # DT_BIND_NOW
                bind_now = True
            elif d_tag == 30 and (d_val & 0x8):  # DT_FLAGS DF_BIND_NOW
                bind_now = True
            elif d_tag == 0x6FFFFFFB and (d_val & 0x1):  # DT_FLAGS_1 DF_1_NOW
                bind_now = True

    if relro == "PARTIAL" and bind_now:
        relro = "FULL"

    pie = e_type == 3 and info.interpreter is not None
    canary = b"__stack_chk_fail" in data or b"__stack_chk_guard" in data

    # Check stripped via section header table (SHT_SYMTAB == 2)
    stripped: bool | None = None
    if e_shoff and e_shent and 0 < e_shnum < 1024:
        stripped = True
        for i in range(e_shnum):
            soff = e_shoff + i * e_shent
            if soff + 8 > len(data):
                break
            sh_type = struct.unpack_from(f"{endian}I", data, soff + 4)[0]
            if sh_type == 2:  # SHT_SYMTAB
                stripped = False
                break

    sinks_found = sorted(
        s.decode("ascii")
        for s in _DANGEROUS_C_SINKS
        if (b"\x00" + s + b"\x00") in data
    )

    risk_score = 0
    if nx_enabled is False:
        risk_score += 3
    if not pie:
        risk_score += 2
    if not canary:
        risk_score += 2
    if relro == "NONE":
        risk_score += 1
    if has_rpath:
        risk_score += 1
    risk_score += min(len(sinks_found), 4)

    return {
        "isa": info.isa,
        "elf_type": info.elf_type,
        "interpreter": info.interpreter,
        "nx": nx_enabled if nx_enabled is not None else False,
        "pie": pie,
        "canary": canary,
        "relro": relro,
        "rpath": has_rpath,
        "stripped": stripped,
        "dangerous_sinks": sinks_found,
        "hardening_risk_score": risk_score,
        "evidence_status": EvidenceStatus.OBSERVED.value,
    }


def _parse_passwd_shadow(root_dir: Path, redact_hashes: bool = False) -> list[dict[str, Any]]:
    accounts: list[dict[str, Any]] = []
    shadow_map: dict[str, str] = {}
    shadow_path = root_dir / "etc/shadow"
    if shadow_path.is_file() and not shadow_path.is_symlink():
        for line in shadow_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[0]:
                shadow_map[parts[0]] = parts[1]

    passwd_path = root_dir / "etc/passwd"
    if passwd_path.is_file() and not passwd_path.is_symlink():
        for line in passwd_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) < 7 or not parts[0]:
                continue
            user, pw_field, uid, _gid, _gecos, _home, shell = parts[:7]
            raw_hash = shadow_map.get(user, pw_field)
            if raw_hash in {"", "::"}:
                hash_kind = "BLANK_PASSWORD"
                severity = "HIGH"
            elif raw_hash in {"*", "!", "!!", "x"}:
                hash_kind = "LOCKED_OR_SHADOWED"
                severity = "INFO"
            elif raw_hash.startswith("$1$"):
                hash_kind = "MD5_CRYPT_LEGACY"
                severity = "MEDIUM"
            elif raw_hash.startswith("$5$"):
                hash_kind = "SHA256_CRYPT"
                severity = "LOW"
            elif raw_hash.startswith("$6$"):
                hash_kind = "SHA512_CRYPT"
                severity = "LOW"
            elif len(raw_hash) == 13:
                hash_kind = "DES_CRYPT_WEAK"
                severity = "HIGH"
            else:
                hash_kind = "CUSTOM_OR_CLEARTEXT"
                severity = "MEDIUM"

            interactive = not any(shell.endswith(s) for s in ("/false", "/nologin", "/sync"))
            if uid == "0" or interactive or severity in {"HIGH", "MEDIUM"}:
                accounts.append(
                    {
                        "user": user,
                        "uid": uid,
                        "shell": shell,
                        "hash_type": hash_kind,
                        "hash_preview": "[REDACTED]" if redact_hashes else raw_hash[:36],
                        "severity": severity,
                        "evidence_status": EvidenceStatus.OBSERVED.value,
                    }
                )
    return accounts


_PKG_NAME_ALIASES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(?:lib)?openssl"), "openssl"),
    (re.compile(r"^(?:lib)?wolfssl"), "wolfssl"),
    (re.compile(r"^(?:lib)?mbedtls"), "mbedtls"),
    (re.compile(r"^(?:lib)?curl"), "curl"),
    (re.compile(r"^dnsmasq"), "dnsmasq"),
    (re.compile(r"^dropbear"), "dropbear"),
    (re.compile(r"^busybox"), "busybox"),
    (re.compile(r"^uhttpd"), "uhttpd"),
    (re.compile(r"^lighttpd"), "lighttpd"),
    (re.compile(r"^nginx"), "nginx"),
    (re.compile(r"^mini[_-]?httpd"), "mini_httpd"),
    (re.compile(r"^miniupnpd"), "miniupnpd"),
    (re.compile(r"^hostapd|^wpad"), "hostapd"),
    (re.compile(r"^openvpn"), "openvpn"),
    (re.compile(r"^openssh"), "openssh"),
    (re.compile(r"^libxml2"), "libxml2"),
    (re.compile(r"^zlib|^libz$"), "zlib"),
    (re.compile(r"^libexpat|^expat"), "expat"),
    (re.compile(r"^libsqlite|^sqlite"), "sqlite"),
    (re.compile(r"^liblua|^lua"), "lua"),
    (re.compile(r"^mosquitto"), "mosquitto"),
    (re.compile(r"^samba"), "samba"),
    (re.compile(r"^vsftpd"), "vsftpd"),
    (re.compile(r"^ppp"), "pppd"),
    (re.compile(r"^tcpdump"), "tcpdump"),
]


def _normalize_pkg_name(raw_pkg: str) -> str:
    low = raw_pkg.strip().lower()
    for pat, canon in _PKG_NAME_ALIASES:
        if pat.match(low):
            return canon
    return low


def _resolve_opkg_evidence_path(root_dir: Path, raw_pkg: str, canon_name: str) -> str:
    info_list = root_dir / "usr" / "lib" / "opkg" / "info" / f"{raw_pkg}.list"
    if info_list.is_file():
        lines = [ln.strip() for ln in info_list.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        for pref in ("/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/", "/usr/lib/", "/lib/"):
            for ln in lines:
                if ln.startswith(pref) and (".so" in ln or not ln.endswith("/")):
                    return ln
        if lines:
            return lines[0]
    for cand in (f"usr/sbin/{canon_name}", f"sbin/{canon_name}", f"usr/bin/{canon_name}", f"bin/{canon_name}"):
        if (root_dir / cand).exists():
            return f"/{cand}"
    return f"/usr/lib/opkg/status#{raw_pkg}"


def _parse_package_manager_sbom(root_dir: Path) -> list[dict[str, Any]]:
    """Extract exact OBSERVED SBOM entries from standard Linux package databases (opkg, dpkg, apk)."""
    out: list[dict[str, Any]] = []
    # 1. opkg (/usr/lib/opkg/status) & dpkg (/var/lib/dpkg/status)
    for rel_status, pm in (("usr/lib/opkg/status", "opkg"), ("var/lib/dpkg/status", "dpkg")):
        sp = root_dir / rel_status
        if not sp.is_file():
            continue
        cur_pkg = ""
        cur_ver = ""
        for ln in sp.read_text(encoding="utf-8", errors="replace").splitlines() + [""]:
            if not ln.strip():
                if cur_pkg and cur_ver:
                    canon = _normalize_pkg_name(cur_pkg)
                    # Skip pure kernel module packages (kmod-*) from userspace CVE SBOM noise
                    if not cur_pkg.startswith("kmod-"):
                        ev_path = (
                            _resolve_opkg_evidence_path(root_dir, cur_pkg, canon)
                            if pm == "opkg"
                            else f"/{rel_status}#{cur_pkg}"
                        )
                        out.append(
                            {
                                "type": "library" if cur_pkg.startswith("lib") or canon in {"openssl", "wolfssl", "mbedtls", "zlib", "libxml2", "expat", "curl", "sqlite"} else "application",
                                "name": canon,
                                "version": cur_ver.split("-", 1)[0],
                                "purl": f"pkg:{pm}/{cur_pkg}@{cur_ver}",
                                "evidence_path": ev_path,
                                "evidence_status": EvidenceStatus.OBSERVED.value,
                            }
                        )
                cur_pkg = ""
                cur_ver = ""
            elif ln.startswith("Package:"):
                cur_pkg = ln.split(":", 1)[1].strip()
            elif ln.startswith("Version:"):
                cur_ver = ln.split(":", 1)[1].strip()

    # 2. Alpine apk (/lib/apk/db/installed)
    apk_p = root_dir / "lib" / "apk" / "db" / "installed"
    if apk_p.is_file():
        cur_pkg = ""
        cur_ver = ""
        for ln in apk_p.read_text(encoding="utf-8", errors="replace").splitlines() + [""]:
            if not ln.strip():
                if cur_pkg and cur_ver:
                    canon = _normalize_pkg_name(cur_pkg)
                    out.append(
                        {
                            "type": "library" if cur_pkg.startswith("lib") else "application",
                            "name": canon,
                            "version": cur_ver.split("-", 1)[0],
                            "purl": f"pkg:apk/{cur_pkg}@{cur_ver}",
                            "evidence_path": f"/lib/apk/db/installed#{cur_pkg}",
                            "evidence_status": EvidenceStatus.OBSERVED.value,
                        }
                    )
                cur_pkg = ""
                cur_ver = ""
            elif ln.startswith("P:"):
                cur_pkg = ln[2:].strip()
            elif ln.startswith("V:"):
                cur_ver = ln[2:].strip()
    return out


def _query_offline_cve_db(cve_db: Path | None, components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match fingerprinted SBOM components against a local offline SQLite CVE DB."""
    from apate.analysis.cve_db import match_sbom_against_cve_db

    return match_sbom_against_cve_db(cve_db, components)


def run_security_triage_on_dir(
    root_dir: Path,
    package_meta: dict[str, Any],
    cve_db: Path | None = None,
    redact_secrets: bool = False,
    max_files: int = 8192,
) -> dict[str, Any]:
    """Run full static security triage (checksec, creds/keys, web routes, SBOM) on unpacked rootfs."""
    elf_findings: list[dict[str, Any]] = []
    private_keys: list[dict[str, Any]] = []
    hardcoded_creds: list[dict[str, Any]] = []
    web_routes: list[dict[str, Any]] = []
    sbom_seen: dict[tuple[str, str], dict[str, Any]] = {}
    files_scanned = 0

    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        for fname in sorted(filenames):
            if files_scanned >= max_files:
                break
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            files_scanned += 1
            rel = str(full.relative_to(root_dir))
            rel_slash = f"/{rel}"

            try:
                fsize = full.stat().st_size
                data = full.read_bytes()[: min(fsize, 1024 * 1024)]
            except OSError:
                continue

            # 1. ELF Hardening + Network-facing classification
            if data[:4] == ELF_MAGIC and not rel.endswith(".ko"):
                cs = checksec_elf_bytes(data)
                if cs is not None:
                    is_net = bool(_NETWORK_BIN_RE.search(rel))
                    cs["path"] = rel_slash
                    cs["network_facing"] = is_net
                    cs["size_bytes"] = fsize
                    cs["sha256"] = hashlib.sha256(data).hexdigest()[:16]
                    elf_findings.append(cs)

            # 2. Private key & hardcoded credential scan (skip ELF binaries, locales & minified JS)
            is_elf_file = data[:4] == ELF_MAGIC
            if fsize <= 512 * 1024 and not is_elf_file:
                if _PRIVATE_KEY_RE.search(data):
                    private_keys.append(
                        {
                            "path": rel_slash,
                            "size_bytes": fsize,
                            "severity": "HIGH",
                            "evidence_status": EvidenceStatus.OBSERVED.value,
                        }
                    )
                if (
                    any(
                        rel.startswith(p)
                        for p in ("etc/", "www/", "usr/sbin/", "bin/", "sbin/", "opt/", "JNAP/", "usr/lib/lua/luci/")
                    )
                    and not _LOCALE_PATH_RE.search(rel)
                    and not fname.endswith(".min.js")
                ):
                    for m in _HARDCODED_CRED_RE.finditer(data):
                        if len(hardcoded_creds) >= 60:
                            break
                        k = m.group(1).decode("ascii", errors="replace")
                        v = m.group(2).decode("ascii", errors="replace")
                        # Filter UI label self-assignments (e.g. WPA_PSK: "WPA-PSK") and dummy placeholders
                        if (
                            k.lower().replace("_", "-") == v.lower().replace("_", "-")
                            or v.lower() in _CRED_PLACEHOLDER_VALS
                        ):
                            continue
                        hardcoded_creds.append(
                            {
                                "path": rel_slash,
                                "key": k,
                                "value_preview": "[REDACTED]" if redact_secrets else v[:24],
                                "severity": "MEDIUM",
                                "evidence_status": EvidenceStatus.HEURISTIC.value,
                            }
                        )

            # 3. Web Route -> Sink Mapper (only flag command-exec sinks on server-side handlers)
            in_web = any(rel == w or rel.startswith(w + "/") for w in _WEB_ROOT_CANDIDATES)
            ext = Path(fname).suffix.lower()
            if in_web and (ext in _WEB_EXTS or "cgi" in rel.lower()):
                is_server_side = is_elf_file or ext in _SERVER_SIDE_WEB_EXTS or "cgi" in rel.lower()
                sinks: list[str] = []
                if is_elf_file:
                    sinks = [
                        s.decode("ascii")
                        for s in _DANGEROUS_C_SINKS
                        if (b"\x00" + s + b"\x00") in data
                    ]
                elif is_server_side:
                    txt = data.decode("utf-8", errors="replace")
                    sinks = sorted(set(_SCRIPT_SINK_RE.findall(txt)))
                web_routes.append(
                    {
                        "route_file": rel_slash,
                        "handler_type": "ELF_CGI" if is_elf_file else ext.lstrip(".") or "script",
                        "server_side": is_server_side,
                        "dangerous_sinks": sinks,
                        "risk": "HIGH" if sinks else "INFO",
                        "evidence_status": EvidenceStatus.OBSERVED.value if is_elf_file else EvidenceStatus.HEURISTIC.value,
                    }
                )

            # 4. SBOM Version Fingerprinting (binary version strings + versioned .so filenames)
            for prod, pat in _VERSION_PATTERNS:
                m = pat.search(data)
                if m:
                    ver = m.group(1).decode("ascii", errors="replace")
                    key = (prod, ver)
                    if key not in sbom_seen:
                        sbom_seen[key] = {
                            "type": "library" if prod in {"openssl", "wolfssl", "mbedtls", "libxml2", "zlib", "musl", "uclibc", "curl", "sqlite"} else "application",
                            "name": prod,
                            "version": ver,
                            "purl": f"pkg:generic/{prod}@{ver}",
                            "evidence_path": rel_slash,
                            "evidence_status": EvidenceStatus.OBSERVED.value,
                        }
            for prod, fpat in _SO_FILENAME_VERSION_PATTERNS:
                fm = fpat.match(fname)
                if fm:
                    ver = fm.group(1)
                    key = (prod, ver)
                    if key not in sbom_seen:
                        sbom_seen[key] = {
                            "type": "library",
                            "name": prod,
                            "version": ver,
                            "purl": f"pkg:generic/{prod}@{ver}",
                            "evidence_path": rel_slash,
                            "evidence_status": EvidenceStatus.OBSERVED.value,
                        }

    # Merge exact package-manager SBOM entries (opkg, dpkg, apk) without duplicating binary hits
    for pm_comp in _parse_package_manager_sbom(root_dir):
        key = (pm_comp["name"], pm_comp["version"])
        if key not in sbom_seen:
            sbom_seen[key] = pm_comp

    # Sort ELFs: network-facing first, then highest hardening_risk_score
    elf_findings.sort(key=lambda x: (not x["network_facing"], -x["hardening_risk_score"], x["path"]))
    web_routes.sort(key=lambda x: (x["risk"] != "HIGH", x["route_file"]))
    accounts = _parse_passwd_shadow(root_dir, redact_hashes=redact_secrets)
    sbom_components = sorted(sbom_seen.values(), key=lambda c: (c["name"], c["version"]))
    cve_hits = _query_offline_cve_db(cve_db, sbom_components)

    cyclonedx_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {
                "type": "firmware",
                "name": package_meta.get("original_filename") or package_meta.get("filename", "unknown"),
                "hashes": [{"alg": "SHA-256", "content": package_meta.get("sha256", "")}],
            },
        },
        "components": sbom_components,
    }

    net_elfs = [e for e in elf_findings if e["network_facing"]]
    summary = {
        "files_scanned": files_scanned,
        "elf_binaries_audited": len(elf_findings),
        "network_facing_binaries": len(net_elfs),
        "network_binaries_missing_nx": sum(1 for e in net_elfs if not e["nx"]),
        "network_binaries_missing_pie": sum(1 for e in net_elfs if not e["pie"]),
        "network_binaries_missing_canary": sum(1 for e in net_elfs if not e["canary"]),
        "web_routes_found": len(web_routes),
        "high_risk_web_routes": sum(1 for r in web_routes if r["risk"] == "HIGH"),
        "accounts_flagged": len(accounts),
        "private_keys_found": len(private_keys),
        "hardcoded_creds_found": len(hardcoded_creds),
        "sbom_components_count": len(sbom_components),
        "offline_cve_matches": len(cve_hits),
    }

    return {
        "triage_schema_version": "1.0.0",
        "created_at": utc_now_iso(),
        "package": {
            "package_id": package_meta.get("package_id"),
            "filename": package_meta.get("original_filename") or package_meta.get("filename"),
            "sha256": package_meta.get("sha256"),
        },
        "summary": summary,
        "network_binaries_checksec": net_elfs[:40],
        "top_risk_binaries_checksec": elf_findings[:40],
        "accounts": accounts,
        "private_keys": private_keys,
        "hardcoded_credentials": hardcoded_creds,
        "web_attack_surface": web_routes[:100],
        "sbom_cyclonedx": cyclonedx_sbom,
        "offline_cve_matches": cve_hits,
    }


def run_security_triage_on_blob(
    blob_bytes: bytes,
    package_meta: dict[str, Any],
    cve_db: Path | None = None,
    redact_secrets: bool = False,
) -> dict[str, Any]:
    """Unpack a rootfs CAS blob into an ephemeral temp dir and run security triage."""
    with tempfile.TemporaryDirectory(prefix="apate-triage-") as td:
        tmp = Path(td)
        root_dir = tmp / "rootfs"
        _unpack_rootfs_blob(blob_bytes, root_dir, tmp)
        return run_security_triage_on_dir(
            root_dir=root_dir,
            package_meta=package_meta,
            cve_db=cve_db,
            redact_secrets=redact_secrets,
        )


def render_triage_html(triage: dict[str, Any]) -> str:
    """Render a self-contained HTML Security Analyst Triage Dashboard."""
    s = triage["summary"]
    pkg = triage["package"]

    def _badge(ok: bool, yes: str = "YES", no: str = "NO") -> str:
        color = "#16a34a" if ok else "#dc2626"
        return f"<span style='color:{color};font-weight:bold'>{yes if ok else no}</span>"

    elf_rows = "".join(
        f"<tr><td><code>{html.escape(e['path'])}</code></td><td>{html.escape(e['isa'])}</td>"
        f"<td>{_badge(e['nx'])}</td><td>{_badge(e['pie'])}</td><td>{_badge(e['canary'])}</td>"
        f"<td>{html.escape(e['relro'])}</td><td>{html.escape(', '.join(e['dangerous_sinks']) or '-')}</td></tr>"
        for e in triage["network_binaries_checksec"]
    )
    route_rows = "".join(
        f"<tr><td><code>{html.escape(r['route_file'])}</code></td><td>{html.escape(r['handler_type'])}</td>"
        f"<td>{html.escape(r['risk'])}</td><td>{html.escape(', '.join(r['dangerous_sinks']) or '-')}</td></tr>"
        for r in triage["web_attack_surface"][:40]
    )
    acct_rows = "".join(
        f"<tr><td>{html.escape(a['user'])}</td><td>{html.escape(a['uid'])}</td>"
        f"<td><code>{html.escape(a['shell'])}</code></td><td>{html.escape(a['hash_type'])}</td>"
        f"<td>{html.escape(a['severity'])}</td></tr>"
        for a in triage["accounts"]
    )
    sbom_rows = "".join(
        f"<tr><td>{html.escape(c['name'])}</td><td>{html.escape(c['version'])}</td>"
        f"<td><code>{html.escape(c['evidence_path'])}</code></td></tr>"
        for c in triage["sbom_cyclonedx"]["components"]
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>APATE Security Triage — {html.escape(str(pkg.get('filename')))}</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:1150px;margin:1.5rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem;font-size:.9rem}}
th,td{{border:1px solid #d1d5db;padding:.45rem .6rem;text-align:left}}
th{{background:#f3f4f6}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:.75rem;margin:1rem 0}}
.card{{border:1px solid #d1d5db;border-radius:8px;padding:.75rem;background:#f9fafb}}
.num{{font-size:1.5rem;font-weight:700}}
</style></head><body>
<h1>APATE Security Analyst Triage Report</h1>
<p><strong>Firmware:</strong> {html.escape(str(pkg.get('filename')))} |
<strong>SHA-256:</strong> <code>{html.escape(str(pkg.get('sha256')))}</code> |
<strong>Generated:</strong> {html.escape(triage['created_at'])}</p>
<div class="grid">
  <div class="card"><div class="num">{s['network_facing_binaries']}</div>Network Binaries</div>
  <div class="card"><div class="num">{s['high_risk_web_routes']}</div>High-Risk Web Routes</div>
  <div class="card"><div class="num">{s['private_keys_found']} / {s['hardcoded_creds_found']}</div>Private Keys / Creds</div>
  <div class="card"><div class="num">{s['sbom_components_count']}</div>SBOM Components</div>
</div>
<h2>1. Network-Facing Binary Hardening (checksec)</h2>
<table><tr><th>Binary</th><th>ISA</th><th>NX</th><th>PIE</th><th>Canary</th><th>RELRO</th><th>Dangerous Sinks</th></tr>
{elf_rows or '<tr><td colspan="7">None detected</td></tr>'}</table>
<h2>2. Web Attack Surface &amp; Sink Mapping</h2>
<table><tr><th>Route File</th><th>Type</th><th>Risk</th><th>Sinks</th></tr>
{route_rows or '<tr><td colspan="4">None detected</td></tr>'}</table>
<h2>3. Accounts &amp; Credential Hygiene</h2>
<table><tr><th>User</th><th>UID</th><th>Shell</th><th>Hash Type</th><th>Severity</th></tr>
{acct_rows or '<tr><td colspan="5">None flagged</td></tr>'}</table>
<h2>4. Fingerprinted SBOM (CycloneDX 1.5)</h2>
<table><tr><th>Component</th><th>Version</th><th>Evidence Path</th></tr>
{sbom_rows or '<tr><td colspan="3">None fingerprinted</td></tr>'}</table>
</body></html>"""
