"""Unit tests for APATE Offline CVE DB and Dynamic Reachability-Aware CVE Analysis."""

from __future__ import annotations

import http.server
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from apate.analysis.cve_db import (
    compute_cvss3_base_score,
    get_cve_db_info,
    import_cves_from_file,
    init_cve_db,
    is_version_vulnerable,
    match_sbom_against_cve_db,
    parse_version_tuple,
    severity_from_cvss,
)
from apate.analysis.dynamic_cve import (
    correlate_dynamic_cves,
    install_runtime_inventory_collector,
    parse_runtime_inventory_from_console,
    render_dynamic_cve_html,
    run_live_bridge_verification,
    run_safe_cve_probes,
)


class _ProbeHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health-vuln":
            self.send_response(200)
            self.send_header("Server", "mini_httpd/1.19")
            self.end_headers()
            self.wfile.write(b"VULN_MARKER_OK")
        else:
            self.send_response(403)
            self.send_header("Server", "patched-httpd/2.0")
            self.end_headers()
            self.wfile.write(b"DENIED")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestOfflineCveDb(unittest.TestCase):
    def test_version_parsing_and_vulnerability_comparison(self) -> None:
        self.assertLess(parse_version_tuple("1.0.2u"), parse_version_tuple("1.0.2za"))
        self.assertLess(parse_version_tuple("1:1.30.1-4+deb11u1"), parse_version_tuple("1.35.0-2"))
        self.assertTrue(is_version_vulnerable("1.0.2u", fixed_version="1.1.1k-1"))
        self.assertFalse(is_version_vulnerable("1.1.1w", fixed_version="1.1.1k-1"))
        self.assertTrue(is_version_vulnerable("2019.78", version_prefix="2019."))
        self.assertFalse(is_version_vulnerable("2022.82", version_prefix="2019."))
        self.assertFalse(is_version_vulnerable("2.85", fixed_version="unfixed"))

    def test_import_json_csv_info_and_sbom_matching(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "cve_db.sqlite3"
            json_in = root / "custom.json"
            json_in.write_text(
                json.dumps(
                    [
                        {
                            "cve_id": "CVE-2021-3449",
                            "product": "openssl",
                            "fixed_version": "1.1.1k-1",
                            "severity": "HIGH",
                            "in_kev": True,
                            "summary": "TLSv1.2 renegotiation NULL pointer dereference",
                        },
                        {
                            "cve_id": "CVE-2023-0286",
                            "product": "openssl",
                            "fixed_version": "3.0.8-1",
                            "severity": "HIGH",
                            "summary": "OpenSSL 3.x X.400 address type confusion",
                        },
                        {
                            "cve_id": "CVE-2020-25681",
                            "product": "dnsmasq",
                            "fixed_version": "2.83-1",
                            "severity": "HIGH",
                            "summary": "DNSpooq heap-based buffer overflow",
                        },
                    ]
                ),
                encoding="utf-8",
            )
            csv_in = root / "extra.csv"
            csv_in.write_text(
                "cve_id,product,version_prefix,fixed_version,severity,in_kev,summary\n"
                "CVE-2019-9999,dropbear,2019.,2020.80,MEDIUM,0,Dropbear test advisory\n",
                encoding="utf-8",
            )

            self.assertEqual(import_cves_from_file(db_path, json_in), 3)
            self.assertEqual(import_cves_from_file(db_path, csv_in), 1)

            info = get_cve_db_info(db_path)
            self.assertTrue(info["exists"])
            self.assertEqual(info["total_cves"], 4)
            self.assertEqual(info["kev_flagged"], 1)
            self.assertEqual(info["products"]["openssl"], 2)

            sbom = [
                {"name": "openssl", "version": "1.0.2u", "evidence_path": "/usr/lib/libssl.so.1.0.0"},
                {"name": "dnsmasq", "version": "2.83", "evidence_path": "/usr/sbin/dnsmasq"},
                {"name": "dropbear", "version": "2019.78", "evidence_path": "/usr/sbin/dropbear"},
            ]
            hits = match_sbom_against_cve_db(db_path, sbom)
            hit_ids = [h["cve_id"] for h in hits]
            # OpenSSL 1.0.2u matches 1.1.1k fix (KEV), skips 3.x branch guard; dnsmasq 2.83 is NOT < 2.83
            self.assertIn("CVE-2021-3449", hit_ids)
            self.assertNotIn("CVE-2023-0286", hit_ids)
            self.assertNotIn("CVE-2020-25681", hit_ids)
            self.assertIn("CVE-2019-9999", hit_ids)

    def test_backward_compatible_minimal_5_col_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "legacy.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE cves (cve_id TEXT, product TEXT, version_prefix TEXT, severity TEXT, summary TEXT)"
            )
            conn.execute(
                "INSERT INTO cves VALUES ('CVE-2014-0160', 'openssl', '1.0.', 'CRITICAL', 'Heartbleed')"
            )
            conn.commit()
            conn.close()
            hits = match_sbom_against_cve_db(
                db_path,
                [{"name": "openssl", "version": "1.0.1f", "evidence_path": "/lib/libssl.so.1.0.0"}],
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["cve_id"], "CVE-2014-0160")
            self.assertEqual(hits[0]["evidence_status"], "HEURISTIC")

    def test_init_cve_db_creates_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sub" / "db.sqlite3"
            conn = init_cve_db(db_path)
            conn.close()
            info = get_cve_db_info(db_path)
            self.assertTrue(info["exists"])
            self.assertEqual(info["total_cves"], 0)

    def test_cvss3_base_score_and_severity_mapping(self) -> None:
        # Classic CVSS 3.1 Critical 9.8 vector (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
        sc = compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(sc, 9.8)
        self.assertEqual(severity_from_cvss(sc), "CRITICAL")
        # High 7.5 (DoS only)
        sc_dos = compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
        self.assertEqual(sc_dos, 7.5)
        self.assertEqual(severity_from_cvss(sc_dos), "HIGH")
        # Invalid vector returns None safely
        self.assertIsNone(compute_cvss3_base_score("NOT_A_VECTOR"))

    def test_opkg_dpkg_apk_sbom_and_coprocessor_elf_skip(self) -> None:
        from apate.analysis.triage import run_security_triage_on_dir
        from apate.guest.analysis_agent import _inspect_directory_tree

        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            (rfs / "usr" / "lib" / "opkg" / "info").mkdir(parents=True)
            (rfs / "usr" / "sbin").mkdir(parents=True)
            (rfs / "bin").mkdir(parents=True)
            (rfs / "lib" / "firmware").mkdir(parents=True)

            # Minimal valid ELF32 MIPS BE in /bin/busybox vs Xtensa ELF (machine 94) in /athwlan.out & /lib/firmware/
            mips_elf = b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x02\x00\x08" + b"\x00" * 44
            xtensa_elf = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"\x02\x00\x5e\x00" + b"\x00" * 44
            (rfs / "bin" / "busybox").write_bytes(mips_elf)
            (rfs / "athwlan.out").write_bytes(xtensa_elf)
            (rfs / "lib" / "firmware" / "wifi.elf").write_bytes(xtensa_elf)
            (rfs / "usr" / "sbin" / "dnsmasq").write_bytes(mips_elf)

            (rfs / "usr" / "lib" / "opkg" / "status").write_text(
                "Package: dnsmasq-full\nVersion: 2.86-1\n\nPackage: kmod-wifi\nVersion: 5.15-1\n",
                encoding="utf-8",
            )
            (rfs / "usr" / "lib" / "opkg" / "info" / "dnsmasq-full.list").write_text(
                "/usr/sbin/dnsmasq\n", encoding="utf-8"
            )

            tree = _inspect_directory_tree(rfs)
            sampled_isas = {s["elf"]["isa"] for s in tree["elf_samples"]}
            self.assertEqual(sampled_isas, {"mips32be_o32"})

            triage = run_security_triage_on_dir(rfs, {"package_id": "p", "filename": "f.bin", "sha256": "0"})
            comps = {c["name"]: c for c in triage["sbom_cyclonedx"]["components"]}
            self.assertIn("dnsmasq", comps)
            self.assertEqual(comps["dnsmasq"]["version"], "2.86")
            self.assertEqual(comps["dnsmasq"]["evidence_path"], "/usr/sbin/dnsmasq")
            self.assertNotIn("kmod-wifi", comps)

    def test_grouped_cli_help_sections(self) -> None:
        from click.testing import CliRunner

        from apate.cli import main

        res = CliRunner().invoke(main, ["--help"])
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("Everyday Commands:", res.output)
        self.assertIn("Setup & Maintenance:", res.output)
        self.assertIn("Advanced / Pipeline Commands:", res.output)


class TestDynamicCveCorrelation(unittest.TestCase):
    def test_runtime_collector_install_and_console_parse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = install_runtime_inventory_collector(root)
            self.assertTrue(script.is_file())
            txt = script.read_text(encoding="utf-8")
            self.assertIn("/proc/net/tcp", txt)
            self.assertIn("/proc/net/tcp6", txt)
            self.assertIn("/proc/net/udp", txt)

        console = """
[APATE-M4] INIT_RUNNING (uid=0)
[APATE-RT-START]
[APATE-RT-PROC] pid=42 exe=/usr/sbin/uhttpd cmd=/usr/sbin/uhttpd -f -h /www -p 0.0.0.0:80
[APATE-RT-MAP] pid=42 lib=/usr/lib/libssl.so.1.0.0
[APATE-RT-PROC] pid=55 exe=/bin/busybox cmd=/bin/busybox crond
[APATE-RT-LISTEN] proto=tcp port=80 bind=00000000 pid=42 exe=/usr/sbin/uhttpd
[APATE-RT-BANNER] proto=http port=80 server=Server: uhttpd/1.0
[APATE-RT-END]
"""
        inv = parse_runtime_inventory_from_console(console)
        self.assertTrue(inv["collected"])
        self.assertEqual(len(inv["processes"]), 2)
        self.assertEqual(inv["listening_sockets"][0]["port"], 80)
        self.assertEqual(inv["loaded_libs_by_pid"]["42"], ["/usr/lib/libssl.so.1.0.0"])
        self.assertEqual(inv["banners"][0]["server"], "Server: uhttpd/1.0")

    def test_reachability_buckets_and_safe_level2_probes(self) -> None:
        inv = {
            "collected": True,
            "processes": [
                {"pid": "42", "exe": "/usr/sbin/uhttpd", "cmd": "/usr/sbin/uhttpd -p 80"},
                {"pid": "55", "exe": "/bin/busybox", "cmd": "/bin/busybox syslogd"},
            ],
            "listening_sockets": [
                {"proto": "tcp", "port": 80, "bind_hex": "00000000", "pid": "42", "exe": "/usr/sbin/uhttpd"}
            ],
            "loaded_libs_by_pid": {
                "42": ["/usr/lib/libssl.so.1.0.0", "/lib/libc.so.0"],
            },
            "banners": [],
        }
        sbom_cves = [
            {
                "cve_id": "CVE-2021-3449",
                "component": "openssl",
                "version": "1.0.2u",
                "evidence_path": "/usr/lib/libssl.so.1.0.0",
                "severity": "CRITICAL",
                "in_kev": True,
                "summary": "Mapped into listening uhttpd",
            },
            {
                "cve_id": "CVE-2022-28391",
                "component": "busybox",
                "version": "1.34.1",
                "evidence_path": "/bin/busybox",
                "severity": "MEDIUM",
                "in_kev": False,
                "summary": "Running locally without listening socket",
            },
            {
                "cve_id": "CVE-2019-9999",
                "component": "dropbear",
                "version": "2019.78",
                "evidence_path": "/usr/sbin/dropbear",
                "severity": "HIGH",
                "in_kev": False,
                "summary": "Dormant binary never started at boot",
            },
            {
                "cve_id": "CVE-2020-8888",
                "component": "uhttpd",
                "version": "1.0",
                "evidence_path": "/usr/sbin/uhttpd",
                "severity": "HIGH",
                "in_kev": False,
                "summary": "Exposed HTTP server tested via safe probe",
            },
        ]

        # Test Level 1 reachability correlation
        rep = correlate_dynamic_cves(
            package_meta={"package_id": "pkg-1", "original_filename": "fw.bin", "sha256": "abc"},
            sbom_cves=sbom_cves,
            runtime_inventory=inv,
            milestones=["M1_CPU_EXEC", "M3_ROOTFS_MOUNT", "M4_INIT_RUNNING", "M6_TARGET_SERVICE_ALIVE"],
        )
        by_id = {c["cve_id"]: c for c in rep["cves"]}
        self.assertEqual(by_id["CVE-2021-3449"]["reachability"], "EXPOSED_NETWORK_SERVICE")
        self.assertEqual(by_id["CVE-2021-3449"]["exposed_ports"], [80])
        self.assertEqual(by_id["CVE-2022-28391"]["reachability"], "RUNNING_LOCAL_ONLY")
        self.assertEqual(by_id["CVE-2019-9999"]["reachability"], "DORMANT_ON_DISK")
        self.assertEqual(rep["summary"]["dormant_on_disk"], 1)

        # Test Level 2 safe non-destructive probes against a local loopback test server
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                pdir = Path(td)
                (pdir / "CVE-2020-8888.yaml").write_text(
                    "method: GET\npath: /health-vuln\nvulnerable_status: [200]\nvulnerable_body_contains: VULN_MARKER_OK\n",
                    encoding="utf-8",
                )
                (pdir / "CVE-2021-3449.yaml").write_text(
                    "method: GET\npath: /patched-check\nvulnerable_status: [200]\nvulnerable_body_contains: LEAK\n",
                    encoding="utf-8",
                )
                exposed = [c for c in rep["cves"] if c["reachability"] == "EXPOSED_NETWORK_SERVICE"]
                live_res = run_live_bridge_verification(exposed, f"http://127.0.0.1:{port}", probe_dir=pdir)
                self.assertTrue(live_res["bridge_verification"]["reachable"])
                self.assertEqual(live_res["bridge_verification"]["http_status"], 403)
                outcomes = live_res["probe_outcomes"]
                self.assertEqual(outcomes["CVE-2020-8888"]["classification"], "VERIFIED_BEHAVIOR")
                self.assertEqual(outcomes["CVE-2021-3449"]["classification"], "LIKELY_BACKPORTED_FIXED")

                # Non-read-only HTTP method must be refused by safe probe engine
                (pdir / "CVE-2020-8888.yaml").write_text("method: POST\npath: /health-vuln\n", encoding="utf-8")
                bad_out = run_safe_cve_probes(exposed, f"http://127.0.0.1:{port}", probe_dir=pdir)
                self.assertEqual(bad_out["CVE-2020-8888"]["classification"], "PROBE_INCONCLUSIVE")

                rep2 = correlate_dynamic_cves(
                    package_meta={"package_id": "pkg-1", "original_filename": "fw.bin", "sha256": "abc"},
                    sbom_cves=sbom_cves,
                    runtime_inventory=inv,
                    milestones=["M4_INIT_RUNNING", "M6_TARGET_SERVICE_ALIVE"],
                    probe_outcomes=outcomes,
                    bridge_verification=live_res["bridge_verification"],
                )
                self.assertEqual(rep2["summary"]["verified_behavior"], 1)
                self.assertEqual(rep2["summary"]["likely_backported_fixed"], 1)
                html_out = render_dynamic_cve_html(rep2)
                self.assertIn("VERIFIED_BEHAVIOR", html_out)
                self.assertIn("LIKELY_BACKPORTED_FIXED", html_out)
                self.assertIn("DORMANT_ON_DISK", html_out)
                self.assertIn("Live Zero-SLIRP Local Bridge Verification", html_out)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_boot_marks_indeterminate(self) -> None:
        rep = correlate_dynamic_cves(
            package_meta={"package_id": "pkg-2", "original_filename": "noboot.bin", "sha256": "def"},
            sbom_cves=[{"cve_id": "CVE-2021-1", "component": "curl", "version": "7.52", "severity": "HIGH"}],
            runtime_inventory={"collected": False, "processes": [], "listening_sockets": [], "loaded_libs_by_pid": {}},
            milestones=[],
        )
        self.assertEqual(rep["cves"][0]["reachability"], "INDETERMINATE_NO_BOOT")
        self.assertEqual(rep["summary"]["indeterminate_no_boot"], 1)

    def test_triage_to_dynamic_cve_key_contract(self) -> None:
        from apate.analysis.triage import run_security_triage_on_dir

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rfs = root / "rootfs"
            (rfs / "usr" / "lib").mkdir(parents=True)
            (rfs / "usr" / "lib" / "libssl.so.1.0.0").write_bytes(b"\x00OpenSSL 1.0.2u  20 Dec 2019\x00")
            db_path = root / "cve.sqlite3"
            js = root / "cves.json"
            js.write_text(
                json.dumps([{"cve_id": "CVE-2021-3449", "product": "openssl", "fixed_version": "1.1.1k-1", "severity": "HIGH"}]),
                encoding="utf-8",
            )
            import_cves_from_file(db_path, js)
            triage = run_security_triage_on_dir(rfs, {"package_id": "p", "filename": "f.bin", "sha256": "0"}, cve_db=db_path)
            self.assertEqual(len(triage["offline_cve_matches"]), 1)
            rep = correlate_dynamic_cves(
                package_meta={"package_id": "p", "filename": "f.bin", "sha256": "0"},
                sbom_cves=triage["offline_cve_matches"],
                runtime_inventory={
                    "collected": True,
                    "processes": [{"pid": "10", "exe": "/usr/sbin/uhttpd", "cmd": "/usr/sbin/uhttpd"}],
                    "listening_sockets": [{"proto": "tcp", "port": 80, "bind_hex": "00000000", "pid": "10", "exe": "/usr/sbin/uhttpd"}],
                    "loaded_libs_by_pid": {"10": ["/usr/lib/libssl.so.1.0.0"]},
                },
                milestones=["M4_INIT_RUNNING", "M6_TARGET_SERVICE_ALIVE"],
            )
            self.assertEqual(rep["summary"]["exposed_network_service"], 1)


if __name__ == "__main__":
    unittest.main()
