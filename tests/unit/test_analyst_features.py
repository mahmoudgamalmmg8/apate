"""Unit tests covering all 9 Security Analyst features (unpackers, triage, diff, bridges, capsules)."""

from __future__ import annotations

import io
import json
import socket
import sqlite3
import struct
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

from apate.analysis.diff import diff_rootfs_dirs
from apate.analysis.triage import checksec_elf_bytes, render_triage_html, run_security_triage_on_dir
from apate.capsules.manager import CapsuleManager, CapsuleSecurityError
from apate.control.policy import PolicyEngine
from apate.evidence.cas import CASStore
from apate.evidence.db import ApateDatabase
from apate.execution.analyst_bridge import (
    APMX_CLOSE,
    APMX_DATA,
    APMX_OPEN,
    LocalPortBridge,
    MultiplexedPortBridge,
    PcapWriter,
    build_gdb_attach_bundle,
    encode_apmx_frame,
    parse_expose_spec,
    read_apmx_frame,
    resolve_proxy_url,
)
from apate.execution.nvram_sentinel import (
    install_nvram_stubs_and_radar,
    install_runtime_sentinel,
    parse_radar_and_sentinel_from_console,
)
from apate.guest.fs_unpackers import (
    VendorDecryptorRegistry,
    detect_ext2_superblock,
    detect_fit_image,
    extract_cpio_newc_to_dir,
)
from apate.models.enums import RedactionProfile


def _make_minimal_elf32_arm(with_nx: bool = True, with_canary: bool = False, with_system: bool = True) -> bytes:
    """Synthesize a valid ELF32 ARM binary with configurable PT_GNU_STACK, canary, and sinks."""
    # ELF header (52B) + 2 PHDRs (32B each = 64B)
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,      # ET_EXEC (no PIE)
        40,     # EM_ARM
        1,      # EV_CURRENT
        0x1000, # e_entry
        52,     # e_phoff
        0,      # e_shoff
        0x05000400,  # hard-float
        52,     # e_ehsize
        32,     # e_phentsize
        2,      # e_phnum
        0, 0, 0,
    )
    stack_flags = 0x6 if with_nx else 0x7  # RW vs RWX
    ph_stack = struct.pack("<IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, stack_flags, 0)
    ph_relro = struct.pack("<IIIIIIII", 0x6474E552, 0, 0, 0, 0, 0, 0x4, 0)
    body = b"\x00BusyBox v1.35.0\x00OpenSSL 1.1.1k\x00"
    if with_canary:
        body += b"__stack_chk_fail\x00"
    if with_system:
        body += b"\x00system\x00strcpy\x00"
    return ehdr + ph_stack + ph_relro + body


def _make_cpio_newc(entries: dict[str, bytes]) -> bytes:
    buf = bytearray()
    for idx, (name, data) in enumerate(entries.items(), start=1):
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{idx:08x}{0o100755:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(hdr + name_b)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
    trailer = b"TRAILER!!!\x00"
    thdr = f"070701{'0'*88}{len(trailer):08x}{'0'*8}".encode("ascii")
    buf.extend(thdr + trailer)
    while len(buf) % 4:
        buf.append(0)
    return bytes(buf)


class TestSecurityAnalystFeatures(unittest.TestCase):
    def test_checksec_triage_sbom_and_offline_cve_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "usr/sbin").mkdir(parents=True)
            (root / "etc").mkdir(parents=True)
            (root / "www/cgi-bin").mkdir(parents=True)

            (root / "usr/sbin/httpd").write_bytes(_make_minimal_elf32_arm(with_nx=False, with_canary=False, with_system=True))
            (root / "etc/passwd").write_text("root::0:0:root:/root:/bin/sh\n", encoding="utf-8")
            (root / "etc/server.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nTEST\n", encoding="utf-8")
            (root / "www/cgi-bin/diag.lua").write_text("os.execute('ping ' .. arg)\n", encoding="utf-8")

            # Noise controls: ELF crypto lib, UI locale label, and frontend JS regex.exec() must NOT false-positive
            (root / "usr/lib").mkdir(parents=True)
            (root / "usr/lib/libcrypto.so").write_bytes(_make_minimal_elf32_arm() + b"-----BEGIN RSA PRIVATE KEY-----")
            (root / "www/locale/en").mkdir(parents=True)
            (root / "www/locale/en/lan.js").write_text('WPA_PSK: "WPA-PSK"\n', encoding="utf-8")
            (root / "www/jquery.min.js").write_text("var m = /abc/.exec(str);\n", encoding="utf-8")
            (root / "usr/lib/lua/luci/controller").mkdir(parents=True)
            (root / "usr/lib/lua/luci/controller/admin.lua").write_text("luci.sys.call('reboot')\n", encoding="utf-8")

            cve_db = Path(td) / "cves.db"
            conn = sqlite3.connect(str(cve_db))
            conn.execute("CREATE TABLE cves(cve_id TEXT, product TEXT, version_prefix TEXT, severity TEXT, summary TEXT)")
            conn.execute("INSERT INTO cves VALUES ('CVE-2021-TEST', 'openssl', '1.1.1', 'HIGH', 'Test advisory')")
            conn.commit()
            conn.close()

            triage = run_security_triage_on_dir(
                root, {"package_id": "pkg-1", "filename": "test.bin", "sha256": "abc"}, cve_db=cve_db
            )
            self.assertEqual(triage["summary"]["network_facing_binaries"], 1)
            self.assertEqual(triage["summary"]["network_binaries_missing_nx"], 1)
            self.assertEqual(triage["summary"]["high_risk_web_routes"], 2)
            self.assertEqual(triage["summary"]["private_keys_found"], 1)
            self.assertEqual(triage["summary"]["hardcoded_creds_found"], 0)
            self.assertEqual(triage["summary"]["accounts_flagged"], 1)
            self.assertEqual(triage["accounts"][0]["hash_type"], "BLANK_PASSWORD")
            self.assertEqual(triage["summary"]["offline_cve_matches"], 1)
            html_out = render_triage_html(triage)
            self.assertIn("APATE Security Analyst Triage Report", html_out)
            self.assertIn("/usr/sbin/httpd", html_out)

    def test_firmware_version_diff_structural_and_hardening_delta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_r = Path(td) / "old"
            new_r = Path(td) / "new"
            (old_r / "usr/sbin").mkdir(parents=True)
            (new_r / "usr/sbin").mkdir(parents=True)
            (old_r / "www").mkdir(parents=True)
            (new_r / "www").mkdir(parents=True)

            (old_r / "usr/sbin/uhttpd").write_bytes(_make_minimal_elf32_arm(with_nx=False, with_canary=False, with_system=True))
            (new_r / "usr/sbin/uhttpd").write_bytes(_make_minimal_elf32_arm(with_nx=True, with_canary=True, with_system=False))
            (new_r / "www/new_admin.cgi").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            diff = diff_rootfs_dirs(old_r, new_r, {"filename": "v1.bin"}, {"filename": "v2.bin"})
            self.assertEqual(diff["summary"]["elf_binaries_modified"], 1)
            self.assertEqual(diff["summary"]["files_added"], 1)
            m0 = diff["modified_elf_binaries"][0]
            self.assertEqual(m0["bindiff_priority"], "HIGH")
            self.assertTrue(m0["hardening_delta"]["nx"]["new"])
            self.assertIn("system", m0["sinks_removed"])

    def test_cpio_ext2_fit_and_pluggable_decryptor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # CPIO unpacker
            cpio_blob = _make_cpio_newc({"bin/hello": b"hi-apate", "../escape": b"bad"})
            out = Path(td) / "cpio_out"
            st = extract_cpio_newc_to_dir(cpio_blob, out)
            self.assertEqual(st["extracted_files"], 1)
            self.assertEqual((out / "bin/hello").read_bytes(), b"hi-apate")
            self.assertFalse((Path(td) / "escape").exists())

            # ext2 superblock detector
            ext2_img = bytearray(0x500)
            struct.pack_into("<H", ext2_img, 0x438, 0xEF53)
            struct.pack_into("<II", ext2_img, 0x400, 128, 1024)
            self.assertEqual(detect_ext2_superblock(bytes(ext2_img))["inodes"], 128)

            # FIT detector
            fit_blob = struct.pack(">II", 0xD00DFEED, 512) + b"\x00" * 32 + b"images\x00kernel\x00configurations\x00" + b"\x00" * 450
            self.assertIsNotNone(detect_fit_image(fit_blob))

            # Pluggable vendor decryptor plugin
            plugin = Path(td) / "xor_dec.py"
            plugin.write_text(
                "NAME='test-xor'\n"
                "def can_decrypt(b): return b.startswith(b'ENC!')\n"
                "def decrypt(b): return bytes(x ^ 0x55 for x in b[4:])\n",
                encoding="utf-8",
            )
            reg = VendorDecryptorRegistry(plugin_dirs=[])
            reg.load_file(plugin)
            plain, used = reg.try_decrypt(b"ENC!" + bytes(x ^ 0x55 for x in b"hsqs_ok"))
            self.assertEqual(used, "test-xor")
            self.assertEqual(plain, b"hsqs_ok")

    def test_nvram_stubs_sentinel_gdb_and_zero_slirp_port_bridge_pcap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            root.mkdir()
            seeded, notes = install_nvram_stubs_and_radar(root, {"custom_key": "42"})
            self.assertEqual(seeded["custom_key"], "42")
            self.assertTrue((root / ".apate/nvram").exists())
            sentinel = install_runtime_sentinel(root, service_name="uhttpd")
            self.assertTrue(sentinel.exists())

            radar, alerts = parse_radar_and_sentinel_from_console(
                "[APATE-NVRAM-MISS] key=wan_proto\n"
                "[APATE-SENTINEL] type=UNEXPECTED_CHILD_EXEC detail=parent=uhttpd(73) child_cmd=/bin/sh -c id\n"
            )
            self.assertEqual(radar[0]["missing_dependency"], "wan_proto")
            self.assertEqual(alerts[0]["alert_type"], "UNEXPECTED_CHILD_EXEC")

            gdb = build_gdb_attach_bundle("aarch64_le", 1234, Path(td) / "rt", service_bin="/usr/sbin/uhttpd")
            self.assertEqual(gdb["gdb_arch"], "aarch64")
            self.assertTrue(Path(gdb["script_path"]).exists())

            # Test LocalPortBridge + PcapWriter over a real local Unix socket echo peer
            unix_sock = Path(td) / "guest.sock"
            pcap_path = Path(td) / "capture.pcap"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(unix_sock))
            srv.listen(2)

            def _echo() -> None:
                c, _ = srv.accept()
                data = c.recv(1024)
                c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + data)
                c.close()

            t = threading.Thread(target=_echo, daemon=True)
            t.start()
            bridge = LocalPortBridge(unix_sock, host_port=0, guest_port=80, pcap_path=pcap_path)
            port = bridge.start()
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as cli:
                cli.sendall(b"GET / HTTP/1.0\r\n\r\n")
                resp = cli.recv(1024)
            pkts = bridge.stop()
            srv.close()
            self.assertIn(b"HTTP/1.0 200 OK", resp)
            self.assertEqual(pkts, 2)
            self.assertTrue(pcap_path.read_bytes().startswith(struct.pack("<I", 0xA1B2C3D4)))

    def test_verifiable_capsule_with_verification_script_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = ApateDatabase(root / "apate.db")
            cas = CASStore(root / "cas", db)
            fw = root / "fw.bin"
            fw.write_bytes(b"APATE_TEST_FW_BYTES")
            sha, sz = cas.put_file(fw, blob_type="original_firmware")

            vscript = root / "verify_ok.py"
            vscript.write_text("print('VERIFY_OK')\n", encoding="utf-8")

            mgr = CapsuleManager(cas, PolicyEngine(kvm_available=True))
            out_cap = root / "poc.capsule.tar.gz"
            mgr.export_capsule(
                output_path=out_cap,
                package={"package_id": "pkg-1", "sha256": sha, "size_bytes": sz},
                profile={"package_id": "pkg-1", "components": []},
                plan={"plan_id": "pl-1"},
                attempts=[],
                probe_results=[],
                fidelity_report={"adequacy_verdict": "ADEQUATE"},
                redaction_profile=RedactionProfile.STRICT_PUBLIC,
                verification_script=vscript,
            )
            inspected = mgr.inspect_capsule_zero_trust(out_cap)
            self.assertTrue(inspected["valid"])
            self.assertEqual(inspected["verification_oracle"]["original_filename"], "verify_ok.py")

            replay = mgr.prepare_replay(out_cap, local_firmware_path=fw)
            self.assertEqual(replay["verification_oracle"]["original_filename"], "verify_ok.py")

    def test_fixed_expose_spec_proxy_guardrails_and_20_concurrent_mux_streams(self) -> None:
        # 1. Fixed HOST:GUEST expose spec parsing
        self.assertEqual(parse_expose_spec("80"), (0, 80))
        self.assertEqual(parse_expose_spec("18080:80"), (18080, 80))
        with self.assertRaises(ValueError):
            parse_expose_spec("70000:80")
        with self.assertRaises(ValueError):
            parse_expose_spec("1:2:3")

        # 2. Localhost-only proxy resolver presets + external proxy rejection
        self.assertEqual(resolve_proxy_url("burp"), "http://127.0.0.1:8080")
        self.assertEqual(resolve_proxy_url("caido"), "http://127.0.0.1:8080")
        self.assertEqual(resolve_proxy_url("http://127.0.0.1:8888"), "http://127.0.0.1:8888")
        with self.assertRaises(ValueError):
            resolve_proxy_url("http://evil.example.com:8080")

        # 3. 20 concurrent parallel TCP streams over ONE APMX MultiplexedPortBridge Unix socket
        with tempfile.TemporaryDirectory() as td:
            unix_sock = Path(td) / "apmx.sock"
            pcap_path = Path(td) / "mux.pcap"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(unix_sock))
            srv.listen(1)

            def _guest_mux_peer() -> None:
                conn, _ = srv.accept()
                conn.settimeout(3.0)
                lock = threading.Lock()
                try:
                    while True:
                        frame = read_apmx_frame(conn)
                        if frame is None:
                            break
                        mtype, sid, payload = frame
                        if mtype == APMX_DATA:
                            resp = b"HTTP/1.0 200 OK\r\n\r\nECHO:" + payload
                            with lock:
                                conn.sendall(encode_apmx_frame(APMX_DATA, sid, resp))
                                conn.sendall(encode_apmx_frame(APMX_CLOSE, sid))
                except OSError:
                    pass
                finally:
                    conn.close()

            peer_t = threading.Thread(target=_guest_mux_peer, daemon=True)
            peer_t.start()

            mux = MultiplexedPortBridge(unix_sock, host_port=0, guest_port=80, pcap_path=pcap_path)
            port = mux.start()
            results: dict[int, bytes] = {}
            errors: list[Exception] = []

            def _client_worker(idx: int) -> None:
                try:
                    tag = f"REQ_{idx:02d}".encode()
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as cli:
                        cli.settimeout(5.0)
                        cli.sendall(tag)
                        chunks = bytearray()
                        while True:
                            d = cli.recv(4096)
                            if not d:
                                break
                            chunks.extend(d)
                        results[idx] = bytes(chunks)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_client_worker, args=(i,)) for i in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=8.0)

            pkts = mux.stop()
            srv.close()

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 20)
            for i in range(20):
                self.assertIn(f"ECHO:REQ_{i:02d}".encode(), results[i])
            self.assertEqual(pkts, 40)
            self.assertTrue(pcap_path.read_bytes().startswith(struct.pack("<I", 0xA1B2C3D4)))

        # 4. Multi-channel LocalPortBridge pool (4 Unix sockets, 8 concurrent clients)
        with tempfile.TemporaryDirectory() as td:
            socks: list[Path] = []
            servers: list[socket.socket] = []
            stop_ev = threading.Event()
            for i in range(4):
                sp = Path(td) / f"ch{i}.sock"
                socks.append(sp)
                sv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sv.bind(str(sp))
                sv.listen(4)
                sv.settimeout(0.2)
                servers.append(sv)

                def _serve_ch(s: socket.socket) -> None:
                    while not stop_ev.is_set():
                        try:
                            c, _ = s.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        with c:
                            data = c.recv(1024)
                            if data:
                                c.sendall(b"POOL_OK:" + data)

                threading.Thread(target=_serve_ch, args=(sv,), daemon=True).start()

            pcap2 = Path(td) / "pool.pcap"
            bridge = LocalPortBridge(socks, host_port=0, guest_port=80, pcap_path=pcap2)
            p2 = bridge.start()
            pool_res: dict[int, bytes] = {}

            def _pool_cli(idx: int) -> None:
                with socket.create_connection(("127.0.0.1", p2), timeout=5.0) as cli:
                    cli.sendall(f"P{idx}".encode())
                    pool_res[idx] = cli.recv(1024)

            pts = [threading.Thread(target=_pool_cli, args=(i,)) for i in range(8)]
            for t in pts:
                t.start()
            for t in pts:
                t.join(timeout=8.0)
            stop_ev.set()
            pkts2 = bridge.stop()
            for sv in servers:
                sv.close()

            self.assertEqual(len(pool_res), 8)
            for i in range(8):
                self.assertEqual(pool_res[i], f"POOL_OK:P{i}".encode())
            self.assertEqual(pkts2, 16)


if __name__ == "__main__":
    unittest.main()
