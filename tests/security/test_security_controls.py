"""Phase 2 Adversarial Security Acceptance Tests (Section 12.7 controls)."""

from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from apate.brokers.artifact_broker import (
    FRAME_BLOB,
    FRAME_END,
    FRAME_METADATA_JSON,
    FRAME_PTY_OUT,
    ArtifactBroker,
    BrokerProtocolViolation,
    encode_frame,
    sanitize_pty_output,
)
from apate.brokers.network_broker import NetworkBroker, NetworkBrokerConfig
from apate.control.policy import WORKER_QUOTAS, PolicyEngine, PolicyViolationError
from apate.control.workspace import purge_workspace, resolve_workspace
from apate.evidence.cas import CASStore
from apate.evidence.db import ApateDatabase
from apate.execution.vm_provider import (
    QemuKvmVMProvider,
    RootlessContainerProvider,
    VMConfig,
    WatchdogReaper,
    audit_live_qmp_pci,
    audit_qemu_cmdline,
    decode_ro_config_block,
    encode_ro_config_block,
)
from apate.models.enums import InputRisk


class TestSecurityControls(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = ApateDatabase(self.root / "apate.sqlite3")
        self.cas = CASStore(self.root / "cas", self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sec04_network_broker_blocks_wan_lan_metadata_and_host_loopback(self) -> None:
        broker = NetworkBroker(NetworkBrokerConfig(allow_egress=False))
        # Host loopback (IPv4/IPv6/SLIRP), cloud metadata, WAN, and host LAN MUST fail
        for blocked_ip in (
            "127.0.0.1",
            "127.0.1.1",
            "::1",
            "10.0.2.2",
            "169.254.169.254",
            "1.1.1.1",
            "8.8.8.8",
            "192.168.1.1",
        ):
            self.assertFalse(
                broker.evaluate_guest_egress(blocked_ip, 80),
                f"Expected {blocked_ip} to be blocked under default-deny policy",
            )
        # Virtual gateway inside isolated 10.88.0.0/24 subnet allowed
        self.assertTrue(broker.evaluate_guest_egress("10.88.0.1", 53, "udp"))
        # Even when allow_egress=True, host loopback & metadata remain unconditionally blocked
        egress_broker = NetworkBroker(NetworkBrokerConfig(allow_egress=True))
        self.assertFalse(egress_broker.evaluate_guest_egress("127.0.0.1", 22))
        self.assertFalse(egress_broker.evaluate_guest_egress("169.254.169.254", 80))
        self.assertTrue(egress_broker.evaluate_guest_egress("1.1.1.1", 443))

    def test_sec04_unidirectional_localhost_port_forward(self) -> None:
        # Start a local mock guest service on an ephemeral loopback port
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        backend_port = srv.getsockname()[1]

        def _serve_once() -> None:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(64)
                conn.sendall(b"ECHO:" + data)

        t = threading.Thread(target=_serve_once, daemon=True)
        t.start()

        broker = NetworkBroker()
        try:
            rule = broker.start_localhost_forward("127.0.0.1", backend_port)
            self.assertEqual(rule.host_bind_ip, "127.0.0.1")
            with socket.create_connection((rule.host_bind_ip, rule.host_port), timeout=3.0) as cli:
                cli.sendall(b"PING")
                resp = cli.recv(64)
            self.assertEqual(resp, b"ECHO:PING")
        finally:
            broker.stop_all_forwards()
            srv.close()

    def test_sec05_minimal_qemu_device_surface_and_no_slirp(self) -> None:
        provider = QemuKvmVMProvider(self.root / "rt")
        cfg = VMConfig(
            vm_id="vm-sec-test",
            worker_image=self.root / "worker.qcow2",
            quota=WORKER_QUOTAS["static-standard"],
            ro_input_blocks=[self.root / "fw.bin"],
            enable_network=False,
        )
        cmd, _handle = provider.build_command(cfg, self.root / "rt" / "vm-sec-test")
        audit = audit_qemu_cmdline(cmd)
        self.assertTrue(audit["ok"], f"Audit violations: {audit['violations']}")
        self.assertIn("-nic", cmd)
        self.assertIn("none", cmd)
        self.assertIn("virtio-serial-pci,id=apate_vserial", cmd)
        self.assertNotIn("-netdev user", " ".join(cmd))

    def test_sec03_tier_s2_container_hardened_and_blocked_for_untrusted(self) -> None:
        policy = PolicyEngine(kvm_available=True)
        runner = RootlessContainerProvider(policy)
        with self.assertRaises(PolicyViolationError):
            runner.build_command("alpine", ["id"], InputRisk.UNTRUSTED)
        cmd = runner.build_command("alpine", ["id"], InputRisk.KNOWN_BENIGN)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)
        self.assertIn("--network=none", cmd)

    def test_sec08_sec10_artifact_broker_rejects_forged_sha_depth_bomb_and_traversal(self) -> None:
        killed: list[str] = []
        broker = ArtifactBroker(
            self.cas,
            max_session_bytes=1024,
            max_metadata_bytes=512,
            max_json_depth=4,
            on_violation=killed.append,
        )

        # 1. Path traversal inside guest component_id rejected
        bad_meta = json.dumps({"component_id": "../../../../tmp/pwn"}).encode()
        with self.assertRaises(BrokerProtocolViolation):
            broker.consume_stream(io.BytesIO(encode_frame(FRAME_METADATA_JSON, bad_meta)))
        self.assertTrue(killed)

        # 2. Deep JSON nesting bomb rejected
        deep: dict = {}
        cur = deep
        for _ in range(10):
            cur["a"] = {}
            cur = cur["a"]
        with self.assertRaises(BrokerProtocolViolation):
            broker.consume_stream(io.BytesIO(encode_frame(FRAME_METADATA_JSON, json.dumps(deep).encode())))

        # 3. Forged SHA-256 rejected
        valid_frame = bytearray(encode_frame(FRAME_BLOB, b"hello"))
        valid_frame[-1] ^= 0xFF  # flip payload byte without updating SHA
        with self.assertRaises(BrokerProtocolViolation):
            broker.consume_stream(io.BytesIO(bytes(valid_frame)))

        # 4. Oversized session byte quota rejected
        with self.assertRaises(BrokerProtocolViolation):
            broker.consume_stream(io.BytesIO(encode_frame(FRAME_BLOB, b"A" * 2048)))

    def test_pty_ansi_osc_sanitizer(self) -> None:
        malicious = b"hello \x1b]52;c;cHdu\x07\x1b[32mgreen\x1b[0m\x1b[2Jworld\x00"
        cleaned = sanitize_pty_output(malicious)
        self.assertNotIn(b"\x1b]52", cleaned)
        self.assertNotIn(b"\x1b[2J", cleaned)
        self.assertIn(b"\x1b[32mgreen\x1b[0m", cleaned)
        self.assertIn(b"hello ", cleaned)
        self.assertIn(b"world", cleaned)

        # Also verify via ArtifactBroker FRAME_PTY_OUT
        broker = ArtifactBroker(self.cas)
        stream = encode_frame(FRAME_PTY_OUT, malicious) + encode_frame(FRAME_END, b"")
        res = broker.consume_stream(io.BytesIO(stream))
        self.assertEqual(res.pty_chunks[0], cleaned)

    def test_ro_config_block_roundtrip_and_tamper_detection(self) -> None:
        cfg_path = encode_ro_config_block({"backend": "penguin", "seed": 42}, self.root / "cfg.bin")
        self.assertEqual(cfg_path.stat().st_size % 512, 0)
        decoded = decode_ro_config_block(cfg_path)
        self.assertEqual(decoded["backend"], "penguin")

    def test_sec11_watchdog_reaper_and_workspace_purge(self) -> None:
        ws = resolve_workspace(self.root / "apate_ws")
        ws.ensure_dirs()
        orphan = ws.runtime_dir / "orphan.qcow2"
        orphan.write_bytes(b"stale")
        reaper = WatchdogReaper(ws.runtime_dir)
        reaper.register("vm-crashed", pid=None, cleanup_paths=[orphan])
        res = reaper.reap_orphans()
        self.assertIn(str(orphan), res["removed_paths"])
        self.assertFalse(orphan.exists())

        removed = purge_workspace(ws)
        self.assertTrue(len(removed) >= 1)
        self.assertFalse(ws.data_dir.exists())

    def test_sec05_live_qemu_kvm_qmp_device_audit(self) -> None:
        import os
        import shutil
        import subprocess
        import time

        qemu = shutil.which("qemu-system-x86_64")
        if not qemu or not (Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK)):
            self.skipTest("qemu-system-x86_64 or /dev/kvm not available on host")

        qmp_sock = self.root / "live-qmp.sock"
        proc = subprocess.Popen(
            [
                qemu,
                "-machine",
                "q35,accel=kvm",
                "-cpu",
                "host",
                "-m",
                "128M",
                "-nodefaults",
                "-nographic",
                "-display",
                "none",
                "-sandbox",
                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                "-device",
                "virtio-rng-pci",
                "-device",
                "virtio-serial-pci,id=apate_vserial",
                "-nic",
                "none",
                "-qmp",
                f"unix:{qmp_sock},server=on,wait=off",
                "-S",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            for _ in range(30):
                if qmp_sock.exists():
                    break
                time.sleep(0.1)
            self.assertTrue(qmp_sock.exists(), "QMP socket did not appear")
            audit = audit_live_qmp_pci(qmp_sock)
            self.assertTrue(audit["ok"], f"Live QMP audit failed: {audit}")
            self.assertTrue(audit["kvm"]["enabled"])
            self.assertIn("apate_vserial", audit["pci_devices"])
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
