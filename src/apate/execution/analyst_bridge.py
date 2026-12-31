"""Security Analyst Bridges: Zero-SLIRP Port Forwarder + PCAP, Live GDB Stub, and QMP Snapshots.

Strict Security Invariants:
- NEVER uses QEMU SLIRP (`-netdev user`). Guest stays `-nic none` (zero egress).
- Host listeners bind strictly to `127.0.0.1` (unidirectional host -> guest only).
- Captures forwarded traffic into valid Wireshark-compatible `.pcap` files for CAS archiving.
- QMP snapshot/reset (`savevm`/`loadvm`) runs over a mode-0600 local Unix socket.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Minimal Wireshark-Compatible PCAP Writer (Ethernet + IPv4 + TCP framing)
# ---------------------------------------------------------------------------


class PcapWriter:
    """Writes captured host<->guest TCP streams as standard libpcap (.pcap) files."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open("wb")
        # Global PCAP header: magic, v2.4, tz=0, sigfigs=0, snaplen=65535, LINKTYPE_ETHERNET=1
        self._fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self._fh.flush()
        self._seq_c = 1000
        self._seq_s = 5000
        self.packet_count = 0

    def record_tcp_payload(
        self,
        payload: bytes,
        client_to_server: bool = True,
        src_port: int = 50000,
        dst_port: int = 80,
    ) -> None:
        if not payload:
            return
        with self._lock:
            now = time.time()
            sec = int(now)
            usec = int((now - sec) * 1_000_000)

            sp, dp = (src_port, dst_port) if client_to_server else (dst_port, src_port)
            seq = self._seq_c if client_to_server else self._seq_s
            ack = self._seq_s if client_to_server else self._seq_c
            if client_to_server:
                self._seq_c += len(payload)
            else:
                self._seq_s += len(payload)

            # Ethernet header (14B): dst MAC, src MAC, EtherType IPv4 (0x0800)
            eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00"
            # Minimal TCP header (20B): PSH+ACK (0x18)
            tcp = struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, 0x18, 65535, 0, 0)
            ip_total = 20 + len(tcp) + len(payload)
            # Minimal IPv4 header (20B): 127.0.0.1 -> 127.0.0.1, proto=6 (TCP)
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, ip_total, 0, 0x4000, 64, 6, 0,
                b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01",
            )
            frame = eth + ip + tcp + payload[:65000]
            pkt_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
            self._fh.write(pkt_hdr + frame)
            self._fh.flush()
            self.packet_count += 1

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


# ---------------------------------------------------------------------------
# Unidirectional 127.0.0.1 Host -> Guest Unix-Socket Port Bridge + Auto-PCAP
# ---------------------------------------------------------------------------


class LocalPortBridge:
    """Strictly unidirectional 127.0.0.1:<host_port> -> guest serial/unix bridge with PCAP capture."""

    def __init__(
        self,
        guest_unix_sock: Path,
        host_port: int = 0,
        guest_port: int = 80,
        pcap_path: Path | None = None,
    ) -> None:
        self.guest_unix_sock = guest_unix_sock
        self.guest_port = guest_port
        self._pcap = PcapWriter(pcap_path) if pcap_path else None
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", host_port))
        self.bound_port: int = self._srv.getsockname()[1]
        self._srv.listen(8)
        self._srv.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> int:
        self._thread.start()
        return self.bound_port

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] != "127.0.0.1":
                client.close()
                continue
            threading.Thread(target=self._relay, args=(client, addr[1]), daemon=True).start()

    def _relay(self, client: socket.socket, client_port: int) -> None:
        guest = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            guest.settimeout(3.0)
            guest.connect(str(self.guest_unix_sock))
            client.settimeout(3.0)
            while not self._stop.is_set():
                data = client.recv(8192)
                if not data:
                    break
                if self._pcap:
                    self._pcap.record_tcp_payload(data, True, client_port, self.guest_port)
                guest.sendall(data)
                resp = guest.recv(8192)
                if not resp:
                    break
                if self._pcap:
                    self._pcap.record_tcp_payload(resp, False, client_port, self.guest_port)
                client.sendall(resp)
        except OSError:
            pass
        finally:
            client.close()
            guest.close()

    def stop(self) -> int:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        pkts = self._pcap.packet_count if self._pcap else 0
        if self._pcap:
            self._pcap.close()
        return pkts


# ---------------------------------------------------------------------------
# Live GDB / pwndbg / Ghidra Auto-Attach Generator (strictly 127.0.0.1)
# ---------------------------------------------------------------------------

_GDB_ARCH_MAP = {
    "mips32be": ("mips:isa32r2", "big"),
    "mips32le": ("mips:isa32r2", "little"),
    "armle": ("arm", "little"),
    "arm": ("arm", "little"),
    "aarch64": ("aarch64", "little"),
}


def build_gdb_attach_bundle(
    target_isa: str,
    gdb_port: int,
    runtime_dir: Path,
    sysroot_hint: Path | None = None,
    service_bin: str | None = None,
) -> dict[str, Any]:
    """Generate a ready-to-use localhost gdb-multiarch / pwndbg attach script."""
    prefix = target_isa.split("_")[0]
    gdb_arch, endian = _GDB_ARCH_MAP.get(prefix, ("auto", "little"))
    script_path = runtime_dir / "attach_gdb.gdb"
    script_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# APATE Live QEMU GDB Stub Attach Script (localhost-only 127.0.0.1)",
        f"set architecture {gdb_arch}",
        f"set endian {endian}",
    ]
    if sysroot_hint:
        lines.append(f"set sysroot {sysroot_hint}")
    lines.append(f"target remote 127.0.0.1:{gdb_port}")
    if service_bin:
        lines.append(f"# Target service binary inside guest: {service_bin}")
    lines.append("info registers")
    script_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "gdb_port": gdb_port,
        "gdb_arch": gdb_arch,
        "endian": endian,
        "script_path": str(script_path),
        "attach_command": f"gdb-multiarch -x {script_path}",
    }


# ---------------------------------------------------------------------------
# QEMU QMP Live Snapshot, Instant Reset & Register Capture
# ---------------------------------------------------------------------------


class QmpSnapshotManager:
    """Controls live QEMU VM snapshots (`savevm`/`loadvm`) & register capture over local Unix QMP."""

    def __init__(self, qmp_sock: Path) -> None:
        self.qmp_sock = qmp_sock

    def _run_hmp(self, command_line: str, timeout: float = 15.0) -> dict[str, Any]:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(self.qmp_sock))
            buf = ""

            def _read_until_reply() -> dict[str, Any]:
                nonlocal buf
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        obj = json.loads(line)
                        if "QMP" in obj or "return" in obj or "error" in obj:
                            return obj
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="replace")
                return {"raw": buf}

            # 1. Read QMP greeting
            _read_until_reply()
            # 2. Negotiate capabilities
            sock.sendall(b'{"execute":"qmp_capabilities"}\n')
            _read_until_reply()
            # 3. Execute HMP command and wait past async STOP/RESUME events for final return/error
            payload = json.dumps(
                {
                    "execute": "human-monitor-command",
                    "arguments": {"command-line": command_line},
                }
            ).encode("utf-8") + b"\n"
            sock.sendall(payload)
            return _read_until_reply()
        finally:
            sock.close()

    def save_snapshot(self, name: str = "apate_ready") -> dict[str, Any]:
        return self._run_hmp(f"savevm {name}")

    def load_snapshot(self, name: str = "apate_ready") -> dict[str, Any]:
        return self._run_hmp(f"loadvm {name}")

    def capture_registers(self) -> str:
        res = self._run_hmp("info registers")
        return str(res.get("return", res))
