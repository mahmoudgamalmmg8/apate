"""Security Analyst Bridges: Zero-SLIRP Port Forwarder + Multiplexer + Proxy + PCAP + GDB + QMP.

Strict Security Invariants:
- NEVER uses QEMU SLIRP (`-netdev user`). Guest stays `-nic none` (zero egress).
- Host listeners bind strictly to `127.0.0.1` (unidirectional host -> guest only).
- Proxy URLs (`--proxy`) are strictly restricted to localhost (`127.0.0.1` / `localhost`).
- Captures forwarded traffic into valid Wireshark-compatible `.pcap` files for CAS archiving.
- Supports both multi-channel `virtserialport` pools (for raw BusyBox guests) and framed
  `APMX` binary stream multiplexing (`MultiplexedPortBridge`) for 20+ concurrent connections.
- QMP snapshot/reset (`savevm`/`loadvm`) runs over a mode-0600 local Unix socket.
"""

from __future__ import annotations

import json
import queue
import select
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Expose Spec Parser (`80` or `18080:80`) & Localhost-Only Proxy Resolver
# ---------------------------------------------------------------------------

_PROXY_PRESETS: dict[str, str] = {
    "burp": "http://127.0.0.1:8080",
    "caido": "http://127.0.0.1:8080",
    "zap": "http://127.0.0.1:8080",
    "mitmproxy": "http://127.0.0.1:8080",
}


def parse_expose_spec(spec: str | int) -> tuple[int, int]:
    """Parse `--expose` specification into `(host_port, guest_port)`.

    Examples:
        "80"        -> (0, 80)       (ephemeral 127.0.0.1 port -> guest:80)
        "18080:80"  -> (18080, 80)   (fixed 127.0.0.1:18080 -> guest:80)
    """
    raw = str(spec).strip()
    if ":" in raw:
        parts = raw.split(":")
        if len(parts) != 2:
            raise ValueError(f"Invalid --expose spec {spec!r}; expected PORT or HOST_PORT:GUEST_PORT")
        host_p, guest_p = int(parts[0]), int(parts[1])
        if not (1 <= host_p <= 65535 and 1 <= guest_p <= 65535):
            raise ValueError(f"Port out of range (1..65535) in --expose {spec!r}")
        return host_p, guest_p
    guest_p = int(raw)
    if not (1 <= guest_p <= 65535):
        raise ValueError(f"Port out of range (1..65535) in --expose {spec!r}")
    return 0, guest_p


def resolve_proxy_url(proxy_spec: str) -> str:
    """Resolve `--proxy` preset (`burp`/`caido`/`zap`/`mitmproxy`) or URL; enforce localhost-only."""
    key = proxy_spec.strip().lower()
    url = _PROXY_PRESETS.get(key, proxy_spec.strip())
    if "://" not in url:
        url = f"http://{url}"
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError(f"Unsupported proxy scheme {parsed.scheme!r} in --proxy {proxy_spec!r}")
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"Security policy: --proxy must bind to localhost (127.0.0.1/localhost), got {parsed.hostname!r}"
        )
    if not parsed.port or not (1 <= parsed.port <= 65535):
        raise ValueError(f"Invalid proxy port in --proxy {proxy_spec!r}")
    return f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"


def check_local_proxy_reachable(proxy_url: str, timeout: float = 1.0) -> bool:
    """Return True if the configured localhost security proxy (Burp/Caido/ZAP) is listening."""
    parsed = urlparse(proxy_url)
    if not parsed.hostname or not parsed.port:
        return False
    try:
        with socket.create_connection((parsed.hostname, parsed.port), timeout=timeout):
            return True
    except OSError:
        return False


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
        self._seq_by_port: dict[int, list[int]] = {}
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

            seqs = self._seq_by_port.setdefault(src_port, [1000, 5000])
            sp, dp = (src_port, dst_port) if client_to_server else (dst_port, src_port)
            seq = seqs[0] if client_to_server else seqs[1]
            ack = seqs[1] if client_to_server else seqs[0]
            if client_to_server:
                seqs[0] += len(payload)
            else:
                seqs[1] += len(payload)

            eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00"
            tcp = struct.pack(
                "!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, 0x18, 65535, 0, 0
            )
            ip_total = 20 + len(tcp) + len(payload[:65000])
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
# Multi-Channel Unidirectional 127.0.0.1 -> Guest Unix-Socket Pool + Auto-PCAP
# ---------------------------------------------------------------------------


class LocalPortBridge:
    """Strictly unidirectional 127.0.0.1:<host_port> -> guest virtserialport pool with PCAP."""

    def __init__(
        self,
        guest_unix_sock: Path | list[Path],
        host_port: int = 0,
        guest_port: int = 80,
        pcap_path: Path | None = None,
    ) -> None:
        self.guest_unix_socks: list[Path] = (
            list(guest_unix_sock) if isinstance(guest_unix_sock, list) else [guest_unix_sock]
        )
        self.guest_unix_sock = self.guest_unix_socks[0]
        self.guest_port = guest_port
        self._pool: queue.Queue[Path] = queue.Queue()
        for sp in self.guest_unix_socks:
            self._pool.put(sp)

        self._pcap = PcapWriter(pcap_path) if pcap_path else None
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", host_port))
        self.bound_port: int = self._srv.getsockname()[1]
        self._srv.listen(32)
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
        try:
            sock_path = self._pool.get(timeout=5.0)
        except queue.Empty:
            client.close()
            return
        guest = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            guest.settimeout(5.0)
            guest.connect(str(sock_path))
            client.setblocking(False)
            guest.setblocking(False)
            got_response = False
            last_guest_rx = 0.0
            started = time.monotonic()
            while not self._stop.is_set():
                if time.monotonic() - started > 8.0:
                    break
                if got_response and (time.monotonic() - last_guest_rx) >= 0.35:
                    break
                rlist, _, _ = select.select([client, guest], [], [], 0.15)
                if not rlist:
                    continue
                if client in rlist:
                    try:
                        data = client.recv(16384)
                    except BlockingIOError:
                        data = None
                    if data is not None:
                        if not data:
                            break
                        if self._pcap:
                            self._pcap.record_tcp_payload(data, True, client_port, self.guest_port)
                        guest.sendall(data)
                if guest in rlist:
                    try:
                        resp = guest.recv(16384)
                    except BlockingIOError:
                        resp = None
                    if resp is not None:
                        if not resp:
                            break
                        if self._pcap:
                            self._pcap.record_tcp_payload(resp, False, client_port, self.guest_port)
                        client.sendall(resp)
                        got_response = True
                        last_guest_rx = time.monotonic()
        except OSError:
            pass
        finally:
            client.close()
            guest.close()
            self._pool.put(sock_path)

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
# APMX Framed Binary TCP Multiplexer over Single Virtio-Serial Channel
# ---------------------------------------------------------------------------

APMX_MAGIC = b"APMX"
APMX_OPEN = 1
APMX_DATA = 2
APMX_CLOSE = 3
_APMX_HDR_FMT = "!4sBHH"
_APMX_HDR_LEN = struct.calcsize(_APMX_HDR_FMT)


def encode_apmx_frame(msg_type: int, stream_id: int, payload: bytes = b"") -> bytes:
    if len(payload) > 32768:
        raise ValueError("APMX payload exceeds 32768-byte frame cap")
    return struct.pack(_APMX_HDR_FMT, APMX_MAGIC, msg_type, stream_id & 0xFFFF, len(payload)) + payload


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_apmx_frame(sock: socket.socket) -> tuple[int, int, bytes] | None:
    hdr = recv_exact(sock, _APMX_HDR_LEN)
    if hdr is None:
        return None
    magic, msg_type, stream_id, length = struct.unpack(_APMX_HDR_FMT, hdr)
    if magic != APMX_MAGIC or length > 32768:
        raise ValueError(f"Invalid APMX frame header: magic={magic!r}, len={length}")
    payload = recv_exact(sock, length) if length else b""
    if payload is None:
        return None
    return msg_type, stream_id, payload


class MultiplexedPortBridge:
    """Multiplexes 50+ concurrent 127.0.0.1 TCP streams over ONE virtio-serial Unix socket."""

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
        self._srv.listen(64)
        self._srv.settimeout(0.3)

        self._mux_sock: socket.socket | None = None
        self._mux_send_lock = threading.Lock()
        self._streams_lock = threading.Lock()
        self._streams: dict[int, tuple[socket.socket, int]] = {}
        self._next_sid = 1
        self._stop = threading.Event()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._reader_thread = threading.Thread(target=self._mux_read_loop, daemon=True)

    def start(self) -> int:
        self._mux_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._mux_sock.settimeout(0.5)
        self._mux_sock.connect(str(self.guest_unix_sock))
        self._reader_thread.start()
        self._accept_thread.start()
        return self.bound_port

    def _send_mux(self, msg_type: int, stream_id: int, payload: bytes = b"") -> None:
        assert self._mux_sock is not None
        frame = encode_apmx_frame(msg_type, stream_id, payload)
        with self._mux_send_lock:
            self._mux_sock.sendall(frame)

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
            with self._streams_lock:
                sid = self._next_sid
                self._next_sid = (self._next_sid % 65000) + 1
                self._streams[sid] = (client, addr[1])
            threading.Thread(
                target=self._client_pump, args=(sid, client, addr[1]), daemon=True
            ).start()

    def _client_pump(self, sid: int, client: socket.socket, client_port: int) -> None:
        try:
            self._send_mux(APMX_OPEN, sid, struct.pack("!H", self.guest_port))
            client.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    data = client.recv(16384)
                except socket.timeout:
                    continue
                if not data:
                    break
                if self._pcap:
                    self._pcap.record_tcp_payload(data, True, client_port, self.guest_port)
                self._send_mux(APMX_DATA, sid, data)
        except OSError:
            pass
        finally:
            try:
                self._send_mux(APMX_CLOSE, sid)
            except OSError:
                pass
            with self._streams_lock:
                self._streams.pop(sid, None)
            try:
                client.close()
            except OSError:
                pass

    def _mux_read_loop(self) -> None:
        assert self._mux_sock is not None
        while not self._stop.is_set():
            try:
                frame = read_apmx_frame(self._mux_sock)
            except socket.timeout:
                continue
            except (OSError, ValueError):
                break
            if frame is None:
                break
            msg_type, sid, payload = frame
            with self._streams_lock:
                entry = self._streams.get(sid)
            if not entry:
                continue
            client, client_port = entry
            if msg_type == APMX_DATA:
                try:
                    if self._pcap:
                        self._pcap.record_tcp_payload(payload, False, client_port, self.guest_port)
                    client.sendall(payload)
                except OSError:
                    pass
            elif msg_type == APMX_CLOSE:
                with self._streams_lock:
                    self._streams.pop(sid, None)
                try:
                    client.close()
                except OSError:
                    pass

    def stop(self) -> int:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        if self._mux_sock is not None:
            try:
                self._mux_sock.close()
            except OSError:
                pass
        with self._streams_lock:
            for client, _ in list(self._streams.values()):
                try:
                    client.close()
                except OSError:
                    pass
            self._streams.clear()
        self._accept_thread.join(timeout=2.0)
        self._reader_thread.join(timeout=2.0)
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

            _read_until_reply()
            sock.sendall(b'{"execute":"qmp_capabilities"}\n')
            _read_until_reply()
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
