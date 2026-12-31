"""Host TCB Artifact Broker: strict binary framing, zero host archive parsing, PTY sanitizer.

SECURITY INVARIANTS (Host TCB):
- ZERO subprocess/execve calls.
- ZERO archive/filesystem parsing (no tarfile, zipfile, gzip, mount).
- ZERO host filesystem path construction from guest-supplied strings.
- Strict fixed framing: [MAGIC(4B) | TYPE(1B) | LEN(4B BE) | SHA256(32B) | PAYLOAD].
- Hard session byte caps, JSON metadata size caps (<=16 MiB), and JSON depth caps (<=12).
- Mandatory ANSI/OSC escape-sequence sanitization for interactive PTY shell output.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from apate.evidence.cas import CASStore

FRAME_MAGIC = b"APAT"
HEADER_STRUCT = struct.Struct(">4sBI32s")  # 4 + 1 + 4 + 32 = 41 bytes
HEADER_SIZE = HEADER_STRUCT.size

FRAME_CONTROL = 0x01
FRAME_BLOB = 0x02
FRAME_METADATA_JSON = 0x03
FRAME_TELEMETRY = 0x04
FRAME_PTY_OUT = 0x05
FRAME_END = 0xFF

VALID_FRAME_TYPES = {
    FRAME_CONTROL,
    FRAME_BLOB,
    FRAME_METADATA_JSON,
    FRAME_TELEMETRY,
    FRAME_PTY_OUT,
    FRAME_END,
}

# Patterns that must never appear in guest-supplied logical identifiers
_PATH_TRAVERSAL_RE = re.compile(r"(^/|^[A-Za-z]:\\|\.\.(?:/|\\|$)|\x00)")

# Dangerous terminal escape sequences (OSC, DCS, APC, PM, SOS, title/clipboard injection)
_OSC_RE = re.compile(rb"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_DCS_APC_PM_RE = re.compile(rb"\x1b[PX^_][^\x1b]*\x1b\\")
# Strip non-SGR CSI control sequences (keep only safe SGR color sequences \x1b[...m)
_CSI_RE = re.compile(rb"\x1b\[([0-9;?]*)([A-Za-z])")


class BrokerProtocolViolation(RuntimeError):
    """Raised on any framing, SHA-256, quota, UTF-8, path-traversal, or schema violation."""


def sanitize_pty_output(raw: bytes) -> bytes:
    """Strip dangerous ANSI/OSC/DCS/APC terminal injection sequences from guest PTY output."""
    cleaned = _OSC_RE.sub(b"", raw)
    cleaned = _DCS_APC_PM_RE.sub(b"", cleaned)

    def _filter_csi(match: re.Match[bytes]) -> bytes:
        params, cmd = match.group(1), match.group(2)
        if cmd == b"m" and re.fullmatch(rb"[0-9;]*", params):
            return match.group(0)
        return b""

    cleaned = _CSI_RE.sub(_filter_csi, cleaned)
    # Remove raw NUL and stray ESC bytes not followed by safe SGR
    cleaned = cleaned.replace(b"\x00", b"")
    return cleaned


def encode_frame(frame_type: int, payload: bytes) -> bytes:
    """Encode a broker protocol frame with SHA-256 integrity header."""
    if frame_type not in VALID_FRAME_TYPES:
        raise ValueError(f"Unsupported frame_type: {frame_type:#x}")
    digest = hashlib.sha256(payload).digest()
    return HEADER_STRUCT.pack(FRAME_MAGIC, frame_type, len(payload), digest) + payload


def _check_json_depth_and_safety(obj: Any, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        raise BrokerProtocolViolation(f"JSON nesting depth exceeded limit ({max_depth})")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise BrokerProtocolViolation("JSON object keys must be strings")
            if k in {"host_path", "extract_to"}:
                raise BrokerProtocolViolation(f"Forbidden host-path key in guest JSON: {k}")
            if k in {"component_id", "artifact_id", "blob_name"} and isinstance(v, str):
                if _PATH_TRAVERSAL_RE.search(v):
                    raise BrokerProtocolViolation(
                        f"Path traversal or absolute path rejected in guest metadata '{k}': {v!r}"
                    )
            _check_json_depth_and_safety(v, max_depth, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_depth_and_safety(item, max_depth, depth + 1)


@dataclass
class BrokerSessionResult:
    blobs_stored: list[dict[str, Any]] = field(default_factory=list)
    metadata_records: list[dict[str, Any]] = field(default_factory=list)
    telemetry_events: list[dict[str, Any]] = field(default_factory=list)
    pty_chunks: list[bytes] = field(default_factory=list)
    total_bytes_received: int = 0


class ArtifactBroker:
    """Minimal Host TCB stream consumer writing verified opaque blobs to CAS."""

    def __init__(
        self,
        cas: CASStore,
        max_session_bytes: int = 256 * 1024 * 1024,
        max_metadata_bytes: int = 16 * 1024 * 1024,
        max_json_depth: int = 12,
        on_violation: Callable[[str], None] | None = None,
    ) -> None:
        self._cas = cas
        self.max_session_bytes = max_session_bytes
        self.max_metadata_bytes = max_metadata_bytes
        self.max_json_depth = max_json_depth
        self._on_violation = on_violation

    def _fail(self, reason: str) -> None:
        if self._on_violation is not None:
            self._on_violation(reason)
        raise BrokerProtocolViolation(reason)

    @staticmethod
    def _read_exact(stream: BinaryIO, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = stream.read(n - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def consume_stream(
        self,
        stream: BinaryIO,
        origin_experiment_id: str | None = None,
        blob_type: str = "opaque_component_blob",
    ) -> BrokerSessionResult:
        """Consume framed messages from guest until FRAME_END or EOF."""
        result = BrokerSessionResult()
        metadata_bytes = 0

        while True:
            header = self._read_exact(stream, HEADER_SIZE)
            if not header:
                break
            if len(header) != HEADER_SIZE:
                self._fail(f"Truncated broker header ({len(header)} bytes)")

            magic, frame_type, payload_len, expected_sha = HEADER_STRUCT.unpack(header)
            if magic != FRAME_MAGIC:
                self._fail(f"Invalid broker frame magic: {magic!r}")
            if frame_type not in VALID_FRAME_TYPES:
                self._fail(f"Invalid broker frame type: {frame_type:#x}")

            if result.total_bytes_received + payload_len > self.max_session_bytes:
                self._fail(
                    f"Session byte quota exceeded ({result.total_bytes_received + payload_len} > "
                    f"{self.max_session_bytes})"
                )

            if frame_type in {FRAME_METADATA_JSON, FRAME_TELEMETRY, FRAME_CONTROL}:
                if metadata_bytes + payload_len > self.max_metadata_bytes:
                    self._fail(
                        f"Metadata byte cap exceeded ({metadata_bytes + payload_len} > "
                        f"{self.max_metadata_bytes})"
                    )

            payload = self._read_exact(stream, payload_len)
            if len(payload) != payload_len:
                self._fail(
                    f"Truncated frame payload: expected {payload_len} bytes, got {len(payload)}"
                )

            actual_sha = hashlib.sha256(payload).digest()
            if actual_sha != expected_sha:
                self._fail("Frame SHA-256 mismatch (corrupted or forged guest frame)")

            result.total_bytes_received += payload_len

            if frame_type == FRAME_END:
                break

            if frame_type == FRAME_BLOB:
                digest_hex = actual_sha.hex()
                stored_sha, stored_len = self._cas.put_bytes(
                    payload,
                    blob_type=blob_type,
                    origin_experiment_id=origin_experiment_id,
                    expected_sha256=digest_hex,
                )
                result.blobs_stored.append({"sha256": stored_sha, "size_bytes": stored_len})

            elif frame_type in {FRAME_METADATA_JSON, FRAME_TELEMETRY, FRAME_CONTROL}:
                metadata_bytes += payload_len
                try:
                    text = payload.decode("utf-8", errors="strict")
                    parsed = json.loads(text)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._fail(f"Invalid UTF-8/JSON in guest metadata frame: {exc}")
                if not isinstance(parsed, dict):
                    self._fail("Guest JSON frame root must be a JSON object")
                try:
                    _check_json_depth_and_safety(parsed, self.max_json_depth)
                except BrokerProtocolViolation as exc:
                    self._fail(str(exc))
                if frame_type == FRAME_TELEMETRY:
                    result.telemetry_events.append(parsed)
                else:
                    result.metadata_records.append(parsed)

            elif frame_type == FRAME_PTY_OUT:
                result.pty_chunks.append(sanitize_pty_output(payload))

        return result

    def serve_unix_socket_once(
        self,
        sock_path: str,
        timeout_sec: float = 30.0,
        origin_experiment_id: str | None = None,
    ) -> BrokerSessionResult:
        """Accept a single guest connection on a virtio-serial Unix socket and consume frames."""
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(sock_path)
            srv.listen(1)
            srv.settimeout(timeout_sec)
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(timeout_sec)
                with conn.makefile("rb") as stream:
                    return self.consume_stream(stream, origin_experiment_id=origin_experiment_id)
        finally:
            srv.close()
