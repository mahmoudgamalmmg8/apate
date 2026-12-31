"""Application-enforced immutable Content-Addressed Storage (CAS).

Enforces the 5-control immutability architecture (Section 10.3):
1. Single gatekeeper module (CASStore).
2. Write-once atomic staging with O_CREAT | O_EXCL + fsync; overwrite refused.
3. Read-time SHA-256 verification against expected digest in SQLite WAL.
4. Append-only hash-chain ledger (prev_entry_hash -> entry_hash).
5. Defense-in-depth 0444 filesystem mode.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Any

from apate.evidence.db import ApateDatabase
from apate.models.domain import utc_now_iso

GENESIS_HASH = "0" * 64
CHUNK_SIZE = 1024 * 1024


class CASIntegrityViolation(RuntimeError):
    """Fatal error raised on on-disk bit-rot, hash mismatch, or ledger tampering."""


class CASStore:
    """Write-once SHA-256 blob store backed by SQLite WAL integrity ledger."""

    def __init__(self, cas_dir: Path, db: ApateDatabase) -> None:
        self._root = cas_dir / "sha256"
        self._staging = cas_dir / ".staging"
        self._db = db
        self._root.mkdir(parents=True, exist_ok=True)
        self._staging.mkdir(parents=True, exist_ok=True)

    def _blob_path(self, digest: str) -> Path:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"Invalid SHA-256 digest: {digest!r}")
        return self._root / digest[:2] / digest[2:4] / digest

    @staticmethod
    def _compute_entry_hash(
        sha256: str,
        byte_size: int,
        blob_type: str,
        origin_experiment_id: str | None,
        created_at: str,
        prev_entry_hash: str,
    ) -> str:
        payload = (
            f"{sha256}|{byte_size}|{blob_type}|{origin_experiment_id or ''}"
            f"|{created_at}|{prev_entry_hash}"
        ).encode()
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def hash_file(path: Path) -> tuple[str, int]:
        h = hashlib.sha256()
        total = 0
        with path.open("rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                h.update(chunk)
                total += len(chunk)
        return h.hexdigest(), total

    def put_bytes(
        self,
        data: bytes,
        blob_type: str,
        origin_experiment_id: str | None = None,
        expected_sha256: str | None = None,
    ) -> tuple[str, int]:
        digest = hashlib.sha256(data).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise CASIntegrityViolation(
                f"Expected digest {expected_sha256}, computed {digest}"
            )
        return self._commit_staged_bytes(data, digest, blob_type, origin_experiment_id)

    def put_file(
        self,
        source_path: Path,
        blob_type: str,
        origin_experiment_id: str | None = None,
        expected_sha256: str | None = None,
    ) -> tuple[str, int]:
        """Ingest a file into CAS without modifying the original source file."""
        h = hashlib.sha256()
        total = 0
        fd, tmp_name = tempfile.mkstemp(prefix="stage-", dir=self._staging)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dst, source_path.open("rb") as src:
                while chunk := src.read(CHUNK_SIZE):
                    h.update(chunk)
                    dst.write(chunk)
                    total += len(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            digest = h.hexdigest()
            if expected_sha256 is not None and digest != expected_sha256:
                raise CASIntegrityViolation(
                    f"Expected digest {expected_sha256}, computed {digest}"
                )
            return self._finalize_staged_file(tmp_path, digest, total, blob_type, origin_experiment_id)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def _commit_staged_bytes(
        self,
        data: bytes,
        digest: str,
        blob_type: str,
        origin_experiment_id: str | None,
    ) -> tuple[str, int]:
        fd, tmp_name = tempfile.mkstemp(prefix="stage-", dir=self._staging)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dst:
                dst.write(data)
                dst.flush()
                os.fsync(dst.fileno())
            return self._finalize_staged_file(
                tmp_path, digest, len(data), blob_type, origin_experiment_id
            )
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def _finalize_staged_file(
        self,
        tmp_path: Path,
        digest: str,
        byte_size: int,
        blob_type: str,
        origin_experiment_id: str | None,
    ) -> tuple[str, int]:
        target = self._blob_path(digest)
        target.parent.mkdir(parents=True, exist_ok=True)

        # Write-once O_EXCL semantics via atomic hard link
        try:
            os.chmod(tmp_path, 0o444)
            os.link(tmp_path, target)
            tmp_path.unlink(missing_ok=True)
        except FileExistsError:
            # Target already exists: refuse overwrite and verify existing blob integrity
            tmp_path.unlink(missing_ok=True)
            existing_digest, existing_size = self.hash_file(target)
            if existing_digest != digest or existing_size != byte_size:
                raise CASIntegrityViolation(
                    f"Existing CAS blob {digest} corrupted on disk (actual={existing_digest})"
                ) from None
            self._ensure_ledger_entry(digest, byte_size, blob_type, origin_experiment_id)
            return digest, byte_size

        self._ensure_ledger_entry(digest, byte_size, blob_type, origin_experiment_id)
        return digest, byte_size

    def _ensure_ledger_entry(
        self,
        digest: str,
        byte_size: int,
        blob_type: str,
        origin_experiment_id: str | None,
    ) -> None:
        with self._db.transaction() as conn:
            existing = conn.execute(
                "SELECT sha256, byte_size FROM cas_objects WHERE sha256 = ?", (digest,)
            ).fetchone()
            if existing:
                if existing["byte_size"] != byte_size:
                    raise CASIntegrityViolation(
                        f"Ledger byte_size mismatch for {digest}: "
                        f"expected {existing['byte_size']}, got {byte_size}"
                    )
                return

            prev = conn.execute(
                "SELECT entry_hash FROM cas_objects ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = prev["entry_hash"] if prev else GENESIS_HASH
            now = utc_now_iso()
            entry_hash = self._compute_entry_hash(
                digest, byte_size, blob_type, origin_experiment_id, now, prev_hash
            )
            conn.execute(
                """
                INSERT INTO cas_objects (
                    sha256, byte_size, blob_type, origin_experiment_id,
                    created_at, prev_entry_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    byte_size,
                    blob_type,
                    origin_experiment_id,
                    now,
                    prev_hash,
                    entry_hash,
                ),
            )

    def get_verified_path(self, digest: str) -> Path:
        """Verify ledger registration and on-disk SHA-256 before returning read-only path."""
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT sha256, byte_size FROM cas_objects WHERE sha256 = ?", (digest,)
            ).fetchone()
        if not row:
            raise CASIntegrityViolation(f"Digest {digest} is not registered in SQLite CAS ledger")

        target = self._blob_path(digest)
        if not target.exists():
            raise CASIntegrityViolation(f"Registered CAS blob missing on disk: {digest}")

        actual_digest, actual_size = self.hash_file(target)
        if actual_digest != digest or actual_size != row["byte_size"]:
            raise CASIntegrityViolation(
                f"CAS read-time verification failed for {digest}: "
                f"actual_digest={actual_digest}, actual_size={actual_size}"
            )
        return target

    def read_bytes(self, digest: str) -> bytes:
        path = self.get_verified_path(digest)
        return path.read_bytes()

    def verify_ledger(self) -> dict[str, Any]:
        """Verify full append-only hash chain and every registered blob on disk."""
        errors: list[str] = []
        checked = 0
        expected_prev = GENESIS_HASH
        with self._db.transaction() as conn:
            rows = conn.execute("SELECT * FROM cas_objects ORDER BY id ASC").fetchall()

        for row in rows:
            checked += 1
            if row["prev_entry_hash"] != expected_prev:
                errors.append(
                    f"Chain break at id={row['id']} ({row['sha256']}): "
                    f"expected prev={expected_prev}, found={row['prev_entry_hash']}"
                )
            recomputed = self._compute_entry_hash(
                row["sha256"],
                row["byte_size"],
                row["blob_type"],
                row["origin_experiment_id"],
                row["created_at"],
                row["prev_entry_hash"],
            )
            if recomputed != row["entry_hash"]:
                errors.append(
                    f"Ledger entry tampered at id={row['id']} ({row['sha256']})"
                )
            expected_prev = row["entry_hash"]

            target = self._blob_path(row["sha256"])
            if not target.exists():
                errors.append(f"Missing blob on disk: {row['sha256']}")
                continue
            actual_digest, actual_size = self.hash_file(target)
            if actual_digest != row["sha256"] or actual_size != row["byte_size"]:
                errors.append(
                    f"On-disk blob corrupted: {row['sha256']} (actual={actual_digest})"
                )

        return {
            "ok": len(errors) == 0,
            "objects_checked": checked,
            "errors": errors,
        }
