"""Transactional SQLite 3 (WAL mode) storage for FSM, provenance, CAS ledger, and capsules."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS cas_objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL UNIQUE,
    byte_size INTEGER NOT NULL,
    blob_type TEXT NOT NULL,
    origin_experiment_id TEXT,
    created_at TEXT NOT NULL,
    prev_entry_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
    package_id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    input_risk TEXT NOT NULL,
    cas_blob_ref TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    profile_id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY(package_id) REFERENCES packages(package_id)
);

CREATE TABLE IF NOT EXISTS plans (
    plan_id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    objective_category TEXT NOT NULL,
    selected_backend_id TEXT,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY(package_id) REFERENCES packages(package_id)
);

CREATE TABLE IF NOT EXISTS experiments (
    experiment_id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    plan_id TEXT,
    current_state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    FOREIGN KEY(package_id) REFERENCES packages(package_id)
);

CREATE TABLE IF NOT EXISTS fsm_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    transitioned_at TEXT NOT NULL,
    FOREIGN KEY(experiment_id) REFERENCES experiments(experiment_id)
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    iteration_idx INTEGER NOT NULL,
    exit_status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY(experiment_id) REFERENCES experiments(experiment_id)
);

CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY(experiment_id) REFERENCES experiments(experiment_id)
);

CREATE TABLE IF NOT EXISTS fidelity_reports (
    report_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL UNIQUE,
    adequacy_verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY(experiment_id) REFERENCES experiments(experiment_id)
);

CREATE TABLE IF NOT EXISTS capsules (
    capsule_id TEXT PRIMARY KEY,
    experiment_id TEXT,
    firmware_sha256 TEXT NOT NULL,
    archive_path TEXT,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


class ApateDatabase:
    """Single-file SQLite WAL metadata repository."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # --- Packages ---
    def save_package(self, pkg: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO packages (
                    package_id, sha256, size_bytes, original_filename,
                    input_risk, cas_blob_ref, ingested_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pkg["package_id"],
                    pkg["sha256"],
                    pkg["size_bytes"],
                    pkg["original_filename"],
                    pkg["input_risk"],
                    pkg["cas_blob_ref"],
                    pkg["ingested_at"],
                    json.dumps(pkg),
                ),
            )

    def get_package(self, package_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT payload_json FROM packages WHERE package_id = ?", (package_id,)
            ).fetchone()
            return json.loads(row["payload_json"]) if row else None

    def list_packages(self) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM packages ORDER BY ingested_at DESC"
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    # --- Profiles ---
    def save_profile(self, profile: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO profiles (profile_id, package_id, created_at, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    profile["profile_id"],
                    profile["package_id"],
                    profile["created_at"],
                    json.dumps(profile),
                ),
            )

    def get_latest_profile(self, package_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM profiles
                WHERE package_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (package_id,),
            ).fetchone()
            return json.loads(row["payload_json"]) if row else None

    # --- Plans ---
    def save_plan(self, plan: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO plans (
                    plan_id, package_id, objective_category,
                    selected_backend_id, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    plan["plan_id"],
                    plan["package_id"],
                    plan["scope"]["research_objective"]["category"],
                    plan.get("selected_backend_id"),
                    plan["created_at"],
                    json.dumps(plan),
                ),
            )

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT payload_json FROM plans WHERE plan_id = ?", (plan_id,)
            ).fetchone()
            return json.loads(row["payload_json"]) if row else None

    # --- Experiments ---
    def create_experiment(
        self,
        experiment_id: str,
        package_id: str,
        plan_id: str | None,
        initial_state: str,
        now_iso: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO experiments (
                    experiment_id, package_id, plan_id, current_state,
                    created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    experiment_id,
                    package_id,
                    plan_id,
                    initial_state,
                    now_iso,
                    now_iso,
                    json.dumps(metadata or {}),
                ),
            )
            conn.execute(
                """
                INSERT INTO fsm_transitions (
                    experiment_id, from_state, to_state, reason, transitioned_at
                ) VALUES (?, NULL, ?, ?, ?)
                """,
                (experiment_id, initial_state, "experiment_created", now_iso),
            )

    def get_experiment(self, experiment_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "experiment_id": row["experiment_id"],
                "package_id": row["package_id"],
                "plan_id": row["plan_id"],
                "current_state": row["current_state"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "metadata": json.loads(row["metadata_json"]),
            }

    def list_experiments(self) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM experiments ORDER BY created_at DESC"
            ).fetchall()
            return [
                {
                    "experiment_id": r["experiment_id"],
                    "package_id": r["package_id"],
                    "plan_id": r["plan_id"],
                    "current_state": r["current_state"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "metadata": json.loads(r["metadata_json"]),
                }
                for r in rows
            ]

    def get_fsm_history(self, experiment_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT from_state, to_state, reason, transitioned_at
                FROM fsm_transitions WHERE experiment_id = ? ORDER BY id ASC
                """,
                (experiment_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Attempts & Probes ---
    def save_attempt(self, attempt: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO attempts (
                    attempt_id, experiment_id, iteration_idx, exit_status, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    attempt["attempt_id"],
                    attempt["experiment_id"],
                    attempt["iteration_idx"],
                    attempt["exit_status"],
                    json.dumps(attempt),
                ),
            )

    def get_attempts(self, experiment_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM attempts WHERE experiment_id = ? ORDER BY iteration_idx",
                (experiment_id,),
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    def save_probe_result(self, experiment_id: str, probe_result: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO probe_results (experiment_id, probe_id, outcome, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    experiment_id,
                    probe_result["probe_id"],
                    probe_result["outcome"],
                    json.dumps(probe_result),
                ),
            )

    def get_probe_results(self, experiment_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM probe_results WHERE experiment_id = ? ORDER BY id ASC",
                (experiment_id,),
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    # --- Fidelity Reports ---
    def save_fidelity_report(self, report: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO fidelity_reports (
                    report_id, experiment_id, adequacy_verdict, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report["report_id"],
                    report["experiment_id"],
                    report["adequacy_verdict"],
                    report["created_at"],
                    json.dumps(report),
                ),
            )

    def get_fidelity_report(self, experiment_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT payload_json FROM fidelity_reports WHERE experiment_id = ?",
                (experiment_id,),
            ).fetchone()
            return json.loads(row["payload_json"]) if row else None

    # --- Capsules ---
    def save_capsule(
        self,
        capsule: dict[str, Any],
        experiment_id: str | None = None,
        archive_path: str | None = None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO capsules (
                    capsule_id, experiment_id, firmware_sha256,
                    archive_path, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    capsule["capsule_id"],
                    experiment_id,
                    capsule["firmware_sha256"],
                    archive_path,
                    capsule["created_at"],
                    json.dumps(capsule),
                ),
            )

    def get_capsule(self, capsule_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT payload_json, archive_path, experiment_id FROM capsules WHERE capsule_id = ?",
                (capsule_id,),
            ).fetchone()
            if not row:
                return None
            data = json.loads(row["payload_json"])
            data["_archive_path"] = row["archive_path"]
            data["_experiment_id"] = row["experiment_id"]
            return data
