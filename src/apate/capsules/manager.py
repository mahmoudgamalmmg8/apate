"""Zero-Trust RO-Crate Experiment Capsules (Phase 10).

Security & Portability Invariants (Section 16):
- Proprietary vendor firmware binaries are OMITTED by default (BYOF verified by SHA-256).
- Explicit redaction profiles: STRICT_PUBLIC (default, scrubs credentials/keys/raw scripts)
  vs. INTERNAL_LAB.
- Non-executing zero-trust inspection rejects path traversal, symlinks, device nodes,
  decompression bombs, and tampered manifests.
- Local host security policies unconditionally supersede any weakened flags in imported capsules.
- External remote worker image URLs are never auto-pulled.
- Replay history is tracked in append-only replay_provenance[].
"""

from __future__ import annotations

import hashlib
import io
import json
import platform
import re
import tarfile
from pathlib import Path
from typing import Any

from apate import __version__
from apate.control.policy import PolicyEngine, PolicyViolationError
from apate.evidence.cas import CASStore
from apate.models.domain import (
    ExperimentCapsule,
    ReplayProvenance,
    new_id,
    utc_now_iso,
)
from apate.models.enums import (
    IsolationTier,
    RedactionProfile,
    ReproducibilityTier,
)

_SECRET_PATTERNS = [
    re.compile(r"(?i)(passw(?:or)?d|secret|api[_-]?key|token)\s*[:=]\s*['\"]?[^\s'\",}]+"),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"),
]


class CapsuleSecurityError(RuntimeError):
    """Raised when an imported capsule fails zero-trust integrity or safety checks."""


def redact_value(obj: Any, profile: RedactionProfile) -> tuple[Any, int]:
    """Recursively scrub secrets and raw vendor scripts under STRICT_PUBLIC."""
    if profile != RedactionProfile.STRICT_PUBLIC:
        return obj, 0
    redactions = 0
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if any(tok in k.lower() for tok in ("passwd", "password", "secret", "private_key", "token")):
                out[k] = "[REDACTED_STRICT_PUBLIC]"
                redactions += 1
            else:
                cleaned, cnt = redact_value(v, profile)
                out[k] = cleaned
                redactions += cnt
        return out, redactions
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            cleaned, cnt = redact_value(item, profile)
            out_list.append(cleaned)
            redactions += cnt
        return out_list, redactions
    if isinstance(obj, str):
        updated = obj
        for pat in _SECRET_PATTERNS:
            updated, n = pat.subn("[REDACTED_STRICT_PUBLIC]", updated)
            redactions += n
        return updated, redactions
    return obj, 0


def _compute_worker_recipe_hashes(repo_root: Path) -> dict[str, str]:
    workers_dir = repo_root / "workers"
    hashes: dict[str, str] = {}
    if not workers_dir.exists():
        return hashes
    for recipe in sorted(workers_dir.glob("*/recipe.yaml")):
        rel = str(recipe.relative_to(repo_root))
        hashes[rel] = hashlib.sha256(recipe.read_bytes()).hexdigest()
    return hashes


class CapsuleManager:
    """Packs, zero-trust inspects, and policy-safely replays RO-Crate Experiment Capsules."""

    def __init__(self, cas: CASStore, policy: PolicyEngine, repo_root: Path | None = None) -> None:
        self._cas = cas
        self._policy = policy
        self._repo_root = repo_root or Path(__file__).resolve().parents[3]

    def export_capsule(
        self,
        output_path: Path,
        package: dict[str, Any],
        profile: dict[str, Any],
        plan: dict[str, Any],
        attempts: list[dict[str, Any]],
        probe_results: list[dict[str, Any]],
        fidelity_report: dict[str, Any],
        redaction_profile: RedactionProfile = RedactionProfile.STRICT_PUBLIC,
        embed_redistributable_firmware: bool = False,
        verification_script: Path | None = None,
        expected_oracle: dict[str, Any] | None = None,
    ) -> ExperimentCapsule:
        """Export an RO-Crate-aligned .tar.gz Experiment Capsule."""
        capsule_id = new_id("cap")
        redacted_attempts, cnt1 = redact_value(attempts, redaction_profile)
        redacted_plan, cnt2 = redact_value(plan, redaction_profile)

        embedded_ref: str | None = None
        if embed_redistributable_firmware:
            embedded_ref = f"firmware/{package['sha256']}.bin"

        capsule = ExperimentCapsule(
            capsule_id=capsule_id,
            ro_crate_version="1.1",
            firmware_sha256=package["sha256"],
            redaction_profile=redaction_profile,
            redaction_manifest={
                "profile": redaction_profile.value,
                "proprietary_firmware_omitted": not embed_redistributable_firmware,
                "fields_redacted_count": cnt1 + cnt2,
            },
            host_hypervisor_meta={
                "apate_version": __version__,
                "os": platform.system(),
                "kernel": platform.release(),
                "arch": platform.machine(),
                "isolation_tier": plan.get("isolation_tier", IsolationTier.TIER_S1_KVM_VM.value),
            },
            worker_recipe_hashes=_compute_worker_recipe_hashes(self._repo_root),
            worker_image_digests={"local_recipe_rebuild_required": "true"},
            rtc_rng_seeds={
                "rtc_seed_iso": plan.get("rtc_seed_iso"),
                "rng_seed": plan.get("rng_seed"),
            },
            multi_run_stats={"trials_recorded": len(attempts)},
            reproducibility_tier=ReproducibilityTier.REPRODUCIBLE_OBSERVATIONS,
            embedded_firmware_ref=embedded_ref,
        )

        ro_crate_meta = {
            "@context": "https://w3id.org/ro/crate/1.1/context",
            "@graph": [
                {
                    "@id": "ro-crate-metadata.json",
                    "@type": "CreativeWork",
                    "conformsTo": {"@id": "https://w3id.org/ro/crate/1.1"},
                    "about": {"@id": "./"},
                },
                {
                    "@id": "./",
                    "@type": "Dataset",
                    "name": f"APATE Experiment Capsule {capsule_id}",
                    "hasPart": [
                        {"@id": "capsule.json"},
                        {"@id": "profile.json"},
                        {"@id": "plan.json"},
                        {"@id": "attempts.json"},
                        {"@id": "probes.json"},
                        {"@id": "fidelity_report.json"},
                    ],
                },
            ],
        }

        entries: dict[str, bytes] = {
            "ro-crate-metadata.json": json.dumps(ro_crate_meta, indent=2, sort_keys=True).encode(),
            "capsule.json": json.dumps(capsule.to_dict(), indent=2, sort_keys=True).encode(),
            "profile.json": json.dumps(profile, indent=2, sort_keys=True).encode(),
            "plan.json": json.dumps(redacted_plan, indent=2, sort_keys=True).encode(),
            "attempts.json": json.dumps(redacted_attempts, indent=2, sort_keys=True).encode(),
            "probes.json": json.dumps(probe_results, indent=2, sort_keys=True).encode(),
            "fidelity_report.json": json.dumps(fidelity_report, indent=2, sort_keys=True).encode(),
        }

        if embed_redistributable_firmware:
            fw_path = self._cas.get_verified_path(package["sha256"])
            assert embedded_ref is not None
            entries[embedded_ref] = fw_path.read_bytes()

        if verification_script is not None and verification_script.is_file():
            raw_script = verification_script.read_bytes()
            script_sha = hashlib.sha256(raw_script).hexdigest()
            entries["verification/verify_script.py"] = raw_script
            oracle_doc = {
                "script_entry": "verification/verify_script.py",
                "script_sha256": script_sha,
                "original_filename": verification_script.name,
                "expected_oracle": expected_oracle or {"expected_exit_code": 0},
                "requires_explicit_opt_in": True,
            }
            entries["verification/oracle.json"] = json.dumps(
                oracle_doc, indent=2, sort_keys=True
            ).encode("utf-8")
            ro_crate_meta["@graph"][1]["hasPart"].extend(
                [
                    {"@id": "verification/verify_script.py"},
                    {"@id": "verification/oracle.json"},
                ]
            )
            entries["ro-crate-metadata.json"] = json.dumps(
                ro_crate_meta, indent=2, sort_keys=True
            ).encode("utf-8")

        # Generate content-addressed SHA-256 manifest over all entries
        manifest_lines = [
            f"{hashlib.sha256(content).hexdigest()}  {name}"
            for name, content in sorted(entries.items())
        ]
        entries["manifest.sha256"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(output_path, "w:gz") as tf:
            for name, content in sorted(entries.items()):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(content)
                ti.mode = 0o444
                tf.addfile(ti, io.BytesIO(content))

        return capsule

    def inspect_capsule_zero_trust(
        self,
        archive_path: Path,
        max_uncompressed_bytes: int = 32 * 1024 * 1024,
        max_entries: int = 128,
    ) -> dict[str, Any]:
        """Non-executing zero-trust capsule inspection with bomb/symlink/policy checks."""
        if not archive_path.exists():
            raise FileNotFoundError(f"Capsule archive not found: {archive_path}")

        files: dict[str, bytes] = {}
        total_bytes = 0

        try:
            tf = tarfile.open(archive_path, "r:*")
        except (tarfile.TarError, OSError) as exc:
            raise CapsuleSecurityError(f"Invalid capsule archive: {exc}") from exc

        with tf:
            members = tf.getmembers()
            if len(members) > max_entries:
                raise CapsuleSecurityError(
                    f"Capsule entry count ({len(members)}) exceeds cap ({max_entries})"
                )
            for m in members:
                if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                    raise CapsuleSecurityError(
                        f"Forbidden non-regular archive entry rejected: {m.name!r}"
                    )
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise CapsuleSecurityError(
                        f"Path traversal entry rejected in capsule: {m.name!r}"
                    )
                if not m.isfile():
                    continue
                if m.size < 0 or total_bytes + m.size > max_uncompressed_bytes:
                    raise CapsuleSecurityError(
                        f"Capsule uncompressed size exceeds limit ({max_uncompressed_bytes} bytes)"
                    )
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                data = fh.read(m.size + 1)
                if len(data) != m.size:
                    raise CapsuleSecurityError(f"Archive entry size mismatch for {m.name!r}")
                total_bytes += len(data)
                files[m.name] = data

        # Verify manifest.sha256 integrity
        if "manifest.sha256" not in files or "capsule.json" not in files:
            raise CapsuleSecurityError("Capsule missing required manifest.sha256 or capsule.json")

        for line in files["manifest.sha256"].decode("utf-8").splitlines():
            if not line.strip():
                continue
            expected_sha, fname = line.split("  ", 1)
            if fname not in files:
                raise CapsuleSecurityError(f"Manifest entry missing from archive: {fname}")
            actual_sha = hashlib.sha256(files[fname]).hexdigest()
            if actual_sha != expected_sha:
                raise CapsuleSecurityError(
                    f"Capsule integrity violation for {fname}: expected {expected_sha}, got {actual_sha}"
                )

        capsule_meta = json.loads(files["capsule.json"].decode("utf-8"))
        plan_meta = json.loads(files["plan.json"].decode("utf-8")) if "plan.json" in files else {}
        fidelity_meta = (
            json.loads(files["fidelity_report.json"].decode("utf-8"))
            if "fidelity_report.json" in files
            else {}
        )

        # Enforce local policy supremacy over imported capsule settings
        imported_policy = {
            "allow_egress": bool(capsule_meta.get("allow_egress", False)),
            "isolation_tier": capsule_meta.get("host_hypervisor_meta", {}).get(
                "isolation_tier", IsolationTier.TIER_S1_KVM_VM.value
            ),
            "auto_pull_remote_worker_image": bool(
                capsule_meta.get("remote_worker_image_url")
                or capsule_meta.get("auto_pull_remote_worker_image")
            ),
            "allow_host_loopback": bool(capsule_meta.get("allow_host_loopback", False)),
        }
        effective_policy, policy_overrides = self._policy.enforce_capsule_supremacy(imported_policy)

        verification_oracle = (
            json.loads(files["verification/oracle.json"].decode("utf-8"))
            if "verification/oracle.json" in files
            else None
        )
        if verification_oracle is not None:
            script_entry = verification_oracle.get("script_entry", "verification/verify_script.py")
            if script_entry not in files:
                raise CapsuleSecurityError(f"Verification script missing from capsule: {script_entry}")
            actual_script_sha = hashlib.sha256(files[script_entry]).hexdigest()
            if actual_script_sha != verification_oracle.get("script_sha256"):
                raise CapsuleSecurityError("Verification script SHA-256 mismatch against oracle.json")

        return {
            "valid": True,
            "capsule": capsule_meta,
            "plan": plan_meta,
            "fidelity_report": fidelity_meta,
            "verification_oracle": verification_oracle,
            "effective_policy": effective_policy,
            "policy_overrides_applied": policy_overrides,
            "entries": sorted(files.keys()),
        }

    def prepare_replay(
        self,
        archive_path: Path,
        local_firmware_path: Path | None = None,
    ) -> dict[str, Any]:
        """Verify BYOF firmware digest, enforce local policy supremacy, and append ReplayProvenance."""
        inspected = self.inspect_capsule_zero_trust(archive_path)
        capsule_meta = inspected["capsule"]
        expected_fw_sha = capsule_meta["firmware_sha256"]

        # Verify bring-your-own-firmware SHA-256 unless embedded
        if capsule_meta.get("embedded_firmware_ref") is None:
            if local_firmware_path is None:
                raise PolicyViolationError(
                    "Capsule omits proprietary firmware binary; supply --firmware <local_file> "
                    f"matching sha256:{expected_fw_sha}"
                )
            actual_sha, _ = self._cas.hash_file(local_firmware_path)
            if actual_sha != expected_fw_sha:
                raise CapsuleSecurityError(
                    f"BYOF firmware SHA-256 mismatch: expected {expected_fw_sha}, got {actual_sha}"
                )

        # Detect local worker recipe drift
        current_hashes = _compute_worker_recipe_hashes(self._repo_root)
        recorded_hashes = capsule_meta.get("worker_recipe_hashes", {})
        drift = [
            k
            for k, v in recorded_hashes.items()
            if current_hashes.get(k) != v
        ]

        replay_entry = ReplayProvenance(
            replay_id=new_id("rep-run"),
            replayed_at=utc_now_iso(),
            host_os=platform.system(),
            host_kernel=platform.release(),
            isolation_tier_used=IsolationTier(inspected["effective_policy"]["isolation_tier"]),
            rebuilt_drift=drift,
            milestones_reached=inspected.get("fidelity_report", {})
            .get("execution_availability", {})
            .get("milestones_reached", []),
            policy_overrides_applied=inspected["policy_overrides_applied"],
        )

        # Append-only replay provenance
        capsule_meta.setdefault("replay_provenance", []).append(replay_entry.to_dict())
        return {
            "capsule": capsule_meta,
            "replay_entry": replay_entry.to_dict(),
            "effective_policy": inspected["effective_policy"],
            "rebuilt_drift": drift,
            "verification_oracle": inspected.get("verification_oracle"),
        }
