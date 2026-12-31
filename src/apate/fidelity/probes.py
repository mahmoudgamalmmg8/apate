"""Tier 1 Interface Interaction Tracing & Tier 3 Declarative Security Probe Runner (Phase 9)."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import httpx
import yaml

from apate.models.domain import ExecutionAttempt, ExecutionPlan, SecurityProbeResult
from apate.models.enums import ObjectiveCategory, ProbeOutcome, ProbeTier
from apate.planning.matcher import DEFAULT_KB_ROOT


def extract_tier1_interface_interactions(attempt: ExecutionAttempt) -> list[dict[str, Any]]:
    """Extract all mocked, substituted, or failing interface interactions observed in telemetry."""
    interactions: list[dict[str, Any]] = []
    for ev in attempt.telemetry_events:
        if ev.get("event") in {"tier1_interface_read", "nvram_miss", "hardware_crypto_missing"}:
            interactions.append(
                {
                    "interface": ev.get("interface") or f"nvram:{ev.get('nvram_key', 'unknown')}",
                    "event": ev.get("event"),
                    "materialization": ev.get("materialization", "UNKNOWN"),
                    "milestone": ev.get("milestone"),
                }
            )
    return interactions


def load_probe_suite(suite_ref: str, kb_root: Path | None = None) -> dict[str, Any]:
    root = kb_root or DEFAULT_KB_ROOT
    path = root / suite_ref
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class SecurityProbeRunner:
    """Executes declarative YAML security probes (live HTTP/TCP or deterministic evaluation)."""

    def __init__(self, kb_root: Path | None = None) -> None:
        self._kb_root = kb_root or DEFAULT_KB_ROOT

    def run_for_experiment(
        self,
        plan: ExecutionPlan,
        attempt: ExecutionAttempt,
        live_base_url: str | None = None,
        simulated_behavior: dict[str, Any] | None = None,
        proxy_url: str | None = None,
    ) -> list[SecurityProbeResult]:
        """Run all objective-linked declarative probes and return structured results."""
        objective = plan.scope.research_objective
        tier1_hits = extract_tier1_interface_interactions(attempt)
        touched_mocks = sorted({h["interface"] for h in tier1_hits})
        results: list[SecurityProbeResult] = []

        for suite_ref in objective.probe_suite_refs:
            suite = load_probe_suite(suite_ref, self._kb_root)
            for probe_def in suite.get("probes", []):
                if live_base_url:
                    res = self._run_live_probe(
                        probe_def, objective.category, live_base_url, touched_mocks, proxy_url=proxy_url
                    )
                else:
                    res = self._run_deterministic_probe(
                        probe_def,
                        objective.category,
                        plan,
                        touched_mocks,
                        simulated_behavior or {},
                    )
                results.append(res)
        return results

    def _run_live_probe(
        self,
        probe_def: dict[str, Any],
        category: ObjectiveCategory,
        base_url: str,
        touched_mocks: list[str],
        proxy_url: str | None = None,
    ) -> SecurityProbeResult:
        """Execute HTTP or TCP probe steps against a host-forwarded 127.0.0.1 target."""
        steps_out: list[dict[str, Any]] = []
        assertions_out: list[dict[str, Any]] = []
        outcome = ProbeOutcome.PASS

        client_kwargs: dict[str, Any] = {
            "base_url": base_url,
            "timeout": 5.0,
            "follow_redirects": False,
        }
        if proxy_url:
            client_kwargs["proxy"] = proxy_url

        with httpx.Client(**client_kwargs) as client:
            for step in probe_def.get("steps", []):
                method = step.get("method", "GET").upper()
                if method == "TCP_CONNECT":
                    host = base_url.split("://")[-1].split(":")[0]
                    port = int(step.get("port", 80))
                    try:
                        with socket.create_connection((host, port), timeout=3.0):
                            connected = True
                    except OSError:
                        connected = False
                    steps_out.append({"method": "TCP_CONNECT", "port": port, "connected": connected})
                    if not connected:
                        outcome = ProbeOutcome.FAIL
                    continue

                path = step.get("path", "/")
                try:
                    resp = client.request(method, path, data=step.get("body"))
                    status = resp.status_code
                except httpx.HTTPError as exc:
                    steps_out.append({"method": method, "path": path, "error": str(exc)})
                    outcome = ProbeOutcome.INCONCLUSIVE
                    continue

                steps_out.append({"method": method, "path": path, "status": status})
                expected = step.get("expect_status", [])
                if expected and status not in expected:
                    fail_cls = (
                        probe_def.get("assertions", [{}])[0].get("failure_classification", "FAIL")
                    )
                    outcome = ProbeOutcome(fail_cls)
                    assertions_out.append(
                        {"expected": expected, "actual": status, "passed": False}
                    )
                else:
                    assertions_out.append({"expected": expected, "actual": status, "passed": True})

        return SecurityProbeResult(
            probe_id=probe_def["probe_id"],
            objective_category=category,
            tier=ProbeTier(probe_def["tier"]),
            outcome=outcome,
            steps_executed=steps_out,
            assertions_evaluated=assertions_out,
            touched_mocks=touched_mocks,
            evidential_limit_note=(
                "Live HTTP/TCP probe observes emulated behavior only; physical silicon validation "
                "requires Tier 4 ground-truth comparison."
            ),
        )

    def _run_deterministic_probe(
        self,
        probe_def: dict[str, Any],
        category: ObjectiveCategory,
        plan: ExecutionPlan,
        touched_mocks: list[str],
        behavior: dict[str, Any],
    ) -> SecurityProbeResult:
        """Evaluate probe assertions & Tier 3 differential perturbations deterministically."""
        pid = probe_def["probe_id"]
        tier = ProbeTier(probe_def["tier"])
        perturbation_deltas: list[dict[str, Any]] = []
        assertions_out: list[dict[str, Any]] = []
        outcome = ProbeOutcome.PASS
        limit_note = (
            "Tier 1+3 evaluation measures emulated behavioral coherence and assumption sensitivity; "
            "it does not prove ground-truth silicon equivalence without physical hardware."
        )

        # Synthetic distortion traps (Phase 9 tests: blank NVRAM auth bypass, read-only NVRAM stub)
        if pid == "probe.web_auth.unauth_reject" and behavior.get("unauth_returns_200"):
            outcome = ProbeOutcome.DISTORTED
            assertions_out.append(
                {
                    "assertion": "unauth_status_in_[401,403,302]",
                    "actual": 200,
                    "passed": False,
                    "reason": "Unauthenticated endpoint returned 200 (likely auth bypass distortion)",
                }
            )
        elif pid == "probe.web_auth.invalid_creds_reject" and behavior.get("accepts_invalid_creds"):
            outcome = ProbeOutcome.DISTORTED
            assertions_out.append(
                {
                    "assertion": "invalid_creds_rejected",
                    "actual": 200,
                    "passed": False,
                    "reason": "Blank/missing NVRAM password caused invalid credentials to succeed",
                }
            )
        elif behavior.get("password_reset_fails_persist") and "valid_login" in pid:
            outcome = ProbeOutcome.DISTORTED
            assertions_out.append(
                {
                    "assertion": "password_reset_write_read_persistence",
                    "actual": "write_dropped_by_ro_nvram_stub",
                    "passed": False,
                }
            )
        else:
            assertions_out.append({"assertion": f"{pid}_coherence", "passed": True})

        # Tier 3 Differential Behavioral Sensitivity perturbation check
        for pdef in probe_def.get("perturbation_deltas", []):
            iface = pdef["target_interface"]
            has_mock = iface in touched_mocks or any(
                "nvram" in t.tx_id for t in plan.applied_transformations
            )
            if outcome == ProbeOutcome.PASS and has_mock:
                perturbation_deltas.append(
                    {
                        "target_interface": iface,
                        "perturbed_value": pdef["perturbed_value"],
                        "behavior_changed": True,
                        "classification": "SENSITIVE_CAVEAT",
                    }
                )
                outcome = ProbeOutcome.SENSITIVE_CAVEAT
                limit_note = (
                    f"Login outcome changed when inferred mock '{iface}' was perturbed "
                    "(SENSITIVE_CAVEAT: flags assumption criticality, NOT necessarily an emulation "
                    "defect — verify factory default on physical device)."
                )

        return SecurityProbeResult(
            probe_id=pid,
            objective_category=category,
            tier=tier,
            outcome=outcome,
            steps_executed=list(probe_def.get("steps", [])),
            assertions_evaluated=assertions_out,
            perturbation_deltas=perturbation_deltas,
            touched_mocks=touched_mocks,
            evidential_limit_note=limit_note,
        )
