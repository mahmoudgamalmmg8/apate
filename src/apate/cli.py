"""APATE CLI: Easy-to-use, local-first, sandboxed firmware analyzer & rehosting orchestrator."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from apate import __version__
from apate.analysis.extractor import ExtractionOrchestrator
from apate.analysis.profiler import apply_researcher_override
from apate.brokers.network_broker import NetworkBroker
from apate.capsules.manager import CapsuleManager, CapsuleSecurityError
from apate.control.fsm import WorkflowFSM
from apate.control.policy import PolicyEngine, PolicyViolationError
from apate.control.workspace import (
    WorkspacePaths,
    purge_workspace,
    resolve_workspace,
    run_preflight,
)
from apate.evidence.cas import CASIntegrityViolation, CASStore
from apate.evidence.db import ApateDatabase
from apate.execution.adapters import get_builtin_adapters
from apate.execution.shell import InteractiveShellManager
from apate.execution.vm_provider import WatchdogReaper
from apate.fidelity.probes import SecurityProbeRunner
from apate.fidelity.report import build_fidelity_report, render_html_report
from apate.models.domain import (
    ClosureItem,
    ExecutionPlan,
    ExperimentScope,
    FirmwarePackage,
    ResearchObjective,
    Transformation,
    UnmodeledDependency,
    new_id,
    utc_now_iso,
)
from apate.models.enums import (
    AIMode,
    ClosureMaterialization,
    ComponentRole,
    FidelityImpact,
    InputRisk,
    IsolationTier,
    KBNamespace,
    LifecycleState,
    Milestone,
    ObjectiveCategory,
    RedactionProfile,
    UnmodeledStatus,
)
from apate.planning.closure import build_experiment_scope, build_research_objective
from apate.planning.matcher import CapabilityMatcher, load_backend_registry
from apate.recovery.engine import (
    AdaptiveRecoveryEngine,
    load_failure_signatures,
    load_transformations,
)

console = Console()


class ApateContext:
    def __init__(self, workspace: Path | None = None, ensure_dirs: bool = True) -> None:
        self.paths: WorkspacePaths = resolve_workspace(workspace)
        if ensure_dirs:
            self.paths.ensure_dirs()
        self.db = ApateDatabase(self.paths.db_path) if ensure_dirs else None
        self.cas = CASStore(self.paths.cas_dir, self.db) if self.db else None
        kvm_ok = Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK)
        self.policy = PolicyEngine(kvm_available=kvm_ok)
        self.fsm = WorkflowFSM(self.db) if self.db else None


def _reconstruct_plan(plan_dict: dict[str, Any]) -> ExecutionPlan:
    scope_d = plan_dict["scope"]
    obj_d = scope_d["research_objective"]
    objective = ResearchObjective(
        objective_id=obj_d["objective_id"],
        category=ObjectiveCategory(obj_d["category"]),
        required_fidelity_floor=int(obj_d["required_fidelity_floor"]),
        essential_subsystems=list(obj_d["essential_subsystems"]),
        probe_suite_refs=list(obj_d.get("probe_suite_refs", [])),
        target_service_hint=obj_d.get("target_service_hint"),
        forbidden_transformations=list(obj_d.get("forbidden_transformations", [])),
    )
    scope = ExperimentScope(
        scope_id=scope_d["scope_id"],
        research_objective=objective,
        target_component_id=scope_d["target_component_id"],
        execution_closure=[
            ClosureItem(
                component_id=c["component_id"],
                role=ComponentRole(c["role"]),
                materialization=ClosureMaterialization(c["materialization"]),
                blob_ref=c.get("blob_ref"),
                source_tx=c.get("source_tx"),
                note=c.get("note", ""),
            )
            for c in scope_d.get("execution_closure", [])
        ],
        unmodeled_dependencies=[
            UnmodeledDependency(
                component_id=u["component_id"],
                role=ComponentRole(u["role"]),
                unmodeled_status=UnmodeledStatus(u["unmodeled_status"]),
                essential=bool(u.get("essential", False)),
                impact=u.get("impact", ""),
            )
            for u in scope_d.get("unmodeled_dependencies", [])
        ],
        static_only_components=list(scope_d.get("static_only_components", [])),
        rationale=scope_d.get("rationale", ""),
    )
    applied = [
        Transformation(
            tx_id=t["tx_id"],
            version=t["version"],
            activation_evidence_rule=t["activation_evidence_rule"],
            target_component_role=ComponentRole(t["target_component_role"]),
            supported_backends=list(t["supported_backends"]),
            overlay_delta=dict(t["overlay_delta"]),
            validation_probe=t["validation_probe"],
            reversal_method=t["reversal_method"],
            fidelity_impact=FidelityImpact(t["fidelity_impact"]),
            kb_namespace=KBNamespace(t.get("kb_namespace", "GENERAL")),
            known_limitations=t.get("known_limitations", ""),
        )
        for t in plan_dict.get("applied_transformations", [])
    ]
    return ExecutionPlan(
        plan_id=plan_dict["plan_id"],
        package_id=plan_dict["package_id"],
        scope=scope,
        selected_backend_id=plan_dict.get("selected_backend_id"),
        eligible_backends=list(plan_dict.get("eligible_backends", [])),
        eliminated_backends=list(plan_dict.get("eliminated_backends", [])),
        base_config=dict(plan_dict.get("base_config", {})),
        applied_transformations=applied,
        rtc_seed_iso=plan_dict.get("rtc_seed_iso", "2024-01-01T00:00:00+00:00"),
        rng_seed=int(plan_dict.get("rng_seed", 1337)),
        isolation_tier=IsolationTier(
            plan_dict.get("isolation_tier", IsolationTier.TIER_S1_KVM_VM.value)
        ),
        created_at=plan_dict.get("created_at", utc_now_iso()),
    )


def _print_dynamic_cve_table(
    dcve_rep: dict[str, Any],
    report_html_path: Path | None = None,
    limit: int = 20,
) -> None:
    """Render a color-coded terminal table of Dynamic CVE reachability findings."""
    cves = dcve_rep.get("cves", [])
    rt = dcve_rep.get("runtime_inventory", {})
    sockets = rt.get("listening_sockets", [])
    if sockets:
        svc_str = ", ".join(
            f"{s['proto'].upper()}:{s['port']} ({s['exe']})" for s in sockets[:8]
        )
        console.print(f"  [cyan]Live Listening Services:[/cyan] {svc_str}")

    bv = dcve_rep.get("bridge_verification") or {}
    if bv:
        if bv.get("reachable"):
            proxy_note = f" via {bv['via_proxy']}" if bv.get("via_proxy") else ""
            console.print(
                f"  [green]Live Local Bridge Verification ({bv.get('target_url')}{proxy_note}):[/green] "
                f"HTTP {bv.get('http_status')} | {bv.get('body_bytes')} B | "
                f"{bv.get('latency_ms')} ms | Server={bv.get('server_header') or 'none'} | "
                f"Level-2 probes={bv.get('probes_evaluated', 0)}"
            )
        else:
            console.print(
                f"  [yellow]Live Local Bridge Verification ({bv.get('target_url')}):[/yellow] "
                f"no HTTP response ({bv.get('error') or 'no HTTP listener on bridged port'})"
            )

    if not cves:
        console.print("  [dim]No candidate CVEs matched this firmware's SBOM components.[/dim]")
        return

    # Print per-component breakdown so one noisy package never hides other components
    by_comp: dict[tuple[str, str], dict[str, int]] = {}
    for c in cves:
        ck = (str(c.get("component", "")), str(c.get("version", "")))
        st = str(c.get("reachability", "UNKNOWN"))
        slot = by_comp.setdefault(ck, {"exposed": 0, "local": 0, "dormant": 0, "total": 0})
        slot["total"] += 1
        if st in {"VERIFIED_BEHAVIOR", "EXPOSED_NETWORK_SERVICE"}:
            slot["exposed"] += 1
        elif st == "RUNNING_LOCAL_ONLY":
            slot["local"] += 1
        else:
            slot["dormant"] += 1

    comp_parts = []
    for (cname, cver), cnt in sorted(by_comp.items(), key=lambda kv: (-kv[1]["exposed"], -kv[1]["local"], -kv[1]["total"], kv[0])):
        if cnt["exposed"]:
            comp_parts.append(f"[red]{cname} {cver}: {cnt['exposed']} exposed[/red]")
        elif cnt["local"]:
            comp_parts.append(f"[yellow]{cname} {cver}: {cnt['local']} local[/yellow]")
        else:
            comp_parts.append(f"[dim]{cname} {cver}: {cnt['dormant']} dormant[/dim]")
    console.print("  [cyan]Components Matched:[/cyan] " + " | ".join(comp_parts))

    reach_style = {
        "VERIFIED_BEHAVIOR": ("bold red", "VERIFIED"),
        "EXPOSED_NETWORK_SERVICE": ("red", "EXPOSED"),
        "PROBE_INCONCLUSIVE": ("magenta", "PROBE_?"),
        "RUNNING_LOCAL_ONLY": ("yellow", "LOCAL"),
        "LIKELY_BACKPORTED_FIXED": ("green", "FIXED"),
        "INDETERMINATE_NO_BOOT": ("dim", "NO_BOOT"),
        "DORMANT_ON_DISK": ("dim", "DORMANT"),
    }
    sev_style = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "dim",
    }

    shown = cves[:limit]
    tbl = Table(title=f"Dynamic CVE Reachability ({len(shown)} of {len(cves)} findings)")
    tbl.add_column("CVE ID", style="bold cyan", no_wrap=True)
    tbl.add_column("Status", no_wrap=True)
    tbl.add_column("Sev", no_wrap=True)
    tbl.add_column("Component", no_wrap=True)
    tbl.add_column("Port / Daemon")
    tbl.add_column("Summary")

    for c in shown:
        cid = c["cve_id"] + (" [bold red][KEV][/bold red]" if c.get("in_kev") else "")
        reach = c.get("reachability", "UNKNOWN")
        r_sty, r_lbl = reach_style.get(reach, ("white", reach))
        sev = c.get("severity", "MEDIUM")
        cvss = c.get("cvss_score")
        sev_lbl = f"{sev} ({cvss:.1f})" if isinstance(cvss, (int, float)) else sev
        s_sty = sev_style.get(sev, "white")
        comp = f"{c.get('component', '')} {c.get('version', '')}".strip()
        ports = ",".join(str(p) for p in c.get("exposed_ports", [])[:3])
        daemon_name = Path(c["owning_services"][0]).name if c.get("owning_services") else ""
        target_col = f"{ports} ({daemon_name})" if ports and daemon_name else (ports or daemon_name or "-")
        summary = str(c.get("summary") or "").strip().replace("\n", " ")
        if len(summary) > 72:
            summary = summary[:69] + "..."
        tbl.add_row(
            cid,
            f"[{r_sty}]{r_lbl}[/{r_sty}]",
            f"[{s_sty}]{sev_lbl}[/{s_sty}]",
            comp,
            target_col,
            summary or "-",
        )

    console.print(tbl)
    if len(cves) > limit and report_html_path is not None:
        console.print(
            f"  [dim]... and {len(cves) - limit} more CVEs in {report_html_path}[/dim]"
        )


class ApateGroup(click.Group):
    """Click group that routes `./apate <firmware_file> [options]` directly to `auto`
    and organizes `--help` into Everyday, Setup, and Advanced sections."""

    _COMMAND_SECTIONS: list[tuple[str, list[str]]] = [
        ("Everyday Commands", ["auto", "triage", "diff", "cve", "snapshot", "shell"]),
        ("Setup & Maintenance", ["setup", "preflight", "doctor", "purge"]),
        (
            "Advanced / Pipeline Commands",
            ["ingest", "analyze", "profile", "plan", "run", "report", "inspect", "capsule", "worker", "quickstart"],
        ),
    ]

    def resolve_command(
        self, ctx: click.Context, args: list[str]
    ) -> tuple[str | None, click.Command | None, list[str]]:
        if args and args[0] not in self.commands and not args[0].startswith("-"):
            if Path(args[0]).is_file():
                return super().resolve_command(ctx, ["auto", *args])
        return super().resolve_command(ctx, args)

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        listed: set[str] = set()
        limit = formatter.width - 6
        for section_title, names in self._COMMAND_SECTIONS:
            rows: list[tuple[str, str]] = []
            for name in names:
                cmd = self.get_command(ctx, name)
                if cmd is None or cmd.hidden:
                    continue
                listed.add(name)
                rows.append((name, cmd.get_short_help_str(limit=limit)))
            if rows:
                with formatter.section(section_title):
                    formatter.write_dl(rows)
        extras = [
            (n, self.get_command(ctx, n).get_short_help_str(limit=limit))
            for n in self.list_commands(ctx)
            if n not in listed and self.get_command(ctx, n) is not None and not self.get_command(ctx, n).hidden
        ]
        if extras:
            with formatter.section("Other Commands"):
                formatter.write_dl(extras)


@click.group(cls=ApateGroup)
@click.version_option(version=__version__, prog_name="apate")
@click.option(
    "--workspace",
    type=click.Path(path_type=Path),
    default=None,
    help="Bounded APATE workspace directory (defaults to XDG dirs).",
)
@click.pass_context
def main(ctx: click.Context, workspace: Path | None) -> None:
    """APATE — Easy-to-Use, Sandboxed Firmware Analyzer & Emulation Orchestrator.

    Pass a firmware file directly for day-to-day auto mode:

        apate firmware.bin

    Or use explicit subcommands & switches for full control.
    """
    ctx.obj = {"workspace": workspace}


@main.command()
@click.option("--json-out", is_flag=True, help="Emit raw JSON preflight report.")
@click.pass_context
def preflight(ctx: click.Context, json_out: bool) -> None:
    """Read-only host check (KVM, Broker transport, QEMU, disk/RAM, XDG paths)."""
    paths = resolve_workspace(ctx.obj["workspace"])
    report = run_preflight(paths)
    if json_out:
        click.echo(json.dumps(report, indent=2))
        return

    table = Table(title="APATE Read-Only Host Preflight")
    table.add_column("Check", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Detail")
    table.add_column("Manual Remediation")
    for c in report["checks"]:
        color = {"OK": "green", "WARN": "yellow", "MISSING": "red", "INFO": "blue"}.get(
            c["status"], "white"
        )
        table.add_row(
            c["name"], f"[{color}]{c['status']}[/{color}]", c["detail"], c["remediation"] or "-"
        )
    console.print(table)
    console.print(
        f"Tier S1 KVM Ready: [bold]{'YES' if report['tier_s1_kvm_ready'] else 'NO'}[/bold] | "
        f"Default Broker Transport: [bold]{report['broker_transport_default']}[/bold]"
    )


@main.command()
@click.option("--kernels", is_flag=True, default=False, help="Download missing generic rehosting kernels & BusyBox helpers (MIPS/ARM/ARM64).")
@click.option("--check-only", is_flag=True, default=False, help="Only check component status without downloading anything.")
def setup(kernels: bool, check_only: bool) -> None:
    """Audit all APATE components (QEMU, unpackers, kernels, Python deps) and fetch local kernels."""
    import shutil as _shutil
    import subprocess as _subprocess

    repo_root = Path(__file__).resolve().parents[2]
    kdir = repo_root / "workers" / "kernels"

    sys_tools = [
        ("qemu-system-mips", "Full-system MIPS32BE emulation"),
        ("qemu-system-mipsel", "Full-system MIPS32LE emulation"),
        ("qemu-system-arm", "Full-system ARM32 emulation"),
        ("qemu-system-aarch64", "Full-system ARM64 emulation"),
        ("qemu-system-x86_64", "Tier S1 KVM isolation worker VMs"),
        ("qemu-img", "QCOW2 VM snapshots & overlays"),
        ("unsquashfs", "Fast SquashFS extraction (pure-Python fallback included)"),
        ("mke2fs", "Unprivileged ext2 rootfs disk builder"),
    ]
    tbl = Table(title="APATE Component Readiness")
    tbl.add_column("Component", style="cyan")
    tbl.add_column("Status", style="bold")
    tbl.add_column("Purpose")

    missing_sys: list[str] = []
    for tool, desc in sys_tools:
        found = _shutil.which(tool)
        if not found and tool == "mke2fs":
            for cand in ("/sbin/mke2fs", "/usr/sbin/mke2fs", str(Path.home() / "Android/Sdk/platform-tools/mke2fs")):
                if Path(cand).exists():
                    found = cand
                    break
        if found:
            tbl.add_row(tool, "[green]OK[/green]", desc)
        else:
            tbl.add_row(tool, "[yellow]MISSING[/yellow]", desc)
            missing_sys.append(tool)

    kernel_files = [
        ("vmlinux.mipseb.4", "Generic MIPS32BE Linux kernel (GPL-2.0, local)"),
        ("vmlinux.mipsel.4", "Generic MIPS32LE Linux kernel (GPL-2.0, local)"),
        ("zImage.armel", "Generic ARM32 Linux 5.15 kernel (GPL-2.0, local)"),
        ("Image.aarch64", "Generic ARM64 Linux 5.15 kernel (GPL-2.0, local)"),
        ("busybox.mipseb", "Static MIPS32BE BusyBox shell helper"),
        ("busybox.mipsel", "Static MIPS32LE BusyBox shell helper"),
        ("busybox.armel", "Static ARM32 BusyBox shell helper"),
        ("busybox.aarch64", "Static ARM64 BusyBox shell helper"),
    ]
    missing_kernels: list[str] = []
    for kf, desc in kernel_files:
        if (kdir / kf).is_file():
            tbl.add_row(f"kernel:{kf}", "[green]OK[/green]", desc)
        else:
            tbl.add_row(f"kernel:{kf}", "[yellow]MISSING[/yellow]", desc)
            missing_kernels.append(kf)

    console.print(tbl)

    if missing_sys:
        console.print(
            "\n[yellow]Missing system packages[/yellow] (install manually — APATE never runs implicit sudo):\n"
            "  Debian/Ubuntu: [bold]sudo apt-get install -y qemu-system-mips qemu-system-arm qemu-system-x86 qemu-user-static qemu-utils squashfs-tools e2fsprogs curl[/bold]\n"
            "  Fedora:        [bold]sudo dnf install -y qemu-system-mips qemu-system-arm qemu-system-aarch64 qemu-system-x86 qemu-img squashfs-tools e2fsprogs curl[/bold]\n"
            "  Arch:          [bold]sudo pacman -S --needed qemu-full squashfs-tools e2fsprogs curl[/bold]"
        )

    if missing_kernels and not check_only and kernels:
        fetch_sh = kdir / "fetch_kernels.sh"
        if fetch_sh.is_file():
            console.print("\n[cyan]Downloading missing local generic rehosting kernels...[/cyan]")
            _subprocess.run(["bash", str(fetch_sh), str(kdir)], check=True)
    elif missing_kernels:
        console.print(
            "\n[cyan]To download missing generic rehosting kernels locally, run:[/cyan]\n"
            "  ./apate setup --kernels   (or: bash workers/kernels/fetch_kernels.sh)"
        )
    elif not missing_sys:
        console.print("\n[green][READY][/green] All APATE components and local rehosting kernels are installed!")


@main.group()
def worker() -> None:
    """Inspect and locally build pinned Tier S1 worker VM images."""


@worker.command("list")
def worker_list() -> None:
    """List available local worker VM build recipes and upstream licenses."""
    repo_root = Path(__file__).resolve().parents[2]
    workers_dir = repo_root / "workers"
    table = Table(title="APATE Local Worker VM Recipes")
    table.add_column("Worker", style="cyan")
    table.add_column("Quota Profile")
    table.add_column("Upstream Tools & Licenses")
    for recipe_file in sorted(workers_dir.glob("*/recipe.yaml")):
        data = yaml.safe_load(recipe_file.read_text(encoding="utf-8"))
        tools = ", ".join(
            f"{t['name']} ({t['license']})" for t in data.get("upstream_tools", [])
        )
        table.add_row(data["worker_id"], data.get("quota_profile", "-"), tools)
    console.print(table)


@worker.command("build")
@click.argument("worker_name", type=click.Choice(["analysis", "qemu", "penguin", "userspace"]))
def worker_build(worker_name: str) -> None:
    """Display upstream license notices and local build instructions for a worker VM."""
    repo_root = Path(__file__).resolve().parents[2]
    recipe_file = repo_root / "workers" / worker_name / "recipe.yaml"
    if not recipe_file.exists():
        raise click.ClickException(f"Worker recipe not found: {recipe_file}")
    data = yaml.safe_load(recipe_file.read_text(encoding="utf-8"))
    lines = [
        f"[bold]Worker:[/bold] {data['worker_id']} ({data['description']})",
        f"[bold]Quota Profile:[/bold] {data['quota_profile']}",
        "[bold]Upstream Licenses (locally built; never redistributed by APATE):[/bold]",
    ]
    for t in data.get("upstream_tools", []):
        lines.append(f"  - {t['name']}: {t['license']} ({t.get('repo', t.get('package', 'distro'))})")
    build_sh = repo_root / "workers" / worker_name / "build.sh"
    if build_sh.exists():
        lines.append(f"\nRun recipe manually: [cyan]bash {build_sh} --execute[/cyan]")
    console.print(Panel("\n".join(lines), title=f"APATE Worker Build: {worker_name}"))


@main.command()
@click.argument("firmware_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--objective",
    type=click.Choice([c.value for c in ObjectiveCategory], case_sensitive=False),
    default=ObjectiveCategory.WEB_AUTH.value,
    show_default=True,
    help="Security objective driving backend selection and probes.",
)
@click.option(
    "--risk",
    type=click.Choice(["known-benign", "untrusted"], case_sensitive=False),
    default="known-benign",
    show_default=True,
    help="Use 'untrusted' to strictly require a built Tier S1 KVM worker VM.",
)
@click.option(
    "--backend",
    type=click.Choice(["auto", "penguin", "firmenstein", "direct-qemu"], case_sensitive=False),
    default="auto",
    show_default=True,
    help="Auto-select best backend or force a specific backend.",
)
@click.option(
    "--nvram",
    "nvram_overrides",
    multiple=True,
    help="Inject NVRAM key=value overlay (repeatable, e.g. --nvram lan_ipaddr=192.168.1.1).",
)
@click.option("--max-retries", default=5, show_default=True, type=int)
@click.option("--timeout", default=60, show_default=True, type=int)
@click.option(
    "--mode",
    "exec_mode",
    type=click.Choice(["auto", "full-system", "userspace", "simulate"], case_sensitive=False),
    default="auto",
    show_default=True,
    help="Execution mode: auto prefers full-system QEMU VM (live Linux boot sequence).",
)
@click.option("--simulate", is_flag=True, default=False, help="Alias for --mode simulate.")
@click.option(
    "--out-dir",
    type=click.Path(path_type=Path),
    default=Path("reports"),
    show_default=True,
    help="Directory to auto-save HTML/JSON fidelity reports and optional capsules.",
)
@click.option("--export-capsule", is_flag=True, default=False, help="Also export & verify RO-Crate capsule.")
@click.option("--shell", "open_shell", is_flag=True, default=False, help="Launch live emulated BusyBox shell if boot succeeds.")
@click.option("--triage", "run_triage", is_flag=True, default=False, help="Run static Security Analyst Triage (checksec, creds, routes, CycloneDX SBOM).")
@click.option("--dynamic-cve", "dynamic_cve", is_flag=True, default=False, help="Run Dynamic Reachability-Aware CVE Analysis (SBOM + local CVE DB + live VM /proc + automatic local bridge verification).")
@click.option("--cve-db", type=click.Path(path_type=Path), default=None, help="Path to local offline SQLite CVE database (default: ~/.local/share/apate/cve_db.sqlite3).")
@click.option("--probes-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Optional directory of safe non-destructive Level 2 YAML CVE probes.")
@click.option("--watch-sinks", is_flag=True, default=False, help="Enable in-VM Runtime Security Sentinel (watches child exec, sensitive files, outbound sockets).")
@click.option("--expose", "expose_port", type=str, default=None, help="Zero-SLIRP 127.0.0.1 port bridge + PCAP: PORT or HOST:GUEST (e.g. --expose 80 or --expose 18080:80).")
@click.option("--proxy", "proxy_spec", type=str, default=None, help="Local security proxy preset or URL (burp, caido, zap, mitmproxy, or http://127.0.0.1:8080). Auto-enables --expose 80.")
@click.option("--gdb", "gdb_port", type=int, default=None, help="Enable localhost-only QEMU GDB stub on 127.0.0.1:<port> and emit attach_gdb.gdb.")
@click.option("--snapshot", "save_snapshot", is_flag=True, default=False, help="Save post-boot QCOW2 + QMP snapshot (`apate_ready`) for instant reset.")
@click.option("--decryptor", "decryptor_plugins", multiple=True, type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Optional user-supplied vendor decryptor plugin (.py).")
@click.option("--verify-script", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Attach SHA-256-pinned verification script when exporting capsule.")
@click.option("--quiet-boot", is_flag=True, default=False, help="Hide Linux INFO kernel boot lines (loglevel=4 instead of full loglevel=7).")
@click.option(
    "--ai-mode",
    type=click.Choice([m.value for m in AIMode], case_sensitive=False),
    default=AIMode.OFF.value,
    show_default=True,
)
@click.pass_context
def auto(
    ctx: click.Context,
    firmware_file: Path,
    objective: str,
    risk: str,
    backend: str,
    nvram_overrides: tuple[str, ...],
    max_retries: int,
    timeout: int,
    exec_mode: str,
    simulate: bool,
    out_dir: Path,
    export_capsule: bool,
    open_shell: bool,
    run_triage: bool,
    dynamic_cve: bool,
    cve_db: Path | None,
    probes_dir: Path | None,
    watch_sinks: bool,
    expose_port: str | None,
    proxy_spec: str | None,
    gdb_port: int | None,
    save_snapshot: bool,
    decryptor_plugins: tuple[Path, ...],
    verify_script: Path | None,
    quiet_boot: bool,
    ai_mode: str,
) -> None:
    """Automatic end-to-end firmware analysis, configuration, live emulation & reporting.

    Designed for effortless day-to-day use (`apate firmware.bin`) while exposing all
    tweak switches (`--objective`, `--backend`, `--nvram`, `--risk`, `--shell`, etc.).
    """
    import shutil as _shutil
    import subprocess as _subprocess
    import tempfile as _tempfile

    from apate.execution.adapters.direct_qemu import (
        _select_qemu_user_bin,
        build_chroot_qemu_cmd,
        execute_live_qemu_userspace,
        is_userns_chroot_supported,
        prepare_chroot_rootfs,
    )
    from apate.execution.full_system import execute_full_system_malta, find_malta_assets
    from apate.guest.sqfs_lzma import SquashFSv4Reader

    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db and actx.fsm
    input_risk = InputRisk.UNTRUSTED if risk.lower() == "untrusted" else InputRisk.KNOWN_BENIGN

    console.print(
        Panel(
            f"[bold]Target:[/bold] {firmware_file}\n"
            f"[bold]Objective:[/bold] {objective.upper()} | "
            f"[bold]Risk:[/bold] {input_risk.value} | "
            f"[bold]Backend:[/bold] {backend}",
            title="APATE Auto Mode",
        )
    )

    # 1. Ingest into write-once CAS
    digest, size_bytes = actx.cas.put_file(firmware_file, blob_type="original_firmware")
    pkg = FirmwarePackage(
        package_id=new_id("pkg"),
        sha256=digest,
        size_bytes=size_bytes,
        original_filename=firmware_file.name,
        ingested_at=utc_now_iso(),
        cas_blob_ref=digest,
        input_risk=input_risk,
    )
    actx.db.save_package(pkg.to_dict())
    console.print(f"[cyan]Step 1/5 Ingest:[/cyan] {pkg.package_id} (sha256:{digest[:12]}... | {size_bytes:,} B)")

    # 2. Extract & Multi-Component PROV-DM Profile
    orch = ExtractionOrchestrator(actx.cas, actx.policy)
    try:
        profile, _stamps = orch.analyze_package(
            pkg.to_dict(),
            allow_simulated_guest=(input_risk == InputRisk.KNOWN_BENIGN),
            decryptor_plugins=list(decryptor_plugins) if decryptor_plugins else None,
        )
    except (PolicyViolationError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc

    prof_dict = profile.to_dict()
    actx.db.save_profile(prof_dict)

    comp_table = Table(title=f"Step 2/5 Discovered Components ({len(profile.components)})")
    comp_table.add_column("ID", style="cyan")
    comp_table.add_column("Role")
    comp_table.add_column("ISA (Status)")
    comp_table.add_column("Details")
    for c in prof_dict.get("components", []):
        m = c.get("metadata", {})
        details: list[str] = []
        if m.get("linux_banner"):
            details.append(m["linux_banner"][:60])
        if m.get("file_count"):
            details.append(f"{m['file_count']} files ({m.get('extractor_used', 'fs')})")
        if m.get("web_services"):
            details.append(f"services={','.join(m['web_services'][:3])}")
        if m.get("kernel_modules_count"):
            details.append(f"{m['kernel_modules_count']} .ko modules")
        if not details and m.get("uimage_name"):
            details.append(m["uimage_name"])
        comp_table.add_row(
            c["component_id"],
            c["role"],
            f"{c['target_isa']} ({c['target_isa_status']})",
            " | ".join(details) or c["origin_span"],
        )
    console.print(comp_table)

    if profile.blocked_reason:
        console.print(f"[yellow][HALTED][/yellow] {profile.blocked_reason}")
        return

    # 3. Auto-Plan (Objective + Execution Dependency Closure + Backend Selection)
    obj = build_research_objective(ObjectiveCategory(objective.upper()))
    scope = build_experiment_scope(prof_dict, obj)
    matcher = CapabilityMatcher(load_backend_registry(), actx.policy)
    exec_plan = matcher.match_and_plan(pkg.to_dict(), prof_dict, scope)
    if backend.lower() != "auto" and exec_plan.selected_backend_id is not None:
        exec_plan.selected_backend_id = backend.lower()
    for pair in nvram_overrides:
        if "=" in pair:
            k, v = pair.split("=", 1)
            exec_plan.base_config.setdefault("nvram", {})[k.strip()] = v.strip()
    actx.db.save_plan(exec_plan.to_dict())
    console.print(
        f"[cyan]Step 3/5 Plan:[/cyan] {exec_plan.plan_id} | Target={scope.target_component_id} | "
        f"Backend=[bold]{exec_plan.selected_backend_id or 'NONE (INADEQUATE)'}[/bold]"
    )

    # 4. Auto-Configure & Emulate (Full-System Malta Linux VM preferred -> live userspace -> simulate)
    target_comp = next(
        (c for c in prof_dict.get("components", []) if c["component_id"] == scope.target_component_id),
        None,
    )
    target_isa = target_comp["target_isa"] if target_comp else "UNKNOWN"
    target_is_mountable_rootfs = bool(
        target_comp
        and target_comp.get("role") == ComponentRole.LINUX_USERSPACE.value
        and target_comp.get("filesystem_type") in {"squashfs", "tar_rootfs", "jffs2", "ubifs", "cpio"}
        and target_comp.get("metadata", {}).get("unpacked_in_guest", True) is not False
    )
    has_blob = any(item.blob_ref for item in scope.execution_closure)
    malta_assets = find_malta_assets(target_isa)
    effective_mode = "simulate" if simulate else exec_mode.lower()

    can_full_system = (
        effective_mode in {"auto", "full-system"}
        and input_risk == InputRisk.KNOWN_BENIGN
        and exec_plan.selected_backend_id is not None
        and malta_assets is not None
        and has_blob
        and target_is_mountable_rootfs
    )
    can_live_userspace = (
        not can_full_system
        and effective_mode in {"auto", "userspace"}
        and input_risk == InputRisk.KNOWN_BENIGN
        and exec_plan.selected_backend_id is not None
        and _select_qemu_user_bin(target_isa) is not None
        and has_blob
        and target_is_mountable_rootfs
    )

    exp_id = new_id("exp")
    actx.db.create_experiment(
        experiment_id=exp_id,
        package_id=pkg.package_id,
        plan_id=exec_plan.plan_id,
        initial_state=LifecycleState.S1_INTAKE.value,
        now_iso=utc_now_iso(),
        metadata={"mode": f"auto:{effective_mode}", "ai_mode": ai_mode},
    )
    for st in (
        LifecycleState.S2_EXTRACT,
        LifecycleState.S3_DECOMPOSE_PROFILE,
        LifecycleState.S4_DEFINE_OBJECTIVE_SCOPE,
        LifecycleState.S5_MATCH_BACKEND,
    ):
        actx.fsm.transition(exp_id, st, "auto_mode")

    # Pre-compute static triage/SBOM + offline CVE candidates before boot when --dynamic-cve is active
    # so live Level 2 bridge verification can run automatically while the VM is still alive!
    triage_res: dict[str, Any] | None = None
    resolved_cve_db: Path | None = None
    if run_triage or dynamic_cve:
        from apate.analysis.cve_db import default_cve_db_path

        if cve_db is not None:
            resolved_cve_db = cve_db
        elif default_cve_db_path(actx.paths.data_dir).is_file():
            resolved_cve_db = default_cve_db_path(actx.paths.data_dir)
        elif default_cve_db_path().is_file():
            resolved_cve_db = default_cve_db_path()

    if (run_triage or dynamic_cve) and target_is_mountable_rootfs:
        from apate.analysis.triage import run_security_triage_on_blob

        primary_blob = next((i.blob_ref for i in scope.execution_closure if i.blob_ref), None)
        if primary_blob:
            triage_res = run_security_triage_on_blob(
                actx.cas.get_verified_path(primary_blob).read_bytes(),
                pkg.to_dict(),
                cve_db=resolved_cve_db,
            )

    live_probe_cb = None
    if dynamic_cve and not open_shell:
        from apate.analysis.dynamic_cve import (
            correlate_dynamic_cves,
            run_live_bridge_verification,
        )
        from apate.execution.analyst_bridge import resolve_proxy_url

        pre_sbom_cves = (triage_res or {}).get("offline_cve_matches", [])
        eff_proxy_url = resolve_proxy_url(proxy_spec) if proxy_spec else None

        def _live_probe_cb(live_url: str, rt_now: dict[str, Any]) -> dict[str, Any]:
            pre_corr = correlate_dynamic_cves(
                package_meta=pkg.to_dict(),
                sbom_cves=pre_sbom_cves,
                runtime_inventory=rt_now,
                milestones=["M4_INIT_RUNNING", "M6_TARGET_SERVICE_ALIVE"],
            )
            exposed_now = [
                c for c in pre_corr.get("cves", []) if c.get("reachability") == "EXPOSED_NETWORK_SERVICE"
            ]
            has_tcp_listener = any(
                s.get("proto") == "tcp" for s in rt_now.get("listening_sockets", [])
            )
            if not has_tcp_listener:
                return {
                    "bridge_verification": {
                        "target_url": live_url,
                        "via_proxy": eff_proxy_url,
                        "reachable": False,
                        "http_status": None,
                        "error": "no TCP service listening inside VM",
                        "probes_evaluated": 0,
                        "evidence_status": "OBSERVED",
                    },
                    "probe_outcomes": {},
                }
            return run_live_bridge_verification(
                exposed_cves=exposed_now,
                live_base_url=live_url,
                proxy_url=eff_proxy_url,
                probe_dir=probes_dir,
            )

        live_probe_cb = _live_probe_cb

    attempts = []
    probe_results = []
    final_plan = exec_plan

    if exec_plan.selected_backend_id is None:
        actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "no_compatible_backend")
    elif can_full_system:
        assert malta_assets is not None
        for st in (
            LifecycleState.S6_COMPOSE_CONFIG,
            LifecycleState.S7_VALIDATE_PLAN,
            LifecycleState.S8_PROVISION_SANDBOX,
            LifecycleState.S9_EXECUTE_MONITOR,
        ):
            actx.fsm.transition(exp_id, st, "auto_full_system_malta")

        console.print(
            f"[cyan]Step 4/5 Emulate (FULL-SYSTEM LINUX VM):[/cyan] Booting "
            f"[bold]{malta_assets['qemu'].name}[/bold] with generic {malta_assets['machine']} kernel "
            f"[bold]{malta_assets['kernel'].name}[/bold] (256 MiB RAM, `-nic none`, live serial console)..."
        )
        exp_rt = actx.paths.runtime_dir / exp_id
        exp_rt.mkdir(parents=True, exist_ok=True)
        snap_dir = (actx.paths.experiments_dir / "snapshots") if save_snapshot else None
        fs_att = execute_full_system_malta(
            experiment_id=exp_id,
            iteration_idx=0,
            plan=exec_plan,
            cas=actx.cas,
            target_isa=target_isa,
            timeout_sec=min(timeout, 35),
            interactive=open_shell,
            stream_console=True,
            watch_sinks=watch_sinks,
            gdb_port=gdb_port,
            expose_port=expose_port,
            proxy_url=proxy_spec,
            snapshot_dir=snap_dir,
            runtime_dir=exp_rt,
            verbose_boot=not quiet_boot,
            collect_runtime_inventory=dynamic_cve,
            live_probe_callback=live_probe_cb,
        )
        engine = AdaptiveRecoveryEngine(load_failure_signatures(), load_transformations(), max_retries=0)
        matches = engine.match_signatures(fs_att)
        if matches:
            fs_att.failure_sig_id = matches[0][0].sig_id
        attempts = [fs_att]
        actx.db.save_attempt(fs_att.to_dict())

        console.print(
            f"  [green]Full-System Result:[/green] status={fs_att.exit_status} | "
            f"milestones={[m.value for m in fs_att.milestones_reached]} | "
            f"stamps={fs_att.policy_stamps}"
        )
        if fs_att.failure_sig_id:
            console.print(f"  [yellow]Diagnosed Failure Signature:[/yellow] {fs_att.failure_sig_id}")
        if fs_att.telemetry_events:
            ev0 = fs_att.telemetry_events[0]
            if ev0.get("missing_dependency_radar"):
                console.print(
                    f"  [yellow]Missing Dependency Radar ({len(ev0['missing_dependency_radar'])}):[/yellow] "
                    + ", ".join(r["missing_dependency"] for r in ev0["missing_dependency_radar"][:6])
                )
            if ev0.get("sentinel_alerts"):
                console.print(
                    f"  [red]Runtime Sentinel Alerts ({len(ev0['sentinel_alerts'])}):[/red] "
                    + "; ".join(f"{a['alert_type']}: {a['detail']}" for a in ev0["sentinel_alerts"][:4])
                )
            if ev0.get("gdb_bundle"):
                console.print(f"  [cyan]GDB Attach:[/cyan] {ev0['gdb_bundle']['attach_command']}")
            if ev0.get("port_bridge"):
                pb = ev0["port_bridge"]
                console.print(
                    f"  [cyan]Zero-SLIRP Port Bridge ({pb.get('channels', 1)}ch):[/cyan] "
                    f"{pb['host_listen']} -> guest:{pb['guest_port']} "
                    f"(PCAP={pb.get('pcap_path')})"
                )
                if pb.get("proxy_url"):
                    pstate = "LISTENING" if pb.get("proxy_reachable") else "NOT_DETECTED"
                    console.print(
                        f"  [cyan]Security Proxy:[/cyan] {pb['proxy_url']} ({pstate}) | "
                        f"Test: [bold]{pb.get('curl_example')}[/bold]"
                    )
            if ev0.get("snapshot"):
                console.print(f"  [cyan]VM Snapshot:[/cyan] {ev0['snapshot']}")

        if fs_att.exit_status in {
            "FULL_SYSTEM_LIVE_HTTP_VERIFIED",
            "FULL_SYSTEM_SERVICE_ALIVE",
            "FULL_SYSTEM_BOOTED_SHELL_READY",
            "FULL_SYSTEM_INTERACTIVE_SESSION",
        }:
            actx.fsm.transition(exp_id, LifecycleState.S13_VALIDATE_OBJECTIVE, fs_att.exit_status)
            if Milestone.M7_OBJECTIVE_PROBED in fs_att.milestones_reached:
                from apate.models.domain import SecurityProbeResult
                from apate.models.enums import ProbeOutcome, ProbeTier

                pr = SecurityProbeResult(
                    probe_id="probe.vm.live_http_root",
                    objective_category=obj.category,
                    tier=ProbeTier.T1_INTERACTION,
                    outcome=ProbeOutcome.PASS,
                    steps_executed=[{"method": "GET", "url": "http://127.0.0.1:80/"}],
                    assertions_evaluated=[{"assertion": "http_non_empty_response", "passed": True}],
                    evidential_limit_note="Live in-VM HTTP GET on port 80 succeeded; physical silicon validation requires Tier 4.",
                )
                probe_results = [pr]
                actx.db.save_probe_result(exp_id, pr.to_dict())
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, fs_att.exit_status)
        else:
            actx.fsm.transition(exp_id, LifecycleState.S10_DIAGNOSE_FAILURE, fs_att.exit_status)
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, fs_att.exit_status)
    elif can_live_userspace:
        for st in (
            LifecycleState.S6_COMPOSE_CONFIG,
            LifecycleState.S7_VALIDATE_PLAN,
            LifecycleState.S8_PROVISION_SANDBOX,
            LifecycleState.S9_EXECUTE_MONITOR,
        ):
            actx.fsm.transition(exp_id, st, "auto_live_userspace")

        console.print(
            f"[cyan]Step 4/5 Emulate (LIVE):[/cyan] Running real `{_select_qemu_user_bin(target_isa)}` "
            f"for {target_isa} with Tier 1 `-strace` diagnostics..."
        )
        live_att = execute_live_qemu_userspace(
            experiment_id=exp_id,
            iteration_idx=0,
            plan=exec_plan,
            cas=actx.cas,
            target_isa=target_isa,
            timeout_sec=timeout,
        )
        engine = AdaptiveRecoveryEngine(load_failure_signatures(), load_transformations(), max_retries=0)
        matches = engine.match_signatures(live_att)
        if matches:
            live_att.failure_sig_id = matches[0][0].sig_id

        attempts = [live_att]
        actx.db.save_attempt(live_att.to_dict())

        for ev in live_att.telemetry_events:
            rc_color = "green" if ev["returncode"] == 0 else "yellow"
            suffix = " [alive >3s]" if ev.get("alive_until_timeout") else ""
            iso_tag = " [chroot+netns]" if ev.get("chroot_isolated") else ""
            console.print(
                f"  [{rc_color}]EXEC[/{rc_color}] {ev['binary']} {' '.join(ev['args'])} -> "
                f"rc={ev['returncode']}{suffix}{iso_tag}"
            )
            if ev.get("stdout"):
                console.print(f"       stdout: {ev['stdout'].strip()[:140]}")
            if ev["returncode"] != 0 and not ev.get("strace_blockers") and ev.get("stderr"):
                first_err = ev["stderr"].strip().splitlines()[0][:160]
                console.print(f"       [yellow]stderr:[/yellow] {first_err}")
            for blk in ev.get("strace_blockers", [])[:4]:
                console.print(f"       [yellow]strace blocker:[/yellow] {blk}")

        if live_att.failure_sig_id:
            console.print(f"  [yellow]Diagnosed Failure Signature:[/yellow] {live_att.failure_sig_id}")

        if live_att.exit_status in {"LIVE_DAEMON_RUNNING", "LIVE_USERSPACE_SUCCESS", "LIVE_SHELL_OK_DAEMON_BLOCKED"}:
            actx.fsm.transition(exp_id, LifecycleState.S13_VALIDATE_OBJECTIVE, live_att.exit_status)
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, live_att.exit_status)
        else:
            actx.fsm.transition(exp_id, LifecycleState.S10_DIAGNOSE_FAILURE, live_att.exit_status)
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, live_att.exit_status)
    elif effective_mode == "simulate":
        console.print("[cyan]Step 4/5 Emulate (Simulated Harness):[/cyan] Running deterministic recovery & probes...")
        for st in (
            LifecycleState.S6_COMPOSE_CONFIG,
            LifecycleState.S7_VALIDATE_PLAN,
            LifecycleState.S8_PROVISION_SANDBOX,
            LifecycleState.S9_EXECUTE_MONITOR,
        ):
            actx.fsm.transition(exp_id, st, "auto_simulate")
        adapter = get_builtin_adapters()[exec_plan.selected_backend_id]
        exp_rt = actx.paths.runtime_dir / exp_id
        exp_rt.mkdir(parents=True, exist_ok=True)
        engine = AdaptiveRecoveryEngine(load_failure_signatures(), load_transformations(), max_retries=max_retries)
        rec = engine.run_with_recovery(
            experiment_id=exp_id,
            initial_plan=exec_plan,
            adapter=adapter,
            cas=actx.cas,
            runtime_dir=exp_rt,
            timeout_sec=timeout,
            allow_simulated_execution=True,
        )
        final_plan = rec.final_plan
        attempts = rec.attempts
        for a in attempts:
            actx.db.save_attempt(a.to_dict())
        if rec.reached_m6:
            actx.fsm.transition(exp_id, LifecycleState.S13_VALIDATE_OBJECTIVE, "auto_probes")
            probe_results = SecurityProbeRunner().run_for_experiment(final_plan, attempts[-1])
            for pr in probe_results:
                actx.db.save_probe_result(exp_id, pr.to_dict())
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "probes_ok")
        else:
            actx.fsm.transition(exp_id, LifecycleState.S10_DIAGNOSE_FAILURE, rec.stop_reason)
            actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, rec.stop_reason)
    else:
        if not target_is_mountable_rootfs:
            reason_msg = (
                f"Target component {scope.target_component_id} "
                f"(role={target_comp.get('role') if target_comp else 'NONE'}, "
                f"fs={target_comp.get('filesystem_type') if target_comp else None}) "
                "is not an unpacked Linux rootfs (e.g., kernel-only, raw flash, or unsupported filesystem)."
            )
        else:
            reason_msg = (
                f"No live full-system kernel or qemu-user emulator available for target "
                f"ISA={target_isa!r} (pass `--simulate` for dry-run)."
            )
        console.print(f"[yellow]Step 4/5 Emulate Skipped (Honest Refusal):[/yellow] {reason_msg}")
        actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "no_live_emulator_for_isa")

    # 5. Fidelity Report + Optional Capsule + Optional Live Interactive Shell
    rep = build_fidelity_report(exp_id, prof_dict, final_plan, attempts, probe_results)
    actx.db.save_fidelity_report(rep.to_dict())
    actx.fsm.transition(exp_id, LifecycleState.S15_CAPSULE_TEARDOWN, "auto_complete")

    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in firmware_file.stem)
    html_path = out_dir / f"{safe_stem}_auto_report.html"
    json_path = out_dir / f"{safe_stem}_auto_report.json"
    html_path.write_text(render_html_report(rep.to_dict()), encoding="utf-8")
    json_path.write_text(json.dumps(rep.to_dict(), indent=2), encoding="utf-8")

    ms_reached = rep.execution_availability.get("milestones_reached", [])
    v_val = rep.adequacy_verdict.value
    if v_val in {"ADEQUATE", "ADEQUATE_WITH_CAVEATS"}:
        v_note = "VM booted & target service responded live"
    elif "M6_TARGET_SERVICE_ALIVE" in ms_reached:
        v_note = "VM booted & daemon alive; no HTTP response on port 80"
    elif "M4_INIT_RUNNING" in ms_reached:
        v_note = "VM & Linux shell booted cleanly; no stock web daemon started automatically"
    else:
        v_note = "Emulation did not boot; see extracted components & triage output"

    console.print(
        f"\n[cyan]Step 5/5 Report:[/cyan] Verdict=[bold]{v_val}[/bold] "
        f"[dim]({v_note})[/dim] | Milestones={ms_reached}"
    )
    console.print(f"  HTML Report: [green]{html_path}[/green]")
    console.print(f"  JSON Report: [green]{json_path}[/green]")

    if run_triage and triage_res is not None:
        from apate.analysis.triage import render_triage_html

        t_json = out_dir / f"{safe_stem}_triage.json"
        t_html = out_dir / f"{safe_stem}_triage.html"
        t_json.write_text(json.dumps(triage_res, indent=2), encoding="utf-8")
        t_html.write_text(render_triage_html(triage_res), encoding="utf-8")
        ts = triage_res["summary"]
        console.print(
            f"  [cyan]Security Triage:[/cyan] net_bins={ts['network_facing_binaries']} "
            f"(no_nx={ts['network_binaries_missing_nx']}, no_pie={ts['network_binaries_missing_pie']}) | "
            f"high_risk_routes={ts['high_risk_web_routes']} | keys={ts['private_keys_found']} | "
            f"sbom={ts['sbom_components_count']} -> [green]{t_html}[/green]"
        )

    if dynamic_cve:
        from apate.analysis.dynamic_cve import correlate_dynamic_cves, render_dynamic_cve_html

        rt_inv: dict[str, Any] = {
            "collected": False,
            "processes": [],
            "listening_sockets": [],
            "loaded_libs_by_pid": {},
            "banners": [],
        }
        bridge_ver: dict[str, Any] | None = None
        live_outcomes: dict[str, dict[str, Any]] | None = None
        if attempts and attempts[0].telemetry_events:
            ev0_rt = attempts[0].telemetry_events[0]
            if isinstance(ev0_rt.get("runtime_inventory"), dict):
                rt_inv = ev0_rt["runtime_inventory"]
            lb_res = ev0_rt.get("live_bridge_probe_results")
            if isinstance(lb_res, dict):
                bridge_ver = lb_res.get("bridge_verification")
                live_outcomes = lb_res.get("probe_outcomes")

        sbom_cves = (triage_res or {}).get("offline_cve_matches", [])
        dcve_rep = correlate_dynamic_cves(
            package_meta=pkg.to_dict(),
            sbom_cves=sbom_cves,
            runtime_inventory=rt_inv,
            milestones=rep.execution_availability.get("milestones_reached", []),
            probe_outcomes=live_outcomes,
            bridge_verification=bridge_ver,
        )
        dc_json = out_dir / f"{safe_stem}_dynamic_cve.json"
        dc_html = out_dir / f"{safe_stem}_dynamic_cve.html"
        dc_json.write_text(json.dumps(dcve_rep, indent=2), encoding="utf-8")
        dc_html.write_text(render_dynamic_cve_html(dcve_rep), encoding="utf-8")
        ds = dcve_rep["summary"]
        console.print(
            f"  [cyan]Dynamic CVE Analysis:[/cyan] "
            f"exposed=[bold red]{ds['verified_behavior'] + ds['exposed_network_service']}[/bold red] | "
            f"local_running=[yellow]{ds['running_local_only']}[/yellow] | "
            f"dormant_filtered=[dim]{ds['dormant_on_disk']}[/dim] | "
            f"total_static={ds['static_candidates_total']} | "
            f"live_ports={ds['listening_ports_observed']} -> [green]{dc_html}[/green]"
        )
        _print_dynamic_cve_table(dcve_rep, report_html_path=dc_html)
        if resolved_cve_db is None or not resolved_cve_db.is_file():
            console.print(
                "  [yellow]Tip:[/yellow] No local offline CVE DB found yet. "
                "Run [bold]./apate cve sync[/bold] once to populate Debian Security Tracker + CISA KEV locally."
            )

    if export_capsule:
        cap_path = out_dir / f"{safe_stem}_auto.capsule.tar.gz"
        mgr = CapsuleManager(actx.cas, actx.policy)
        cap = mgr.export_capsule(
            output_path=cap_path,
            package=pkg.to_dict(),
            profile=prof_dict,
            plan=final_plan.to_dict(),
            attempts=[a.to_dict() for a in attempts],
            probe_results=[p.to_dict() for p in probe_results],
            fidelity_report=rep.to_dict(),
            verification_script=verify_script,
        )
        actx.db.save_capsule(cap.to_dict(), experiment_id=exp_id, archive_path=str(cap_path))
        console.print(f"  RO-Crate Capsule: [green]{cap_path}[/green]")

    if open_shell and can_live_userspace:
        qemu_bin = _select_qemu_user_bin(target_isa)
        primary_blob = next((i.blob_ref for i in scope.execution_closure if i.blob_ref), None)
        if qemu_bin and primary_blob:
            if not is_userns_chroot_supported():
                raise click.ClickException(
                    "Refusing to open an unchrooted shell that would expose host files: "
                    "`unshare -Urn chroot` is unavailable in this environment."
                )
            blob_bytes = actx.cas.get_verified_path(primary_blob).read_bytes()
            with _tempfile.TemporaryDirectory(prefix="apate-shell-") as td:
                rdir = Path(td) / "rootfs"
                if blob_bytes[:4] == b"hsqs":
                    unsquash = _shutil.which("unsquashfs")
                    sqf = Path(td) / "r.sqfs"
                    sqf.write_bytes(blob_bytes)
                    if unsquash:
                        _subprocess.run(
                            [unsquash, "-no-progress", "-no-xattrs", "-ignore-errors", "-no-exit-code", "-d", str(rdir), str(sqf)],
                            capture_output=True, check=False,
                        )
                    if not rdir.exists() or not any(rdir.iterdir()):
                        if rdir.exists():
                            _shutil.rmtree(rdir)
                        SquashFSv4Reader(blob_bytes).extract_to(rdir)
                bb = rdir / "bin/busybox"
                if bb.exists():
                    prepare_chroot_rootfs(rdir, qemu_bin)
                    shell_cmd = build_chroot_qemu_cmd(
                        rdir, "/bin/busybox", ["sh"], use_strace=False, isolate_net=True
                    )
                    shell_env = {
                        "HOME": "/root",
                        "PATH": "/bin:/sbin:/usr/bin:/usr/sbin",
                        "TERM": os.environ.get("TERM", "xterm"),
                        "PS1": f"(apate:{target_isa}) \\w # ",
                    }
                    console.print(
                        f"[green]Launching CHROOTED + NETNS-ISOLATED live {target_isa} BusyBox shell "
                        "(root=/ is firmware rootfs only; zero host files; type 'exit' to leave)...[/green]"
                    )
                    _subprocess.run(shell_cmd, env=shell_env, check=False)
                else:
                    console.print("[yellow]No /bin/busybox found in unpacked rootfs for interactive shell.[/yellow]")


@main.command()
@click.argument("firmware_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--risk",
    type=click.Choice(["untrusted", "known-benign"], case_sensitive=False),
    default="untrusted",
    show_default=True,
    help="Input risk classification governing mandatory isolation tier.",
)
@click.pass_context
def ingest(ctx: click.Context, firmware_file: Path, risk: str) -> None:
    """Hash and store a firmware image write-once into local CAS."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db
    input_risk = InputRisk.KNOWN_BENIGN if risk.lower() == "known-benign" else InputRisk.UNTRUSTED
    digest, size_bytes = actx.cas.put_file(firmware_file, blob_type="original_firmware")
    pkg = FirmwarePackage(
        package_id=new_id("pkg"),
        sha256=digest,
        size_bytes=size_bytes,
        original_filename=firmware_file.name,
        ingested_at=utc_now_iso(),
        cas_blob_ref=digest,
        input_risk=input_risk,
    )
    actx.db.save_package(pkg.to_dict())
    console.print(
        f"[green][OK][/green] Ingested [bold]{pkg.package_id}[/bold] "
        f"(sha256:{digest[:12]}... | {size_bytes} bytes | Risk: {input_risk.value} | CAS write-once)"
    )


@main.command()
@click.argument("package_id")
@click.option(
    "--local-sandbox",
    is_flag=True,
    help="Use in-process guest analysis pipeline via ArtifactBroker (for offline/benign runs).",
)
@click.pass_context
def analyze(ctx: click.Context, package_id: str, local_sandbox: bool) -> None:
    """Extract, decompose components, and build a PROV-DM FirmwareProfile."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db
    pkg = actx.db.get_package(package_id)
    if not pkg:
        raise click.ClickException(f"Unknown package_id: {package_id}")

    orch = ExtractionOrchestrator(actx.cas, actx.policy)
    try:
        profile, stamps = orch.analyze_package(pkg, allow_simulated_guest=local_sandbox)
    except (PolicyViolationError, RuntimeError, CASIntegrityViolation) as exc:
        raise click.ClickException(str(exc)) from exc

    actx.db.save_profile(profile.to_dict())
    console.print(
        f"[green][OK][/green] Profiled [bold]{package_id}[/bold] -> {profile.profile_id} "
        f"({len(profile.components)} components, {len(profile.evidence_records)} evidence records)"
    )
    if profile.blocked_reason:
        console.print(f"[yellow][HALTED][/yellow] Blocked at Level 1: {profile.blocked_reason}")
    if stamps:
        console.print(f"[dim]Policy stamps: {', '.join(stamps)}[/dim]")


@main.group()
def profile() -> None:
    """Inspect or append researcher overrides to a FirmwareProfile."""


@profile.command("show")
@click.argument("package_id")
@click.option("--component", "component_id", default=None, help="Filter to a specific component.")
@click.option("--show-conflicts", is_flag=True, help="Highlight CONTRADICTED evidence records.")
@click.pass_context
def profile_show(
    ctx: click.Context, package_id: str, component_id: str | None, show_conflicts: bool
) -> None:
    """Display multi-component FirmwareProfile, EvidenceStatus, and dependency edges."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    prof = actx.db.get_latest_profile(package_id)
    if not prof:
        raise click.ClickException(f"No profile found for package {package_id}; run `apate analyze` first.")

    table = Table(title=f"FirmwareProfile {prof['profile_id']} ({package_id})")
    table.add_column("Component ID", style="cyan")
    table.add_column("Role")
    table.add_column("Target ISA")
    table.add_column("EvidenceStatus")
    table.add_column("FS / Span")
    for c in prof.get("components", []):
        if component_id and c["component_id"] != component_id:
            continue
        table.add_row(
            c["component_id"],
            c["role"],
            c["target_isa"],
            c["target_isa_status"],
            c.get("filesystem_type") or c["origin_span"],
        )
    console.print(table)

    if prof.get("component_edges"):
        console.print("[bold]Component Dependency Edges:[/bold]")
        for e in prof["component_edges"]:
            console.print(
                f"  {e['source_component_id']} --[{e['relation']}]--> {e['target_component_id']}"
            )

    if show_conflicts:
        conflicts = [
            ev for ev in prof.get("evidence_records", []) if ev["evidence_status"] == "CONTRADICTED"
        ]
        console.print(f"[bold]Conflicting Evidence Records:[/bold] {len(conflicts)}")
        for ev in conflicts:
            console.print(f"  - {ev['evidence_id']} ({ev['component_id']}.{ev['claim_key']}={ev['claim_value']})")


@profile.command("override")
@click.argument("package_id")
@click.option("--component", "component_id", required=True)
@click.option("--claim", "claim_key", required=True)
@click.option("--value", "claim_value", required=True)
@click.option("--reason", required=True)
@click.pass_context
def profile_override(
    ctx: click.Context,
    package_id: str,
    component_id: str,
    claim_key: str,
    claim_value: str,
    reason: str,
) -> None:
    """Append a RESEARCHER_OVERRIDE record without mutating historical evidence."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    prof = actx.db.get_latest_profile(package_id)
    if not prof:
        raise click.ClickException(f"No profile found for {package_id}")
    updated = apply_researcher_override(prof, component_id, claim_key, claim_value, reason)
    actx.db.save_profile(updated)
    console.print(
        f"[green][OK][/green] Appended RESEARCHER_OVERRIDE for {component_id}.{claim_key}={claim_value} "
        "(stamps MANUAL_OVERRIDE_USED)"
    )


@main.command()
@click.argument("package_id")
@click.option(
    "--objective",
    type=click.Choice([c.value for c in ObjectiveCategory], case_sensitive=False),
    default=ObjectiveCategory.WEB_AUTH.value,
    show_default=True,
)
@click.option("--target", "target_component_id", default=None, help="Explicit primary target component ID.")
@click.pass_context
def plan(
    ctx: click.Context,
    package_id: str,
    objective: str,
    target_component_id: str | None,
) -> None:
    """Build Execution Dependency Closure and match eligible execution backends."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    pkg = actx.db.get_package(package_id)
    prof = actx.db.get_latest_profile(package_id)
    if not pkg or not prof:
        raise click.ClickException(f"Package/profile missing for {package_id}; ingest & analyze first.")

    obj = build_research_objective(ObjectiveCategory(objective.upper()))
    scope = build_experiment_scope(prof, obj, target_component_id=target_component_id)
    backends = load_backend_registry()
    matcher = CapabilityMatcher(backends, actx.policy)
    exec_plan = matcher.match_and_plan(pkg, prof, scope)
    actx.db.save_plan(exec_plan.to_dict())

    console.print(f"[green][OK][/green] Created Plan [bold]{exec_plan.plan_id}[/bold]")
    console.print(f"  Objective: {obj.category.value} | Primary Target: {scope.target_component_id}")
    console.print(
        f"  Selected Backend: [bold cyan]{exec_plan.selected_backend_id or 'NONE (INADEQUATE/STATIC)'}[/bold cyan]"
    )
    for item in scope.execution_closure:
        console.print(f"  Closure: {item.materialization.value}({item.component_id} [{item.role.value}])")
    for dep in scope.unmodeled_dependencies:
        console.print(
            f"  Unmodeled: {dep.component_id} ({dep.unmodeled_status.value} | {dep.impact})"
        )
    if exec_plan.eliminated_backends:
        for elim in exec_plan.eliminated_backends:
            console.print(f"  [dim]Eliminated {elim['backend_id']}: {'; '.join(elim['reasons'])}[/dim]")


@main.command()
@click.argument("plan_id")
@click.option("--max-retries", default=5, show_default=True, type=int)
@click.option("--timeout", default=900, show_default=True, type=int)
@click.option("--simulate", is_flag=True, help="Run deterministic execution harness (no built QCOW2 needed).")
@click.option(
    "--live-userspace",
    is_flag=True,
    help="Run LIVE qemu-*-static execution on KNOWN_BENIGN extracted rootfs binaries.",
)
@click.option("--keep-alive", is_flag=True, help="Record interactive lease at S12 before teardown.")
@click.option(
    "--ai-mode",
    type=click.Choice([m.value for m in AIMode], case_sensitive=False),
    default=AIMode.OFF.value,
    show_default=True,
)
@click.pass_context
def run(
    ctx: click.Context,
    plan_id: str,
    max_retries: int,
    timeout: int,
    simulate: bool,
    live_userspace: bool,
    keep_alive: bool,
    ai_mode: str,
) -> None:
    """Execute an ExecutionPlan with single-delta recovery, security probes, and Fidelity Report."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db and actx.cas and actx.fsm
    plan_dict = actx.db.get_plan(plan_id)
    if not plan_dict:
        raise click.ClickException(f"Unknown plan_id: {plan_id}")
    pkg = actx.db.get_package(plan_dict["package_id"])
    prof = actx.db.get_latest_profile(plan_dict["package_id"])
    assert pkg and prof

    exec_plan = _reconstruct_plan(plan_dict)
    exp_id = new_id("exp")
    actx.db.create_experiment(
        experiment_id=exp_id,
        package_id=pkg["package_id"],
        plan_id=plan_id,
        initial_state=LifecycleState.S1_INTAKE.value,
        now_iso=utc_now_iso(),
        metadata={"ai_mode": ai_mode, "keep_alive": keep_alive},
    )
    for st in (
        LifecycleState.S2_EXTRACT,
        LifecycleState.S3_DECOMPOSE_PROFILE,
        LifecycleState.S4_DEFINE_OBJECTIVE_SCOPE,
        LifecycleState.S5_MATCH_BACKEND,
    ):
        actx.fsm.transition(exp_id, st, "plan_loaded")

    attempts = []
    probe_results = []
    final_plan = exec_plan

    if exec_plan.selected_backend_id is None:
        actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "no_compatible_backend")
    else:
        for st in (
            LifecycleState.S6_COMPOSE_CONFIG,
            LifecycleState.S7_VALIDATE_PLAN,
            LifecycleState.S8_PROVISION_SANDBOX,
            LifecycleState.S9_EXECUTE_MONITOR,
        ):
            actx.fsm.transition(exp_id, st, "execution_started")

        adapters = get_builtin_adapters()
        adapter = adapters[exec_plan.selected_backend_id]
        exp_runtime = actx.paths.runtime_dir / exp_id
        exp_runtime.mkdir(parents=True, exist_ok=True)
        local_kb = actx.paths.experiments_dir / exp_id / "local"

        if live_userspace:
            from apate.execution.adapters.direct_qemu import execute_live_qemu_userspace

            try:
                actx.policy.authorize_operation(
                    operation="dynamic_qemu_user",
                    input_risk=InputRisk(pkg["input_risk"]),
                    requested_tier=IsolationTier.TIER_S2_ROOTLESS_CONTAINER_BENIGN_ONLY,
                )
            except PolicyViolationError as exc:
                actx.fsm.transition(exp_id, LifecycleState.TERMINATED_ABORTED, str(exc))
                raise click.ClickException(str(exc)) from exc

            target_comp = next(
                (
                    c
                    for c in prof.get("components", [])
                    if c["component_id"] == exec_plan.scope.target_component_id
                ),
                None,
            )
            target_isa = target_comp["target_isa"] if target_comp else "UNKNOWN"
            try:
                live_att = execute_live_qemu_userspace(
                    experiment_id=exp_id,
                    iteration_idx=0,
                    plan=exec_plan,
                    cas=actx.cas,
                    target_isa=target_isa,
                    timeout_sec=timeout,
                )
            except RuntimeError as exc:
                actx.fsm.transition(exp_id, LifecycleState.TERMINATED_ERROR, str(exc))
                raise click.ClickException(str(exc)) from exc

            # Classify real failure telemetry if M6 was not reached
            engine = AdaptiveRecoveryEngine(
                signatures=load_failure_signatures(),
                transformations=load_transformations(local_kb_dir=local_kb),
                max_retries=0,
            )
            matches = engine.match_signatures(live_att)
            if matches:
                live_att.failure_sig_id = matches[0][0].sig_id

            attempts = [live_att]
            actx.db.save_attempt(live_att.to_dict())
            if live_att.exit_status == "LIVE_USERSPACE_SUCCESS":
                actx.fsm.transition(exp_id, LifecycleState.S13_VALIDATE_OBJECTIVE, "live_exec_ok")
                actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "live_userspace_done")
            else:
                actx.fsm.transition(
                    exp_id, LifecycleState.S10_DIAGNOSE_FAILURE, live_att.exit_status
                )
                actx.fsm.transition(
                    exp_id, LifecycleState.S14_FIDELITY_REPORT, live_att.failure_sig_id or live_att.exit_status
                )
        else:
            engine = AdaptiveRecoveryEngine(
                signatures=load_failure_signatures(),
                transformations=load_transformations(local_kb_dir=local_kb),
                max_retries=max_retries,
            )
            try:
                rec = engine.run_with_recovery(
                    experiment_id=exp_id,
                    initial_plan=exec_plan,
                    adapter=adapter,
                    cas=actx.cas,
                    runtime_dir=exp_runtime,
                    timeout_sec=timeout,
                    allow_simulated_execution=simulate,
                )
            except RuntimeError as exc:
                actx.fsm.transition(exp_id, LifecycleState.TERMINATED_ERROR, str(exc))
                raise click.ClickException(str(exc)) from exc

            final_plan = rec.final_plan
            attempts = rec.attempts
            for att in attempts:
                actx.db.save_attempt(att.to_dict())

            if rec.reached_m6:
                if keep_alive:
                    actx.fsm.transition(exp_id, LifecycleState.S12_INTERACTIVE_WORKSPACE, "keep_alive")
                actx.fsm.transition(exp_id, LifecycleState.S13_VALIDATE_OBJECTIVE, "running_probes")
                runner = SecurityProbeRunner()
                probe_results = runner.run_for_experiment(final_plan, attempts[-1])
                for pr in probe_results:
                    actx.db.save_probe_result(exp_id, pr.to_dict())
                actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, "probes_complete")
            else:
                actx.fsm.transition(exp_id, LifecycleState.S10_DIAGNOSE_FAILURE, rec.stop_reason)
                actx.fsm.transition(exp_id, LifecycleState.S14_FIDELITY_REPORT, rec.stop_reason)

    report = build_fidelity_report(exp_id, prof, final_plan, attempts, probe_results)
    actx.db.save_fidelity_report(report.to_dict())
    actx.db.save_plan(final_plan.to_dict())
    actx.fsm.transition(exp_id, LifecycleState.S15_CAPSULE_TEARDOWN, "report_emitted")

    console.print(f"[green][OK][/green] Experiment [bold]{exp_id}[/bold] completed")
    console.print(
        f"  Adequacy Verdict [{report.objective_category.value}]: "
        f"[bold]{report.adequacy_verdict.value}[/bold]"
    )
    for c in report.caveats:
        console.print(f"  [yellow]- Caveat:[/yellow] {c}")
    console.print(f"  Inspect report: [cyan]apate report {exp_id}[/cyan]")
    console.print(f"  Export capsule: [cyan]apate capsule export {exp_id}[/cyan]")


@main.command()
@click.argument("experiment_id")
@click.option("--forward-port", "forward_ports", multiple=True, type=int)
@click.pass_context
def shell(ctx: click.Context, experiment_id: str, forward_ports: tuple[int, ...]) -> None:
    """Open an ANSI-sanitized brokered workspace session & localhost port-forward."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    exp = actx.db.get_experiment(experiment_id)
    if not exp:
        raise click.ClickException(f"Unknown experiment_id: {experiment_id}")
    plan_dict = actx.db.get_plan(exp["plan_id"]) if exp["plan_id"] else None
    backend_id = plan_dict.get("selected_backend_id", "none") if plan_dict else "none"
    mgr = InteractiveShellManager(NetworkBroker())
    handle = mgr.open_session(
        experiment_id=experiment_id,
        backend_id=backend_id or "none",
        forward_ports=list(forward_ports),
    )
    console.print(
        f"[green][OK][/green] Shell handle prepared for [bold]{experiment_id}[/bold] "
        f"(backend={handle.backend_id}, transport={handle.transport}, ANSI sanitizer=ON)"
    )
    mgr.close_session(handle)


@main.command()
@click.argument("experiment_id")
@click.option("--failures", is_flag=True)
@click.option("--telemetry", is_flag=True)
@click.option("--probes", is_flag=True)
@click.pass_context
def inspect(
    ctx: click.Context, experiment_id: str, failures: bool, telemetry: bool, probes: bool
) -> None:
    """Inspect experiment FSM history, recovery attempts, telemetry, and probes."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    exp = actx.db.get_experiment(experiment_id)
    if not exp:
        raise click.ClickException(f"Unknown experiment_id: {experiment_id}")

    attempts = actx.db.get_attempts(experiment_id)
    probe_res = actx.db.get_probe_results(experiment_id)
    console.print(
        f"Experiment [bold]{experiment_id}[/bold] | State: {exp['current_state']} | "
        f"Attempts: {len(attempts)} | Probes: {len(probe_res)}"
    )
    if failures or (not telemetry and not probes):
        for a in attempts:
            console.print(
                f"  Attempt #{a['iteration_idx']}: status={a['exit_status']} "
                f"tx={a.get('applied_tx_id') or '-'} rollback={a.get('rollback_performed')} "
                f"milestones={a.get('milestones_reached')}"
            )
    if telemetry:
        for a in attempts:
            for ev in a.get("telemetry_events", []):
                console.print(f"  [{a['iteration_idx']}] {json.dumps(ev)}")
    if probes:
        for pr in probe_res:
            console.print(
                f"  Probe {pr['probe_id']}: [bold]{pr['outcome']}[/bold] — {pr.get('evidential_limit_note')}"
            )


@main.command()
@click.argument("experiment_id")
@click.option("--format", "fmt", type=click.Choice(["json", "html"]), default="json", show_default=True)
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None)
@click.pass_context
def report(ctx: click.Context, experiment_id: str, fmt: str, output: Path | None) -> None:
    """Emit the 5-Axis Objective-Scoped Fidelity Report (JSON or static HTML)."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db
    rep = actx.db.get_fidelity_report(experiment_id)
    if not rep:
        raise click.ClickException(f"No fidelity report found for {experiment_id}")

    rendered = render_html_report(rep) if fmt == "html" else json.dumps(rep, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green][OK][/green] Wrote {fmt.upper()} Fidelity Report to {output}")
    else:
        click.echo(rendered)


@main.group()
def capsule() -> None:
    """Export, zero-trust inspect, and policy-safely replay RO-Crate Experiment Capsules."""


@capsule.command("export")
@click.argument("experiment_id")
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None)
@click.option(
    "--profile",
    "redaction",
    type=click.Choice(["strict-public", "internal-lab"]),
    default="strict-public",
    show_default=True,
)
@click.option("--embed-redistributable-firmware", is_flag=True, default=False)
@click.option(
    "--verify-script",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Bundle a SHA-256-pinned verification script + oracle manifest inside the capsule.",
)
@click.pass_context
def capsule_export(
    ctx: click.Context,
    experiment_id: str,
    output: Path | None,
    redaction: str,
    embed_redistributable_firmware: bool,
    verify_script: Path | None,
) -> None:
    """Export a portable RO-Crate Experiment Capsule (omits proprietary firmware by default)."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.db and actx.cas
    exp = actx.db.get_experiment(experiment_id)
    if not exp:
        raise click.ClickException(f"Unknown experiment_id: {experiment_id}")
    pkg = actx.db.get_package(exp["package_id"])
    prof = actx.db.get_latest_profile(exp["package_id"])
    plan_d = actx.db.get_plan(exp["plan_id"]) if exp["plan_id"] else {}
    rep = actx.db.get_fidelity_report(experiment_id) or {}
    attempts = actx.db.get_attempts(experiment_id)
    probes = actx.db.get_probe_results(experiment_id)
    assert pkg and prof

    out_path = output or (actx.paths.experiments_dir / f"{experiment_id}.capsule.tar.gz")
    r_prof = (
        RedactionProfile.STRICT_PUBLIC
        if redaction == "strict-public"
        else RedactionProfile.INTERNAL_LAB
    )
    mgr = CapsuleManager(actx.cas, actx.policy)
    cap = mgr.export_capsule(
        output_path=out_path,
        package=pkg,
        profile=prof,
        plan=plan_d,
        attempts=attempts,
        probe_results=probes,
        fidelity_report=rep,
        redaction_profile=r_prof,
        embed_redistributable_firmware=embed_redistributable_firmware,
        verification_script=verify_script,
    )
    actx.db.save_capsule(cap.to_dict(), experiment_id=experiment_id, archive_path=str(out_path))
    console.print(
        f"[green][OK][/green] Exported Capsule [bold]{cap.capsule_id}[/bold] -> {out_path} "
        f"(profile={r_prof.value}, firmware_embedded={embed_redistributable_firmware})"
    )


@capsule.command("inspect")
@click.argument("archive_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def capsule_inspect(ctx: click.Context, archive_file: Path) -> None:
    """Zero-trust non-executing inspection of an Experiment Capsule archive."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas
    mgr = CapsuleManager(actx.cas, actx.policy)
    try:
        res = mgr.inspect_capsule_zero_trust(archive_file)
    except CapsuleSecurityError as exc:
        raise click.ClickException(f"Capsule rejected: {exc}") from exc

    cap = res["capsule"]
    console.print(f"[green][VALID][/green] Capsule [bold]{cap['capsule_id']}[/bold]")
    console.print(f"  Firmware SHA-256: {cap['firmware_sha256']}")
    console.print(f"  Redaction: {cap['redaction_profile']} | Reproducibility: {cap['reproducibility_tier']}")
    if res["policy_overrides_applied"]:
        console.print(
            f"  [yellow]Local Policy Overrides Applied:[/yellow] {', '.join(res['policy_overrides_applied'])}"
        )


@capsule.command("replay")
@click.argument("archive_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--firmware", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.pass_context
def capsule_replay(ctx: click.Context, archive_file: Path, firmware: Path | None) -> None:
    """Verify BYOF SHA-256, enforce local security policy, and record append-only ReplayProvenance."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db
    mgr = CapsuleManager(actx.cas, actx.policy)
    try:
        res = mgr.prepare_replay(archive_file, local_firmware_path=firmware)
    except (CapsuleSecurityError, PolicyViolationError) as exc:
        raise click.ClickException(str(exc)) from exc

    actx.db.save_capsule(res["capsule"], archive_path=str(archive_file))
    console.print(
        f"[green][OK][/green] Replay verified & provenance appended: "
        f"{res['replay_entry']['replay_id']} (drift={len(res['rebuilt_drift'])})"
    )


@main.command()
@click.argument("firmware_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--objective",
    type=click.Choice([c.value for c in ObjectiveCategory], case_sensitive=False),
    default=ObjectiveCategory.WEB_AUTH.value,
    show_default=True,
)
@click.option(
    "--risk",
    type=click.Choice(["untrusted", "known-benign"], case_sensitive=False),
    default="known-benign",
    show_default=True,
)
@click.option("--simulate", is_flag=True, default=True, show_default=True)
@click.pass_context
def quickstart(
    ctx: click.Context,
    firmware_file: Path,
    objective: str,
    risk: str,
    simulate: bool,
) -> None:
    """One-command guided workflow: ingest -> analyze -> plan -> run -> Fidelity Report."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db and actx.fsm
    input_risk = InputRisk.KNOWN_BENIGN if risk.lower() == "known-benign" else InputRisk.UNTRUSTED

    # 1. Ingest
    digest, size_bytes = actx.cas.put_file(firmware_file, blob_type="original_firmware")
    pkg = FirmwarePackage(
        package_id=new_id("pkg"),
        sha256=digest,
        size_bytes=size_bytes,
        original_filename=firmware_file.name,
        ingested_at=utc_now_iso(),
        cas_blob_ref=digest,
        input_risk=input_risk,
    )
    actx.db.save_package(pkg.to_dict())
    console.print(f"[cyan]1/4 Ingested:[/cyan] {pkg.package_id} (sha256:{digest[:12]}...)")

    # 2. Analyze
    orch = ExtractionOrchestrator(actx.cas, actx.policy)
    profile, _ = orch.analyze_package(pkg.to_dict(), allow_simulated_guest=simulate)
    actx.db.save_profile(profile.to_dict())
    console.print(
        f"[cyan]2/4 Analyzed:[/cyan] {len(profile.components)} components discovered"
    )
    if profile.blocked_reason:
        console.print(f"[yellow]Halted honestly at Level 1:[/yellow] {profile.blocked_reason}")
        return

    # 3. Plan
    obj = build_research_objective(ObjectiveCategory(objective.upper()))
    scope = build_experiment_scope(profile.to_dict(), obj)
    matcher = CapabilityMatcher(load_backend_registry(), actx.policy)
    exec_plan = matcher.match_and_plan(pkg.to_dict(), profile.to_dict(), scope)
    actx.db.save_plan(exec_plan.to_dict())
    console.print(
        f"[cyan]3/4 Planned:[/cyan] {exec_plan.plan_id} -> backend={exec_plan.selected_backend_id}"
    )

    # 4. Run
    ctx.invoke(run, plan_id=exec_plan.plan_id, simulate=simulate)


@main.command()
@click.option("--cleanup", is_flag=True, help="Reap orphaned worker processes and scratch overlays.")
@click.option("--verify-cas", is_flag=True, help="Verify append-only CAS ledger and all blob hashes.")
@click.pass_context
def doctor(ctx: click.Context, cleanup: bool, verify_cas: bool) -> None:
    """Reclaim orphaned workers and audit CAS cryptographic integrity."""
    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas
    if not cleanup and not verify_cas:
        cleanup = True
        verify_cas = True

    if cleanup:
        reaper = WatchdogReaper(actx.paths.runtime_dir)
        res = reaper.reap_orphans()
        console.print(
            f"[green][OK][/green] Cleanup: killed {len(res['killed_pids'])} PIDs, "
            f"removed {len(res['removed_paths'])} runtime artifacts"
        )
    if verify_cas:
        audit = actx.cas.verify_ledger()
        if audit["ok"]:
            console.print(
                f"[green][OK][/green] CAS Ledger Verified ({audit['objects_checked']} objects, 0 errors)"
            )
        else:
            for err in audit["errors"]:
                console.print(f"[red][FAIL][/red] {err}")
            raise click.ClickException("CAS integrity verification failed")


@main.command()
@click.argument("firmware_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--cve-db", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional local offline SQLite CVE database.")
@click.option("--redact", is_flag=True, default=False, help="Redact password hashes and credential previews.")
@click.option("--out-dir", type=click.Path(path_type=Path), default=Path("reports"), show_default=True)
@click.option("--decryptor", "decryptor_plugins", multiple=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def triage(
    ctx: click.Context,
    firmware_file: Path,
    cve_db: Path | None,
    redact: bool,
    out_dir: Path,
    decryptor_plugins: tuple[Path, ...],
) -> None:
    """Static Security Analyst Triage: checksec, creds/keys, web routes, and CycloneDX SBOM."""
    from apate.analysis.triage import render_triage_html, run_security_triage_on_blob

    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db
    digest, size_bytes = actx.cas.put_file(firmware_file, blob_type="original_firmware")
    pkg = FirmwarePackage(
        package_id=new_id("pkg"),
        sha256=digest,
        size_bytes=size_bytes,
        original_filename=firmware_file.name,
        ingested_at=utc_now_iso(),
        cas_blob_ref=digest,
        input_risk=InputRisk.KNOWN_BENIGN,
    )
    actx.db.save_package(pkg.to_dict())

    orch = ExtractionOrchestrator(actx.cas, actx.policy)
    profile, _ = orch.analyze_package(
        pkg.to_dict(),
        allow_simulated_guest=True,
        decryptor_plugins=list(decryptor_plugins) if decryptor_plugins else None,
    )
    prof_dict = profile.to_dict()
    rootfs = next(
        (
            c for c in prof_dict.get("components", [])
            if c.get("role") == ComponentRole.LINUX_USERSPACE.value
            and c.get("extracted_blob_ref")
            and c.get("metadata", {}).get("unpacked_in_guest", True) is not False
        ),
        None,
    )
    if not rootfs:
        raise click.ClickException(
            f"No unpackable LINUX_USERSPACE rootfs found in {firmware_file.name} "
            f"(blocked_reason={profile.blocked_reason})"
        )

    blob_bytes = actx.cas.get_verified_path(rootfs["extracted_blob_ref"]).read_bytes()
    res = run_security_triage_on_blob(blob_bytes, pkg.to_dict(), cve_db=cve_db, redact_secrets=redact)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in firmware_file.stem)
    json_path = out_dir / f"{safe_stem}_triage.json"
    html_path = out_dir / f"{safe_stem}_triage.html"
    json_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    html_path.write_text(render_triage_html(res), encoding="utf-8")

    s = res["summary"]
    tbl = Table(title=f"APATE Security Triage: {firmware_file.name}")
    tbl.add_column("Metric", style="cyan")
    tbl.add_column("Value", style="bold")
    tbl.add_row("Files Scanned / ELFs Audited", f"{s['files_scanned']} / {s['elf_binaries_audited']}")
    tbl.add_row(
        "Network Binaries (no NX / no PIE / no Canary)",
        f"{s['network_facing_binaries']} ({s['network_binaries_missing_nx']} / {s['network_binaries_missing_pie']} / {s['network_binaries_missing_canary']})",
    )
    tbl.add_row("Web Routes (High-Risk Sinks)", f"{s['web_routes_found']} ({s['high_risk_web_routes']})")
    tbl.add_row("Flagged Accounts / Private Keys / Creds", f"{s['accounts_flagged']} / {s['private_keys_found']} / {s['hardcoded_creds_found']}")
    tbl.add_row("CycloneDX SBOM Components / Offline CVEs", f"{s['sbom_components_count']} / {s['offline_cve_matches']}")
    console.print(tbl)
    console.print(f"  HTML Triage Report: [green]{html_path}[/green]")
    console.print(f"  JSON Triage Report: [green]{json_path}[/green]")


@main.command("diff")
@click.argument("old_firmware", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("new_firmware", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--behavioral", is_flag=True, default=False, help="Also boot both firmwares and diff milestones/service behavior.")
@click.option("--timeout", default=20, show_default=True, type=int)
@click.option("--out-dir", type=click.Path(path_type=Path), default=Path("reports"), show_default=True)
@click.pass_context
def diff_cmd(
    ctx: click.Context,
    old_firmware: Path,
    new_firmware: Path,
    behavioral: bool,
    timeout: int,
    out_dir: Path,
) -> None:
    """Firmware Version Diff (1-Day / Patch Analysis): files, ELF checksec, routes, SBOM & behavior."""
    from apate.analysis.diff import attach_behavioral_diff, diff_firmware_blobs, render_diff_html
    from apate.execution.full_system import execute_full_system_malta, find_malta_assets

    actx = ApateContext(ctx.obj["workspace"])
    assert actx.cas and actx.db
    orch = ExtractionOrchestrator(actx.cas, actx.policy)

    def _extract_rootfs(fw_path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], bytes]:
        dig, sz = actx.cas.put_file(fw_path, blob_type="original_firmware")
        pkg = FirmwarePackage(
            package_id=new_id("pkg"),
            sha256=dig,
            size_bytes=sz,
            original_filename=fw_path.name,
            ingested_at=utc_now_iso(),
            cas_blob_ref=dig,
            input_risk=InputRisk.KNOWN_BENIGN,
        )
        actx.db.save_package(pkg.to_dict())
        prof, _ = orch.analyze_package(pkg.to_dict(), allow_simulated_guest=True)
        pd = prof.to_dict()
        rf = next(
            (
                c for c in pd.get("components", [])
                if c.get("role") == ComponentRole.LINUX_USERSPACE.value and c.get("extracted_blob_ref")
            ),
            None,
        )
        if not rf:
            raise click.ClickException(f"No unpackable rootfs found in {fw_path.name}")
        return pkg.to_dict(), pd, rf, actx.cas.get_verified_path(rf["extracted_blob_ref"]).read_bytes()

    old_pkg, old_prof, old_rf, old_blob = _extract_rootfs(old_firmware)
    new_pkg, new_prof, new_rf, new_blob = _extract_rootfs(new_firmware)

    res = diff_firmware_blobs(old_blob, new_blob, old_pkg, new_pkg)

    if behavioral:
        obj = build_research_objective(ObjectiveCategory.WEB_AUTH)
        matcher = CapabilityMatcher(load_backend_registry(), actx.policy)
        old_att = None
        new_att = None
        for tag, pkg_d, prof_d, rf in (("old", old_pkg, old_prof, old_rf), ("new", new_pkg, new_prof, new_rf)):
            if find_malta_assets(rf["target_isa"]):
                sc = build_experiment_scope(prof_d, obj)
                pl = matcher.match_and_plan(pkg_d, prof_d, sc)
                att = execute_full_system_malta(
                    experiment_id=new_id(f"diff-{tag}"),
                    iteration_idx=0,
                    plan=pl,
                    cas=actx.cas,
                    target_isa=rf["target_isa"],
                    timeout_sec=timeout,
                    stream_console=False,
                )
                if tag == "old":
                    old_att = att
                else:
                    new_att = att
        attach_behavioral_diff(res, old_att, new_att)

    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{old_firmware.stem}_vs_{new_firmware.stem}"
    safe_stem = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in stem)[:80]
    json_path = out_dir / f"{safe_stem}_diff.json"
    html_path = out_dir / f"{safe_stem}_diff.html"
    json_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    html_path.write_text(render_diff_html(res), encoding="utf-8")

    s = res["summary"]
    console.print(
        f"[green][DIFF COMPLETE][/green] +{s['files_added']} added | -{s['files_removed']} removed | "
        f"~{s['files_modified']} modified ({s['elf_binaries_modified']} ELFs) | "
        f"web_routes={s['web_routes_changed']} | sbom_changes={s['sbom_components_changed']}"
    )
    console.print(f"  HTML Diff Report: [green]{html_path}[/green]")
    console.print(f"  JSON Diff Report: [green]{json_path}[/green]")


@main.group()
def cve() -> None:
    """Manage local offline SQLite CVE database (sync Debian Tracker + CISA KEV, import, info)."""


@cve.command("sync")
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=None, help="Target SQLite CVE DB path (default: ~/.local/share/apate/cve_db.sqlite3).")
@click.option("--no-debian", is_flag=True, default=False, help="Skip Debian Security Tracker JSON feed.")
@click.option("--no-kev", is_flag=True, default=False, help="Skip CISA Known Exploited Vulnerabilities (KEV) feed.")
@click.option("--no-osv", is_flag=True, default=False, help="Skip OSV.dev CVSS v3.x numerical score enrichment.")
@click.option("--all-packages", is_flag=True, default=False, help="Index ALL Debian Security Tracker packages (not only the default embedded Linux set).")
@click.pass_context
def cve_sync(
    ctx: click.Context,
    db_path: Path | None,
    no_debian: bool,
    no_kev: bool,
    no_osv: bool,
    all_packages: bool,
) -> None:
    """Sync real public CVE feeds (Debian Tracker + OSV.dev CVSS + CISA KEV) into local SQLite DB."""
    from apate.analysis.cve_db import default_cve_db_path, sync_cve_db

    paths = resolve_workspace(ctx.obj["workspace"])
    target = db_path or default_cve_db_path(paths.data_dir)
    console.print(f"[cyan]Syncing offline CVE database to {target}...[/cyan]")
    try:
        res = sync_cve_db(
            target,
            include_debian=not no_debian,
            include_kev=not no_kev,
            include_osv=not no_osv,
            all_packages=all_packages,
        )
    except Exception as exc:
        raise click.ClickException(f"Failed to sync CVE feeds: {exc}") from exc

    console.print(
        f"[green][OK][/green] Synced [bold]{res['total_cves']}[/bold] CVEs across "
        f"[bold]{res['products_covered']}[/bold] embedded Linux components "
        f"([cyan]{res.get('cvss_enriched', 0)} with CVSS v3[/cyan], "
        f"[red]{res['kev_flagged']} CISA KEV[/red]) -> {res['db_path']}"
    )


@cve.command("import")
@click.argument("src_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=None, help="Target SQLite CVE DB path.")
@click.pass_context
def cve_import(ctx: click.Context, src_file: Path, db_path: Path | None) -> None:
    """Import custom local CVE entries from a JSON or CSV file into APATE's offline SQLite DB."""
    from apate.analysis.cve_db import default_cve_db_path, import_cves_from_file

    paths = resolve_workspace(ctx.obj["workspace"])
    target = db_path or default_cve_db_path(paths.data_dir)
    count = import_cves_from_file(target, src_file)
    console.print(f"[green][OK][/green] Imported [bold]{count}[/bold] CVE records from {src_file.name} -> {target}")


@cve.command("info")
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=None, help="SQLite CVE DB path.")
@click.pass_context
def cve_info(ctx: click.Context, db_path: Path | None) -> None:
    """Show statistics for the local offline SQLite CVE database."""
    from apate.analysis.cve_db import default_cve_db_path, get_cve_db_info

    paths = resolve_workspace(ctx.obj["workspace"])
    target = db_path or default_cve_db_path(paths.data_dir)
    if not target.is_file() and default_cve_db_path().is_file():
        target = default_cve_db_path()
    info = get_cve_db_info(target)
    if not info.get("exists"):
        console.print(
            f"[yellow]No local CVE database found at {target}.[/yellow]\n"
            "Run [bold]./apate cve sync[/bold] to download Debian Security Tracker + CISA KEV locally."
        )
        return

    tbl = Table(title=f"APATE Offline CVE Database ({info['db_path']})")
    tbl.add_column("Product", style="cyan")
    tbl.add_column("CVE Entries", style="bold")
    for prod, cnt in info.get("products", {}).items():
        tbl.add_row(prod, str(cnt))
    console.print(tbl)
    console.print(
        f"Total CVEs: [bold]{info['total_cves']}[/bold] | "
        f"CISA KEV Flagged: [red]{info['kev_flagged']}[/red] | "
        f"Size: {info['size_bytes']:,} B | "
        f"Last Sync: {info.get('meta', {}).get('synced_at', 'custom')}"
    )


@cve.command("probe")
@click.argument("dynamic_cve_json", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--url", "live_url", required=True, help="Localhost-only VM bridge URL (e.g. http://127.0.0.1:18080).")
@click.option("--proxy", "proxy_spec", type=str, default=None, help="Optional local security proxy preset or URL (burp, caido, zap, mitmproxy).")
@click.option("--probes-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None, help="Directory of safe non-destructive YAML CVE probe definitions.")
def cve_probe(
    dynamic_cve_json: Path,
    live_url: str,
    proxy_spec: str | None,
    probes_dir: Path | None,
) -> None:
    """Run Level 2 safe non-destructive behavioral CVE probes against a local 127.0.0.1 VM bridge."""
    from urllib.parse import urlparse

    from apate.analysis.dynamic_cve import (
        correlate_dynamic_cves,
        render_dynamic_cve_html,
        run_safe_cve_probes,
    )
    from apate.execution.analyst_bridge import resolve_proxy_url

    parsed = urlparse(live_url)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise click.ClickException(
            f"Refusing non-loopback target '{live_url}': APATE Level 2 CVE probes are restricted to 127.0.0.1/localhost VM bridges."
        )

    rep = json.loads(dynamic_cve_json.read_text(encoding="utf-8"))
    exposed = [c for c in rep.get("cves", []) if c.get("reachability") == "EXPOSED_NETWORK_SERVICE"]
    proxy_url = resolve_proxy_url(proxy_spec) if proxy_spec else None
    outcomes = run_safe_cve_probes(
        exposed_cves=exposed,
        live_base_url=live_url,
        proxy_url=proxy_url,
        probe_dir=probes_dir,
    )
    updated = correlate_dynamic_cves(
        package_meta=rep.get("package", {}),
        sbom_cves=rep.get("cves", []),
        runtime_inventory=rep.get("runtime_inventory", {}),
        milestones=rep.get("milestones_reached", []),
        probe_outcomes=outcomes,
    )
    dynamic_cve_json.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    html_out = dynamic_cve_json.with_suffix(".html")
    html_out.write_text(render_dynamic_cve_html(updated), encoding="utf-8")
    s = updated["summary"]
    console.print(
        f"[green][PROBES COMPLETE][/green] Evaluated {len(outcomes)} probe(s) | "
        f"verified={s['verified_behavior']} | backported_fixed={s['likely_backported_fixed']} | "
        f"updated -> {html_out}"
    )
    _print_dynamic_cve_table(updated, report_html_path=html_out)


@main.group()
def snapshot() -> None:
    """Manage post-boot QEMU VM snapshots (list, instant reset, register dump)."""


@snapshot.command("list")
@click.pass_context
def snapshot_list(ctx: click.Context) -> None:
    """List saved QCOW2 VM snapshots in the APATE workspace."""
    actx = ApateContext(ctx.obj["workspace"])
    snap_dir = actx.paths.experiments_dir / "snapshots"
    snaps = sorted(snap_dir.glob("*_snap.qcow2")) if snap_dir.exists() else []
    if not snaps:
        console.print("No VM snapshots saved yet (run `apate <fw> --snapshot`).")
        return
    for p in snaps:
        console.print(f"  {p.name} ({p.stat().st_size:,} B) -> {p}")


@snapshot.command("reset")
@click.argument("qmp_socket", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--name", default="apate_ready", show_default=True)
def snapshot_reset(qmp_socket: Path, name: str) -> None:
    """Instantly revert a live QEMU VM to a saved snapshot over local Unix QMP."""
    from apate.execution.analyst_bridge import QmpSnapshotManager

    res = QmpSnapshotManager(qmp_socket).load_snapshot(name)
    console.print(f"[green][OK][/green] Loaded snapshot '{name}': {res}")


@snapshot.command("registers")
@click.argument("qmp_socket", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def snapshot_registers(qmp_socket: Path) -> None:
    """Capture live CPU registers from a running QEMU VM over local Unix QMP."""
    from apate.execution.analyst_bridge import QmpSnapshotManager

    console.print(QmpSnapshotManager(qmp_socket).capture_registers())


@main.command()
@click.option("--dry-run", is_flag=True, help="Show managed directories without deleting.")
@click.option("--yes", is_flag=True, help="Confirm removal without interactive prompt.")
@click.pass_context
def purge(ctx: click.Context, dry_run: bool, yes: bool) -> None:
    """Cleanly delete all manifest-tracked APATE workspace, cache, and runtime directories."""
    paths = resolve_workspace(ctx.obj["workspace"])
    if not dry_run and not yes:
        click.confirm(f"Remove APATE workspace under {paths.root}?", abort=True)
    removed = purge_workspace(paths, dry_run=dry_run)
    prefix = "[DRY-RUN] Would remove" if dry_run else "[OK] Removed"
    console.print(f"{prefix} {len(removed)} managed directories:")
    for d in removed:
        console.print(f"  - {d}")


if __name__ == "__main__":
    main()
