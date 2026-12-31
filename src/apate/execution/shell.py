"""Brokered Interactive Workspace Shell & Unidirectional Localhost Port Forwarding."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from apate.brokers.artifact_broker import sanitize_pty_output
from apate.brokers.network_broker import NetworkBroker, PortForwardRule


@dataclass
class ShellSessionHandle:
    experiment_id: str
    backend_id: str
    transport: str
    idle_lease_sec: int = 1800
    forwarded_ports: list[PortForwardRule] = field(default_factory=list)
    active: bool = True

    def format_pty_output(self, raw_guest_bytes: bytes) -> str:
        """Sanitize guest PTY output against ANSI/OSC terminal injection before display."""
        return sanitize_pty_output(raw_guest_bytes).decode("utf-8", errors="replace")


class InteractiveShellManager:
    """Manages brokered shell attachment and host-initiated 127.0.0.1 port forwarding."""

    def __init__(self, network_broker: NetworkBroker) -> None:
        self._network_broker = network_broker

    def open_session(
        self,
        experiment_id: str,
        backend_id: str,
        forward_ports: list[int] | None = None,
        relay_host: str | None = None,
        transport: str = "virtio-serial",
        idle_lease_sec: int = 1800,
    ) -> ShellSessionHandle:
        rules: list[PortForwardRule] = []
        if forward_ports and relay_host:
            for gport in forward_ports:
                rule = self._network_broker.start_localhost_forward(
                    target_host=relay_host,
                    target_port=gport,
                    local_port=0,
                    guest_port=gport,
                )
                rules.append(rule)
        return ShellSessionHandle(
            experiment_id=experiment_id,
            backend_id=backend_id,
            transport=transport,
            idle_lease_sec=idle_lease_sec,
            forwarded_ports=rules,
        )

    def close_session(self, handle: ShellSessionHandle) -> dict[str, Any]:
        handle.active = False
        self._network_broker.stop_all_forwards()
        return {"experiment_id": handle.experiment_id, "closed": True}
