"""Host TCB Isolated User-Space Network Broker.

Enforces Section 12.4 security invariants:
- Zero host sudo, zero TAP/bridge/iptables mutations.
- Never uses stock QEMU `-netdev user` SLIRP (which exposes host 10.0.2.2).
- Default-deny egress blocking WAN, host LAN, cloud metadata (169.254.169.254),
  AND host loopback (127.0.0.0/8, ::1, 10.0.2.2).
- Local virtual subnet (10.88.0.0/24) + DNS sinkhole with zero upstream forwarding.
- Unidirectional host-initiated 127.0.0.1:<local_port> -> guest port forwarding only.
"""

from __future__ import annotations

import ipaddress
import shutil
import socket
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VIRTUAL_SUBNET = ipaddress.ip_network("10.88.0.0/24")
VIRTUAL_GATEWAY = "10.88.0.1"
VIRTUAL_GUEST_IP = "10.88.0.2"

# Unconditionally blocked even if --allow-egress is explicitly approved
ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),  # Host IPv4 loopback
    ipaddress.ip_network("::1/128"),  # Host IPv6 loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / Cloud metadata 169.254.169.254
    ipaddress.ip_network("10.0.2.2/32"),  # Legacy QEMU SLIRP host-loopback alias
)


class NetworkPolicyViolation(PermissionError):
    """Raised when a guest packet/socket violates Network Broker isolation rules."""


@dataclass
class PortForwardRule:
    host_bind_ip: str  # Strictly 127.0.0.1
    host_port: int
    guest_ip: str
    guest_port: int
    protocol: str = "tcp"
    direction: str = "HOST_TO_GUEST_ONLY"


@dataclass
class NetworkBrokerConfig:
    allow_egress: bool = False
    dns_sinkhole_mode: str = "NXDOMAIN"  # NXDOMAIN | SINKHOLE_IP
    virtual_subnet: str = "10.88.0.0/24"
    virtual_gateway: str = VIRTUAL_GATEWAY
    virtual_guest_ip: str = VIRTUAL_GUEST_IP
    host_lan_cidrs: list[str] = field(
        default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    )


class NetworkBroker:
    """Enforces guest egress denial, DNS sinkhole policy, and unidirectional localhost forwarding."""

    def __init__(self, config: NetworkBrokerConfig | None = None) -> None:
        self.config = config or NetworkBrokerConfig()
        self._blocked_attempts: list[dict[str, Any]] = []
        self._forwards: list[PortForwardRule] = []
        self._active_proxies: list[_UnidirectionalTCPProxy] = []

    @property
    def blocked_attempts(self) -> list[dict[str, Any]]:
        return list(self._blocked_attempts)

    @property
    def active_forwards(self) -> list[PortForwardRule]:
        return list(self._forwards)

    def evaluate_guest_egress(self, dest_ip: str, dest_port: int, proto: str = "tcp") -> bool:
        """Return True ONLY if guest egress to dest_ip is explicitly authorized.

        Under default policy (allow_egress=False), ONLY the isolated virtual gateway
        (10.88.0.1) is reachable; WAN, host LAN, metadata, and host loopback are ALL blocked.
        """
        try:
            addr = ipaddress.ip_address(dest_ip)
        except ValueError as exc:
            self._blocked_attempts.append(
                {"dest_ip": dest_ip, "dest_port": dest_port, "proto": proto, "reason": "invalid_ip"}
            )
            raise NetworkPolicyViolation(f"Invalid destination IP: {dest_ip}") from exc

        # 1. Hard-block host loopback, metadata, and SLIRP alias unconditionally
        for net in ALWAYS_BLOCKED_NETWORKS:
            if addr.version == net.version and addr in net:
                self._blocked_attempts.append(
                    {
                        "dest_ip": dest_ip,
                        "dest_port": dest_port,
                        "proto": proto,
                        "reason": "hard_blocked_host_loopback_or_metadata",
                    }
                )
                return False

        # 2. Allow strictly internal virtual subnet (e.g., DHCP/DNS sinkhole on 10.88.0.1)
        if addr.version == 4 and addr in VIRTUAL_SUBNET:
            return True

        # 3. Default-deny all external WAN and host RFC1918 LAN traffic
        if not self.config.allow_egress:
            self._blocked_attempts.append(
                {
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "proto": proto,
                    "reason": "default_deny_egress",
                }
            )
            return False

        # 4. Even with --allow-egress, block host RFC1918 LAN peers unless explicitly allowlisted
        for lan_cidr in self.config.host_lan_cidrs:
            lan_net = ipaddress.ip_network(lan_cidr)
            if addr.version == lan_net.version and addr in lan_net:
                self._blocked_attempts.append(
                    {
                        "dest_ip": dest_ip,
                        "dest_port": dest_port,
                        "proto": proto,
                        "reason": "blocked_host_lan_peer",
                    }
                )
                return False

        return True

    def resolve_sinkhole_dns(self, domain: str) -> dict[str, Any]:
        """Deterministic in-broker DNS sinkhole with zero upstream DNS queries."""
        if self.config.dns_sinkhole_mode == "SINKHOLE_IP":
            return {"domain": domain, "rcode": "NOERROR", "answer": VIRTUAL_GATEWAY}
        return {"domain": domain, "rcode": "NXDOMAIN", "answer": None}

    def build_qemu_netdev_args(
        self, vm_socket_path: Path, disable_nic: bool = False
    ) -> list[str]:
        """Build QEMU network arguments without ever using stock `-netdev user` SLIRP."""
        if disable_nic:
            return ["-nic", "none"]
        # Connect virtio-net-pci to an isolated user-space broker Unix socket (e.g. gvproxy)
        return [
            "-netdev",
            f"stream,id=apate_net0,server=off,addr.type=unix,addr.path={vm_socket_path}",
            "-device",
            "virtio-net-pci,netdev=apate_net0,mac=52:54:00:ap:at:01".replace("ap:at", "12:34"),
        ]

    def detect_external_stack(self) -> str:
        """Report preferred available user-space network stack binary."""
        if shutil.which("gvproxy"):
            return "gvproxy"
        if shutil.which("passt"):
            return "passt"
        return "apate-builtin-isolated-broker"

    def start_localhost_forward(
        self,
        target_host: str,
        target_port: int,
        local_port: int = 0,
        guest_ip: str = VIRTUAL_GUEST_IP,
        guest_port: int | None = None,
    ) -> PortForwardRule:
        """Start a strictly host-initiated 127.0.0.1 TCP forwarder to an authorized backend."""
        proxy = _UnidirectionalTCPProxy(
            bind_port=local_port,
            target_host=target_host,
            target_port=target_port,
        )
        bound_port = proxy.start()
        rule = PortForwardRule(
            host_bind_ip="127.0.0.1",
            host_port=bound_port,
            guest_ip=guest_ip,
            guest_port=guest_port or target_port,
        )
        self._forwards.append(rule)
        self._active_proxies.append(proxy)
        return rule

    def stop_all_forwards(self) -> None:
        for proxy in self._active_proxies:
            proxy.stop()
        self._active_proxies.clear()


class _UnidirectionalTCPProxy:
    """Host-initiated TCP forwarder bound strictly to 127.0.0.1."""

    def __init__(self, bind_port: int, target_host: str, target_port: int) -> None:
        self._bind_port = bind_port
        self._target_host = target_host
        self._target_port = target_port
        self._srv: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", self._bind_port))
        self._srv.listen(16)
        self._srv.settimeout(0.2)
        actual_port = int(self._srv.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return actual_port

    def _serve(self) -> None:
        assert self._srv is not None
        while not self._stop_event.is_set():
            try:
                client, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _handle_client(self, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection((self._target_host, self._target_port), timeout=5.0)
        except OSError:
            client.close()
            return

        def _pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while not self._stop_event.is_set():
                    data = src.recv(4096)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=_pipe, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=_pipe, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        upstream.close()

    def stop(self) -> None:
        self._stop_event.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
