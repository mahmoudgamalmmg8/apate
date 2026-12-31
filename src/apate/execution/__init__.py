"""Execution Plane exports."""

from apate.execution.adapters import (
    BackendAdapter,
    DirectQemuAdapter,
    FirmensteinAdapter,
    PenguinAdapter,
    get_builtin_adapters,
)
from apate.execution.shell import InteractiveShellManager, ShellSessionHandle
from apate.execution.vm_provider import (
    QemuKvmVMProvider,
    RootlessContainerProvider,
    VMConfig,
    VMHandle,
    VMProvider,
    WatchdogReaper,
    audit_qemu_cmdline,
    decode_ro_config_block,
    encode_ro_config_block,
)

__all__ = [
    "BackendAdapter",
    "DirectQemuAdapter",
    "FirmensteinAdapter",
    "InteractiveShellManager",
    "PenguinAdapter",
    "QemuKvmVMProvider",
    "RootlessContainerProvider",
    "ShellSessionHandle",
    "VMConfig",
    "VMHandle",
    "VMProvider",
    "WatchdogReaper",
    "audit_qemu_cmdline",
    "decode_ro_config_block",
    "encode_ro_config_block",
    "get_builtin_adapters",
]
