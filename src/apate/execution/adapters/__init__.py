"""Backend adapter registry helpers."""

from __future__ import annotations

from apate.execution.adapters.base import BackendAdapter
from apate.execution.adapters.direct_qemu import DirectQemuAdapter
from apate.execution.adapters.firmenstein import FirmensteinAdapter
from apate.execution.adapters.penguin import PenguinAdapter


def get_builtin_adapters() -> dict[str, BackendAdapter]:
    adapters: list[BackendAdapter] = [
        DirectQemuAdapter(),
        PenguinAdapter(),
        FirmensteinAdapter(),
    ]
    return {a.backend_id: a for a in adapters}


__all__ = [
    "BackendAdapter",
    "DirectQemuAdapter",
    "FirmensteinAdapter",
    "PenguinAdapter",
    "get_builtin_adapters",
]
