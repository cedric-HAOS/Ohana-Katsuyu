"""System health of the machine running Katsuyu."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from time import sleep
from typing import Any

from ohana_katsuyu.handlers.context import HandlerContext, KatsuyuWorkspace
from ohana_katsuyu.models import (
    SystemHealthIssue,
    SystemHealthParameters,
    SystemHealthResult,
)


@dataclass(frozen=True, slots=True)
class SystemMetrics:
    platform: str
    cpu_percent: float
    memory_total_bytes: int
    memory_available_bytes: int
    temperature_c: float | None = None


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    @property
    def value(self) -> int:
        return (self.high << 32) + self.low


class _MemoryStatus(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_uint32),
        ("memory_load", ctypes.c_uint32),
        ("total_physical", ctypes.c_uint64),
        ("available_physical", ctypes.c_uint64),
        ("total_page_file", ctypes.c_uint64),
        ("available_page_file", ctypes.c_uint64),
        ("total_virtual", ctypes.c_uint64),
        ("available_virtual", ctypes.c_uint64),
        ("available_extended_virtual", ctypes.c_uint64),
    ]


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("page_fault_count", ctypes.c_uint32),
        ("peak_working_set_size", ctypes.c_size_t),
        ("working_set_size", ctypes.c_size_t),
        ("quota_peak_paged_pool_usage", ctypes.c_size_t),
        ("quota_paged_pool_usage", ctypes.c_size_t),
        ("quota_peak_non_paged_pool_usage", ctypes.c_size_t),
        ("quota_non_paged_pool_usage", ctypes.c_size_t),
        ("pagefile_usage", ctypes.c_size_t),
        ("peak_pagefile_usage", ctypes.c_size_t),
    ]


def _peak_working_set_bytes() -> int | None:
    if os.name != "nt":
        return None
    counters = _ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    process = ctypes.windll.kernel32.GetCurrentProcess()  # type: ignore[attr-defined]
    if not ctypes.windll.psapi.GetProcessMemoryInfo(  # type: ignore[attr-defined]
        process, ctypes.byref(counters), counters.cb
    ):
        return None
    return int(counters.peak_working_set_size)


@dataclass(slots=True)
class SystemHealthProbe:
    """Collect CPU and memory with Windows APIs or procfs, without Agent."""

    sample_wait: Callable[[float], None] = sleep

    def collect(self) -> SystemMetrics:
        first = self._cpu_times()
        self.sample_wait(0.1)
        second = self._cpu_times()
        total_delta = (second[1] + second[2]) - (first[1] + first[2])
        idle_delta = second[0] - first[0]
        cpu_percent = (
            max(0.0, min(100.0, (total_delta - idle_delta) / total_delta * 100))
            if total_delta > 0
            else 0.0
        )
        memory_total, memory_available = self._memory()
        return SystemMetrics(
            platform=f"{platform.system()} {platform.release()}".strip(),
            cpu_percent=cpu_percent,
            memory_total_bytes=memory_total,
            memory_available_bytes=memory_available,
        )

    @staticmethod
    def _cpu_times() -> tuple[int, int, int]:
        if os.name == "nt":
            idle = _FileTime()
            kernel = _FileTime()
            user = _FileTime()
            if not ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            ):
                raise OSError("GetSystemTimes failed")
            return idle.value, kernel.value, user.value
        values = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0]
        fields = [int(value) for value in values.split()[1:]]
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
        return idle, sum(fields), 0

    @staticmethod
    def _memory() -> tuple[int, int]:
        if os.name == "nt":
            status = _MemoryStatus()
            status.length = ctypes.sizeof(status)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(  # type: ignore[attr-defined]
                ctypes.byref(status)
            ):
                raise OSError("GlobalMemoryStatusEx failed")
            return int(status.total_physical), int(status.available_physical)
        fields: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            name, value = line.split(":", 1)
            fields[name] = int(value.strip().split()[0]) * 1024
        return fields["MemTotal"], fields["MemAvailable"]


@dataclass(slots=True)
class SystemHealthHandler:
    workspace: KatsuyuWorkspace
    probe: SystemHealthProbe = field(default_factory=SystemHealthProbe)
    disk_usage: Callable[[str], Any] = shutil.disk_usage

    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]:
        context = context or HandlerContext()
        SystemHealthParameters.model_validate(parameters)
        context.report(10, "system.sample")
        metrics = self.probe.collect()
        context.check()
        disk = self.disk_usage(str(self.workspace.root))
        issues = self._issues(metrics, disk)
        result = SystemHealthResult(
            status="DEGRADED" if issues else "OK",
            collected_at=datetime.now(UTC),
            platform=metrics.platform[:100],
            cpu_percent=metrics.cpu_percent,
            memory_total_bytes=metrics.memory_total_bytes,
            memory_available_bytes=metrics.memory_available_bytes,
            disk_total_bytes=int(disk.total),
            disk_free_bytes=int(disk.free),
            temperature_c=metrics.temperature_c,
            issues=issues,
        )
        context.report(100, "system.complete")
        return result.model_dump(mode="json")

    @staticmethod
    def _issues(metrics: SystemMetrics, disk: Any) -> list[SystemHealthIssue]:
        issues: list[SystemHealthIssue] = []
        memory_percent = (
            1 - metrics.memory_available_bytes / metrics.memory_total_bytes
        ) * 100
        disk_percent = disk.used / disk.total * 100 if disk.total else 100
        for code, label, value, limit in (
            ("resource.cpu.high", "CPU élevé", metrics.cpu_percent, 85),
            ("resource.memory.high", "Mémoire élevée", memory_percent, 85),
            ("resource.disk.high", "Disque occupé", disk_percent, 85),
        ):
            if value >= limit:
                issues.append(
                    SystemHealthIssue(
                        code=code,
                        message=f"{label}: {value:.1f} % (seuil {limit} %)",
                    )
                )
        if metrics.temperature_c is not None and metrics.temperature_c >= 75:
            issues.append(
                SystemHealthIssue(
                    code="resource.temperature.high",
                    message=f"Température élevée: {metrics.temperature_c:.1f} °C",
                )
            )
        return issues
