"""What every Katsuyu handler shares: cancellation, timeouts and the workspace."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from threading import Event
from time import monotonic

from ohana_katsuyu.models import JobProgress


class JobCancelledError(RuntimeError):
    """Raised at a safe interruption point after Tsunade cancels a job."""


class JobTimeoutError(RuntimeError):
    """Raised at a safe interruption point after the global timeout."""


@dataclass(slots=True)
class HandlerContext:
    cancelled: Event = field(default_factory=Event)
    deadline: float | None = None
    progress_callback: Callable[[JobProgress], None] = lambda _value: None
    job_id: str | None = None
    worker_id: str | None = None
    attempt: int = 0

    def check(self) -> None:
        if self.cancelled.is_set():
            raise JobCancelledError("job cancelled by Tsunade")
        if self.deadline is not None and monotonic() >= self.deadline:
            raise JobTimeoutError("job timeout elapsed")

    def report(self, percent: float, stage: str, message: str | None = None) -> None:
        self.check()
        self.progress_callback(
            JobProgress(percent=percent, stage=stage, message=message)
        )


@dataclass(slots=True)
class KatsuyuWorkspace:
    """Confine every input, output and temporary file to one local root."""

    root: Path

    def __post_init__(self) -> None:
        self.root = self.root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def input_file(self, relative: str) -> Path:
        path = self._resolve(relative)
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"workspace input is not a regular file: {relative}")
        return path

    def output_file(self, relative: str) -> Path:
        path = self._resolve(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and (not path.is_file() or path.is_symlink()):
            raise ValueError(f"workspace output is not a regular file: {relative}")
        return path

    def _resolve(self, relative: str) -> Path:
        portable = PurePosixPath(relative)
        if (
            not portable.parts
            or portable.is_absolute()
            or ".." in portable.parts
            or "\\" in relative
            or ":" in relative
        ):
            raise ValueError("job paths must be relative to the Katsuyu workspace")
        resolved = self.root.joinpath(*portable.parts).resolve()
        if not resolved.is_relative_to(self.root):
            raise ValueError("job path escapes the Katsuyu workspace")
        return resolved
