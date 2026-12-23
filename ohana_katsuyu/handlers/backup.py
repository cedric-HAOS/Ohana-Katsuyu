"""Compression, encryption and verification of backups, INFRA-01 included."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, process_time, sleep
from typing import Any, Protocol

from ohana_katsuyu.handlers.context import (
    HandlerContext,
    JobCancelledError,
    JobTimeoutError,
    KatsuyuWorkspace,
)
from ohana_katsuyu.handlers.system import _peak_working_set_bytes
from ohana_katsuyu.models import (
    BackupCompressParameters,
    BackupCompressResult,
    BackupEncryptParameters,
    BackupEncryptResult,
    BackupVerifyParameters,
    BackupVerifyResult,
    InfraBackupParameters,
    InfraBackupResult,
    WorkerRuntime,
)
from ohana_katsuyu.runtimes import executable_runtime

CHUNK_SIZE = 1024 * 1024


INFRA_REQUIRED_MEMBERS = frozenset(
    {
        "etc/ohana-agent",
        "etc/ohana-vision",
        "etc/dnsmasq.d",
        "etc/chrony/chrony.conf",
        "var/lib/ohana-vision/vision.db",
    }
)
INFRA_DIRECTORY_ROOTS = frozenset(
    {"etc/ohana-agent", "etc/ohana-vision", "etc/dnsmasq.d"}
)
INFRA_FORBIDDEN_MEMBERS = frozenset(
    {"etc/ohana-agent/tls/ca.key", "etc/ohana-agent/tls/ca.srl"}
)
INFRA_DESCRIPTOR = "ohana-backup/descriptor.json"


class InfraBackupTransferClient(Protocol):
    def download_job_input(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        destination: Path,
        context: HandlerContext,
    ) -> tuple[str, int]: ...

    def upload_job_artifact(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        source: Path,
        sha256: str,
        context: HandlerContext,
    ) -> dict[str, Any]: ...


def _hash_file(path: Path, context: HandlerContext, *, stage: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = path.stat().st_size
    completed = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            context.check()
            digest.update(chunk)
            completed += len(chunk)
            context.report(100 if size == 0 else completed / size * 100, stage)
    return digest.hexdigest(), completed


@dataclass(slots=True)
class BackupCompressHandler:
    workspace: KatsuyuWorkspace

    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]:
        context = context or HandlerContext()
        request = BackupCompressParameters.model_validate(parameters)
        source = self.workspace.input_file(request.source)
        destination = self.workspace.output_file(request.destination)
        if source == destination:
            raise ValueError("source and destination must differ")
        source_sha256, source_size = _hash_file(
            source, context, stage="compress.hash-source"
        )
        if not destination.exists():
            temporary = _temporary_path(destination)
            try:
                completed = 0
                with source.open("rb") as input_stream, temporary.open("wb") as raw:
                    with gzip.GzipFile(
                        filename="",
                        mode="wb",
                        compresslevel=request.compression_level,
                        fileobj=raw,
                        mtime=0,
                    ) as output_stream:
                        while chunk := input_stream.read(CHUNK_SIZE):
                            context.check()
                            output_stream.write(chunk)
                            completed += len(chunk)
                            percent = (
                                100
                                if source_size == 0
                                else completed / source_size * 100
                            )
                            context.report(percent, "compress.write")
                os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
        destination_sha256, destination_size = _hash_file(
            destination, context, stage="compress.verify"
        )
        return BackupCompressResult(
            source_sha256=source_sha256,
            source_size=source_size,
            destination_sha256=destination_sha256,
            destination_size=destination_size,
        ).model_dump(mode="json")


@dataclass(slots=True)
class BackupEncryptHandler:
    workspace: KatsuyuWorkspace
    age_binary: Path = Path("age.exe")

    def runtime_status(self) -> WorkerRuntime:
        return executable_runtime(self.age_binary, "age")

    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]:
        context = context or HandlerContext()
        request = BackupEncryptParameters.model_validate(parameters)
        source = self.workspace.input_file(request.source)
        destination = self.workspace.output_file(request.destination)
        if source == destination:
            raise ValueError("source and destination must differ")
        source_sha256, source_size = _hash_file(
            source, context, stage="encrypt.hash-source"
        )
        if not destination.exists():
            temporary = _temporary_path(destination)
            creation_flags = (
                subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0  # type: ignore[attr-defined]
            )
            process = subprocess.Popen(  # noqa: S603
                [
                    str(self.age_binary),
                    "--encrypt",
                    "--recipient",
                    request.recipient,
                    "--output",
                    str(temporary),
                    str(source),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=creation_flags,
            )
            try:
                while process.poll() is None:
                    context.report(50, "encrypt.write")
                    sleep(0.2)
                stderr = (process.stderr.read() if process.stderr else "")[:1000]
                if process.returncode != 0:
                    raise RuntimeError(
                        "age encryption failed "
                        f"({process.returncode}): {stderr.strip()}"
                    )
                if not temporary.is_file() or temporary.stat().st_size == 0:
                    raise RuntimeError("age did not produce an encrypted artifact")
                os.replace(temporary, destination)
            except (JobCancelledError, JobTimeoutError):
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                raise
            finally:
                temporary.unlink(missing_ok=True)
        destination_sha256, destination_size = _hash_file(
            destination, context, stage="encrypt.verify"
        )
        return BackupEncryptResult(
            source_sha256=source_sha256,
            source_size=source_size,
            destination_sha256=destination_sha256,
            destination_size=destination_size,
            recipient=request.recipient,
        ).model_dump(mode="json")


@dataclass(slots=True)
class BackupVerifyHandler:
    workspace: KatsuyuWorkspace

    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]:
        context = context or HandlerContext()
        request = BackupVerifyParameters.model_validate(parameters)
        path = self.workspace.input_file(request.path)
        sha256, size = _hash_file(path, context, stage="verify.hash")
        sha256_matches = sha256 == request.expected_sha256
        size_matches = (
            size == request.expected_size if request.expected_size is not None else None
        )
        return BackupVerifyResult(
            valid=sha256_matches and size_matches is not False,
            sha256=sha256,
            size=size,
            sha256_matches=sha256_matches,
            size_matches=size_matches,
        ).model_dump(mode="json")


@dataclass(slots=True)
class InfraBackupHandler:
    """Fetch, compress, encrypt and return one Agent-owned INFRA backup."""

    workspace: KatsuyuWorkspace
    client: InfraBackupTransferClient
    age_binary: Path = Path("age.exe")

    def runtime_status(self) -> WorkerRuntime:
        return executable_runtime(self.age_binary, "age")

    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]:
        context = context or HandlerContext()
        request = InfraBackupParameters.model_validate(parameters)
        started_at = monotonic()
        cpu_started_at = process_time()
        if not context.job_id or not context.worker_id or context.attempt < 1:
            raise ValueError("distributed backup context is incomplete")
        prefix = f"jobs/{context.job_id}"
        source_relative = f"{prefix}/source.tar"
        compressed_relative = f"{prefix}/source.tar.gz"
        encrypted_relative = f"{prefix}/{request.backup_id}.tar.gz.age"
        source = self.workspace.output_file(source_relative)
        compressed = self.workspace.output_file(compressed_relative)
        encrypted = self.workspace.output_file(encrypted_relative)
        for path in (source, compressed, encrypted):
            path.unlink(missing_ok=True)
        try:
            context.report(1, "infra.download")
            source_sha256, source_size = self.client.download_job_input(
                context.job_id,
                context.worker_id,
                context.attempt,
                source,
                context,
            )
            _validate_infra_source_archive(source, request.backup_id)
            context.report(20, "infra.validate")
            compression = BackupCompressHandler(self.workspace).execute(
                {
                    "source": source_relative,
                    "destination": compressed_relative,
                    "compression_level": request.compression_level,
                },
                context,
            )
            encryption = BackupEncryptHandler(self.workspace, self.age_binary).execute(
                {
                    "source": compressed_relative,
                    "destination": encrypted_relative,
                    "recipient": request.recipient,
                },
                context,
            )
            receipt = self.client.upload_job_artifact(
                context.job_id,
                context.worker_id,
                context.attempt,
                encrypted,
                str(encryption["destination_sha256"]),
                context,
            )
            result = InfraBackupResult(
                backup_id=request.backup_id,
                remote_path=receipt["remote_path"],
                source_sha256=source_sha256,
                source_size=source_size,
                compressed_size=int(compression["destination_size"]),
                sha256=receipt["sha256"],
                size_bytes=int(receipt["size_bytes"]),
                deleted_remote_backups=int(receipt["deleted_remote_backups"]),
                duration_seconds=monotonic() - started_at,
                cpu_seconds=process_time() - cpu_started_at,
                peak_working_set_bytes=_peak_working_set_bytes(),
                logical_io_read_bytes=(
                    source_size
                    + source_size
                    + int(compression["destination_size"])
                    + int(encryption["destination_size"])
                ),
                logical_io_written_bytes=(
                    source_size
                    + int(compression["destination_size"])
                    + int(encryption["destination_size"])
                    + int(receipt["size_bytes"])
                ),
            )
            context.report(100, "infra.complete")
            return result.model_dump(mode="json")
        finally:
            for path in (source, compressed, encrypted):
                path.unlink(missing_ok=True)
            try:
                source.parent.rmdir()
            except OSError:
                pass


def _validate_infra_source_archive(source: Path, backup_id: str) -> None:
    """Reject truncated or incomplete Agent source archives before encryption."""

    size = source.stat().st_size
    if size < 1024:
        raise ValueError(
            "Agent backup source is too small to be a complete tar archive"
        )
    with source.open("rb") as stream:
        stream.seek(-1024, os.SEEK_END)
        if stream.read(1024) != bytes(1024):
            raise ValueError("Agent backup source has no complete tar trailer")
    try:
        with tarfile.open(source, mode="r:") as archive:
            members = archive.getmembers()
            names = [member.name.rstrip("/") for member in members]
            if len(names) != len(set(names)):
                raise ValueError("Agent backup source contains duplicate members")
            required = INFRA_REQUIRED_MEMBERS | {INFRA_DESCRIPTOR}
            missing = sorted(required - set(names))
            if missing:
                raise ValueError(
                    "Agent backup source is incomplete; missing: " + ", ".join(missing)
                )
            for member in members:
                name = member.name.rstrip("/")
                allowed = (
                    name == INFRA_DESCRIPTOR
                    or name in INFRA_REQUIRED_MEMBERS
                    or any(
                        name.startswith(f"{root}/") for root in INFRA_DIRECTORY_ROOTS
                    )
                )
                if (
                    not allowed
                    or name in INFRA_FORBIDDEN_MEMBERS
                    or not (member.isfile() or member.isdir())
                ):
                    raise ValueError(
                        f"Agent backup source member is not allowed: {name}"
                    )
            descriptor_member = archive.getmember(INFRA_DESCRIPTOR)
            descriptor_stream = archive.extractfile(descriptor_member)
            if descriptor_stream is None or descriptor_member.size > 65536:
                raise ValueError("Agent backup descriptor is invalid")
            descriptor = json.loads(descriptor_stream.read())
    except (OSError, tarfile.TarError, json.JSONDecodeError) as error:
        raise ValueError(
            f"Agent backup source is not a valid tar archive: {error}"
        ) from error
    contents = descriptor.get("contents") if isinstance(descriptor, dict) else None
    if (
        not isinstance(descriptor, dict)
        or descriptor.get("schema_version") != 1
        or descriptor.get("profile") != "infra-01"
        or descriptor.get("backup_id") != backup_id
        or not isinstance(contents, list)
        or not all(isinstance(item, str) for item in contents)
        or len(contents) != len(set(contents))
        or set(contents) != INFRA_REQUIRED_MEMBERS
    ):
        raise ValueError("Agent backup descriptor does not match the requested backup")


def _temporary_path(destination: Path) -> Path:
    descriptor, value = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    os.close(descriptor)
    return Path(value)


HistorySourceProvider = Callable[[str, str, int, str], dict[str, Any]]
WebSocketFactory = Callable[..., Any]
