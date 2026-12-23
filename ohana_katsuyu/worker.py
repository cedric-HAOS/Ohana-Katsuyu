"""Authenticated Katsuyu worker loop for Ohana-Agent protocol v1."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import ssl
import sys
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.client import HTTPException
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import Lock
from time import monotonic, sleep
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from pydantic import BaseModel, ValidationError

from ohana_katsuyu import __version__
from ohana_katsuyu.ai import AiInferenceHandler
from ohana_katsuyu.handlers import (
    BackupCompressHandler,
    BackupEncryptHandler,
    BackupVerifyHandler,
    HandlerContext,
    InfraBackupHandler,
    JobCancelledError,
    JobTimeoutError,
    KatsuyuWorkspace,
    LogsHealthCheckHandler,
    LogsInvestigateHandler,
    SystemHealthHandler,
    TrendsHistoryBackfillHandler,
)
from ohana_katsuyu.models import (
    JobClaim,
    JobClaimResult,
    JobCompletion,
    JobDocument,
    JobError,
    JobHeartbeat,
    JobProgress,
    JobStatus,
    WorkerDocument,
    WorkerHost,
    WorkerPowerReport,
    WorkerRegistration,
    WorkerRuntime,
    WorkerRuntimeReport,
    WorkerUpdate,
    WorkerWorkspace,
)
from ohana_katsuyu.pairing import (
    canonical_worker_id,
    default_worker_id,
    wake_on_lan_mac_address,
)
from ohana_katsuyu.power import (
    ShutdownVeto,
    request_system_shutdown,
    session_shutdown_veto,
    start_session_watch,
)
from ohana_katsuyu.self_update import AutoUpdater, remove_update_leftovers
from ohana_katsuyu.status import StatusStore
from ohana_katsuyu.updates import refresh_update_status

LOGGER = logging.getLogger(__name__)
RUNTIME_UNSUPPORTED_RETRY_SECONDS = 3600.0
# Agent's default job lease: past it, the job has been given back to the queue.
CONTACT_GRACE_SECONDS = 60.0
_UNSUPPORTED_CAPABILITIES = re.compile(
    r"unsupported worker capabilities: ([a-z0-9_.]+(?:, [a-z0-9_.]+)*)"
)


class AgentContactLostError(RuntimeError):
    """The running job was given up: Agent is unreachable or refused it."""


def _is_outage(error: RuntimeError) -> bool:
    """Tell a passing outage from an answer of Agent (4xx) that is final."""
    cause = error.__cause__
    return not isinstance(cause, HTTPError) or cause.code >= 500


def _validated[T: BaseModel](model: type[T], value: dict[str, Any]) -> T:
    """Read an Agent answer; the worker loop survives RuntimeError only."""
    try:
        return model.model_validate(value)
    except ValidationError as error:
        raise RuntimeError(
            f"Agent answer not understood ({model.__name__}): {error}"
        ) from error


class KatsuyuHandler(Protocol):
    def execute(
        self, parameters: dict[str, Any], context: HandlerContext | None = None
    ) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class AgentClient:
    """Use Agent's existing worker endpoints and bearer authentication."""

    base_url: str
    token: str
    timeout_seconds: float = 10.0
    ca_certificate_file: Path | None = None

    def __post_init__(self) -> None:
        if not self.base_url.strip():
            raise ValueError("base_url cannot be empty")
        if not self.token.strip():
            raise ValueError("worker token cannot be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero")

    def register(
        self,
        payload: dict[str, Any],
        *,
        previous_worker_id: str | None = None,
    ) -> WorkerDocument:
        extra_headers = (
            {"X-Ohana-Previous-Worker-Id": previous_worker_id}
            if previous_worker_id
            else None
        )
        return _validated(
            WorkerDocument,
            self._post(
                "/v1/jobs/workers/register",
                payload,
                extra_headers=extra_headers,
            ),
        )

    def report_runtimes(self, payload: dict[str, Any]) -> bool:
        """Send the runtime check; False when the Agent predates the endpoint.

        Agent 1.39 answers 401 for this unknown route (administration guard).
        """
        try:
            self._post("/v1/jobs/workers/runtimes", payload)
        except RuntimeError as error:
            if isinstance(error.__cause__, HTTPError) and error.__cause__.code in {
                401,
                404,
            }:
                return False
            raise
        return True

    def report_power(self, payload: dict[str, Any]) -> bool:
        """Tell Agent what became of a granted shutdown; False on an older Agent."""
        try:
            self._post("/v1/jobs/workers/power", payload)
        except RuntimeError as error:
            if isinstance(error.__cause__, HTTPError) and error.__cause__.code in {
                401,
                404,
            }:
                return False
            raise
        return True

    def claim(self, payload: dict[str, Any]) -> JobClaimResult:
        try:
            response = self._post("/v1/jobs/next", payload)
        except RuntimeError as error:
            if (
                not isinstance(error.__cause__, HTTPError)
                or error.__cause__.code != 404
            ):
                raise
            # During a staggered update, continue legacy jobs without trusting
            # an early shutdown instruction. Only /next may grant idle shutdown.
            response = self._post("/v1/jobs/claim", payload)
        return _validated(JobClaimResult, response)

    def heartbeat(self, job_id: str, payload: dict[str, Any]) -> JobDocument:
        path = f"/v1/jobs/{quote(job_id, safe='')}/heartbeat"
        return _validated(JobDocument, self._post(path, payload))

    def complete(self, job_id: str, payload: dict[str, Any]) -> JobDocument:
        path = f"/v1/jobs/{quote(job_id, safe='')}/complete"
        return _validated(JobDocument, self._post(path, payload))

    def download_job_input(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        destination: Path,
        context: HandlerContext,
    ) -> tuple[str, int]:
        request = Request(
            url=f"{self.base_url.rstrip('/')}/v1/jobs/{quote(job_id, safe='')}/input",
            headers=self._transfer_headers(worker_id, attempt),
            method="GET",
        )
        digest = hashlib.sha256()
        size = 0
        temporary = destination.with_suffix(destination.suffix + ".part")
        temporary.unlink(missing_ok=True)
        try:
            with (
                urlopen(
                    request,
                    timeout=max(self.timeout_seconds, 300),
                    context=self._ssl_context(),
                ) as response,
                temporary.open("wb") as output,
            ):
                while chunk := response.read(1024 * 1024):
                    context.check()
                    output.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            if size < 1:
                raise RuntimeError("Agent returned an empty backup source")
            os.replace(temporary, destination)
            return digest.hexdigest(), size
        except HTTPError as error:
            raw_detail = error.read().decode("utf-8", errors="replace")[:1000]
            try:
                document = json.loads(raw_detail)
            except json.JSONDecodeError:
                document = None
            detail = (
                str(document.get("detail"))
                if isinstance(document, dict) and document.get("detail")
                else raw_detail
            )
            raise RuntimeError(
                "Agent a refusé la source de sauvegarde "
                f"(HTTP {error.code}) : {detail or error.reason}"
            ) from error
        except (URLError, TimeoutError, OSError) as error:
            raise RuntimeError(
                f"Impossible de télécharger la source de sauvegarde Agent : {error}"
            ) from error
        finally:
            temporary.unlink(missing_ok=True)

    def upload_job_artifact(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        source: Path,
        sha256: str,
        context: HandlerContext,
    ) -> dict[str, Any]:
        size = source.stat().st_size
        headers = self._transfer_headers(worker_id, attempt)
        headers.update(
            {
                "Accept": "application/json",
                "Content-Length": str(size),
                "Content-Type": "application/octet-stream",
                "X-Ohana-SHA256": sha256,
            }
        )
        with source.open("rb") as stream:
            request = Request(
                url=(
                    f"{self.base_url.rstrip('/')}/v1/jobs/"
                    f"{quote(job_id, safe='')}/artifact"
                ),
                data=stream,
                headers=headers,
                method="POST",
            )
            context.check()
            try:
                with urlopen(
                    request,
                    timeout=max(self.timeout_seconds, 600),
                    context=self._ssl_context(),
                ) as response:
                    body = response.read()
            except HTTPError as error:
                detail = error.read().decode("utf-8", errors="replace")[:1000]
                raise RuntimeError(
                    f"Agent rejected backup artifact with HTTP {error.code}: {detail}"
                ) from error
            except (URLError, TimeoutError, OSError) as error:
                raise RuntimeError(
                    f"Unable to upload backup artifact: {error}"
                ) from error
        try:
            value = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("Agent returned an invalid backup receipt") from error
        if not isinstance(value, dict):
            raise RuntimeError("Agent returned a non-object backup receipt")
        return value

    def read_log_source(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        source_id: str,
    ) -> dict[str, Any]:
        """Read a job-bound descriptor for one bounded log source."""
        # Agent reads the INFRA journal synchronously with a 30-second deadline.
        # Allow that read and response transfer to finish before timing out.
        timeout = (
            max(self.timeout_seconds, 45.0)
            if source_id == "infra-01"
            else self.timeout_seconds
        )
        request = Request(
            url=(
                f"{self.base_url.rstrip('/')}/v1/jobs/{quote(job_id, safe='')}"
                f"/log-source/{quote(source_id, safe='')}"
            ),
            headers=self._transfer_headers(worker_id, attempt),
            method="GET",
        )
        try:
            with urlopen(
                request,
                timeout=timeout,
                context=self._ssl_context(),
            ) as response:
                value = json.load(response)
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(
                f"Agent rejected log source with HTTP {error.code}: {detail}"
            ) from error
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Unable to read Agent log source: {error}") from error
        if not isinstance(value, dict):
            raise RuntimeError("Agent returned an invalid log source descriptor")
        return value

    def read_history_source(
        self,
        job_id: str,
        worker_id: str,
        attempt: int,
        source_id: str,
    ) -> dict[str, Any]:
        """Read the job-bound Home Assistant access of one history backfill."""
        request = Request(
            url=(
                f"{self.base_url.rstrip('/')}/v1/jobs/{quote(job_id, safe='')}"
                f"/history-source/{quote(source_id, safe='')}"
            ),
            headers=self._transfer_headers(worker_id, attempt),
            method="GET",
        )
        try:
            with urlopen(
                request,
                timeout=self.timeout_seconds,
                context=self._ssl_context(),
            ) as response:
                value = json.load(response)
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(
                f"Agent rejected history source with HTTP {error.code}: {detail}"
            ) from error
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            raise RuntimeError(
                f"Unable to read Agent history source: {error}"
            ) from error
        if not isinstance(value, dict):
            raise RuntimeError("Agent returned an invalid history source descriptor")
        return value

    def _transfer_headers(self, worker_id: str, attempt: int) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "X-Ohana-Attempt": str(attempt),
            "X-Ohana-Worker-Id": worker_id,
        }

    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.base_url.lower().startswith("https://"):
            return None
        if self.ca_certificate_file is None:
            raise RuntimeError("Katsuyu HTTPS CA certificate is missing")
        return ssl.create_default_context(cafile=self.ca_certificate_file)

    def _post(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)
        request = Request(
            url=f"{self.base_url.rstrip('/')}{path}",
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            context = None
            if self.base_url.lower().startswith("https://"):
                if self.ca_certificate_file is None:
                    raise RuntimeError("Katsuyu HTTPS CA certificate is missing")
                context = ssl.create_default_context(cafile=self.ca_certificate_file)
            with urlopen(
                request,
                timeout=self.timeout_seconds,
                context=context,
            ) as response:
                body = response.read()
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(
                f"Agent rejected the worker request with HTTP {error.code}: {detail}"
            ) from error
        except (URLError, TimeoutError, OSError, HTTPException) as error:
            raise RuntimeError(
                f"Agent worker endpoint is unavailable: {error}"
            ) from error
        try:
            value = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("Agent returned an invalid worker response") from error
        if not isinstance(value, dict):
            raise RuntimeError("Agent returned a non-object worker response")
        return value


# Free space and workspace size move all the time: rounded to 100 MiB, they
# only trigger a new report (one SQLite write on the SD card) when it matters.
_BYTES_STEP = 100 * 1024 * 1024
_WORKSPACE_WALK_LIMIT = 10_000


def _rounded(value: int | None) -> int | None:
    return None if value is None else value // _BYTES_STEP * _BYTES_STEP


def _directory_bytes(root: Path) -> int | None:
    total = 0
    try:
        for count, path in enumerate(root.rglob("*")):
            if count >= _WORKSPACE_WALK_LIMIT:
                return None
            if path.is_file() and not path.is_symlink():
                total += path.stat().st_size
    except OSError:
        return None
    return total


@dataclass(slots=True)
class KatsuyuWorker:
    client: AgentClient
    worker_id: str
    handlers: dict[str, KatsuyuHandler]
    heartbeat_seconds: float = 5.0
    status_store: StatusStore | None = None
    previous_worker_id: str | None = None
    shutdown_requester: Callable[[], None] | None = None
    shutdown_veto: Callable[[], ShutdownVeto | None] | None = None
    runtime_refresh_seconds: float = 300.0
    updater: AutoUpdater | None = None
    contact_grace_seconds: float = CONTACT_GRACE_SECONDS
    _shutdown_requested: bool = field(default=False, init=False, repr=False)
    _runtime_report: dict[str, WorkerRuntime] | None = field(
        default=None, init=False, repr=False
    )
    _runtime_unsupported: bool = field(default=False, init=False, repr=False)
    _runtime_checked_at: float | None = field(default=None, init=False, repr=False)
    workspace_root: Path | None = None
    _host_report: WorkerHost | None = field(default=None, init=False, repr=False)
    _host_unsupported: bool = field(default=False, init=False, repr=False)

    @property
    def shutdown_requested(self) -> bool:
        return self._shutdown_requested

    def register(self) -> WorkerDocument:
        try:
            document = self._register(sorted(self.handlers))
        except RuntimeError as error:
            # An Agent older than this worker rejects the whole registration
            # for one new job type: register what it knows, jobs still match.
            match = _UNSUPPORTED_CAPABILITIES.search(str(error))
            if match is None:
                raise
            unknown = {value.strip() for value in match.group(1).split(",")}
            known = sorted(set(self.handlers) - unknown)
            if not known or len(known) == len(self.handlers):
                raise
            LOGGER.warning(
                "Agent does not know %s yet; registering without it",
                ", ".join(sorted(unknown)),
            )
            document = self._register(known)
        if self.status_store is not None:
            self.status_store.write(
                state="connected",
                last_connection_at=datetime.now(UTC).isoformat(),
                current_job_id=None,
                current_job_type=None,
                error=None,
            )
        self.refresh_runtimes(force=True)
        return document

    def refresh_runtimes(self, *, force: bool = False) -> None:
        """Tell the Agent which local runtimes are usable, only when it changed.

        ``force`` skips the refresh interval (after registration or a job), a
        report identical to the last accepted one is never sent again.
        """
        now = monotonic()
        # An older Agent is asked again hourly: its update needs no restart here.
        interval = (
            max(self.runtime_refresh_seconds, RUNTIME_UNSUPPORTED_RETRY_SECONDS)
            if self._runtime_unsupported
            else self.runtime_refresh_seconds
        )
        if (
            (not force or self._runtime_unsupported)
            and self._runtime_checked_at is not None
            and now - self._runtime_checked_at < interval
        ):
            return
        self._runtime_checked_at = now
        runtimes = self._runtimes()
        host = None if self._host_unsupported else self._host()
        if not runtimes or (
            runtimes == self._runtime_report and host == self._host_report
        ):
            return
        report = WorkerRuntimeReport(
            worker_id=self.worker_id, runtimes=runtimes, host=host
        )
        try:
            accepted = self._send_runtimes(report)
        except RuntimeError:
            LOGGER.warning("Unable to report Katsuyu runtimes; retrying later")
            return
        if not accepted:
            if not self._runtime_unsupported:
                LOGGER.info("Agent does not accept runtime reports yet")
            self._runtime_unsupported = True
            return
        self._runtime_unsupported = False
        self._runtime_report = runtimes
        self._host_report = None if self._host_unsupported else host

    def _send_runtimes(self, report: WorkerRuntimeReport) -> bool:
        try:
            return self.client.report_runtimes(
                report.model_dump(mode="json", exclude_none=True)
            )
        except RuntimeError as error:
            cause = error.__cause__
            if report.host is None or not (
                isinstance(cause, HTTPError) and cause.code == 422
            ):
                raise
            # Agent 1.40 validates the report strictly and has no host section.
            LOGGER.info("Agent does not accept the host detail yet")
            self._host_unsupported = True
            legacy = report.model_copy(update={"host": None})
            return self.client.report_runtimes(
                legacy.model_dump(mode="json", exclude_none=True)
            )

    def _host(self) -> WorkerHost | None:
        """Workspace, AI runtime and update detail for Vision's Ohana view."""
        workspace = None
        if self.workspace_root is not None:
            try:
                usage = shutil.disk_usage(self.workspace_root)
                free, total = _rounded(usage.free), usage.total
            except OSError:
                free = total = None
            workspace = WorkerWorkspace(
                path=str(self.workspace_root)[:300],
                used_bytes=_rounded(_directory_bytes(self.workspace_root)),
                free_bytes=free,
                total_bytes=total,
            )
        ai_handler = self.handlers.get("ai.inference")
        detail = getattr(ai_handler, "host_detail", None)
        ai = detail() if detail is not None else None
        update = None
        if self.status_store is not None:
            status = self.status_store.read()
            update = WorkerUpdate(
                latest_version=status.latest_version,
                automatic=self.updater.enabled if self.updater is not None else None,
                state=status.update_state,
                detail=status.update_error,
            )
        if workspace is None and ai is None and update is None:
            return None
        return WorkerHost(workspace=workspace, ai=ai, update=update)

    def _runtimes(self) -> dict[str, WorkerRuntime]:
        runtimes: dict[str, WorkerRuntime] = {}
        for job_type, handler in sorted(self.handlers.items()):
            check = getattr(handler, "runtime_status", None)
            if check is None:
                continue
            try:
                runtimes[job_type] = check()
            except Exception:  # noqa: BLE001 - a check never stops the worker.
                LOGGER.exception("Runtime check failed for %s", job_type)
                runtimes[job_type] = WorkerRuntime(
                    state="failed", detail="contrôle du runtime impossible"
                )
        return runtimes

    def _register(self, capabilities: list[str]) -> WorkerDocument:
        request = WorkerRegistration(
            worker_id=self.worker_id,
            capabilities=capabilities,
            platform=f"{platform.system()} {platform.release()}".strip(),
            worker_version=__version__,
            wake_on_lan_mac_address=wake_on_lan_mac_address(
                getattr(self.client, "base_url", "")
            ),
        )
        payload = request.model_dump(mode="json")
        if not self.previous_worker_id:
            return self.client.register(payload)
        document = self.client.register(
            payload,
            previous_worker_id=self.previous_worker_id,
        )
        self.previous_worker_id = None
        return document

    def run_once(self) -> bool:
        claim = JobClaim(
            worker_id=self.worker_id,
            supported_types=sorted(self.handlers),
        )
        next_work = self.client.claim(claim.model_dump(mode="json"))
        job = next_work.job
        if job is None:
            self.refresh_runtimes()
            self._publish_connected_status()
            if next_work.shutdown_requested:
                self._request_shutdown()
                return False
            # Idle and staying on: the only safe moment to replace Katsuyu.
            if self.updater is not None and self.updater.maybe_update():
                LOGGER.info("Katsuyu update started; the setup will restart it")
            return False
        self._publish_running_status(job)
        handler = self.handlers.get(job.type)
        if handler is None:
            raise RuntimeError(f"Agent leased unsupported job type {job.type}")

        progress_lock = Lock()
        progress = JobProgress(percent=0, stage="job.starting")

        def update_progress(value: JobProgress) -> None:
            nonlocal progress
            with progress_lock:
                progress = value

        remaining_seconds = (
            job.created_at.timestamp() + job.timeout - datetime.now(UTC).timestamp()
        )
        context = HandlerContext(
            deadline=monotonic() + max(0, remaining_seconds),
            progress_callback=update_progress,
            job_id=str(job.job_id),
            worker_id=self.worker_id,
            attempt=job.attempt,
        )
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="katsuyu-job")
        future: Future[dict[str, Any]] = executor.submit(
            handler.execute, job.parameters, context
        )
        try:
            result = self._await_job(
                job, future, context, progress_lock, lambda: progress
            )
            if result is None:
                self._publish_connected_status()
                return True
            completion = JobCompletion(
                worker_id=self.worker_id,
                attempt=job.attempt,
                status=JobStatus.SUCCEEDED,
                result=result,
            )
        except (JobCancelledError, JobTimeoutError):
            self._publish_connected_status()
            return True
        except AgentContactLostError:
            # Not a failure of the job: its lease lets Agent start it again.
            raise
        except Exception as error:  # noqa: BLE001
            LOGGER.exception("Katsuyu job %s failed", job.job_id)
            completion = JobCompletion(
                worker_id=self.worker_id,
                attempt=job.attempt,
                status=JobStatus.FAILED,
                error=JobError(
                    code="handler.failed",
                    message=(str(error).strip() or error.__class__.__name__)[:1000],
                    retryable=False,
                ),
            )
        finally:
            executor.shutdown(wait=True, cancel_futures=True)
            # The job may have verified or broken the runtime it needed.
            self.refresh_runtimes(force=True)

        # The work is done: a brief cut must not throw its result away. Agent
        # accepts the same completion twice.
        current = self._insist(
            lambda: self.client.heartbeat(
                str(job.job_id),
                JobHeartbeat(
                    worker_id=self.worker_id,
                    attempt=job.attempt,
                    progress=JobProgress(percent=100, stage="job.complete"),
                ).model_dump(mode="json"),
            )
        )
        if current.status in {JobStatus.CANCELLED, JobStatus.TIMEOUT}:
            self._publish_connected_status()
            return True
        self._insist(
            lambda: self.client.complete(
                str(job.job_id), completion.model_dump(mode="json")
            )
        )
        self._publish_connected_status()
        # Ask Agent for the next job/idle decision on the following iteration.
        # A flag received before execution cannot account for new follow-up jobs.
        return True

    def _insist(self, call: Callable[[], JobDocument]) -> JobDocument:
        """Repeat one call through a brief Agent outage, never past a refusal."""
        give_up_at = monotonic() + self.contact_grace_seconds
        while True:
            try:
                return call()
            except RuntimeError as error:
                if not _is_outage(error) or monotonic() >= give_up_at:
                    raise
                LOGGER.warning("Agent unreachable, retrying: %s", error)
                sleep(self.heartbeat_seconds)

    def _request_shutdown(self) -> None:
        veto = self.shutdown_veto() if self.shutdown_veto is not None else None
        if veto is not None:
            # Agent consumed its permission: the PC stays on and is reused.
            LOGGER.info("Shutdown granted by Agent but kept off: %s", veto.reason)
            self._report_power("shutdown_vetoed", veto)
            return
        self._shutdown_requested = True
        if self.shutdown_requester is None:
            LOGGER.warning("Agent requested shutdown, but no shutdown handler is set")
            return
        self._report_power("shutdown_started")
        try:
            self.shutdown_requester()
        except Exception:  # noqa: BLE001
            LOGGER.exception("Unable to request Windows shutdown after Katsuyu job")

    def _report_power(self, outcome: str, veto: ShutdownVeto | None = None) -> None:
        """Best effort: Vision explains the cycle, the cycle never depends on it."""
        report = WorkerPowerReport(
            worker_id=self.worker_id,
            outcome=outcome,  # type: ignore[arg-type]
            reason=veto.reason if veto else None,
            sessions=veto.sessions if veto else None,
        )
        try:
            self.client.report_power(report.model_dump(mode="json", exclude_none=True))
        except RuntimeError:
            LOGGER.warning("Unable to report the shutdown outcome to Agent")

    def _publish_connected_status(self) -> None:
        if self.status_store is not None:
            self.status_store.write(
                state="connected",
                last_connection_at=datetime.now(UTC).isoformat(),
                current_job_id=None,
                current_job_type=None,
                error=None,
            )

    def _await_job(
        self,
        job: JobDocument,
        future: Future[dict[str, Any]],
        context: HandlerContext,
        progress_lock: Lock,
        read_progress: Callable[[], JobProgress],
    ) -> dict[str, Any] | None:
        last_contact = monotonic()
        while True:
            try:
                return future.result(timeout=self.heartbeat_seconds)
            except FutureTimeout:
                with progress_lock:
                    progress = read_progress()
                try:
                    current = self.client.heartbeat(
                        str(job.job_id),
                        JobHeartbeat(
                            worker_id=self.worker_id,
                            attempt=job.attempt,
                            progress=progress,
                        ).model_dump(mode="json"),
                    )
                except RuntimeError as error:
                    silence = monotonic() - last_contact
                    if _is_outage(error) and silence < self.contact_grace_seconds:
                        LOGGER.warning(
                            "Heartbeat of job %s missed, the job goes on: %s",
                            job.job_id,
                            error,
                        )
                        continue
                    context.cancelled.set()
                    self._settle_cancelled_future(future)
                    raise AgentContactLostError(
                        f"job {job.job_id} abandoned: {error}"
                    ) from error
                last_contact = monotonic()
                if current.status in {JobStatus.CANCELLED, JobStatus.TIMEOUT}:
                    context.cancelled.set()
                    self._settle_cancelled_future(future)
                    return None
                self._publish_running_status(job)

    def _publish_running_status(self, job: JobDocument) -> None:
        if self.status_store is not None:
            self.status_store.write(
                state="running",
                last_connection_at=datetime.now(UTC).isoformat(),
                current_job_id=str(job.job_id),
                current_job_type=job.type,
                error=None,
            )

    @staticmethod
    def _settle_cancelled_future(future: Future[dict[str, Any]]) -> None:
        try:
            future.result(timeout=5)
        except (FutureTimeout, JobCancelledError, JobTimeoutError):
            pass
        except Exception:  # noqa: BLE001 - the job is given up either way.
            LOGGER.debug("Cancelled job ended with an error", exc_info=True)


def _default_root() -> Path:
    return Path(os.environ.get("PROGRAMDATA", "/var/lib")) / "Ohana" / "Katsuyu"


def build_parser() -> argparse.ArgumentParser:
    root = _default_root()
    parser = argparse.ArgumentParser(description="Ohana Katsuyu worker")
    parser.add_argument("--config-file", type=Path)
    parser.add_argument("--base-url")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--token-file", type=Path, default=root / "katsuyu.token")
    parser.add_argument("--workspace", type=Path, default=root / "workspace")
    parser.add_argument("--log-file", type=Path, default=root / "katsuyu.log")
    parser.add_argument("--status-file", type=Path, default=root / "status.json")
    parser.add_argument("--age-binary", type=Path, default=Path("age.exe"))
    parser.add_argument("--ai-runtime", type=Path)
    parser.add_argument("--ai-model", type=Path)
    parser.add_argument(
        "--ai-model-id", default="ministral-3-14b-reasoning-2512-q4-k-m"
    )
    parser.add_argument("--ai-model-sha256")
    parser.add_argument("--ai-context-size", type=int, default=32768)
    parser.add_argument("--worker-id", default=default_worker_id())
    parser.set_defaults(previous_worker_id=None, auto_update=True)
    parser.add_argument("--poll-seconds", type=float, default=10.0)
    parser.add_argument("--heartbeat-seconds", type=float, default=5.0)
    parser.add_argument("--once", action="store_true")
    return parser


def apply_configuration(arguments: argparse.Namespace) -> None:
    """Load the bounded worker settings written by KatsuyuSetup."""
    if arguments.config_file is None:
        return
    try:
        document = json.loads(arguments.config_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"Unable to read worker configuration: {error}") from error
    if not isinstance(document, dict):
        raise SystemExit("Worker configuration must be a JSON object")
    string_fields = ("base_url", "worker_id")
    path_fields = (
        "token_file",
        "ca_file",
        "workspace",
        "log_file",
        "status_file",
        "age_binary",
    )
    optional_path_fields = ("ai_runtime", "ai_model")
    optional_string_fields = ("ai_model_id", "ai_model_sha256")
    for field_name in string_fields:
        value = document.get(field_name)
        if not isinstance(value, str) or not value.strip():
            raise SystemExit(f"Worker configuration field {field_name} is missing")
        setattr(arguments, field_name, value.strip())
    canonical = canonical_worker_id(arguments.worker_id)
    if canonical != arguments.worker_id:
        arguments.previous_worker_id = arguments.worker_id
        arguments.worker_id = canonical
    for field_name in path_fields:
        value = document.get(field_name)
        if not isinstance(value, str) or not value.strip():
            raise SystemExit(f"Worker configuration field {field_name} is missing")
        setattr(arguments, field_name, Path(value))
    for field_name in optional_path_fields:
        value = document.get(field_name)
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                raise SystemExit(f"Worker configuration field {field_name} is invalid")
            setattr(arguments, field_name, Path(value))
    for field_name in optional_string_fields:
        value = document.get(field_name)
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                raise SystemExit(f"Worker configuration field {field_name} is invalid")
            setattr(arguments, field_name, value.strip())
    if "auto_update" in document:
        if not isinstance(document["auto_update"], bool):
            raise SystemExit("Worker configuration field auto_update is invalid")
        arguments.auto_update = document["auto_update"]
    if "ai_context_size" in document:
        value = document["ai_context_size"]
        if not isinstance(value, int):
            raise SystemExit("Worker configuration field ai_context_size is invalid")
        arguments.ai_context_size = value


def main() -> None:
    arguments = build_parser().parse_args()
    apply_configuration(arguments)
    if arguments.poll_seconds <= 0 or arguments.heartbeat_seconds <= 0:
        raise SystemExit("poll and heartbeat delays must be greater than zero")
    if arguments.base_url is None:
        raise SystemExit("Katsuyu Agent URL is missing")
    if not arguments.base_url.lower().startswith("https://"):
        raise SystemExit("Katsuyu requires an HTTPS Agent URL")
    if arguments.ca_file is None or not arguments.ca_file.is_file():
        raise SystemExit("Katsuyu HTTPS CA certificate is missing")
    try:
        token = arguments.token_file.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise SystemExit(f"Unable to read worker token: {error}") from error
    if not token:
        raise SystemExit("Worker token cannot be empty")

    arguments.log_file.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[
            RotatingFileHandler(
                arguments.log_file,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
        ],
    )
    workspace = KatsuyuWorkspace(arguments.workspace)
    client = AgentClient(
        arguments.base_url,
        token,
        ca_certificate_file=arguments.ca_file,
    )
    handlers: dict[str, KatsuyuHandler] = {
        "system.health": SystemHealthHandler(workspace),
        "backup.compress": BackupCompressHandler(workspace),
        "backup.encrypt": BackupEncryptHandler(workspace, arguments.age_binary),
        "backup.verify": BackupVerifyHandler(workspace),
        "backup.infra": InfraBackupHandler(workspace, client, arguments.age_binary),
        "logs.health_check": LogsHealthCheckHandler(client.read_log_source),
        "logs.investigate": LogsInvestigateHandler(client.read_log_source),
        "trends.history_backfill": TrendsHistoryBackfillHandler(
            client.read_history_source
        ),
    }
    ai_values = (
        arguments.ai_runtime,
        arguments.ai_model,
        arguments.ai_model_sha256,
    )
    if any(value is not None for value in ai_values):
        if not all(value is not None for value in ai_values):
            raise SystemExit(
                "Katsuyu AI requires ai_runtime, ai_model and ai_model_sha256"
            )
        handlers["ai.inference"] = AiInferenceHandler(
            runtime=arguments.ai_runtime,
            model=arguments.ai_model,
            model_id=arguments.ai_model_id,
            model_sha256=arguments.ai_model_sha256,
            context_size=arguments.ai_context_size,
        )
    if os.name == "nt":
        # Knows whether a session was ever used, not only that one is open.
        start_session_watch()
    worker = KatsuyuWorker(
        client=client,
        worker_id=arguments.worker_id,
        handlers=handlers,
        heartbeat_seconds=arguments.heartbeat_seconds,
        status_store=StatusStore(arguments.status_file),
        previous_worker_id=arguments.previous_worker_id,
        shutdown_requester=request_system_shutdown,
        shutdown_veto=session_shutdown_veto,
        workspace_root=workspace.root,
    )
    while True:
        try:
            worker.register()
            break
        except RuntimeError:
            LOGGER.exception("Katsuyu registration failed; retrying")
            worker.status_store.write(
                state="error",
                error="Agent inaccessible pendant l’enregistrement",
            )
            if arguments.once:
                raise
            sleep(arguments.poll_seconds)
    updates_directory = arguments.status_file.parent / "updates"
    remove_update_leftovers(
        updates_directory,
        Path(sys.executable).parent if getattr(sys, "frozen", False) else None,
    )
    worker.updater = AutoUpdater(
        worker.status_store, updates_directory, enabled=arguments.auto_update
    )
    worker.updater.settle_previous_attempt()
    worker.status_store.remove_stale_temporaries()
    refresh_update_status(worker.status_store, force=True)
    LOGGER.info("Katsuyu %s started with %s", worker.worker_id, sorted(worker.handlers))
    while True:
        try:
            processed = worker.run_once()
            if worker.shutdown_requested:
                return
        except RuntimeError:
            LOGGER.exception("Katsuyu polling cycle failed")
            worker.status_store.write(
                state="error",
                error="Agent inaccessible pendant le cycle de travail",
            )
            processed = False
        if arguments.once:
            return
        if not processed:
            sleep(arguments.poll_seconds)


if __name__ == "__main__":
    main()
