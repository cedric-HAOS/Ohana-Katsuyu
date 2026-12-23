"""Deterministic analysis of the logs of the Ohana machines."""

from __future__ import annotations

import json
import re
import ssl
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from websocket import WebSocketException, create_connection

from ohana_katsuyu.handlers.context import (
    HandlerContext,
    JobCancelledError,
    JobTimeoutError,
)
from ohana_katsuyu.models import (
    LogBaseline,
    LogCorrelation,
    LogFinding,
    LogsHealthCheckParameters,
    LogsHealthCheckResult,
    LogsInvestigateParameters,
    LogsInvestigateResult,
    LogSourceHealth,
)

LogSourceProvider = Callable[[str, str, int, str], dict[str, Any]]
_TIMESTAMP = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)"
)
_ANOMALY = re.compile(
    r"\b(critical|fatal|error|exception|traceback|timeout|timed out|failed|failure|"
    r"disconnect(?:ed)?|reconnect(?:ed|ing)?|restart(?:ed|ing)?|unavailable|"
    r"connection refused|econnrefused|shutdown requested|stopping|stopped|"
    r"starting|started|dead|checksum invalid|"
    r"transmission failed)\b",
    re.IGNORECASE,
)
# Identifiers made of hex digits (device ids such as the 441d64760b64 tail of
# "shellyproem50-441d64760b64", MAC addresses without separators) vary per
# device: eight Shelly devices made eight signatures for one failure.
_VARIABLE = re.compile(
    r"\b(?:[0-9a-f]{8}-[0-9a-f-]{27,}|0x[0-9a-f]+|"
    r"\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9a-f]*\d)[0-9a-f]{12,}|\d+)\b",
    re.IGNORECASE,
)
_ENTITY_ID = re.compile(r"\b[a-z][a-z0-9_]*\.[a-z0-9_]+\b", re.IGNORECASE)
_SESSION_PATH = re.compile(r"(/stok=)[^/\s\"'<>]+", re.IGNORECASE)
_HTTP_ACCESS = re.compile(
    r'\b(?:DEBUG|INFO|WARNING|ERROR|CRITICAL):\s+\S+\s+-\s+"'
    r"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<target>\S+)\s+"
    r'HTTP/\d(?:\.\d)?"\s+(?P<status>[1-5]\d{2})\b',
    re.IGNORECASE,
)
# Some add-ons (teleinfo2mqtt) print only a clock time, without a date.
_TIME_ONLY = re.compile(r"^\s*\[?(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?\b")
# Newest lines read per Supervisor log, the analysis bound. ZWAVE-01 logged
# more than 10,000 lines a day, then filled 4 MiB (45,000 lines) before its
# 24 h window on 29 September: every daily check was reported truncated.
_SUPERVISOR_LINES = 200_000
# Supervisor logs are read up to this multiple of max_bytes_per_source and
# the whole window is kept: Katsuyu groups lines, it never forwards them.
_SUPERVISOR_READ_FACTOR = 16
# The Agent contract still bounds the reported size (Agent <= 1.40 rejects more).
_REPORTED_BYTES_LIMIT = 4 * 1024 * 1024
# Supervisor "verbose" add-on logs: zone-less UTC journal time, host,
# identifier[pid], then the add-on's own line.
_VERBOSE_PREFIX = re.compile(
    rb"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?) "
    rb"(?:\S* )?\S+: ?(?P<message>.*)$",
    re.DOTALL,
)
# Lines continuing the previous timestamped record (traceback frames, chained
# exceptions, multi-line templates) belong to that record.
_CONTINUATION = re.compile(
    r"^(?:\s|Traceback \(most recent call last\)|During handling of the above "
    r"exception|The above exception was the direct cause|"
    r"[A-Za-z_][\w.]*(?:Error|Exception)\b|\{\{|\{%)"
)
_S6_STARTUP = re.compile(
    r"s6-rc: info: service (?P<service>[a-zA-Z0-9_-]+)"
    r"(?:: (?P<starting>starting)| (?P<started>successfully started))"
)


def _completed_s6_startup_lines(
    source: str, lines: list[str], started_at: datetime, ended_at: datetime
) -> set[int]:
    """Exclude only a single, ordered INFO start/success pair per service.

    Repeated starts remain evidence, including when their dates are unknown.
    This classifies lifecycle messages; it does not establish current health.
    """
    if source not in {"ha-01", "linky-01", "zwave-01"}:
        return set()
    events: dict[str, list[tuple[int, bool, datetime | None]]] = defaultdict(list)
    for index, line in enumerate(lines[:200_000]):
        if "s6-rc: info: service " not in line:
            continue
        match = _S6_STARTUP.fullmatch(_TIMESTAMP.sub("", line, count=1).strip())
        if match is None:
            continue
        occurred_at = _parse_log_timestamp(line)
        if occurred_at is not None and not started_at <= occurred_at <= ended_at:
            continue
        events[match["service"]].append(
            (index, match["starting"] is not None, occurred_at)
        )
    excluded: set[int] = set()
    for sequence in events.values():
        if len(sequence) != 2 or not sequence[0][1] or sequence[1][1]:
            continue
        first, last = sequence[0][2], sequence[1][2]
        if (first is None) != (last is None):
            continue
        if first is not None and last is not None and last < first:
            continue
        excluded.update(event[0] for event in sequence)
    return excluded


def _safe_log_text(line: str) -> str:
    """Remove camera session credentials before grouping or extracting references."""
    return _SESSION_PATH.sub(r"\1[redacted]", line)


def _log_event_text(line: str) -> tuple[str, int | None]:
    """Request targets are data, not a severity or application error message."""
    access = _HTTP_ACCESS.search(line)
    if access is None:
        return line, None
    return (
        line[: access.start("target")]
        + "<request-target>"
        + line[access.end("target") :],
        int(access["status"]),
    )


_OHANA_INFO = re.compile(
    r"\bohana-(?:agent|vision)\[\d+\]:\s+(?:\S+\s+\S+\s+)?(?:DEBUG|INFO)\b"
)
_OHANA_UNIT_LIFECYCLE = re.compile(
    r"\bsystemd\[\d+\]:\s+(?:Starting|Started|Stopping|Stopped)\s+"
    r"ohana-[a-z0-9-]+\.service\b(?:\s+-\s+[^.]*)?\.*\s*$"
)
_REAL_FAILURE = re.compile(
    r"\b(?:critical|fatal|error|exception|traceback|failed|failure|timeout|"
    r"timed out|refused|econnrefused|dead|unavailable)\b",
    re.IGNORECASE,
)
# The nightly Z-Wave JS UI NVM backup soft-resets the controller.
_ZWAVE_NVM_BACKUP = re.compile(
    r"(?:INFO\s+BACKUP:\s+Backup NVM started|"
    r"CNTRLR\s+(?:stopping hardware watchdog|starting hardware watchdog|"
    r"waiting for the controller to reconnect|reconnected and restarted))\.*",
    re.IGNORECASE,
)


def _is_log_anomaly(source: str, line: str) -> bool:
    """Known plain INFO activity messages alone do not establish a fault."""
    if source == "zwave-01":
        message = _TIMESTAMP.sub("", line, count=1).strip()
        if re.fullmatch(
            r"INFO\s+(?:Z-WAVE-SERVER:\s+Client disconnected|"
            r"Z-WAVE:\s+Starting bulk firmware update check for all nodes|"
            r"BACKUP:\s+Backup store started)\.?",
            message,
            re.I,
        ) or _ZWAVE_NVM_BACKUP.fullmatch(message):
            return False
    if source == "infra-01" and not _REAL_FAILURE.search(line):
        # Ohana's own components report faults at WARNING or above, and their
        # restarts (deployments) are already followed by host.health.
        if _OHANA_INFO.search(line) or _OHANA_UNIT_LIFECYCLE.search(line):
            return False
    event, http_status = _log_event_text(line)
    return bool(_ANOMALY.search(event)) or (
        http_status is not None and http_status >= 500
    )


def _parse_log_timestamp(line: str) -> datetime | None:
    match = _TIMESTAMP.search(line)
    if match is None:
        return None
    candidate = match.group("timestamp").replace(" ", "T").replace(",", ".")
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        value = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if value.tzinfo is None:
        # Home Assistant and its add-ons log Europe/Paris wall-clock times.
        return _paris_wall_clock_to_utc(value)
    return value.astimezone(UTC)


def _last_sunday_utc(year: int, month: int) -> datetime:
    """01:00 UTC on the last Sunday of March or October, when EU clocks change."""
    last = datetime(year, month + 1, 1, 1, tzinfo=UTC) - timedelta(days=1)
    return last - timedelta(days=(last.weekday() + 1) % 7)


def _paris_offset(instant: datetime) -> timedelta:
    """Europe/Paris offset; Windows has no tz database without tzdata."""
    instant = instant.astimezone(UTC)
    summer = (
        _last_sunday_utc(instant.year, 3)
        <= instant
        < _last_sunday_utc(instant.year, 10)
    )
    return timedelta(hours=2 if summer else 1)


def _paris_wall_clock_to_utc(value: datetime) -> datetime:
    """Convert a zone-less Europe/Paris wall-clock time to UTC."""
    wall = value.replace(tzinfo=UTC)
    return wall - _paris_offset(wall - timedelta(hours=2))


def _covers_window(
    lines: list[bytes],
    window_started_at: datetime | None,
    now: datetime | None = None,
) -> bool:
    """Whether the oldest kept line already predates the analysed window.

    The Supervisor returns the newest lines whatever the window; reaching
    the line cap loses nothing when the kept lines reach back past the
    window start. Unknown dates keep the conservative truncation.
    """
    if window_started_at is None:
        return False
    for line in lines[:50]:
        oldest = _parse_log_timestamp(line.decode("utf-8", errors="replace"))
        if oldest is not None:
            return oldest <= window_started_at
    oldest = _oldest_clock_only_time(lines, now or datetime.now(UTC))
    return oldest is not None and oldest <= window_started_at


def _from_window_start(
    lines: list[bytes], window_started_at: datetime | None
) -> list[bytes]:
    """Drop the lines logged before the window, with their continuations.

    Lines are only dropped once a dated line shows the log reaches back past
    the window start; undated logs are kept whole.
    """
    if window_started_at is None:
        return lines
    reaches_back = False
    for index, raw in enumerate(lines):
        moment = _parse_log_timestamp(raw.decode("utf-8", errors="replace"))
        if moment is None:
            continue
        if moment >= window_started_at:
            return lines[index:] if reaches_back else lines
        reaches_back = True
    return [] if reaches_back else lines


def _from_verbose_journal(line: bytes) -> bytes:
    """Give a clock-only add-on line the date its journal entry carries.

    Only the clock-only case changes: other lines keep the add-on's own text,
    so their signatures, accepted noise and traceback grouping stay the same.
    """
    match = _VERBOSE_PREFIX.match(line)
    if match is None:
        return line
    message = match.group("message")
    clock = _TIME_ONLY.match(message.decode("utf-8", errors="replace"))
    if clock is None:
        return message
    dated = f"{match.group('date').decode()}T{match.group('time').decode()}Z"
    return dated.encode() + message[clock.end() :]


def _oldest_clock_only_time(lines: list[bytes], now: datetime) -> datetime | None:
    """Date the oldest clock-only line by walking back from the newest one."""
    times = _clock_only_times(
        [raw.decode("utf-8", errors="replace") for raw in lines], now
    )
    return min(times.values()) if times else None


# Lines of one add-on can be written a few seconds out of order.
_CLOCK_JITTER = timedelta(minutes=5)


def _clock_only_times(lines: list[str], collected_at: datetime) -> dict[int, datetime]:
    """Date clock-only add-on lines by walking back from the newest one.

    teleinfo2mqtt logs "21:59:31.123" without a day, and the Supervisor
    returns every line since the add-on started, over several days. Dating
    each line on the latest day before the window end put every earlier day
    in the window: LINKY-01 counted about 2,760 refused frames a day, all of
    them from Agent restarts days before. The newest line is at most
    ``collected_at``; each time the clock goes forward while walking back, a
    midnight was crossed. A silence longer than a day is under-counted, which
    only makes lines look more recent. A dated line or a blank line (between
    two add-on logs) starts a new walk from ``collected_at``.
    """
    end = collected_at.astimezone(UTC)
    # Tolerate a few minutes of clock skew between the node and Katsuyu.
    anchor = (end + _paris_offset(end)).replace(tzinfo=None) + _CLOCK_JITTER
    later, walking = anchor, False
    times: dict[int, datetime] = {}
    for index in range(len(lines) - 1, -1, -1):
        line = lines[index]
        if not line.strip() or _parse_log_timestamp(line) is not None:
            later, walking = anchor, False
            continue
        match = _TIME_ONLY.match(line)
        if match is None:
            continue
        hour, minute, second = (int(match.group(group)) for group in (1, 2, 3))
        if hour > 23 or minute > 59 or second > 59:
            continue
        candidate = later.replace(
            hour=hour, minute=minute, second=second, microsecond=0
        )
        if candidate > later + (_CLOCK_JITTER if walking else timedelta()):
            candidate -= timedelta(days=1)
        times[index] = _paris_wall_clock_to_utc(candidate)
        # A line a few seconds out of order does not move the walk forward.
        if candidate <= later:
            later, walking = candidate, True
    return times


def _category(source: str, line: str) -> str:
    lowered = _log_event_text(line)[0].lower()
    if source == "linky-01":
        # The add-on name "teleinfo2mqtt" says nothing about the failing layer.
        specific = lowered.replace("teleinfo2mqtt", "")
        if "mqtt" in specific:
            return "mqtt"
        if "http" in specific:
            return "network"
    if source == "zwave-01" and any(
        term in lowered for term in ("node", "transmission", "interview", "routing")
    ):
        return "zwave"
    if source == "linky-01" and any(
        term in lowered for term in ("teleinfo", "serial", "frame", "checksum")
    ):
        return "serial"
    for category, terms in (
        ("zwave", ("z-wave", "zwave", "node dead", "interview", "routing")),
        ("serial", ("serial", "teleinfo", "frame", "checksum")),
        ("mqtt", ("mqtt",)),
        ("automation", ("automation",)),
        ("timeout", ("timeout", "timed out")),
        ("network", ("network", "disconnect", "reconnect", "unavailable")),
        (
            "restart",
            (
                "restart",
                "shutdown requested",
                "stopping",
                "stopped",
                "starting",
                "started",
            ),
        ),
        ("exception", ("exception", "traceback")),
    ):
        if any(term in lowered for term in terms):
            return category
    return "other"


def _signature(line: str) -> str:
    normalized = _TIMESTAMP.sub("<timestamp>", _safe_log_text(line)).lower()
    normalized = _VARIABLE.sub("<value>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return normalized[:160] or "unclassified log anomaly"


def _references(line: str) -> list[str]:
    """Keep bounded Home Assistant entity IDs without exposing raw log lines."""
    return list(
        dict.fromkeys(
            match.casefold() for match in _ENTITY_ID.findall(_safe_log_text(line))
        )
    )[:16]


def _severity(line: str) -> str:
    event, http_status = _log_event_text(line)
    lowered = event.lower()
    if "critical" in lowered or "fatal" in lowered:
        return "critical"
    if (http_status is not None and http_status >= 500) or any(
        term in lowered for term in ("error", "exception", "failed", "dead")
    ):
        return "error"
    return "warning"


def _selected_log_groups(
    grouped: Counter[str], samples: dict[str, str]
) -> list[tuple[str, int]]:
    """Keep rare critical evidence before applying the shared findings limit."""
    return sorted(
        grouped.items(),
        key=lambda item: (
            _severity(samples[item[0]]) != "critical",
            -item[1],
        ),
    )[:64]


class LogAccessError(RuntimeError):
    """A log read failed; the message names the attempts and holds no secret."""


def _describe_log_error(error: BaseException) -> str:
    """Name a log access failure without echoing URLs, tokens or messages."""
    if isinstance(error, HTTPError):
        return f"HTTP {error.code}"
    if isinstance(error, TimeoutError):
        return "timeout"
    return type(error).__name__


class _DirectLogReader:
    def __init__(self, source_provider: LogSourceProvider) -> None:
        self.source_provider = source_provider
        # When the last live read happened; None for inline content, which
        # may be a past journal replayed for an earlier window.
        self.collected_at: datetime | None = None

    def read(
        self,
        source: str,
        max_bytes: int,
        context: HandlerContext,
        window_started_at: datetime | None = None,
    ) -> tuple[list[str], int, bool]:
        if not context.job_id or not context.worker_id or context.attempt < 1:
            raise RuntimeError("log retrieval requires an owning job attempt")
        descriptor = self.source_provider(
            context.job_id, context.worker_id, context.attempt, source
        )
        if descriptor.get("source") != source:
            raise RuntimeError("Agent returned a mismatched log source")
        inline = descriptor.get("transport") == "inline"
        self.collected_at = None if inline else datetime.now(UTC)
        if inline:
            content = descriptor.get("content")
            if not isinstance(content, str):
                raise RuntimeError("Agent returned invalid inline log content")
            payload = content.encode("utf-8")
            truncated = bool(descriptor.get("truncated")) or len(payload) > max_bytes
            bounded = payload[-max_bytes:]
            return (
                bounded.decode("utf-8", errors="replace").splitlines(),
                len(bounded),
                truncated,
            )
        url = descriptor.get("url")
        token = descriptor.get("access_token")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise RuntimeError("Agent returned an invalid Home Assistant log URL")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Agent returned an invalid Home Assistant token")
        tls_context = None
        if url.startswith("https://") and descriptor.get("verify_tls", True) is False:
            tls_context = ssl._create_unverified_context()  # noqa: SLF001
        request = Request(
            url,
            headers={"Authorization": f"Bearer {token}", "Accept": "text/plain"},
            method="GET",
        )
        timeout = float(descriptor.get("timeout_seconds", 30))
        base_url = descriptor.get("base_url")
        if isinstance(base_url, str):
            try:
                payload, truncated = self._read_supervisor(
                    base_url,
                    token,
                    descriptor.get("addon_name_patterns", []),
                    max_bytes,
                    min(max(timeout, 5), 60),
                    verify_tls=descriptor.get("verify_tls", True) is not False,
                    window_started_at=window_started_at,
                )
                return (
                    payload.decode("utf-8", errors="replace").splitlines(),
                    len(payload),
                    truncated,
                )
            except (JobCancelledError, JobTimeoutError):
                raise
            except (OSError, RuntimeError, ValueError, WebSocketException) as error:
                # Keep the primary Supervisor/proxy failure visible when the
                # compatibility URL is used as a bounded fallback.
                supervisor_error = _describe_log_error(error)
                supervisor_warning = (
                    "ERROR Katsuyu Supervisor log access unavailable: "
                    f"{supervisor_error}; using Home Assistant "
                    "core log fallback\n"
                ).encode("utf-8", errors="replace")
            else:  # pragma: no cover - return above documents the successful branch.
                supervisor_warning = b""
        else:
            supervisor_warning = b""
            supervisor_error = ""
        context.check()
        try:
            with urlopen(  # noqa: S310 - Agent supplies an allowlisted configured URL.
                request,
                timeout=min(max(timeout, 5), 60),
                context=tls_context,
            ) as response:
                payload = response.read(max_bytes + 1)
        except (OSError, ValueError) as error:
            # Name both attempts: the fallback alone hides why the Supervisor
            # read failed first.
            detail = f"core log fallback {_describe_log_error(error)}"
            if supervisor_error:
                detail = f"Supervisor {supervisor_error}; {detail}"
            raise LogAccessError(
                f"Home Assistant log access failed: {detail}"
            ) from error
        context.check()
        # Legacy Agent URLs request at most 10,000 lines: reaching that cap
        # cannot demonstrate that the source is complete. A fallback also loses
        # the requested Supervisor/add-on scope, even when its Core log is short.
        truncated = (
            bool(supervisor_warning)
            or len(payload.splitlines()) >= 10_000
            or len(supervisor_warning) + len(payload) > max_bytes
        )
        bounded = (supervisor_warning + payload)[:max_bytes]
        return (
            bounded.decode("utf-8", errors="replace").splitlines(),
            len(bounded),
            truncated,
        )

    @staticmethod
    def _read_supervisor(
        base_url: str,
        token: str,
        addon_patterns: object,
        max_bytes: int,
        timeout: float,
        *,
        verify_tls: bool,
        window_started_at: datetime | None = None,
    ) -> tuple[bytes, bool]:
        normalized_base_url = base_url.rstrip("/")
        tls_context = None
        if normalized_base_url.startswith("https://") and not verify_tls:
            tls_context = ssl._create_unverified_context()  # noqa: SLF001

        truncated = False
        read_limit = max_bytes * _SUPERVISOR_READ_FACTOR

        def read_text(
            path: str, params: dict[str, object], *, verbose: bool = False
        ) -> bytes:
            nonlocal truncated
            params = {**params, "lines": _SUPERVISOR_LINES + 1}
            if verbose:
                params = {**params, "verbose": 1}
            query = urlencode(params)
            request = Request(
                f"{normalized_base_url}/api/hassio/{path.lstrip('/')}?{query}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "text/plain",
                },
                method="GET",
            )
            with urlopen(  # noqa: S310 - Agent supplies an allowlisted HA URL.
                request,
                timeout=timeout,
                context=tls_context,
            ) as response:
                # Lines older than the window are read, then dropped.
                payload = response.read(read_limit + 1)
            lines = payload.splitlines(keepends=True)
            if verbose:
                lines = [_from_verbose_journal(line) for line in lines]
            kept = lines[-_SUPERVISOR_LINES:]
            truncated |= len(payload) > read_limit or (
                len(lines) > _SUPERVISOR_LINES
                and not _covers_window(kept, window_started_at)
            )
            kept = _from_window_start(kept, window_started_at)
            size = sum(len(line) for line in kept)
            while kept and size > read_limit:
                size -= len(kept.pop(0))
                truncated = True
            return b"".join(kept)

        def combine(fragments):
            payload = b"\n".join(fragments)
            return payload[:read_limit], truncated or len(payload) > read_limit

        fragments = [read_text("/core/logs/latest", {"no_colors": 1})]
        patterns = (
            [str(value).casefold() for value in addon_patterns]
            if isinstance(addon_patterns, list)
            else []
        )
        if not patterns:
            return combine(fragments)

        websocket_url = re.sub(r"^http", "ws", normalized_base_url)
        ssl_options = {} if verify_tls else {"cert_reqs": ssl.CERT_NONE}
        connection = create_connection(
            f"{websocket_url}/api/websocket",
            timeout=timeout,
            sslopt=ssl_options,
        )
        try:
            challenge = json.loads(connection.recv())
            if challenge.get("type") != "auth_required":
                raise RuntimeError("unexpected Home Assistant WebSocket challenge")
            connection.send(json.dumps({"type": "auth", "access_token": token}))
            authenticated = json.loads(connection.recv())
            if authenticated.get("type") != "auth_ok":
                raise RuntimeError("Home Assistant rejected Supervisor log access")

            connection.send(
                json.dumps(
                    {
                        "id": 1,
                        "type": "supervisor/api",
                        "endpoint": "/addons",
                        "method": "get",
                        "timeout": timeout,
                    }
                )
            )
            response = json.loads(connection.recv())
            if not response.get("success"):
                error = response.get("error")
                raise RuntimeError(
                    f"Home Assistant Supervisor request failed: /addons ({error})"
                )
            addons_result = response.get("result")
            addons = (
                addons_result.get("addons", [])
                if isinstance(addons_result, dict)
                else []
            )
            for addon in addons:
                if not isinstance(addon, dict):
                    continue
                slug = str(addon.get("slug", ""))
                searchable = f"{slug} {addon.get('name', '')}".casefold()
                if slug and any(pattern in searchable for pattern in patterns):
                    fragments.append(
                        read_text(
                            f"/addons/{quote(slug, safe='')}/logs",
                            {"no_colors": 1},
                            # teleinfo2mqtt prints a clock without a date;
                            # the journal entry holds the real date.
                            verbose=True,
                        )
                    )
            return combine(fragments)
        finally:
            connection.close()


class LogsHealthCheckHandler:
    """Fetch each target directly and group deterministic anomalies."""

    def __init__(self, source_provider: LogSourceProvider) -> None:
        self.reader = _DirectLogReader(source_provider)

    def execute(
        self,
        parameters: dict[str, Any],
        context: HandlerContext | None = None,
    ) -> dict[str, Any]:
        request = LogsHealthCheckParameters.model_validate(parameters)
        runtime = context or HandlerContext()
        baseline: Counter[tuple[str, str]] = Counter()
        for entry in request.baseline:
            # Older workers grouped rotating session credentials separately.
            baseline[(entry.source, _safe_log_text(entry.signature))] += (
                entry.occurrences
            )
        results: list[LogSourceHealth] = []
        for index, source in enumerate(request.sources):
            runtime.report(
                5 + (index * 80 / len(request.sources)),
                "logs.fetching",
                source,
            )
            try:
                lines, fetched_bytes, truncated = self.reader.read(
                    source,
                    request.max_bytes_per_source,
                    runtime,
                    request.window_started_at,
                )
            except (JobCancelledError, JobTimeoutError):
                raise
            except (OSError, RuntimeError, ValueError, WebSocketException) as error:
                # One unreachable source must not discard the other three.
                results.append(self._unreadable_source(source, error, baseline))
                continue
            results.append(
                self._analyze_source(
                    source,
                    lines,
                    fetched_bytes,
                    truncated,
                    request.window_started_at,
                    request.window_ended_at,
                    baseline,
                    self.reader.collected_at,
                )
            )
        findings = [finding for result in results for finding in result.findings]
        current_keys = {(finding.source, finding.signature) for finding in findings}
        complete_sources = {result.source for result in results if not result.truncated}
        disappeared = [
            LogBaseline(source=source, signature=signature, occurrences=occurrences)
            for (source, signature), occurrences in baseline.items()
            if source in complete_sources and (source, signature) not in current_keys
        ][:192]
        correlations: list[LogCorrelation] = []
        timed = [finding for finding in findings if finding.last_at is not None]
        for index, left in enumerate(timed):
            for right in timed[index + 1 :]:
                if left.source == right.source:
                    continue
                assert left.last_at is not None and right.last_at is not None
                if abs((left.last_at - right.last_at).total_seconds()) <= 10:
                    correlations.append(
                        LogCorrelation(
                            sources=sorted({left.source, right.source}),
                            occurred_at=max(left.last_at, right.last_at),
                            summary=(
                                "Events are temporally correlated; "
                                "no causality is inferred."
                            ),
                        )
                    )
                if len(correlations) >= 32:
                    break
            if len(correlations) >= 32:
                break
        result = LogsHealthCheckResult(
            status="KO" if findings else "OK",
            analyzed_at=datetime.now(UTC),
            window_started_at=request.window_started_at,
            window_ended_at=request.window_ended_at,
            sources=results,
            new_anomaly_count=sum(finding.trend == "new" for finding in findings),
            worsening_anomaly_count=sum(
                finding.trend == "increasing" for finding in findings
            ),
            disappeared_anomalies=disappeared,
            correlations=correlations,
            recommended_investigations=[
                f"Investigate {finding.source}: {finding.signature}"
                for finding in sorted(
                    findings,
                    key=lambda item: (item.severity, item.occurrences),
                    reverse=True,
                )[:16]
            ],
        )
        runtime.report(100, "logs.complete")
        return result.model_dump(mode="json")

    @staticmethod
    def _unreadable_source(
        source: str,
        error: BaseException,
        baseline: dict[tuple[str, str], int],
    ) -> LogSourceHealth:
        """Report a source Katsuyu could not read as an explicit finding.

        The source is marked truncated so none of its earlier anomalies is
        reported as disappeared on the strength of a read that never happened.
        """
        signature = "log-source-unreadable"
        previous = baseline.get((source, signature))
        message = str(error) if isinstance(error, LogAccessError) else ""
        detail = _safe_log_text(message)[:380] or _describe_log_error(error)
        return LogSourceHealth(
            source=source,
            status="KO",
            fetched_bytes=0,
            truncated=True,
            analyzed_lines=0,
            findings=[
                LogFinding(
                    source=source,
                    signature=signature,
                    category="network",
                    severity="error",
                    summary=f"Log source could not be read: {detail}",
                    occurrences=1,
                    reference_occurrences=previous,
                    trend="new" if previous is None else "known",
                )
            ],
        )

    @staticmethod
    def _analyze_source(
        source: str,
        lines: list[str],
        fetched_bytes: int,
        truncated: bool,
        started_at: datetime,
        ended_at: datetime,
        baseline: dict[tuple[str, str], int],
        collected_at: datetime | None = None,
    ) -> LogSourceHealth:
        grouped: Counter[str] = Counter()
        samples: dict[str, str] = {}
        times: dict[str, list[datetime]] = defaultdict(list)
        analyzed_lines = 0
        routine_startups = _completed_s6_startup_lines(
            source, lines, started_at, ended_at
        )
        record_at: datetime | None = None
        # Inside a traceback every undated line belongs to the record: exception
        # classes are not always named ...Error (requests ConnectTimeout).
        in_traceback = False
        bounded = lines[:200_000]
        clock_times = _clock_only_times(bounded, collected_at or ended_at)
        for index, line in enumerate(bounded):
            if not line.strip():
                # Python separates chained tracebacks with blank lines: a blank
                # line does not end the record ("During handling of the above
                # exception" made 5 orphan findings under Tapo, 28 September).
                analyzed_lines += 1
                continue
            occurred_at = _parse_log_timestamp(line) or clock_times.get(index)
            continuation = (
                occurred_at is None
                and record_at is not None
                and (in_traceback or _CONTINUATION.match(line) is not None)
            )
            if continuation:
                occurred_at = record_at
                in_traceback = in_traceback or line.startswith(
                    "Traceback (most recent call last)"
                )
            else:
                record_at = occurred_at
                in_traceback = False
            if occurred_at is not None and not (started_at <= occurred_at <= ended_at):
                continue
            analyzed_lines += 1
            if (
                continuation
                or index in routine_startups
                or not _is_log_anomaly(source, line)
            ):
                continue
            signature = _signature(line)
            grouped[signature] += 1
            samples.setdefault(signature, _log_event_text(line)[0].strip()[:500])
            if occurred_at is not None:
                times[signature].append(occurred_at)
        findings: list[LogFinding] = []
        for signature, occurrences in _selected_log_groups(grouped, samples):
            previous = baseline.get((source, signature))
            if previous is None:
                trend = "new"
            elif occurrences > max(previous + 2, int(previous * 1.5)):
                trend = "increasing"
            elif occurrences < int(previous * 0.5):
                trend = "decreasing"
            else:
                trend = "stable" if occurrences == previous else "known"
            observed = times.get(signature, [])
            sample = samples[signature]
            findings.append(
                LogFinding(
                    source=source,
                    signature=signature,
                    category=_category(source, sample),
                    severity=_severity(sample),
                    summary=f"{signature} ({occurrences} occurrence(s))",
                    references=_references(sample),
                    occurrences=occurrences,
                    reference_occurrences=previous,
                    first_at=min(observed) if observed else None,
                    last_at=max(observed) if observed else None,
                    trend=trend,
                )
            )
        return LogSourceHealth(
            source=source,
            status="KO" if findings else "OK",
            fetched_bytes=min(fetched_bytes, _REPORTED_BYTES_LIMIT),
            truncated=truncated or len(lines) > 200_000 or len(grouped) > 64,
            analyzed_lines=analyzed_lines,
            findings=findings,
        )


class LogsInvestigateHandler:
    """Return bounded context after Tsunade authorizes one plain pattern."""

    def __init__(self, source_provider: LogSourceProvider) -> None:
        self.reader = _DirectLogReader(source_provider)

    def execute(
        self,
        parameters: dict[str, Any],
        context: HandlerContext | None = None,
    ) -> dict[str, Any]:
        request = LogsInvestigateParameters.model_validate(parameters)
        runtime = context or HandlerContext()
        runtime.report(10, "logs.fetching", request.source)
        lines, _fetched_bytes, truncated = self.reader.read(
            request.source, request.max_bytes, runtime, request.window_started_at
        )
        eligible: list[str] = []
        for line in lines:
            occurred_at = _parse_log_timestamp(line)
            if occurred_at is None or (
                request.window_started_at <= occurred_at <= request.window_ended_at
            ):
                eligible.append(line)
        grouped: Counter[str] = Counter()
        samples: dict[str, str] = {}
        times: dict[str, list[datetime]] = defaultdict(list)
        matched_lines = 0
        needle = request.pattern.casefold()
        routine_startups = _completed_s6_startup_lines(
            request.source, eligible, request.window_started_at, request.window_ended_at
        )
        for index, line in enumerate(eligible[:200_000]):
            if needle in line.casefold():
                matched_lines += 1
                if index in routine_startups or not _is_log_anomaly(
                    request.source, line
                ):
                    continue
                signature = _signature(line)
                grouped[signature] += 1
                samples.setdefault(signature, _log_event_text(line)[0])
                occurred_at = _parse_log_timestamp(line)
                if occurred_at is not None:
                    times[signature].append(occurred_at)
        findings: list[LogFinding] = []
        for signature, occurrences in _selected_log_groups(grouped, samples):
            observed = times.get(signature, [])
            sample = samples[signature]
            findings.append(
                LogFinding(
                    source=request.source,
                    signature=signature,
                    category=_category(request.source, sample),
                    severity=_severity(sample),
                    summary=f"{signature} ({occurrences} occurrence(s))",
                    references=_references(sample),
                    occurrences=occurrences,
                    first_at=min(observed) if observed else None,
                    last_at=max(observed) if observed else None,
                    trend="new",
                )
            )
        result = LogsInvestigateResult(
            status="KO" if findings else "OK",
            analyzed_at=datetime.now(UTC),
            source=request.source,
            pattern=request.pattern,
            matched_lines=matched_lines,
            findings=findings,
            truncated=truncated or len(eligible) > 200_000 or len(grouped) > 64,
        )
        runtime.report(100, "logs.complete")
        return result.model_dump(mode="json")
