"""Deterministic and explicitly allowlisted Katsuyu handlers."""

from ohana_katsuyu.handlers.backup import (
    BackupCompressHandler,
    BackupEncryptHandler,
    BackupVerifyHandler,
    InfraBackupHandler,
    InfraBackupTransferClient,
)
from ohana_katsuyu.handlers.context import (
    HandlerContext,
    JobCancelledError,
    JobTimeoutError,
    KatsuyuWorkspace,
)
from ohana_katsuyu.handlers.logs import (
    LogAccessError,
    LogsHealthCheckHandler,
    LogsInvestigateHandler,
    LogSourceProvider,
)
from ohana_katsuyu.handlers.system import (
    SystemHealthHandler,
    SystemHealthProbe,
    SystemMetrics,
)
from ohana_katsuyu.handlers.trends import TrendsHistoryBackfillHandler

HANDLER_TYPES = (
    "system.health",
    "backup.compress",
    "backup.encrypt",
    "backup.verify",
    "backup.infra",
    "logs.health_check",
    "logs.investigate",
    "trends.history_backfill",
)

__all__ = [
    "BackupCompressHandler",
    "BackupEncryptHandler",
    "BackupVerifyHandler",
    "HANDLER_TYPES",
    "HandlerContext",
    "InfraBackupHandler",
    "InfraBackupTransferClient",
    "JobCancelledError",
    "JobTimeoutError",
    "KatsuyuWorkspace",
    "LogAccessError",
    "LogSourceProvider",
    "LogsHealthCheckHandler",
    "LogsInvestigateHandler",
    "SystemHealthHandler",
    "SystemHealthProbe",
    "SystemMetrics",
    "TrendsHistoryBackfillHandler",
]
