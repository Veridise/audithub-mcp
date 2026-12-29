"""AuditHub JSON logging for the MCP server process."""

import json
import logging
import os
from datetime import UTC, datetime
from typing import TextIO

_OPTIONAL_ENV = (
    "SERVICE_ID",
    "USER_ID",
    "CLIENT_ID",
    "TASK_ID",
    "BATCH_ID",
    "VERSION_ID",
    "PROJECT_ID",
    "CORRELATION_ID",
)


def json_logging_enabled() -> bool:
    """Read the same opt-in flag as audithub-agent."""
    return os.getenv("ENABLE_JSON_LOGGING", "").strip().lower() in {"1", "true", "yes", "on"}


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, UTC)
        payload = {
            "timestamp": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            # AuditHub filters on level. Preserve the actual severity for support.
            "level": "DEBUG",
            "severity": record.levelname,
            "msg": record.getMessage(),
            "caller": f"{record.filename}::{record.funcName}::{record.lineno}",
            "logger_name": record.name,
        }
        for key in _OPTIONAL_ENV:
            if value := os.getenv(key):
                payload[key.lower()] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


class _JsonStreamHandler(logging.StreamHandler[TextIO]):
    def handleError(self, record: logging.LogRecord) -> None:
        # The default fallback prints the unformatted record and traceback to stderr.
        pass


def configure_json_logging(stream: TextIO) -> None:
    """Replace the MCP SDK's default console handler for the running server."""
    handler = _JsonStreamHandler(stream)
    handler.setFormatter(_JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
