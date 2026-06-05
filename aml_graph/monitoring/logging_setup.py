"""Structured logging configuration for AML Graph Monitor."""

from __future__ import annotations

import logging
import sys
from enum import Enum
from typing import Any

import structlog


class LogLevel(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


def configure_logging(
    log_level: LogLevel = LogLevel.INFO,
    json_logs: bool = False,
    service_name: str = "aml-graph-monitor",
    service_version: str = "0.1.0",
) -> None:
    """Configure structlog for the application.

    Args:
        log_level: Minimum log level to emit.
        json_logs: True for production/Cloud Run, False for local dev.
        service_name: Stamped on every log record.
        service_version: Semver string stamped on every log record.
    """
    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        _add_service_context(service_name, service_version),
    ]

    renderer: Any = (
        structlog.processors.JSONRenderer()
        if json_logs
        else structlog.dev.ConsoleRenderer(colors=True)
    )

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(log_level.value)

    for noisy in ("neo4j", "httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _add_service_context(
    service_name: str,
    service_version: str,
) -> structlog.types.Processor:
    """Processor that stamps every event with service metadata."""

    def processor(
        logger: Any,
        method: str,
        event_dict: dict[str, Any],
    ) -> dict[str, Any]:
        event_dict["service"] = service_name
        event_dict["version"] = service_version
        return event_dict

    return processor


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Return a bound structlog logger for the given module name.

    Usage::

        from aml_graph.monitoring.logging_setup import get_logger
        logger = get_logger(__name__)
        logger.info("graph_built", nodes=100, edges=450)
    """
    return structlog.get_logger(name)