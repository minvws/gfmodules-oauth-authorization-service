import json
import logging
import logging.handlers
import queue
import re
from datetime import datetime, timezone
from typing import Any

from app.logging.context import client_ip_var, client_trace_id_var, request_id_var

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_message(value: str) -> str:
    return _CONTROL_CHARS.sub("", value)


class JsonFormatter(logging.Formatter):
    _SUPPRESS_STACK_ENVS = {"proeftuin", "prod"}

    def __init__(self, environment: str) -> None:
        super().__init__()
        self.environment = environment

    def format(self, record: logging.LogRecord) -> str:
        log_record = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "module": record.module,
            "line": record.lineno,
            "message": _sanitize_message(record.getMessage()),
        }
        for key, var in (
            ("request_id", request_id_var),
            ("client_ip", client_ip_var),
            ("client_trace_id", client_trace_id_var),
        ):
            if (value := var.get()) != "-":
                log_record[key] = value
        for key in ("event_id", "method", "path", "status_code", "duration_ms", "actor"):
            if hasattr(record, key):
                log_record[key] = getattr(record, key)

        env = self.environment.lower()
        suppress_traces = any(e in env for e in self._SUPPRESS_STACK_ENVS)

        if record.exc_info and not suppress_traces:
            log_record["exception"] = self.formatException(record.exc_info)
        if record.stack_info and not suppress_traces:
            log_record["stack_info"] = self.formatStack(record.stack_info)

        return json.dumps(log_record)


class LogConfigBuilder:
    """Builds a dictConfig-compatible logging configuration with an optional QueueListener."""

    def __init__(
        self,
        environment: str,
        stream_paths: list[str],
        loglevel: str = "INFO",
        handler_type: str = "file",
    ) -> None:
        self.environment = environment
        self.stream_paths = stream_paths
        self.loglevel = loglevel
        self.handler_type = handler_type

    @classmethod
    def _build_stream_handler(
        cls,
        handler_type: str,
        stream_path: str,
        loglevel: str,
        formatter: logging.Formatter,
    ) -> logging.Handler:
        if handler_type == "syslog":
            handler: logging.Handler = logging.handlers.SysLogHandler(address=stream_path)
        else:
            handler = logging.handlers.RotatingFileHandler(
                filename=stream_path,
                maxBytes=10_000_000,
                backupCount=5,
            )
        handler.setLevel(loglevel)
        handler.setFormatter(formatter)
        return handler

    def _base_config(self) -> dict[str, Any]:
        return {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "json": {
                    "()": "app.logging.json_formatter.JsonFormatter",
                    "environment": self.environment,
                }
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "level": self.loglevel,
                    "formatter": "json",
                    "stream": "ext://sys.stdout",
                },
            },
            "loggers": {
                "app": {
                    "handlers": ["console"],
                    "level": self.loglevel,
                    "propagate": False,
                },
                "app.access": {
                    "handlers": ["console"],
                    "level": self.loglevel,
                    "propagate": False,
                },
            },
            "root": {
                "handlers": ["console"],
                "level": self.loglevel,
            },
        }

    def _attach_queue_handler(
        self,
        conf: dict[str, Any],
    ) -> logging.handlers.QueueListener | None:
        """Wraps file/syslog handlers in a QueueHandler for non-blocking I/O."""
        if not self.stream_paths:
            return None

        formatter = JsonFormatter(environment=self.environment)
        stream_handlers = [
            self._build_stream_handler(self.handler_type, path, self.loglevel, formatter) for path in self.stream_paths
        ]
        log_queue: queue.Queue[logging.LogRecord] = queue.Queue()
        listener = logging.handlers.QueueListener(log_queue, *stream_handlers, respect_handler_level=True)

        conf["handlers"]["queue"] = {
            "class": "logging.handlers.QueueHandler",
            "queue": log_queue,
        }
        for logger_name in ("app", "app.access"):
            conf["loggers"][logger_name]["handlers"].append("queue")
        conf["root"]["handlers"].append("queue")

        return listener

    def build(self) -> tuple[dict[str, Any], logging.handlers.QueueListener | None]:
        """Returns a dictConfig-compatible config and an optional QueueListener.
        The caller must call start() and stop() on the listener.
        """
        conf = self._base_config()
        listener = self._attach_queue_handler(conf)
        return conf, listener
