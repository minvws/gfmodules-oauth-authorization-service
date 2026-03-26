from logging import StreamHandler
from logging.handlers import SysLogHandler
from typing import Any

from app.logging.filters import (
    _LOGGER_ACCESS,
    AccessFilter,
    AppFilter,
    DebugFilter,
    PublicInspectFilter,
    SiemFilter,
    StackTraceFilter,
)
from app.logging.json_formatter import JsonFormatter


class LogConfigBuilder:
    def __init__(
        self,
        loglevel: str = "INFO",
        siem_path: str | None = None,
        public_inspect_path: str | None = None,
        access_path: str | None = None,
        stacktrace_path: str | None = None,
        debug_path: str | None = None,
    ) -> None:
        self.loglevel = loglevel
        self.siem_path = siem_path
        self.public_inspect_path = public_inspect_path
        self.access_path = access_path
        self.stacktrace_path = stacktrace_path
        self.debug_path = debug_path

    def _syslog_handler(self, path: str, formatter: str = "json", filters: list[str] | None = None) -> dict[str, Any]:
        host, port_str = path.rsplit(":", 1)
        cfg: dict[str, Any] = {
            "class": SysLogHandler,
            "address": (host, int(port_str)),
            "formatter": formatter,
        }
        if filters:
            cfg["filters"] = filters
        return cfg

    def build(self) -> dict[str, Any]:
        conf: dict[str, Any] = {
            "version": 1,
            "disable_existing_loggers": False,
            "filters": {
                "app_filter": {"()": AppFilter},
                "siem_filter": {"()": SiemFilter},
                "access_filter": {"()": AccessFilter},
                "stacktrace_filter": {"()": StackTraceFilter},
                "public_inspect_filter": {"()": PublicInspectFilter},
                "debug_filter": {"()": DebugFilter},
            },
            "formatters": {
                "json": {
                    "()": JsonFormatter,
                    "include_traces": False,
                },
                "json_traces": {
                    "()": JsonFormatter,
                    "include_traces": True,
                },
                "json_all": {
                    "()": JsonFormatter,
                    "include_traces": True,
                    "accept_all_keys": True,
                },
            },
            "handlers": {
                "console": {
                    "class": StreamHandler,
                    "level": self.loglevel,
                    "formatter": "json",
                    "filters": ["app_filter"],
                    "stream": "ext://sys.stdout",
                },
            },
            "loggers": {
                "app": {
                    "handlers": ["console"],
                    "level": self.loglevel,
                    "propagate": False,
                },
                _LOGGER_ACCESS: {
                    "handlers": [],
                    "level": "DEBUG",
                    "propagate": False,
                },
            },
            "root": {"handlers": ["console"], "level": self.loglevel},
        }

        self._add_log_handlers(conf)

        return conf

    def _add_log_handlers(self, conf: dict[str, Any]) -> None:
        if self.siem_path:
            conf["handlers"]["siem"] = self._syslog_handler(self.siem_path, filters=["siem_filter"])
            conf["loggers"]["app"]["handlers"].append("siem")

        if self.access_path:
            conf["handlers"]["access"] = self._syslog_handler(self.access_path, filters=["access_filter"])
            conf["loggers"][_LOGGER_ACCESS]["handlers"].append("access")

        if self.stacktrace_path:
            conf["handlers"]["stacktrace"] = self._syslog_handler(
                self.stacktrace_path, formatter="json_traces", filters=["stacktrace_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("stacktrace")

        if self.public_inspect_path:
            conf["handlers"]["public_inspect"] = self._syslog_handler(
                self.public_inspect_path, filters=["public_inspect_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("public_inspect")

        if self.debug_path:
            conf["handlers"]["debug"] = self._syslog_handler(
                self.debug_path, formatter="json_all", filters=["debug_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("debug")
