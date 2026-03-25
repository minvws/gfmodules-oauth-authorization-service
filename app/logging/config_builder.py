from typing import Any

from app.logging.filters import _LOGGER_ACCESS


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
            "class": "logging.handlers.SysLogHandler",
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
                "app_filter": {"()": "app.logging.filters.AppFilter"},
                "siem_filter": {"()": "app.logging.filters.SiemFilter"},
                "access_filter": {"()": "app.logging.filters.AccessFilter"},
                "stacktrace_filter": {"()": "app.logging.filters.StackTraceFilter"},
                "public_inspect_filter": {"()": "app.logging.filters.PublicInspectFilter"},
                "debug_filter": {"()": "app.logging.filters.DebugFilter"},
            },
            "formatters": {
                "json": {
                    "()": "app.logging.json_formatter.JsonFormatter",
                    "include_traces": False,
                },
                "json_traces": {
                    "()": "app.logging.json_formatter.JsonFormatter",
                    "include_traces": True,
                },
                "json_all": {
                    "()": "app.logging.json_formatter.JsonFormatter",
                    "include_traces": True,
                    "accept_all_keys": True,
                },
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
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

        if self.siem_path:
            conf["handlers"]["siem"] = self._syslog_handler(self.siem_path, formatter="json", filters=["siem_filter"])
            conf["loggers"]["app"]["handlers"].append("siem")

        if self.access_path:
            conf["handlers"]["access"] = self._syslog_handler(
                self.access_path, formatter="json", filters=["access_filter"]
            )
            # access handler goes on app.access logger, not app
            conf["loggers"][_LOGGER_ACCESS]["handlers"].append("access")

        if self.stacktrace_path:
            conf["handlers"]["stacktrace"] = self._syslog_handler(
                self.stacktrace_path, formatter="json_traces", filters=["stacktrace_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("stacktrace")

        if self.public_inspect_path:
            conf["handlers"]["public_inspect"] = self._syslog_handler(
                self.public_inspect_path, formatter="json", filters=["public_inspect_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("public_inspect")

        if self.debug_path:
            conf["handlers"]["debug"] = self._syslog_handler(
                self.debug_path, formatter="json_all", filters=["debug_filter"]
            )
            conf["loggers"]["app"]["handlers"].append("debug")

        return conf
