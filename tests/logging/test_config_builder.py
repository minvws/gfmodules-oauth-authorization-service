from app.logging.config_builder import LogConfigBuilder
from app.logging.filters import _LOGGER_ACCESS


def _build(**kwargs: object) -> dict:  # type: ignore[type-arg]
    return LogConfigBuilder(**kwargs).build()  # type: ignore[arg-type]


def test_build_returns_valid_logging_dict() -> None:
    conf = _build()
    assert conf["version"] == 1
    assert conf["disable_existing_loggers"] is False


def test_build_default_has_console_handler_only() -> None:
    conf = _build()
    assert list(conf["handlers"].keys()) == ["console"]


def test_build_console_handler_uses_loglevel() -> None:
    conf = _build(loglevel="DEBUG")
    assert conf["handlers"]["console"]["level"] == "DEBUG"
    assert conf["loggers"]["app"]["level"] == "DEBUG"


def test_build_siem_path_adds_siem_handler() -> None:
    conf = _build(siem_path="localhost:514")
    assert "siem" in conf["handlers"]
    handler = conf["handlers"]["siem"]
    assert handler["address"] == ("localhost", 514)
    assert handler["formatter"] == "json"
    assert "siem_filter" in handler["filters"]
    assert "siem" in conf["loggers"]["app"]["handlers"]


def test_build_access_path_adds_access_handler() -> None:
    conf = _build(access_path="localhost:515")
    assert "access" in conf["handlers"]
    handler = conf["handlers"]["access"]
    assert handler["address"] == ("localhost", 515)
    assert "access_filter" in handler["filters"]
    assert "access" in conf["loggers"][_LOGGER_ACCESS]["handlers"]


def test_build_stacktrace_path_adds_stacktrace_handler() -> None:
    conf = _build(stacktrace_path="localhost:516")
    assert "stacktrace" in conf["handlers"]
    handler = conf["handlers"]["stacktrace"]
    assert handler["formatter"] == "json_traces"
    assert "stacktrace_filter" in handler["filters"]
    assert "stacktrace" in conf["loggers"]["app"]["handlers"]


def test_build_public_inspect_path_adds_public_inspect_handler() -> None:
    conf = _build(public_inspect_path="localhost:517")
    assert "public_inspect" in conf["handlers"]
    handler = conf["handlers"]["public_inspect"]
    assert handler["formatter"] == "json"
    assert "public_inspect_filter" in handler["filters"]
    assert "public_inspect" in conf["loggers"]["app"]["handlers"]


def test_syslog_handler_parses_host_and_port() -> None:
    builder = LogConfigBuilder()
    handler = builder._syslog_handler("syslog.host:9000", formatter="json")
    assert handler["address"] == ("syslog.host", 9000)
    assert handler["formatter"] == "json"
    assert "filters" not in handler


def test_syslog_handler_includes_filters_when_provided() -> None:
    builder = LogConfigBuilder()
    handler = builder._syslog_handler("host:514", formatter="json", filters=["my_filter"])
    assert handler["filters"] == ["my_filter"]


def test_build_all_paths_configured() -> None:
    conf = _build(
        siem_path="h:514",
        access_path="h:515",
        stacktrace_path="h:516",
        public_inspect_path="h:517",
    )
    assert {"console", "siem", "access", "stacktrace", "public_inspect"} == set(conf["handlers"].keys())
