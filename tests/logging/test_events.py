import logging

import pytest
from gfmodules.logging import DefaultEventCatalogue, LoggingStreams, declared_events
from gfmodules.logging.testing import assert_catalogue_complete, assert_event_overview_current

from app.logging.events import Log

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM


def test_the_catalogue_fills_every_required_slot() -> None:
    assert_catalogue_complete(Log)


def test_the_event_overview_is_current() -> None:
    assert_event_overview_current(Log, "docs/log-events.md")


@pytest.mark.parametrize(
    "name,event_id",
    [
        ("HEALTH_UNHEALTHY", "100600"),
        ("SYS_APP_STARTED", "100601"),
        ("SYS_APP_STOPPED", "100602"),
        ("SYS_APP_CRASHED", "100602"),
        ("SYS_UNHANDLED_EXCEPTION", "100604"),
        ("SYS_MISSING_CORRELATION_ID", "100606"),
        ("TOKEN_ISSUED", "094450"),
        ("AUTH_CA_NOT_KNOWN", "094501"),
        ("FINGERPRINT_MISMATCH", "094502"),
        ("AUTH_INVALID_REQUEST", "094503"),
        ("URA_NOT_FOUND", "094504"),
        ("OIN_VALIDATION_FAILED", "094507"),
    ],
)
def test_events_carry_the_id_the_nvi_spec_assigns(name: str, event_id: str) -> None:
    assert getattr(Log, name).event_id == event_id


class TestTheOverriddenSlots:
    def test_the_started_event_reports_whether_the_management_api_is_mocked(self) -> None:
        added = set(Log.SYS_APP_STARTED.fields[_APP]) - set(DefaultEventCatalogue.SYS_APP_STARTED.fields[_APP])
        assert added == {"management_api_mock_enabled"}

    def test_every_other_system_slot_keeps_the_shared_routing(self) -> None:
        rerouted = {
            name
            for name, event in vars(Log).items()
            if not name.startswith("_")
            and name in vars(DefaultEventCatalogue)
            and event.replace(event_id="") != getattr(DefaultEventCatalogue, name).replace(event_id="")
        }
        assert rerouted == {"SYS_APP_STARTED"}


class TestStreamRoutingIsDeclared:
    def test_no_event_routes_to_public_inspect(self) -> None:
        assert [name for name, event in declared_events(Log) if LoggingStreams.PUBLIC_INSPECT in event.streams] == []

    def test_every_auth_event_narrows_what_siem_receives(self) -> None:
        for name, event in declared_events(Log):
            if name.startswith(("AUTH_", "OIN_", "URA_", "FINGERPRINT_")):
                assert event.fields, f"{name} routes to SIEM without a field allow-list"

    def test_the_access_record_is_app_only(self) -> None:
        assert Log.ACCESS_REQUEST.streams == (_APP,)


def test_hashing_a_thumbprint_is_stable_and_truncated() -> None:
    assert Log.hash_thumbprint(None) is None
    assert Log.hash_thumbprint("") is None
    digest = Log.hash_thumbprint("AA:BB:CC")
    assert digest is not None
    assert len(digest) == 16
    assert digest == Log.hash_thumbprint("AA:BB:CC")


def test_the_invalid_request_helper_emits_the_spec_field_name() -> None:
    from gfmodules.logging.testing import capture_records

    from app.logging.utils import log_invalid_scope

    logger = logging.getLogger("app.test_events")
    with capture_records(logger.name) as captured:
        log_invalid_scope(logger)

    record = captured.entries[-1]
    assert record.event_id == Log.AUTH_INVALID_REQUEST.event_id
    assert record.message["error_reason"] == "scope not in allowed scopes"
    # ``stacklevel`` walks past the helpers, so source names this test.
    assert record.payload["source"].startswith("test_events:")
