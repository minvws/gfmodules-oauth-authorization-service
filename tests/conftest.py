from collections.abc import Generator
from types import SimpleNamespace

import gfmodules.logging as gflog
import inject
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging import ConfigLogging
from gfmodules.logging.testing import reset_for_tests

from app.application import create_fastapi_app
from app.config import Config, ConfigOAuth, set_config
from app.logging.events import Log
from tests.test_config import get_test_config


@pytest.fixture(autouse=True)
def logging_catalogue() -> Generator[None, None, None]:
    gflog.configure(
        config=ConfigLogging(console_streams=["debug"], access_logs=True),
        loglevel="DEBUG",
        catalogue=Log,
        strict_fields=True,
    )
    try:
        yield
    finally:
        reset_for_tests()


@pytest.fixture()
def load_config(mock_oauth_config: ConfigOAuth) -> None:
    test_config = get_test_config()
    test_config.oauth = mock_oauth_config
    set_config(test_config)


@pytest.fixture()
def use_config(mock_oauth_config: ConfigOAuth) -> Config:
    cfg = SimpleNamespace(
        app=SimpleNamespace(),
        telemetry=SimpleNamespace(enabled=False),
        stats=SimpleNamespace(enabled=False),
        management_api=SimpleNamespace(mock_enabled=True),
    )
    set_config(cfg)  # type: ignore[arg-type]
    return cfg  # type: ignore[return-value]


@pytest.fixture()
def fastapi_app(load_config: None) -> Generator[FastAPI, None, None]:
    app = create_fastapi_app()
    yield app
    inject.clear()


@pytest.fixture
def test_client(fastapi_app: FastAPI) -> TestClient:
    return TestClient(fastapi_app)


@pytest.fixture
def mock_oauth_config() -> ConfigOAuth:
    return ConfigOAuth(
        access_token_lifetime_seconds=30,
    )
