from gfmodules.logging import ConfigLogging

from app.config import (
    Config,
    ConfigApp,
    ConfigJwks,
    ConfigManagementApi,
    ConfigOAuth,
    ConfigStats,
    ConfigTelemetry,
    ConfigUvicorn,
    LogLevel,
)


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.debug,
        ),
        logging=ConfigLogging(debug_logs_in_console=True),
        telemetry=ConfigTelemetry(
            enabled=False,
            endpoint=None,
            service_name=None,
            tracer_name=None,
        ),
        stats=ConfigStats(enabled=False, host=None, port=None, module_name=None),
        management_api=ConfigManagementApi(),
        oauth=ConfigOAuth(
            access_token_lifetime_seconds=30,
        ),
        jwks=ConfigJwks(
            cert_dir="/test/secrets/jwks",
            kid_list="testkey1,testkey2",
            active_kid="testkey1",
        ),
        uvicorn=ConfigUvicorn(
            docs_url="/docs",
            redoc_url="/redoc",
            swagger_enabled=True,
            ssl_base_dir="/ssl",
            ssl_cert_file="/file.cert",
            ssl_key_file="/file.key",
        ),
    )
