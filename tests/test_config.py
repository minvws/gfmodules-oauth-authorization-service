from app.config import (
    Config,
    ConfigApp,
    ConfigDatabase,
    ConfigJwks,
    ConfigLogging,
    ConfigOAuth,
    ConfigOIN,
    ConfigStats,
    ConfigTelemetry,
    ConfigUvicorn,
    LogLevel,
)


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.error,
            environment="test",
        ),
        logging=ConfigLogging(),
        database=ConfigDatabase(
            dsn="sqlite:///:memory:",
            retry_backoff=[],
            create_tables=True,
        ),
        telemetry=ConfigTelemetry(
            enabled=False,
            endpoint=None,
            service_name=None,
            tracer_name=None,
        ),
        stats=ConfigStats(enabled=False, host=None, port=None, module_name=None),
        oin=ConfigOIN(),
        oauth=ConfigOAuth(
            ldn_uzi_enabled=False,
            oin_enabled=False,
            x5c_ca_certs="/test/secrets/ca.crt",
            access_token_lifetime_seconds=30,
            ldn_ca_cert="/test/secrets/ldn_ca.crt",
            uzi_ca_cert="/test/secrets/uzi_ca.crt",
            oin_ca_cert="/test/secrets/oin_ca.crt",
            allowed_scopes=["scope1", "scope2"],
            allowed_audiences=["audience1", "audience2", "https://api.example.com"],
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
