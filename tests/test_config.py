from app.config import (
    Config,
    ConfigApp,
    ConfigClientOAuth,
    ConfigDatabase,
    ConfigJwks,
    ConfigOAuth,
    ConfigStats,
    ConfigTelemetry,
    ConfigUvicorn,
    LogLevel,
)


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.error,
        ),
        database=ConfigDatabase(
            dsn="sqlite:///:memory:",
            create_tables=True,
        ),
        telemetry=ConfigTelemetry(
            enabled=False,
            endpoint=None,
            service_name=None,
            tracer_name=None,
        ),
        stats=ConfigStats(enabled=False, host=None, port=None, module_name=None),
        oauth=ConfigOAuth(
            x5c_ca_certs="/test/secrets/ca.crt",
            access_token_lifetime_seconds=30,
            ldn_ca_cert="/test/secrets/ldn_ca.crt",
            uzi_ca_cert="/test/secrets/uzi_ca.crt",
            allowed_scopes=["scope1", "scope2"],
            allowed_audiences=["audience1", "audience2"],
        ),
        client_oauth=ConfigClientOAuth(
            jwks_url="https://example.com/.well-known/jwks.json",
            issuer="https://example.com/",
            audience="test-audience",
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
