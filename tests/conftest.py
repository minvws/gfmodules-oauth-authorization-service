import datetime
from collections.abc import Generator
from types import SimpleNamespace
from typing import Any

import inject
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import BasicConstraints, KeyUsage
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.application import create_fastapi_app
from app.config import Config, ConfigOAuth, set_config
from app.db.db import Database
from tests.test_config import get_test_config


@pytest.fixture()
def load_config(mock_oauth_config: ConfigOAuth) -> None:
    test_config = get_test_config()
    test_config.oauth = mock_oauth_config
    set_config(test_config)


@pytest.fixture()
def use_config(mock_oauth_config: ConfigOAuth) -> Config:
    cfg = SimpleNamespace(
        app=SimpleNamespace(environment="test"),
        oauth=SimpleNamespace(ldn_uzi_enabled=True),
        telemetry=SimpleNamespace(enabled=False),
        stats=SimpleNamespace(enabled=False),
        management_api=SimpleNamespace(enabled=False),
    )
    set_config(cfg)  # type: ignore[arg-type]
    return cfg  # type: ignore[return-value]


@pytest.fixture()
def fastapi_app(load_config: None) -> Generator[FastAPI, None, None]:
    app = create_fastapi_app()
    yield app
    inject.instance(Database).engine.dispose()
    inject.clear()


@pytest.fixture
def test_client(fastapi_app: FastAPI) -> TestClient:
    return TestClient(fastapi_app)


@pytest.fixture
def sample_ca_cert():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid Holland"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test CA Root"),
        ]
    )

    now = datetime.datetime.now(datetime.UTC)

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)  # self-signed root
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=10 * 365))
        .add_extension(BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    return ca_cert, ca_key


@pytest.fixture
def mock_oauth_config(tmp_path: Any, sample_ca_cert: Any) -> ConfigOAuth:
    ca_cert, _ca_key = sample_ca_cert

    # Write CA certificate to temporary files
    uzi_ca_file = tmp_path / "uzi_ca.pem"
    ldn_ca_file = tmp_path / "ldn_ca.pem"

    oin_ca_file = tmp_path / "oin_ca.pem"

    ca_pem: bytes = ca_cert.public_bytes(Encoding.PEM)
    uzi_ca_file.write_bytes(ca_pem)
    ldn_ca_file.write_bytes(ca_pem)
    oin_ca_file.write_bytes(ca_pem)

    return ConfigOAuth(
        ldn_uzi_enabled=True,
        x5c_ca_certs="/test/secrets/ca.crt",
        access_token_lifetime_seconds=30,
        ldn_ca_cert=str(ldn_ca_file),
        uzi_ca_cert=str(uzi_ca_file),
        oin_ca_cert=str(oin_ca_file),
        allowed_scopes=["scope1", "scope2"],
        allowed_audiences=["audience1", "audience2"],
    )
