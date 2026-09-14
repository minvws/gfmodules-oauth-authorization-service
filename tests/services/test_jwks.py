import datetime
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from jwcrypto import jwk, jwt

from app.config import ConfigJwks
from app.services.jwks import MAX_PEM_SIZE, JwksService

PRIVATE_JWK_PARAMETERS = {"d", "p", "q", "dp", "dq", "qi"}


@pytest.fixture
def rsa_private_keys() -> dict[str, rsa.RSAPrivateKey]:
    return {
        "key1": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "key2": rsa.generate_private_key(public_exponent=65537, key_size=2048),
    }


def _certificate(private_key: rsa.RSAPrivateKey) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com")])
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(private_key, hashes.SHA256())
    )


def _private_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture
def cert_dir(tmp_path: Path, rsa_private_keys: dict[str, rsa.RSAPrivateKey]) -> Path:
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    (cert_dir / "key1.key").write_bytes(_private_pem(rsa_private_keys["key1"]))
    (cert_dir / "key1.pub").write_bytes(_certificate(rsa_private_keys["key1"]).public_bytes(serialization.Encoding.PEM))
    (cert_dir / "key2.key").write_bytes(_private_pem(rsa_private_keys["key2"]))
    (cert_dir / "key2.pub").write_bytes(_public_pem(rsa_private_keys["key2"]))
    return cert_dir


@pytest.fixture
def service(cert_dir: Path) -> JwksService:
    return JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="key2 key1", active_kid="key1"))


def test_get_jwks_accepts_certificate_and_public_pem_in_configured_order(service: JwksService) -> None:
    result = service.get_jwks()

    assert [key["kid"] for key in result["keys"]] == ["key2", "key1"]
    for key in result["keys"]:
        assert set(key) == {"kty", "kid", "use", "alg", "n", "e"}
        assert key["kty"] == "RSA"
        assert key["use"] == "sig"
        assert key["alg"] == "PS256"
        assert PRIVATE_JWK_PARAMETERS.isdisjoint(key)


def test_get_signing_key_returns_configured_private_rsa_jwk(service: JwksService) -> None:
    signing_key = service.get_signing_key("key1")

    assert isinstance(signing_key, jwk.JWK)
    assert signing_key["kty"] == "RSA"
    assert signing_key.has_private
    assert signing_key["kid"] == "key1"
    assert signing_key["use"] == "sig"
    assert signing_key["alg"] == "PS256"


def test_repeated_private_key_loads_return_the_same_cached_jwk(service: JwksService) -> None:
    first = service.get_signing_key("key1")
    second = service.get_signing_key("key1")

    assert second is first


def test_public_and_private_files_form_a_ps256_signing_pair(service: JwksService) -> None:
    token = jwt.JWT(header={"alg": "PS256", "kid": "key1"}, claims={"sub": "subject"}, algs=["PS256"])
    token.make_signed_token(service.get_signing_key("key1"))
    public_key = jwk.JWK(**service.get_jwks()["keys"][1])

    verified = jwt.JWT(jwt=token.serialize(), key=public_key, algs=["PS256"], check_claims=False)

    assert verified.claims == '{"sub":"subject"}'
    assert not public_key.has_private


@pytest.mark.parametrize("kid", ["../secret", "nested/key", "key.pem", "key space", ""])
def test_get_signing_key_rejects_invalid_or_traversal_kids(service: JwksService, kid: str) -> None:
    with pytest.raises(ValueError, match="^Invalid kid:"):
        service.get_signing_key(kid)


@pytest.mark.parametrize("kid", ["../secret", "nested/key", "key.pem"])
def test_get_jwks_rejects_invalid_or_traversal_kids(cert_dir: Path, kid: str) -> None:
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list=kid, active_kid="key1"))

    with pytest.raises(ValueError, match="^Invalid kid:"):
        service.get_jwks()


@pytest.mark.parametrize("suffix", ["pub", "key"])
def test_rejects_ec_keys(cert_dir: Path, suffix: str) -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1())
    pem = (
        ec_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        if suffix == "pub"
        else ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (cert_dir / f"ec.{suffix}").write_bytes(pem)
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="ec", active_kid="ec"))

    operation = service.get_jwks if suffix == "pub" else lambda: service.get_signing_key("ec")
    with pytest.raises(ValueError, match=rf"ec\.{suffix} does not contain a valid RSA key$"):
        operation()


def test_public_file_rejects_private_key(cert_dir: Path, rsa_private_keys: dict[str, rsa.RSAPrivateKey]) -> None:
    (cert_dir / "wrong.pub").write_bytes(_private_pem(rsa_private_keys["key1"]))
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="wrong", active_kid="key1"))

    with pytest.raises(ValueError, match=r"wrong\.pub does not contain a valid RSA key$"):
        service.get_jwks()


def test_private_file_rejects_public_key(cert_dir: Path, rsa_private_keys: dict[str, rsa.RSAPrivateKey]) -> None:
    (cert_dir / "wrong.key").write_bytes(_public_pem(rsa_private_keys["key1"]))
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir)))

    with pytest.raises(ValueError, match=r"wrong\.key does not contain a valid RSA key$"):
        service.get_signing_key("wrong")


@pytest.mark.parametrize("suffix", ["pub", "key"])
def test_malformed_files_have_normalized_errors(cert_dir: Path, suffix: str) -> None:
    (cert_dir / f"broken.{suffix}").write_bytes(b"not a PEM")
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="broken", active_kid="broken"))

    operation = service.get_jwks if suffix == "pub" else lambda: service.get_signing_key("broken")
    with pytest.raises(ValueError, match=rf"broken\.{suffix} does not contain a valid RSA key$"):
        operation()


def test_unexpected_jwk_import_failure_propagates(service: JwksService, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_import(_pem: bytes) -> jwk.JWK:
        raise RuntimeError("backend failure")

    monkeypatch.setattr(jwk.JWK, "from_pem", fail_import)

    with pytest.raises(RuntimeError, match="backend failure"):
        service.get_jwks()


def test_valid_public_pem_exactly_at_size_limit_is_accepted(
    cert_dir: Path,
    rsa_private_keys: dict[str, rsa.RSAPrivateKey],
) -> None:
    pem = _public_pem(rsa_private_keys["key1"])
    (cert_dir / "limit.pub").write_bytes(pem + b"\n" * (MAX_PEM_SIZE - len(pem)))
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="limit"))

    assert service.get_jwks()["keys"][0]["kid"] == "limit"


@pytest.mark.parametrize("suffix", ["pub", "key"])
def test_pem_one_byte_over_size_limit_is_rejected(cert_dir: Path, suffix: str) -> None:
    path = cert_dir / f"large.{suffix}"
    path.write_bytes(b"x" * (MAX_PEM_SIZE + 1))
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="large", active_kid="large"))

    operation = service.get_jwks if suffix == "pub" else lambda: service.get_signing_key("large")
    with pytest.raises(ValueError, match=rf"^PEM file too large: .*large\.{suffix}$"):
        operation()


def test_repeated_public_key_loads_parse_once(
    cert_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_from_pem = jwk.JWK.from_pem
    parse_count = 0

    def counting_from_pem(pem: bytes) -> jwk.JWK:
        nonlocal parse_count
        parse_count += 1
        return original_from_pem(pem)

    monkeypatch.setattr(jwk.JWK, "from_pem", counting_from_pem)
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="key1"))

    service.get_jwks()
    service.get_jwks()

    assert parse_count == 1


def test_concurrent_first_private_key_load_parses_once(
    service: JwksService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class InstrumentedLock:
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._counter_lock = threading.Lock()
            self.attempt_count = 0
            self.contended = threading.Event()

        def __enter__(self) -> None:
            with self._counter_lock:
                self.attempt_count += 1
                if self.attempt_count == 1:
                    self._lock.acquire()
                    return
                assert self.attempt_count == 2
                assert self._lock.locked(), "second cache-lock entry was not contended"
                self.contended.set()
            self._lock.acquire()

        def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
            self._lock.release()

    original_from_pem = jwk.JWK.from_pem
    start = threading.Barrier(3)
    instrumented_lock = InstrumentedLock()
    parse_count = 0

    def blocking_from_pem(pem: bytes) -> jwk.JWK:
        nonlocal parse_count
        parse_count += 1
        assert instrumented_lock.contended.wait(timeout=5), "second worker did not contend for the cache lock"
        return original_from_pem(pem)

    def load_key() -> jwk.JWK:
        start.wait(timeout=5)
        return service.get_signing_key("key1")

    monkeypatch.setattr(jwk.JWK, "from_pem", blocking_from_pem)
    monkeypatch.setattr(service, "_key_cache_lock", instrumented_lock)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(load_key)
        second = executor.submit(load_key)
        start.wait(timeout=5)
        first_key = first.result(timeout=10)
        second_key = second.result(timeout=10)

    assert instrumented_lock.contended.is_set()
    assert instrumented_lock.attempt_count == 2
    assert parse_count == 1
    assert second_key is first_key


def test_get_jwks_returns_fresh_non_polluting_dictionaries(service: JwksService) -> None:
    first = service.get_jwks()
    first["keys"][0]["kid"] = "changed"
    first["keys"].append({"kid": "injected"})

    second = service.get_jwks()

    assert second is not first
    assert second["keys"] is not first["keys"]
    assert second["keys"][0] is not first["keys"][0]
    assert [key["kid"] for key in second["keys"]] == ["key2", "key1"]


def test_cached_public_key_ignores_file_replacement_until_new_service(
    cert_dir: Path,
    rsa_private_keys: dict[str, rsa.RSAPrivateKey],
) -> None:
    config = ConfigJwks(cert_dir=str(cert_dir), kid_list="key1")
    service = JwksService(config)
    original = service.get_jwks()["keys"][0]
    (cert_dir / "key1.pub").write_bytes(_public_pem(rsa_private_keys["key2"]))

    cached = service.get_jwks()["keys"][0]
    replacement = JwksService(config).get_jwks()["keys"][0]

    assert cached["n"] == original["n"]
    assert replacement["n"] != original["n"]


def test_failed_load_is_not_cached_and_can_succeed_after_file_correction(
    cert_dir: Path,
    rsa_private_keys: dict[str, rsa.RSAPrivateKey],
) -> None:
    path = cert_dir / "recover.pub"
    path.write_bytes(b"not a PEM")
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="recover"))

    with pytest.raises(ValueError, match=r"recover\.pub does not contain a valid RSA key$"):
        service.get_jwks()

    path.write_bytes(_public_pem(rsa_private_keys["key1"]))

    assert service.get_jwks()["keys"][0]["kid"] == "recover"


def test_missing_public_file_preserves_file_not_found(cert_dir: Path) -> None:
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list="missing"))

    with pytest.raises(FileNotFoundError):
        service.get_jwks()


def test_missing_private_file_preserves_file_not_found(service: JwksService) -> None:
    with pytest.raises(FileNotFoundError):
        service.get_signing_key("missing")


def test_empty_kid_list_returns_empty_jwks(cert_dir: Path) -> None:
    service = JwksService(ConfigJwks(cert_dir=str(cert_dir), kid_list=""))

    assert service.get_jwks() == {"keys": []}
