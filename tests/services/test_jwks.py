import base64
import datetime
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.config import ConfigJwks
from app.services.jwks import (
    JwksService,
    _b64url_uint,
    _load_rsa_pub_from_pem,
)


@pytest.fixture
def rsa_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())


@pytest.fixture
def rsa_certificate(rsa_private_key):
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "North Holland"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Amsterdam"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Corp"),
            x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(rsa_private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .sign(rsa_private_key, hashes.SHA256(), default_backend())
    )

    return cert


@pytest.fixture
def temp_cert_dir(tmp_path, rsa_private_key, rsa_certificate):
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()

    # Create key1 private key
    key1_path = cert_dir / "key1.key"
    key1_pem = rsa_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key1_path.write_bytes(key1_pem)

    # Create key1 certificate
    key1_pub_path = cert_dir / "key1.pub"
    cert_pem = rsa_certificate.public_bytes(serialization.Encoding.PEM)
    key1_pub_path.write_bytes(cert_pem)

    # Create key2 with different RSA key
    key2_private = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    key2_path = cert_dir / "key2.key"
    key2_pem = key2_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key2_path.write_bytes(key2_pem)

    # Create key2 public key (not certificate)
    key2_pub_path = cert_dir / "key2.pub"
    key2_pub_pem = key2_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key2_pub_path.write_bytes(key2_pub_pem)

    return cert_dir


@pytest.fixture
def mock_config(temp_cert_dir):
    config = Mock(spec=ConfigJwks)
    config.active_kid = "key1"
    config.kid_list = "key1 key2"
    config.cert_dir = str(temp_cert_dir)
    return config


@pytest.fixture
def jwks_service(mock_config):
    return JwksService(mock_config)


class TestJwksServiceInit:
    def test_init_stores_config(self, mock_config):
        service = JwksService(mock_config)
        assert service.config == mock_config


class TestGetActiveKid:
    def test_get_active_kid(self, jwks_service, mock_config):
        result = jwks_service.get_active_kid()
        assert result == "key1"
        assert result == mock_config.active_kid

    def test_get_active_kid_different_value(self, mock_config):
        mock_config.active_kid = "key3"
        service = JwksService(mock_config)
        result = service.get_active_kid()
        assert result == "key3"


class TestGetJwks:
    def test_get_jwks_structure(self, jwks_service):
        result = jwks_service.get_jwks()
        assert isinstance(result, dict)
        assert "keys" in result
        assert isinstance(result["keys"], list)

    def test_get_jwks_multiple_keys(self, jwks_service):
        result = jwks_service.get_jwks()
        assert len(result["keys"]) == 2

    def test_get_jwks_key_properties(self, jwks_service):
        result = jwks_service.get_jwks()

        for key in result["keys"]:
            assert key["kty"] == "RSA"
            assert key["use"] == "sig"
            assert key["alg"] == "RS256"
            assert "kid" in key
            assert "n" in key  # Modulus
            assert "e" in key  # Exponent

    def test_get_jwks_kid_values(self, jwks_service):
        result = jwks_service.get_jwks()
        kids = [key["kid"] for key in result["keys"]]
        assert "key1" in kids
        assert "key2" in kids

    def test_get_jwks_modulus_exponent_format(self, jwks_service):
        result = jwks_service.get_jwks()

        for key in result["keys"]:
            assert isinstance(key["n"], str)
            assert isinstance(key["e"], str)
            assert "=" not in key["n"]  # No padding
            assert "=" not in key["e"]  # No padding
            for char in key["n"]:
                assert char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    def test_get_jwks_single_key(self, mock_config):
        mock_config.kid_list = "key1"
        service = JwksService(mock_config)

        result = service.get_jwks()
        assert len(result["keys"]) == 1
        assert result["keys"][0]["kid"] == "key1"

    def test_get_jwks_missing_pub_file(self, mock_config):
        mock_config.kid_list = "nonexistent"
        service = JwksService(mock_config)

        with pytest.raises(Exception):  # FileNotFoundError or similar
            service.get_jwks()


class TestGetPrivateKey:
    def test_get_private_key_success(self, jwks_service):
        key = jwks_service.get_private_key("key1")
        assert isinstance(key, rsa.RSAPrivateKey)

    def test_get_private_key_different_kid(self, jwks_service):
        key1 = jwks_service.get_private_key("key1")
        key2 = jwks_service.get_private_key("key2")
        assert key1.public_key().public_numbers().n != key2.public_key().public_numbers().n

    def test_get_private_key_missing_file(self, jwks_service):
        with pytest.raises(FileNotFoundError):
            jwks_service.get_private_key("nonexistent")

    def test_get_private_key_invalid_format(self, mock_config, temp_cert_dir):
        ec_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        ec_key_path = temp_cert_dir / "ec_key.key"
        ec_key_pem = ec_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ec_key_path.write_bytes(ec_key_pem)

        service = JwksService(mock_config)

        with pytest.raises(ValueError) as exc_info:
            service.get_private_key("ec_key")

        assert "does not contain an RSA private key" in str(exc_info.value)

    def test_get_private_key_is_loaded_once(self, jwks_service, temp_cert_dir):
        first = jwks_service.get_private_key("key1")
        (temp_cert_dir / "key1.key").unlink()

        second = jwks_service.get_private_key("key1")

        assert second is first

    def test_get_private_key_failure_is_not_cached(self, jwks_service, temp_cert_dir):
        with pytest.raises(FileNotFoundError):
            jwks_service.get_private_key("later")

        (temp_cert_dir / "later.key").write_bytes((temp_cert_dir / "key1.key").read_bytes())

        assert isinstance(jwks_service.get_private_key("later"), rsa.RSAPrivateKey)

    def test_get_private_key_can_sign(self, jwks_service):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        key = jwks_service.get_private_key("key1")
        message = b"test message"

        # Should be able to sign
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        assert signature is not None
        assert len(signature) > 0


class TestLoadRsaPubFromPem:
    def test_load_from_certificate(self, tmp_path, rsa_certificate):
        cert_path = tmp_path / "test.pem"
        cert_pem = rsa_certificate.public_bytes(serialization.Encoding.PEM)
        cert_path.write_bytes(cert_pem)

        pub, cert = _load_rsa_pub_from_pem(Path(cert_path))
        assert isinstance(pub, rsa.RSAPublicKey)
        assert cert is not None
        assert isinstance(cert, x509.Certificate)

    def test_load_from_public_key(self, tmp_path, rsa_private_key):
        pub_key_path = tmp_path / "test.pub"
        pub_pem = rsa_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        pub_key_path.write_bytes(pub_pem)

        pub, cert = _load_rsa_pub_from_pem(Path(pub_key_path))
        assert isinstance(pub, rsa.RSAPublicKey)
        assert cert is None

    def test_load_non_rsa_key(self, tmp_path):
        ec_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        ec_key_path = tmp_path / "ec.key"
        ec_pem = ec_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ec_key_path.write_bytes(ec_pem)

        with pytest.raises(ValueError) as exc_info:
            _load_rsa_pub_from_pem(Path(ec_key_path))

        assert "does not contain an RSA " in str(exc_info.value)

    def test_load_missing_file(self):
        with pytest.raises(FileNotFoundError):
            _load_rsa_pub_from_pem(Path("/nonexistent/path.pem"))


class TestB64urlUint:
    def test_encode_zero(self):
        result = _b64url_uint(0)
        assert isinstance(result, str)
        assert result == "AA"  # 0x00 in base64url

    def test_encode_small_number(self):
        result = _b64url_uint(65537)  # Common RSA exponent
        assert isinstance(result, str)
        assert "=" not in result  # No padding

    def test_encode_large_number(self):
        large_num = 2**2048 - 1  # Large number similar to RSA modulus

        result = _b64url_uint(large_num)
        assert isinstance(result, str)
        assert len(result) > 0
        assert "=" not in result  # No padding

    def test_encode_negative_number(self):
        with pytest.raises(ValueError) as exc_info:
            _b64url_uint(-1)
        assert "non-negative" in str(exc_info.value)

    def test_encode_one(self):
        result = _b64url_uint(1)
        assert isinstance(result, str)
        assert result == "AQ"  # 0x01 in base64url

    def test_encode_255(self):
        result = _b64url_uint(255)
        assert isinstance(result, str)
        assert result == "_w"  # 0xFF in base64url (urlsafe)

    def test_encode_256(self):
        result = _b64url_uint(256)
        assert isinstance(result, str)
        assert len(result) > 0

    def test_encode_deterministic(self):
        num = 12345

        result1 = _b64url_uint(num)
        result2 = _b64url_uint(num)
        assert result1 == result2

    def test_encode_decode_roundtrip(self):
        original = 65537

        encoded = _b64url_uint(original)
        # Add padding if needed for decoding
        padding = "=" * (-len(encoded) % 4)
        decoded_bytes = base64.urlsafe_b64decode(encoded + padding)
        decoded = int.from_bytes(decoded_bytes, "big")
        assert decoded == original

    def test_no_padding_in_output(self):
        test_numbers = [0, 1, 255, 256, 65537, 2**16, 2**32, 2**64]

        for num in test_numbers:
            result = _b64url_uint(num)
            assert "=" not in result


class TestJwksIntegration:
    def test_jwks_matches_private_key(self, jwks_service):
        jwks = jwks_service.get_jwks()
        private_key = jwks_service.get_private_key("key1")

        # Find key1 in JWKS
        key1_jwk = next(k for k in jwks["keys"] if k["kid"] == "key1")

        # Get public numbers from private key
        public_numbers = private_key.public_key().public_numbers()

        # Decode JWK modulus and exponent
        n_bytes = base64.urlsafe_b64decode(key1_jwk["n"] + "===")
        e_bytes = base64.urlsafe_b64decode(key1_jwk["e"] + "===")

        jwk_n = int.from_bytes(n_bytes, "big")
        jwk_e = int.from_bytes(e_bytes, "big")

        # Should match
        assert jwk_n == public_numbers.n
        assert jwk_e == public_numbers.e

    def test_can_verify_with_jwks_key(self, jwks_service):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        # Sign with private key
        private_key = jwks_service.get_private_key("key1")
        message = b"test message"
        signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())

        # Get public key from JWKS
        jwks = jwks_service.get_jwks()
        key1_jwk = next(k for k in jwks["keys"] if k["kid"] == "key1")

        # Reconstruct public key from JWKS
        n_bytes = base64.urlsafe_b64decode(key1_jwk["n"] + "===")
        e_bytes = base64.urlsafe_b64decode(key1_jwk["e"] + "===")
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")

        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

        public_numbers = RSAPublicNumbers(e, n)
        public_key = public_numbers.public_key(default_backend())

        # Verify signature
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())  # Should not raise

    def test_jwks_output_is_valid_json(self, jwks_service):
        jwks = jwks_service.get_jwks()

        # Should be able to serialize to JSON
        json_str = json.dumps(jwks)

        # Should be able to deserialize
        parsed = json.loads(json_str)
        assert parsed == jwks

    def test_multiple_keys_have_unique_kids(self, jwks_service):
        jwks = jwks_service.get_jwks()

        kids = [key["kid"] for key in jwks["keys"]]
        assert len(kids) == len(set(kids))


class TestEdgeCases:
    def test_empty_kid_list(self, mock_config):
        mock_config.kid_list = ""
        service = JwksService(mock_config)

        result = service.get_jwks()
        assert result == {"keys": []}

    def test_kid_list_with_extra_spaces(self, mock_config):
        mock_config.kid_list = "  key1   key2  "
        service = JwksService(mock_config)

        result = service.get_jwks()
        kids = [key["kid"] for key in result["keys"]]
        assert "key1" in kids
        assert "key2" in kids

    def test_cert_dir_with_trailing_slash(self, temp_cert_dir, mock_config):
        mock_config.cert_dir = str(temp_cert_dir) + "/"
        service = JwksService(mock_config)

        # Should still work
        jwks = service.get_jwks()
        assert len(jwks["keys"]) == 2
