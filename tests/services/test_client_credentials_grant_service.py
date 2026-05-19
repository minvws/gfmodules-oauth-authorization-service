from unittest.mock import Mock, patch

import pytest
from fastapi import Request

from app.models.oin import Oin
from app.models.token_grants import CertCredentials, TokenResult
from app.models.token_request import GrantType, TokenRequest
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import ClientCertificateInfo
from app.services.jwt import JsonException
from app.services.oauth_grants.client_credential_service import (
    CLIENT_ASSERTION_TYPE,
    ClientCredentialsGrantService,
)


@pytest.fixture
def oauth_service() -> Mock:
    return Mock()


@pytest.fixture
def jwt_service() -> Mock:
    return Mock()


@pytest.fixture
def cert_service() -> Mock:
    return Mock()


@pytest.fixture
def management_api_service() -> Mock:
    return Mock()


@pytest.fixture
def grant_service(
    oauth_service: Mock,
    jwt_service: Mock,
    cert_service: Mock,
    management_api_service: Mock,
) -> ClientCredentialsGrantService:
    return ClientCredentialsGrantService(
        oauth_service=oauth_service,
        jwt_service=jwt_service,
        client_certificate_service=cert_service,
        management_api_service=management_api_service,
    )


def _form() -> TokenRequest:
    return TokenRequest(
        grant_type=GrantType.CLIENT_CREDENTIALS,
        scope="epd:read",
        target_audience="https://api.example.com",
        source_id="src-1",
        client_assertion_type=CLIENT_ASSERTION_TYPE,
        client_assertion="jwt",
        authorized_role="source",
    )


def test_process_routes_oin_to_oin_handler(
    grant_service: ClientCredentialsGrantService,
    cert_service: Mock,
) -> None:
    service = grant_service
    request = Mock(spec=Request)
    form = _form()
    cert_service.resolve.return_value = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem")

    creds = CertCredentials(
        ura_number=UraNumber("12345678"),
        fingerprint="fp",
        granted_scope="epd:read",
        target_audience="https://api.example.com",
    )
    expected = TokenResult(access_token="acc", refresh_token="ref", scope="epd:read", ura_number="12345678")

    with patch.object(service, "_process_oin_cert", return_value=creds) as process_oin:
        with patch.object(service, "_issue_tokens", return_value=expected) as issue_tokens:
            result = service.process(request, form)

    assert result == expected
    process_oin.assert_called_once_with(
        cert_service.resolve.return_value,
        form.scope,
        form.source_id,
        form.target_audience,
        form.authorized_role,
    )
    issue_tokens.assert_called_once_with(request, creds)


def test_process_routes_uzi_to_uzi_handler(
    grant_service: ClientCredentialsGrantService,
    cert_service: Mock,
) -> None:
    service = grant_service
    request = Mock(spec=Request)
    form = _form()
    cert_service.resolve.return_value = ClientCertificateInfo(cert_type="uzi", fingerprint="fp", cert_pem="pem")

    creds = CertCredentials(
        ura_number=UraNumber("12345678"),
        fingerprint="fp",
        granted_scope="epd:read",
        target_audience="https://api.example.com",
    )
    expected = TokenResult(access_token="acc", refresh_token="ref", scope="epd:read", ura_number="12345678")

    with patch.object(service, "_process_uzi_cert", return_value=creds) as process_uzi:
        with patch.object(service, "_issue_tokens", return_value=expected) as issue_tokens:
            result = service.process(request, form)

    assert result == expected
    process_uzi.assert_called_once_with(
        cert_service.resolve.return_value,
        form.scope,
        form.target_audience,
        form.authorized_role,
    )
    issue_tokens.assert_called_once_with(request, creds)


def test_process_routes_ldn_to_ldn_handler(
    grant_service: ClientCredentialsGrantService,
    cert_service: Mock,
) -> None:
    service = grant_service
    request = Mock(spec=Request)
    form = _form()
    cert_service.resolve.return_value = ClientCertificateInfo(cert_type="ldn", fingerprint="fp", cert_pem="pem")

    creds = CertCredentials(
        ura_number=UraNumber("12345678"),
        fingerprint="fp",
        granted_scope="epd:read",
        target_audience="https://api.example.com",
    )
    expected = TokenResult(access_token="acc", refresh_token="ref", scope="epd:read", ura_number="12345678")

    with patch.object(service, "_process_ldn_cert", return_value=creds) as process_ldn:
        with patch.object(service, "_issue_tokens", return_value=expected) as issue_tokens:
            result = service.process(request, form)

    assert result == expected
    process_ldn.assert_called_once_with(
        request,
        form.client_assertion_type,
        form.client_assertion,
        form.authorized_role,
    )
    issue_tokens.assert_called_once_with(request, creds)


def test_process_raises_on_unknown_cert_type(
    grant_service: ClientCredentialsGrantService,
    cert_service: Mock,
) -> None:
    service = grant_service
    request = Mock(spec=Request)
    form = _form()
    cert_service.resolve.return_value = Mock(cert_type="unknown")

    with pytest.raises(OAuthInvalidClientError, match="Unknown client certificate authority"):
        service.process(request, form)


def test_process_oin_cert_success(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
    management_api_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(
        cert_type="oin",
        fingerprint="fp",
        cert_pem="pem",
        oin=Oin("00000001000000000001"),
    )
    jwt_service.validate_scope.return_value = True
    jwt_service.validate_audience.return_value = True
    management_api_service.find_oin.return_value = UraNumber("12345678")

    creds = service._process_oin_cert(cert_info, "epd:read", "src-1", "https://api.example.com", "consulting")

    assert creds.ura_number == UraNumber("12345678")
    assert creds.fingerprint == "fp"
    assert creds.granted_scope == "epd:read"
    assert creds.target_audience == "https://api.example.com"
    assert creds.extra_claims is not None
    assert creds.extra_claims.oin == Oin("00000001000000000001")
    assert creds.extra_claims.source_id == "src-1"
    assert creds.extra_claims.authorized_role == "consulting"


def test_process_oin_cert_raises_when_audience_not_allowed(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(
        cert_type="oin",
        fingerprint="fp",
        cert_pem="pem",
        oin=Oin("00000001000000000001"),
    )
    jwt_service.validate_scope.return_value = True
    jwt_service.validate_audience.return_value = False

    with pytest.raises(OAuthInvalidClientError, match="Target audience not recognized"):
        service._process_oin_cert(cert_info, "epd:read", "src-1", "https://evil.example.com", "source")


def test_process_oin_cert_raises_when_oin_missing(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=None)
    jwt_service.validate_scope.return_value = True
    jwt_service.validate_audience.return_value = True

    with pytest.raises(OAuthInvalidClientError, match="oin is required"):
        service._process_oin_cert(cert_info, "epd:read", "src-1", "https://api.example.com", "source")


def test_process_uzi_cert_raises_when_scope_invalid(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(cert_type="uzi", fingerprint="fp", cert_pem="pem")
    jwt_service.validate_scope.return_value = False

    with patch(
        "app.services.oauth_grants.client_credential_service.UziServer",
        return_value={"SubscriberNumber": "12345678"},
    ):
        with pytest.raises(OAuthInvalidClientError, match="Scope not recognized"):
            service._process_uzi_cert(cert_info, "epd:read", "https://api.example.com", "source")


def test_process_uzi_cert_raises_when_audience_not_allowed(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(cert_type="uzi", fingerprint="fp", cert_pem="pem")
    jwt_service.validate_scope.return_value = True
    jwt_service.validate_audience.return_value = False

    with patch(
        "app.services.oauth_grants.client_credential_service.UziServer",
        return_value={"SubscriberNumber": "12345678"},
    ):
        with pytest.raises(OAuthInvalidClientError, match="Target audience not recognized"):
            service._process_uzi_cert(cert_info, "epd:read", "https://evil.example.com", "source")


def test_process_uzi_cert_success(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    cert_info = ClientCertificateInfo(cert_type="uzi", fingerprint="fp", cert_pem="pem")
    jwt_service.validate_scope.return_value = True
    jwt_service.validate_audience.return_value = True

    with patch(
        "app.services.oauth_grants.client_credential_service.UziServer",
        return_value={"SubscriberNumber": "12345678"},
    ):
        creds = service._process_uzi_cert(cert_info, "epd:read", "https://api.example.com", "source")

    assert creds.ura_number == UraNumber("12345678")
    assert creds.fingerprint == "fp"
    assert creds.granted_scope == "epd:read"
    assert creds.target_audience == "https://api.example.com"


def test_process_ldn_cert_raises_when_client_assertion_type_invalid(
    grant_service: ClientCredentialsGrantService,
) -> None:
    service = grant_service

    with pytest.raises(OAuthInvalidClientError, match="unsupported client_assertion_type"):
        service._process_ldn_cert(Mock(spec=Request), "invalid", "jwt", "source")


def test_process_ldn_cert_raises_when_jwt_validation_fails(
    grant_service: ClientCredentialsGrantService,
    jwt_service: Mock,
) -> None:
    service = grant_service
    jwt_service.validate.side_effect = JsonException("invalid")

    with pytest.raises(OAuthInvalidClientError, match="OAuth validation failed for LDN certificate"):
        service._process_ldn_cert(Mock(spec=Request), CLIENT_ASSERTION_TYPE, "jwt", "source")


def test_issue_tokens_falls_back_to_empty_target_audience(
    grant_service: ClientCredentialsGrantService,
    oauth_service: Mock,
) -> None:
    service = grant_service
    request = Mock(spec=Request)
    creds = CertCredentials(
        ura_number=UraNumber("12345678"),
        fingerprint="fp",
        granted_scope="epd:read",
        target_audience=None,
    )
    oauth_service.generate_tokens.return_value = ("acc", "ref")
    with patch("app.services.oauth_grants.client_credential_service.log_token_issued") as log_mock:
        result = service._issue_tokens(request, creds)

    assert result == TokenResult(access_token="acc", refresh_token="ref", scope="epd:read", ura_number="12345678")
    oauth_service.generate_tokens.assert_called_once_with(
        UraNumber("12345678"),
        "",
        "epd:read",
        "fp",
        extra_claims=None,
    )
    log_mock.assert_called_once()
    call_args, call_kwargs = log_mock.call_args
    _, call_request, call_oauth_service = call_args
    assert call_request is request
    assert call_oauth_service is oauth_service
    assert call_kwargs["ura_number"] == "12345678"
