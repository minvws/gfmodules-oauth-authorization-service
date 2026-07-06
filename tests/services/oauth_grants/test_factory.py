from unittest.mock import MagicMock, Mock

import pytest

from app.config import ConfigManagementApi, ConfigOAuth
from app.services.jwks import JwksService
from app.services.management_api.nvi import NVIManagementApi
from app.services.management_api.prs import PRSManagementApi
from app.services.oauth.nvi import NVIOAuthService
from app.services.oauth.prs import PrsOAuthService
from app.services.oauth_grants.factory import (
    InvalidClassException,
    OAuthGrandServiceFactory,
)
from app.services.oauth_grants.nvi_credentials_grant import (
    NviClientCredentialsGrantService,
)
from app.services.oauth_grants.prs_credentials_grant import (
    PrsClientCredentialsGrantService,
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


def test_create_should_return_prs_instance(
    jwt_service: Mock,
    cert_service: Mock,
) -> None:
    config = ConfigManagementApi(app="prs")
    management_api_service = PRSManagementApi(config=ConfigManagementApi(app="prs", base_url="http://example.org"))
    oauth_service = PrsOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )

    service = OAuthGrandServiceFactory.create(
        config=config,
        oauth_service=oauth_service,
        jwt_service=jwt_service,
        client_certificate_service=cert_service,
        management_api_service=management_api_service,
    )

    assert isinstance(service, PrsClientCredentialsGrantService) is True


def test_create_should_fail_when_prs_get_nvi_management_api(jwt_service: Mock, cert_service: Mock) -> None:
    config = ConfigManagementApi(app="prs")
    management_api_service = NVIManagementApi(config=ConfigManagementApi(app="nvi", base_url="http://example.org"))
    oauth_service = PrsOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )

    with pytest.raises(InvalidClassException):
        OAuthGrandServiceFactory.create(
            config=config,
            oauth_service=oauth_service,
            jwt_service=jwt_service,
            client_certificate_service=cert_service,
            management_api_service=management_api_service,
        )


def test_create_should_fail_when_prs_get_nvi_oauth_service(jwt_service: Mock, cert_service: Mock) -> None:
    config = ConfigManagementApi(app="prs")

    oauth_service = NVIOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )
    management_api_service = PRSManagementApi(config=ConfigManagementApi(app="prs", base_url="http://example.org"))
    with pytest.raises(InvalidClassException):
        OAuthGrandServiceFactory.create(
            config=config,
            oauth_service=oauth_service,
            jwt_service=jwt_service,
            client_certificate_service=cert_service,
            management_api_service=management_api_service,
        )


def test_create_should_return_nvi_instance(
    jwt_service: Mock,
    cert_service: Mock,
) -> None:
    config = ConfigManagementApi(app="nvi")
    management_api_service = NVIManagementApi(config=ConfigManagementApi(app="nvi", base_url="http://example.org"))
    oauth_service = NVIOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )

    service = OAuthGrandServiceFactory.create(
        config=config,
        oauth_service=oauth_service,
        jwt_service=jwt_service,
        client_certificate_service=cert_service,
        management_api_service=management_api_service,
    )

    assert isinstance(service, NviClientCredentialsGrantService) is True


def test_create_should_fail_when_nvi_get_prs_management_api(jwt_service: Mock, cert_service: Mock) -> None:
    config = ConfigManagementApi(app="nvi")
    management_api_service = PRSManagementApi(config=ConfigManagementApi(app="prs", base_url="http://example.org"))
    oauth_service = NVIOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )

    with pytest.raises(InvalidClassException):
        OAuthGrandServiceFactory.create(
            config=config,
            oauth_service=oauth_service,
            jwt_service=jwt_service,
            client_certificate_service=cert_service,
            management_api_service=management_api_service,
        )


def test_create_should_fail_when_nvi_get_prs_oauth_service(jwt_service: Mock, cert_service: Mock) -> None:
    config = ConfigManagementApi(app="nvi")

    oauth_service = PrsOAuthService(
        config=ConfigOAuth(oin_ca_cert="path/to/ca", allowed_audiences=["aud1"]),
        jwks_service=MagicMock(spec=JwksService),
    )
    management_api_service = NVIManagementApi(config=ConfigManagementApi(app="prs", base_url="http://example.org"))
    with pytest.raises(InvalidClassException):
        OAuthGrandServiceFactory.create(
            config=config,
            oauth_service=oauth_service,
            jwt_service=jwt_service,
            client_certificate_service=cert_service,
            management_api_service=management_api_service,
        )
