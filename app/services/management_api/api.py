import logging
from uuid import UUID

from requests import HTTPError, RequestException, Response

from app.config import ConfigManagementApi
from app.models.external_id import ExternalId
from app.models.registration_result import RegistrationResult
from app.services.http import HttpService
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    ManagementApiError,
    ManagementApiUnavailableError,
    RegistrationNotFoundError,
)

logger = logging.getLogger(__name__)


def _invalid_caller_fields(response: Response, caller_fields: set[str]) -> list[str]:
    try:
        detail = response.json().get("detail", [])
    except (ValueError, AttributeError):
        return []

    if not isinstance(detail, list):
        return []

    invalid_fields: list[str] = []
    for error in detail:
        loc = error.get("loc", []) if isinstance(error, dict) else []
        for part in loc:
            if part in caller_fields and part not in invalid_fields:
                invalid_fields.append(part)
    return invalid_fields


class ManagementApiService:
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config
        self._http_service = HttpService(
            endpoint=config.base_url,
            mtls_cert=config.client_cert,
            mtls_key=config.client_key,
            verify_ca=config.verify_ca,
            timeout=config.timeout_seconds,
        )

    def health_error(self) -> str | None:
        try:
            response = self._http_service.do_request(method="GET", sub_route="health")
        except Exception as error:
            logger.exception("management-api health check failed")
            return f"management-api check failed: {type(error).__name__}"
        if not response.ok:
            return f"management-api returned status {response.status_code}"
        return None

    def resolve(
        self,
        organization_external_id: ExternalId,
        client_id: UUID,
        certificate_organization_identifier: ExternalId,
        client_domains: list[str],
        token_request_context: dict[str, str],
    ) -> RegistrationResult:
        """
        Find registration based on parameters from a client organization with id from the mandating entity.
        """
        logger.debug(
            "looking up for client (organization identifier = %s, domains = %r) organization_external_id = %s client_id = %s "
            "with context: %r",
            certificate_organization_identifier,
            client_domains,
            organization_external_id,
            client_id,
            token_request_context,
        )

        # The caller-supplied context is merged first so that it can never override the
        # fields derived from the verified client certificate or the validated request.
        body = {
            **token_request_context,
            "certificate_organization_identifier": certificate_organization_identifier,
            "certificate_domains": client_domains,
            "organization_external_id": organization_external_id,
            "client_id": str(client_id),
        }
        try:
            response = self._http_service.do_request(
                method="POST",
                sub_route=self.config.subroute,
                data=body,
            )
        except RequestException as error:
            raise ManagementApiUnavailableError("management-api could not be reached") from error

        try:
            response.raise_for_status()
        except HTTPError as http_error:
            caller_fields = {"organization_external_id", "client_id", *token_request_context.keys()}
            raise self._translate_http_error(http_error, caller_fields) from http_error

        data = response.json()
        if "scopes" not in data or "organization_name" not in data or "matched_domain" not in data:
            logger.error("invalid response body from management-api url=%s", self._http_service._endpoint)
            raise ManagementApiError("management-api returned an unexpected response body")

        return RegistrationResult(
            allowed_scopes=data["scopes"].split(" "),
            organization_name=data["organization_name"],
            matched_domain=data["matched_domain"],
        )

    @staticmethod
    def _translate_http_error(http_error: HTTPError, caller_fields: set[str]) -> ManagementApiError:
        status_code = http_error.response.status_code
        if status_code == 404:
            logger.debug("management-api: no active client registration found")
            return RegistrationNotFoundError("No active client registration found")
        if status_code == 422:
            invalid_fields = _invalid_caller_fields(http_error.response, caller_fields)
            if invalid_fields:
                logger.debug("management-api: rejected caller-supplied fields %s", invalid_fields)
                return InvalidRequestFieldsError(f"Invalid value supplied for field(s): {', '.join(invalid_fields)}")
        logger.warning("management-api: unexpected response (status=%s)", status_code)
        logger.debug("management-api: unexpected response body: %s", http_error.response.text)
        return ManagementApiError(f"unexpected response from management-api (status={status_code})")
