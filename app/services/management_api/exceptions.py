class ManagementApiError(Exception):
    """
    Base class for failures returned by the management API while resolving a
    registration. Anything the caller cannot act on.
    """


class RegistrationNotFoundError(ManagementApiError):
    """
    No registration matched the requested organization for this client
    (management API responded with HTTP 404).
    """


class InvalidRequestFieldsError(ManagementApiError):
    """
    The management API rejected the caller-supplied fields
    (organization_external_id, client_id, or any of the token request context fields) as invalid
    """


class ManagementApiUnavailableError(ManagementApiError):
    pass
