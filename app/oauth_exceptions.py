class OAuthError(Exception):
    def __init__(self, code: str, description: str, status_code: int = 400):
        super().__init__(description)
        self.code = code
        self.description = description
        self.status_code = status_code


class OAuthInvalidClientError(OAuthError):
    def __init__(self, description: str):
        super().__init__(code="invalid_client", description=description, status_code=400)


class OAuthInvalidGrantType(OAuthError):
    def __init__(self, description: str):
        super().__init__(code="invalid_grant", description=description, status_code=400)


class OAuthInvalidRequestError(OAuthError):
    def __init__(self, description: str):
        super().__init__(code="invalid_request", description=description, status_code=400)


class OAuthServerError(OAuthError):
    def __init__(self, description: str):
        super().__init__(code="server_error", description=description, status_code=500)
