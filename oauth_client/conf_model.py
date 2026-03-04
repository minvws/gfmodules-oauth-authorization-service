from pydantic import BaseModel


class ConfigOAuthClient(BaseModel):
    audience: str
    issuer: str
    jwks_url: str
    mtls_cert: str
    mtls_key: str
    verify_ca: str | bool