# OAuth Client Service

This module provides an FastAPI example OAuth client service for verifying tokens and mTLS binding. It is designed to
be integrated into your FastAPI application to handle authentication and authorization using JWTs issued by this OAuth
authorization server.

## Setup

To use the client service, simply copy the `oauth_client` directory into your FastAPI project.

First, add the dependency for the OAuth client service in your application's dependency module as the auth context uses
it to verify incoming requests.

```python
from oauth_client.service import ClientOAuthService
import inject

def get_client_oauth_service() -> ClientOAuthService:
    return inject.instance(ClientOAuthService)
```

Add an auth context dependency for each router that requires authentication.

```python
from fastapi import Depends
from oauth_client.auth_context import get_auth_ctx

routers = [router1, router2]  # Replace with your actual routers

for router in routers:
        fastapi.include_router(router, dependencies=[Depends(get_auth_ctx)])
```

Then you can access the auth context in a router that has the auth context included.

```python
from fastapi import APIRouter, Depends
from oauth_client.auth_context import get_auth_ctx, AuthContext
router = APIRouter()

@router.get("/protected-resource")
def protected_resource(request: Request):
    req_ura = request.state.auth.ura_number
    claims = request.state.auth.claims
    scope = request.state.auth.scope
    return {"req_ura": str(req_ura), "claims": claims, "scope": scope}
```

## Configuration

The client service requires the following configuration parameters:

- `jwks_url`: The URL where the client's JWKS (JSON Web Key Set) can be retrieved. This is used to verify JWT signatures.
- `audience`: The expected audience claim in the JWTs. This value is being checked in the `ClientOAuthService`.
- `issuer`: The expected issuer claim in the JWTs. This value is being checked in the `ClientOAuthService`.
- `mtls_cert`, `mtls_key`, `verify_ca`: Settings for mTLS (mutual TLS) verification. The client service will use these
settings to create an SSL context for secure communication with the JWKS endpoint. The `mtls_cert` and `mtls_key` should
be the paths to the client's certificate and private key files, respectively. The `verify_ca` can be a boolean or a
string path to a CA bundle file; if set to `True`, it will use the default CA certificates.
