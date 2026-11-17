import gfmodules.logging as gflog
from gfmodules.logging.context import sanitize_free_text

from app.logging.events import CLIENT_ID, REPRESENTED_ORGANIZATION_IDENTIFIER
from app.models.token_request import TokenRequest


def bind_token_requester(token_request: TokenRequest) -> None:
    gflog.set_context(
        {
            CLIENT_ID.name: str(token_request.client_id),
            REPRESENTED_ORGANIZATION_IDENTIFIER.name: sanitize_free_text(token_request.organization_external_id),
        }
    )
