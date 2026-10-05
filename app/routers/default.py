import json
import logging
from pathlib import Path

from fastapi import APIRouter, Response
from fastapi.responses import JSONResponse

from app.config import get_config
from app.features import enabled_features

logger = logging.getLogger(__name__)
router = APIRouter()

# https://www.patorjk.com/software/taag/#p=display&f=Doom&t=Skeleton
LOGO = r"""
 _____  ___  _   _ _____ _   _
|  _  |/ _ \| | | |_   _| | | |
| | | / /_\ \ | | | | | | |_| |
| | | |  _  | | | | | | |  _  |
\ \_/ / | | | |_| | | | | | | |
 \___/\_| |_/\___/  \_/ \_| |_/

GFModules OAuth2 Service
"""


@router.get("/")
def index() -> Response:
    content = LOGO

    try:
        with open(Path(__file__).parent.parent.parent / "version.json", "r") as file:
            data = json.load(file)
            content += "\nVersion: %s\nCommit: %s" % (data["version"], data["git_ref"])
    except (FileNotFoundError, json.JSONDecodeError) as e:
        content += "\nNo version information found"
        logger.debug("version info could not be loaded: %r" % e)

    return Response(content, media_type="text/plain")


@router.get("/version.json")
def version_json() -> Response:
    try:
        with open(Path(__file__).parent.parent.parent / "version.json", "r") as file:
            content = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.debug("version info could not be loaded: %r" % e)
        return Response(status_code=404)

    content["features"] = [feature.model_dump() for feature in enabled_features(get_config())]
    return JSONResponse(content)
