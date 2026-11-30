from functools import cache

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.websockets import WebSocketClose

from . import leader, startup
from .agent_access.oauth import CONSENT_PAGE
from .auth import _has_bearer, _is_agent_path

UPDATING_PAGE = "/app/frontend/updating.html"
RETRY_AFTER_SECONDS = 10
UPDATING_DETAIL = "The app is updating its database. Try again in a minute."
STARTING_HEALTH = {"status": "starting", "database": "not checked"}
BROWSER_PAGES = frozenset({CONSENT_PAGE, "/oauth/device", "/oauth/authorize", "/api/auth/login", "/api/auth/callback"})

_NOT_STORED = {"Cache-Control": "no-store"}
_RETRY_LATER = {**_NOT_STORED, "Retry-After": str(RETRY_AFTER_SECONDS)}


@cache
def updating_page() -> str:
    with open(UPDATING_PAGE, encoding="utf-8") as page:
        return page.read()


def starting_answer(request: Request) -> Response:
    path, method = request.url.path, request.method
    if method == "GET" and path == "/api/startup":
        return JSONResponse(startup.current.as_json(), headers=_NOT_STORED)
    if method == "GET" and path == "/api/health":
        serves_alone = leader.is_leader()
        return JSONResponse(STARTING_HEALTH, status_code=200 if serves_alone else 503, headers=_NOT_STORED)
    browser_page = method == "GET" and path in BROWSER_PAGES
    if not browser_page and (_is_agent_path(path) or _has_bearer(request) or path.startswith("/api/")):
        return JSONResponse({"detail": UPDATING_DETAIL}, status_code=503, headers=_RETRY_LATER)
    return HTMLResponse(updating_page(), status_code=503, headers=_RETRY_LATER)


def document_starting_answers(document: dict) -> None:
    from .api_models import ErrorDetail

    document.setdefault("components", {}).setdefault("schemas", {}).setdefault(
        "ErrorDetail", ErrorDetail.model_json_schema())
    retry = {"Retry-After": {"description": "Seconds to wait before asking again", "schema": {"type": "integer"}}}
    for path, operations in document.get("paths", {}).items():
        if not path.startswith("/api/") or path == "/api/startup":
            continue
        for method, operation in operations.items():
            responses = operation.setdefault("responses", {})
            if "503" in responses:
                if path != "/api/health":
                    responses["503"].setdefault("headers", {}).setdefault("Retry-After", retry["Retry-After"])
                continue
            if method == "get" and path in BROWSER_PAGES:
                content = {"text/html": {"schema": {"type": "string"}}}
                description = "The app is starting: a page that shows the database update and opens this one when done"
            else:
                content = {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorDetail"}}}
                description = "The app is starting and may be updating its database; GET /api/startup shows the step"
            responses["503"] = {"description": description, "headers": retry, "content": content}


class StartupGateMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or startup.is_ready():
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await WebSocketClose()(scope, receive, send)
            return
        await starting_answer(Request(scope))(scope, receive, send)
