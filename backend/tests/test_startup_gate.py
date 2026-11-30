import secrets

import pytest
import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from app import main, startup, startup_gate  # noqa: E402
from app.config import settings  # noqa: E402

STEP = startup.Snapshot(startup.STARTING, "Keep the last SOGo login of a mailbox.", 17, 22)


@pytest.fixture
def client(monkeypatch, tmp_path):
    page = tmp_path / "updating.html"
    page.write_text("<!doctype html><title>Updating the database</title>", encoding="utf-8")
    monkeypatch.setattr(startup_gate, "UPDATING_PAGE", str(page))
    startup_gate.updating_page.cache_clear()
    monkeypatch.setattr(settings._inner, "auth_enabled", True)
    monkeypatch.setattr(settings._inner, "basic_auth_enabled", True)
    monkeypatch.setattr(settings._inner, "auth_password", secrets.token_hex(16))

    def database_must_not_be_asked():
        raise AssertionError("the gate asked the database")
    monkeypatch.setattr(main, "check_db_connection", database_must_not_be_asked)
    yield TestClient(main.app, raise_server_exceptions=False)
    startup_gate.updating_page.cache_clear()


@pytest.fixture
def starting(monkeypatch, client):
    monkeypatch.setattr(startup, "current", STEP)
    return client


@pytest.mark.parametrize("path", [
    "/", "/messages", "/settings/users?tab=x", "/login", "/docs", "/openapi.json", "/static/app.js",
    "/oauth/consent", "/oauth/device", "/oauth/authorize?client_id=x", "/api/auth/login?next=/messages",
    "/api/auth/callback?code=x&state=y",
])
def test_a_page_opened_while_the_app_starts_is_the_updating_page(starting, path):
    answer = starting.get(path, follow_redirects=False)
    assert answer.status_code == 503
    assert answer.headers["content-type"].startswith("text/html")
    assert "Updating the database" in answer.text
    assert answer.headers["retry-after"] == "10"
    assert answer.headers["cache-control"] == "no-store"
    assert "script-src 'self' 'unsafe-inline'" in answer.headers["content-security-policy"]


@pytest.mark.parametrize("method,path,headers", [
    ("GET", "/api/info", {}),
    ("GET", "/api/messages", {}),
    ("POST", "/api/auth/session", {}),
    ("HEAD", "/api/health", {}),
    ("POST", "/api/startup", {}),
    ("GET", "/api/agent/access", {"Authorization": "Bearer abc"}),
    ("GET", "/messages", {"Authorization": "Bearer abc"}),
    ("POST", "/oauth/token", {}),
    ("POST", "/oauth/device", {}),
    ("GET", "/.well-known/oauth-authorization-server", {}),
    ("POST", "/mcp", {}),
    ("GET", "/agents/skill/", {}),
    ("GET", "/agents/mcp", {}),
])
def test_a_call_while_the_app_starts_is_asked_to_come_back(starting, method, path, headers):
    answer = starting.request(method, path, headers=headers)
    assert answer.status_code == 503
    assert answer.headers["retry-after"] == "10"
    if method != "HEAD":
        assert answer.json() == {"detail": startup_gate.UPDATING_DETAIL}


def test_the_startup_call_shows_the_step_while_the_app_starts(starting):
    answer = starting.get("/api/startup")
    assert answer.status_code == 200
    assert answer.headers["cache-control"] == "no-store"
    assert answer.json() == {"state": "starting", "step": 17, "total": 22,
                             "title": "Keep the last SOGo login of a mailbox."}


def test_health_lets_a_proxy_show_the_page_while_this_container_runs_alone(starting):
    from app import leader

    assert leader.is_leader()
    answer = starting.get("/api/health")
    assert answer.status_code == 200
    assert answer.json() == {"status": "starting", "database": "not checked"}


def test_health_keeps_requests_on_the_running_container_during_an_update_without_downtime(starting, monkeypatch):
    from app import leader

    monkeypatch.setattr(leader, "is_leader", lambda: False)
    answer = starting.get("/api/health")
    assert answer.status_code == 503
    assert answer.json() == {"status": "starting", "database": "not checked"}


def test_the_live_log_cannot_connect_while_the_app_starts(starting):
    with pytest.raises(WebSocketDisconnect):
        with starting.websocket_connect("/ws/raw-logs?service=postfix"):
            pass


def test_once_started_the_app_answers_as_usual(client, monkeypatch):
    monkeypatch.setattr(main, "check_db_connection", lambda: True)
    assert client.get("/api/startup").json() == {"state": "ready"}
    assert client.get("/api/health").json() == {"status": "healthy", "database": "connected"}
    assert client.get("/api/messages").status_code == 401


def test_every_api_call_documents_the_starting_answer():
    document = main.app.openapi()
    for path, operations in document["paths"].items():
        if not path.startswith("/api/") or path == "/api/startup":
            continue
        for method, operation in operations.items():
            assert "503" in operation["responses"], f"{method.upper()} {path}"
    login = document["paths"]["/api/auth/login"]["get"]["responses"]["503"]
    assert list(login["content"]) == ["text/html"]
    assert document["paths"]["/api/health"]["get"]["responses"]["503"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/HealthResponse"}
    assert "503" not in document["paths"]["/api/startup"]["get"]["responses"]
