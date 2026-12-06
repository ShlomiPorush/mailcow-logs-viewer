import builtins
import importlib.util
import pathlib
import re
import secrets

import pytest
from fastapi import HTTPException
from sqlalchemy import inspect, text

from test_users import _add, _admin, _client, _oauth2_client, _sign_in, oauth2, people  # noqa: F401
from test_users_migration import isolated  # noqa: F401
from test_agent_access import live_agents  # noqa: F401
from test_agent_device_rest import _api, _connect_with_code
from test_app_time_zone_settings import _put, store  # noqa: F401

import app.config as cfg
import app.routers.settings as settings_router
from app import i18n, user_access
from app import main as main_module
from app.agent_access import scopes
from app.config import get_env_locked_keys, settings
from app.frontend_assets import stamp_asset_versions
from app.models import User
from app.routers import auth as auth_router

FRONTEND = pathlib.Path(__file__).resolve().parents[2] / "frontend"
CATALOGS = {"de": {"Messages": "Nachrichten"}, "fr": {"Messages": "Courriels"}}
PASSWORD = secrets.token_urlsafe(16)
OTHER_PASSWORD = secrets.token_urlsafe(16)
HTML_TAG = re.compile(r'<html lang="([^"]*)" data-languages="([^"]*)" '
                      r'data-language-saved="([^"]*)" data-language-automatic="([^"]*)"')


@pytest.fixture
def shell(monkeypatch):
    def frontend_open(path, *args, **kwargs):
        if str(path).startswith("/app/frontend/"):
            path = FRONTEND / str(path)[len("/app/frontend/"):]
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(main_module, "open", frontend_open, raising=False)
    monkeypatch.setattr(main_module, "stamp_asset_versions", lambda html, _: stamp_asset_versions(html, str(FRONTEND)))
    monkeypatch.setattr(i18n, "_catalogs", dict(CATALOGS))


def _html(response):
    assert response.status_code == 200, response.text
    found = HTML_TAG.search(response.text)
    assert found, response.text[:300]
    lang, languages, saved, automatic = found.groups()
    assert languages == "en de fr"
    return {"lang": lang, "saved": saved, "automatic": automatic}


def _page(client, accept, path="/"):
    return client.get(path, headers={"Accept-Language": accept}, follow_redirects=False)


def _save(client, code):
    return client.put("/api/auth/language", json={"language": code})


def _lang_cookies(response):
    return [c for c in response.headers.get_list("set-cookie") if c.startswith("lang=")]


def _language_of(user_id):
    from app.database import get_db_context
    with get_db_context() as db:
        return db.execute(text("SELECT language FROM users WHERE id = :id"), {"id": user_id}).scalar_one()


def _set_language(user_id, code):
    from app.database import get_db_context
    with get_db_context() as db:
        db.execute(text("UPDATE users SET language = :code WHERE id = :id"), {"code": code, "id": user_id})


def _delete_user(user_id):
    from app.database import get_db_context
    with get_db_context() as db:
        db.execute(text("DELETE FROM users WHERE id = :id"), {"id": user_id})


def _local(access="operator", name="alice", password=PASSWORD):
    return _add(_admin(), name, access, password=password)


def test_a_local_users_choice_is_saved_on_the_account_and_follows_them_to_another_browser(people, shell):
    row = _local("operator")
    first = _sign_in("alice", PASSWORD)

    saved = _save(first, "de")

    assert saved.status_code == 200 and saved.json() == {"language": "de"}
    assert "set-cookie" not in saved.headers
    assert "lang" not in first.cookies
    assert _language_of(row["id"]) == "de"

    second = _sign_in("alice", PASSWORD)
    assert "lang" not in second.cookies
    page = _page(second, "en")
    assert _html(page) == {"lang": "de", "saved": "de", "automatic": "en"}
    assert page.headers["cache-control"] == "private, no-cache"
    assert '"Messages": "Nachrichten"' in page.text
    assert _html(_page(second, "en", "/messages")) == {"lang": "de", "saved": "de", "automatic": "en"}

    assert _page(second, "en", "/login").status_code == 302
    login = _page(_client(), "en", "/login")
    assert _html(login) == {"lang": "en", "saved": "", "automatic": "en"}
    assert login.headers["cache-control"] == "no-cache"


def test_returning_to_automatic_clears_the_account_choice_for_every_browser(people, shell):
    row = _local("operator")
    first = _sign_in("alice", PASSWORD)
    second = _sign_in("alice", PASSWORD)
    assert _save(first, "de").status_code == 200
    assert _html(_page(first, "fr-CA, de")) == {"lang": "de", "saved": "de", "automatic": "fr"}

    reset = _save(second, None)

    assert reset.status_code == 200 and reset.json() == {"language": None}
    assert "set-cookie" not in reset.headers
    assert _language_of(row["id"]) is None
    assert _html(_page(first, "fr-CA, de")) == {"lang": "fr", "saved": "", "automatic": "fr"}
    assert _html(_page(first, "he")) == {"lang": "en", "saved": "", "automatic": "en"}


def test_a_viewer_may_save_a_language(people, shell):
    row = _local("viewer")
    viewer = _sign_in("alice", PASSWORD)

    r = _save(viewer, "fr")

    assert r.status_code == 200
    assert _language_of(row["id"]) == "fr"


def test_a_browser_cookie_still_counts_as_automatic_for_an_account_without_a_language(people, shell):
    _local("operator")
    client = _sign_in("alice", PASSWORD)
    client.cookies.set("lang", "fr")

    assert _html(_page(client, "de")) == {"lang": "fr", "saved": "", "automatic": "fr"}


def test_the_built_in_admin_keeps_the_choice_in_a_browser_cookie(people, shell):
    row = _local("admin")
    admin = _admin()

    saved = _save(admin, "fr")

    assert saved.status_code == 200 and saved.json() == {"language": "fr"}
    [cookie] = _lang_cookies(saved)
    assert cookie.startswith("lang=fr;")
    assert "Path=/" in cookie and "httponly" not in cookie.lower()
    assert admin.cookies.get("lang") == "fr"
    assert _html(_page(admin, "de")) == {"lang": "fr", "saved": "fr", "automatic": "de"}
    assert _language_of(row["id"]) is None

    reset = _save(admin, None)

    assert reset.status_code == 200
    [cleared] = _lang_cookies(reset)
    assert cleared.startswith('lang="";') or cleared.startswith("lang=;")
    assert "Max-Age=0" in cleared and "Path=/" in cleared
    assert "lang" not in admin.cookies
    assert _html(_page(admin, "de")) == {"lang": "de", "saved": "", "automatic": "de"}
    assert _language_of(row["id"]) is None


def test_with_sign_in_off_the_choice_is_a_browser_cookie(people, shell, monkeypatch):
    row = _local("admin")
    monkeypatch.setattr(settings._inner, "basic_auth_enabled", False)
    anyone = _client()

    saved = _save(anyone, "de")

    assert saved.status_code == 200
    [cookie] = _lang_cookies(saved)
    assert cookie.startswith("lang=de;") and "Path=/" in cookie and "httponly" not in cookie.lower()
    assert _html(_page(anyone, "fr")) == {"lang": "de", "saved": "de", "automatic": "fr"}

    reset = _save(anyone, None)

    assert reset.status_code == 200 and "Max-Age=0" in _lang_cookies(reset)[0]
    assert _html(_page(anyone, "fr")) == {"lang": "fr", "saved": "", "automatic": "fr"}
    assert _language_of(row["id"]) is None


def test_an_oauth2_entry_with_a_verified_email_keeps_the_choice_on_its_row(oauth2, shell):
    row = _add(_admin(), "carol@example.com", "viewer", kind="oauth2")
    carol = _oauth2_client("carol@example.com", True)

    saved = _save(carol, "de")

    assert saved.status_code == 200
    assert "set-cookie" not in saved.headers
    assert _language_of(row["id"]) == "de"
    other_browser = _oauth2_client("carol@example.com")
    assert _html(_page(other_browser, "fr")) == {"lang": "de", "saved": "de", "automatic": "fr"}


def test_an_unverified_oauth2_session_neither_reads_nor_writes_the_entrys_language(oauth2, shell, monkeypatch):
    monkeypatch.setattr(settings._inner, "oauth2_trust_unverified_email", False)
    row = _add(_admin(), "carol@example.com", "viewer", kind="oauth2")
    _set_language(row["id"], "de")
    carol = _oauth2_client("carol@example.com", False)

    assert _html(_page(carol, "en")) == {"lang": "en", "saved": "", "automatic": "en"}

    saved = _save(carol, "fr")

    assert saved.status_code == 200
    assert _lang_cookies(saved)[0].startswith("lang=fr;")
    assert _language_of(row["id"]) == "de"
    assert _html(_page(carol, "en")) == {"lang": "fr", "saved": "fr", "automatic": "en"}

    monkeypatch.setattr(settings._inner, "oauth2_trust_unverified_email", True)
    assert _html(_page(carol, "en")) == {"lang": "de", "saved": "de", "automatic": "fr"}


def test_a_language_that_is_not_offered_is_refused_and_nothing_is_saved(people, shell):
    row = _local("operator")
    alice = _sign_in("alice", PASSWORD)
    admin = _admin()

    for client in (alice, admin):
        r = _save(client, "xx")
        assert r.status_code == 400
        assert r.json()["detail"] == "This language is not available. Reload the page and choose again."
        assert not _lang_cookies(r)
    assert _language_of(row["id"]) is None


def test_a_body_without_the_language_is_refused_and_keeps_the_saved_choice(people, shell):
    row = _local("operator")
    alice = _sign_in("alice", PASSWORD)
    assert _save(alice, "de").status_code == 200
    for body in ({}, {"lang": None}):
        assert alice.put("/api/auth/language", json=body).status_code == 422
    assert _language_of(row["id"]) == "de"


def test_a_user_deleted_before_the_save_ends_the_session_and_changes_no_other_row(people, shell):
    alice = _local("operator")
    bob = _local("viewer", "bob", OTHER_PASSWORD)
    _set_language(bob["id"], "fr")
    client = _sign_in("alice", PASSWORD)
    _delete_user(alice["id"])

    r = _save(client, "de")

    assert r.status_code == 401
    assert r.json()["reason"] == "access_changed"
    assert not _lang_cookies(r)
    assert _language_of(bob["id"]) == "fr"


def test_a_user_deleted_while_the_save_runs_gets_409_and_no_other_row_changes(people, shell, monkeypatch):
    alice = _local("operator")
    bob = _local("viewer", "bob", OTHER_PASSWORD)
    _set_language(bob["id"], "fr")
    client = _sign_in("alice", PASSWORD)
    answer = auth_router.JSONResponse

    def deleted_meanwhile(*args, **kwargs):
        _delete_user(alice["id"])
        return answer(*args, **kwargs)

    monkeypatch.setattr(auth_router, "JSONResponse", deleted_meanwhile)

    r = _save(client, "de")

    assert r.status_code == 409
    assert r.json()["detail"] == "Your user entry no longer exists. Sign in again."
    assert not _lang_cookies(r)
    assert _language_of(bob["id"]) == "fr"


def test_an_agent_cannot_save_a_language(live_agents, shell):
    agent, _, tokens = _connect_with_code(views=("status",))

    r = _api(agent, tokens["access_token"], "PUT", "/api/auth/language", json={"language": "de"})

    assert r.status_code == 403
    assert not _lang_cookies(r)
    assert ("PUT", "/api/auth/language") in scopes.EXCLUDED
    assert ("PUT", "/api/auth/language") in user_access.HUMAN


def test_a_saved_language_that_is_no_longer_offered_falls_back_to_automatic(people, shell):
    row = _local("operator")
    _set_language(row["id"], "xx")
    client = _sign_in("alice", PASSWORD)

    assert _html(_page(client, "fr")) == {"lang": "fr", "saved": "", "automatic": "fr"}
    assert _html(_page(client, "he")) == {"lang": "en", "saved": "", "automatic": "en"}


def _sign_in_off(monkeypatch):
    for key in ("basic_auth_enabled", "auth_enabled", "oauth2_enabled"):
        monkeypatch.setattr(cfg.settings._inner, key, False)


def test_the_saved_system_language_is_the_default_for_a_browser_without_a_catalog(store, shell, monkeypatch):
    from fastapi.testclient import TestClient

    _put({"app_language": "de"})

    assert store.data["app_language"] == "de"
    assert cfg.settings.app_language == "de"
    assert i18n.system_language() == "de"
    _sign_in_off(monkeypatch)
    page = TestClient(main_module.app).get("/", headers={"Accept-Language": "he"})
    assert _html(page) == {"lang": "de", "saved": "", "automatic": "de"}
    assert '"Messages": "Nachrichten"' in page.text
    page = TestClient(main_module.app).get("/", headers={"Accept-Language": "fr"})
    assert _html(page) == {"lang": "fr", "saved": "", "automatic": "fr"}


def test_a_system_language_that_is_not_offered_is_refused(store, shell):
    with pytest.raises(HTTPException) as refused:
        _put({"app_language": "xx", "app_title": "Mail logs"})

    assert refused.value.status_code == 400
    assert "app_language" in refused.value.detail
    assert store.data == {}


def test_app_language_from_the_environment_wins_and_locks_the_field(store, shell, monkeypatch):
    store.data["app_language"] = "de"
    monkeypatch.setenv("APP_LANGUAGE", "fr")
    cfg.reload_settings(object())

    assert "app_language" in get_env_locked_keys()
    assert "app_language" in settings_router.get_editable_settings(db=object())["env_locked_keys"]
    assert cfg.settings.app_language == "fr"
    assert i18n.system_language() == "fr"

    monkeypatch.setenv("APP_LANGUAGE", "xx")
    cfg.reload_settings(object())
    assert i18n.system_language() == "en"


def test_the_settings_info_reports_the_system_language(app_schema, shell, monkeypatch):
    from fastapi.testclient import TestClient

    _sign_in_off(monkeypatch)
    monkeypatch.setattr(cfg.settings._inner, "app_language", "de")

    body = TestClient(main_module.app).get("/api/settings/info").json()

    assert body["configuration"]["app_language"] == "de"


def _revision_0036():
    path = next((pathlib.Path(__file__).resolve().parent.parent / "alembic" / "versions").glob("0036_*.py"))
    spec = importlib.util.spec_from_file_location("user_language_revision", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upgrade_0036(engine):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    with engine.begin() as conn:
        with Operations.context(MigrationContext.configure(conn)):
            _revision_0036().upgrade()


def _language_column(engine):
    column = next((c for c in inspect(engine).get_columns("users") if c["name"] == "language"), None)
    return column and {**column, "type": str(column["type"])}


def test_0036_adds_the_language_column_and_keeps_existing_users(isolated):
    User.__table__.create(isolated)
    with isolated.begin() as conn:
        conn.execute(text("ALTER TABLE users DROP COLUMN language"))
        conn.execute(text("INSERT INTO users (kind, username, username_norm, password_hash, access, scopes, "
                          "created_at, updated_at) VALUES ('local', 'Alice', 'alice', 'h', 'viewer', '', now(), now())"))
    assert _language_column(isolated) is None

    _upgrade_0036(isolated)

    column = _language_column(isolated)
    assert column is not None and column["nullable"]
    with isolated.begin() as conn:
        assert tuple(conn.execute(text("SELECT username, language FROM users")).one()) == ("Alice", None)
        conn.execute(text("UPDATE users SET language = 'pt-BR' WHERE username = 'Alice'"))
        assert conn.execute(text("SELECT language FROM users")).scalar_one() == "pt-BR"
    assert _revision_0036().downtime is False


def test_0036_after_the_start_created_the_table_from_the_new_model_changes_nothing(isolated):
    User.__table__.create(isolated)
    before = _language_column(isolated)
    assert before is not None

    _upgrade_0036(isolated)
    _upgrade_0036(isolated)

    assert _language_column(isolated) == before


def test_a_script_and_region_tag_finds_the_script_catalog():
    assert i18n.choose_language(None, "zh-Hant-TW, en;q=0.5", {"zh-Hant": {}, "de": {}}, "en") == "zh-Hant"
