import json
from pathlib import Path

import pytest
import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import i18n, scheduler  # noqa: E402
from app.agent_access import live  # noqa: E402
from app.config import settings  # noqa: E402

CATALOGS = {
    "de": {
        "Unknown domain: {0}": "Unbekannte Domain: {0}",
        "{0} attempt left|{0} attempts left": {"one": "noch {0} Versuch", "other": "noch {0} Versuche"},
        "Sign in first": "Zuerst anmelden",
        "Open this page again after signing in.": "Öffne diese Seite nach der Anmeldung erneut.",
        "Close this window and connect the agent again. Nothing was shared with it.": "<b>Schließen</b>",
        "Boom": "Peng",
    },
    "ru": {"{0} attempt left|{0} attempts left": {"one": "осталась {0} попытка", "few": "осталось {0} попытки", "many": "осталось {0} попыток"}},
    "qaa": {"Boom": "Bumm", "{0} attempt left|{0} attempts left": {"one": "q {0}", "other": "qq {0}"}},
}


@pytest.fixture
def catalogs(monkeypatch, tmp_path):
    for code, catalog in CATALOGS.items():
        (tmp_path / f"{code}.json").write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr(i18n, "_catalogs", i18n.load_catalogs(tmp_path))
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


def in_language(language, fn):
    i18n.use_language(language)
    try:
        return fn()
    finally:
        i18n.use_language(i18n.DEFAULT_LANGUAGE)


def test_english_fills_the_key_and_keeps_every_form(catalogs):
    assert i18n.t("Unknown domain: {0}", "x.example") == "Unknown domain: x.example"
    assert i18n.t("{0} and {2}", "a") == "a and {2}"
    assert i18n.t("{0}", "{1}", "x") == "{1}"
    assert i18n.tn(1, "{0} attempt left", "{0} attempts left", 1) == "1 attempt left"
    assert i18n.tn(0, "{0} attempt left", "{0} attempts left", 0) == "0 attempts left"
    assert i18n.mark("Boom") == "Boom"


def test_the_request_language_is_used_and_a_missing_text_stays_english(catalogs):
    assert in_language("de", lambda: i18n.t("Unknown domain: {0}", "x.example")) == "Unbekannte Domain: x.example"
    assert in_language("de", lambda: i18n.t("Not translated")) == "Not translated"
    assert in_language("de", lambda: i18n.tn(2, "{0} attempt left", "{0} attempts left", 2)) == "noch 2 Versuche"


def test_plural_forms_follow_the_language_rules(catalogs):
    forms = [in_language("ru", lambda n=n: i18n.tn(n, "{0} attempt left", "{0} attempts left", n)) for n in (1, 3, 5)]
    assert forms == ["осталась 1 попытка", "осталось 3 попытки", "осталось 5 попыток"]
    assert in_language("ru", lambda: i18n.tn(1.5, "{0} attempt left", "{0} attempts left", 1.5)) == "1.5 attempts left"


def test_a_language_without_plural_rules_keeps_its_texts_and_counts_in_english(catalogs):
    assert in_language("qaa", lambda: i18n.t("Boom")) == "Bumm"
    assert in_language("qaa", lambda: i18n.tn(1, "{0} attempt left", "{0} attempts left", 1)) == "1 attempt left"


@pytest.fixture
def small_app(catalogs):
    app = FastAPI()

    @app.get("/api/boom")
    def boom():
        raise HTTPException(status_code=400, detail=i18n.t("Boom"))

    @app.get("/api/varied")
    def varied():
        return JSONResponse({"text": i18n.t("Boom")}, headers={"Vary": "Accept-Encoding"})

    @app.get("/page")
    def page():
        return {"text": i18n.t("Boom")}

    app.add_middleware(i18n.LanguageMiddleware)
    return TestClient(app)


def test_api_answers_follow_only_the_app_language_header(small_app):
    assert small_app.get("/api/boom", headers={"X-UI-Language": "de"}).json() == {"detail": "Peng"}
    small_app.cookies.set("lang", "de")
    plain = small_app.get("/api/boom", headers={"Accept-Language": "de"})
    assert plain.json() == {"detail": "Boom"}
    assert small_app.get("/api/boom", headers={"X-UI-Language": "xx"}).json() == {"detail": "Boom"}


def test_api_answers_vary_by_the_language_header_and_keep_their_own_vary(small_app):
    assert small_app.get("/api/boom").headers["vary"] == "X-UI-Language"
    vary = {v.strip() for v in small_app.get("/api/varied").headers["vary"].split(",")}
    assert vary == {"Accept-Encoding", "X-UI-Language"}
    assert "vary" not in small_app.get("/page").headers


@pytest.fixture
def api(monkeypatch, catalogs):
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        monkeypatch.setattr(settings._inner, key, False)
    monkeypatch.setattr(settings._inner, 'disabled_features', '')
    from app.main import app
    return TestClient(app, follow_redirects=False)


def test_the_agent_sign_in_page_is_in_the_cookie_language_and_escapes_the_translation(api, monkeypatch):
    monkeypatch.setattr(live, "is_live", lambda: True)
    api.cookies.set("lang", "de")
    page = api.get("/oauth/authorize")
    assert page.status_code == 401
    assert '<html lang="de"' in page.text
    assert "Zuerst anmelden" in page.text and "Öffne diese Seite nach der Anmeldung erneut." in page.text
    assert "&lt;b&gt;Schließen&lt;/b&gt;</p>" in page.text and "><b>Schließen" not in page.text


def test_the_agent_sign_in_route_answers_in_english_when_agents_are_off(api, monkeypatch):
    monkeypatch.setattr(live, "is_live", lambda: False)
    api.cookies.set("lang", "de")
    answer = api.get("/oauth/authorize", headers={"Accept-Language": "de"})
    assert answer.status_code == 404
    assert answer.text == "Not Found"


@pytest.fixture
def statuses():
    saved = {k: dict(v) for k, v in scheduler.job_status.items()}
    yield scheduler.job_status
    scheduler.job_status.clear()
    scheduler.job_status.update(saved)


def test_a_job_run_from_a_translated_page_records_its_error_in_english(api, statuses, monkeypatch):
    def job():
        raise RuntimeError(i18n.t("Boom"))

    monkeypatch.setattr(scheduler, "check_app_version_update", job)
    statuses["check_app_version"] = {"last_run": None, "status": "success", "error": None}
    started = api.post("/api/settings/jobs/check_app_version/run", headers={"X-UI-Language": "de"})
    assert started.status_code == 200, started.text
    assert statuses["check_app_version"]["status"] == "failed"
    assert statuses["check_app_version"]["error"] == "Boom"


def test_the_agent_page_texts_are_in_the_key_list():
    catalog = json.loads((Path(__file__).resolve().parents[2] / "frontend" / "i18n" / "en.json").read_text(encoding="utf-8"))
    for key in ("Connect an agent", "{0} - mailcow Logs Viewer", "Sign in first", "Continue"):
        assert key in catalog, key
