import builtins
import json
import re
from pathlib import Path

import pytest
import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import i18n  # noqa: E402
from app import main as main_module  # noqa: E402
from app.config import settings  # noqa: E402
from app.frontend_assets import stamp_asset_versions  # noqa: E402

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
DE = {"de": {"Messages": "Nachrichten"}}


def write(directory: Path, name: str, content) -> None:
    (directory / name).write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def test_only_valid_catalogs_with_a_language_tag_name_are_offered(tmp_path, caplog):
    write(tmp_path, "en.json", {"Messages": "Messages"})
    write(tmp_path, "de.json", {"Messages": "Nachrichten", "message|messages": {"one": "Nachricht", "other": "Nachrichten"}})
    write(tmp_path, "pt-BR.json", {"Messages": "Mensagens"})
    write(tmp_path, "ru.json", '{"Messages": ')
    write(tmp_path, "fr.json", ["Messages"])
    write(tmp_path, "it.json", {"Messages": 3})
    write(tmp_path, "es.json", {"messages": {"lots": "mensajes"}})
    write(tmp_path, "nl.json", {"Messages": ""})
    write(tmp_path, "DE-at.json", {"Messages": "Nachrichten"})
    write(tmp_path, "x.json", {"Messages": "x"})
    write(tmp_path, "sv.json", "[" * 100000)
    write(tmp_path, "pl.json", {"Held": " \t"})
    write(tmp_path, "cs.json", {"day|days": {"one": "den", "other": "  "}})
    catalogs = i18n.load_catalogs(tmp_path)
    assert sorted(catalogs) == ["de", "pt-BR"]
    assert i18n.offered(catalogs) == ["en", "de", "pt-BR"]
    assert caplog.text.count("is not offered") == 10


def test_no_catalog_folder_means_english_only(tmp_path):
    assert i18n.load_catalogs(tmp_path / "missing") == {}


@pytest.mark.parametrize("account,cookie,header,expected", [
    (None, None, None, "fr"),
    (None, None, "de-CH,de;q=0.9,en;q=0.8", "de"),
    (None, None, "fr-FR, de;q=0.5", "fr"),
    (None, None, "he, de;q=0.5", "fr"),
    (None, None, "en-US,en;q=0.9,de;q=0.8", "en"),
    (None, None, "pt;q=0.5, de;q=1", "fr"),
    (None, None, "de;q=0, pt-BR", "fr"),
    (None, None, "pt", "fr"),
    (None, None, "PT-br", "pt-BR"),
    (None, None, "de;q=2", "fr"),
    (None, None, "de;q=abc", "fr"),
    (None, None, ";;,,de-;q=1,*", "fr"),
    (None, None, "*", "fr"),
    (None, None, "zh-x-private, de", "fr"),
    (None, None, "de-x-private", "de"),
    (None, "en", "de", "en"),
    (None, "ru", "de", "de"),
    (None, "<script>", "de", "de"),
    ("de", "en", "en", "de"),
    ("ru", "pt-BR", "de", "pt-BR"),
    ("ru", None, None, "fr"),
])
def test_the_saved_choice_wins_then_the_browser_primary_language_then_the_system_language(account, cookie, header, expected):
    available = {"de": {}, "fr": {}, "pt-BR": {}}
    assert i18n.choose_language([account, cookie], header, available, "fr") == expected


def test_english_pages_list_the_languages_without_a_catalog():
    html = '<html lang="en" class="h-full"><body><script src="/static/i18n.js?v=1"></script></body></html>'
    out = i18n.render(html, "en", DE)
    assert out.startswith('<html lang="en" data-languages="en de" class="h-full">')
    assert "i18n-catalog" not in out


def test_the_catalog_goes_in_before_the_script_and_cannot_close_it():
    html = '<html lang="en"><body><p>x</p>\n    <script src="/static/i18n.js?v=1"></script></body></html>'
    catalog = {"de": {"Close": "</script><script>alert(1)</script>", "Quote": "\"' & <!--"}}
    out = i18n.render(html, "de", catalog)
    assert out.startswith('<html lang="de" data-languages="en de">')
    block = re.search(r'<script type="application/json" id="i18n-catalog">(.*?)</script>\n    <script src="/static/i18n.js', out, re.S)
    assert block, out
    assert "<" not in block.group(1)
    assert json.loads(block.group(1)) == catalog["de"]


def test_a_catalog_with_a_lone_surrogate_still_renders_as_utf8(tmp_path):
    write(tmp_path, "de.json", '{"Messages": "Nachrichten \\ud800", "Save": "Speichern ü"}')
    catalogs = i18n.load_catalogs(tmp_path)
    out = i18n.render('<html lang="en"><body><script src="/static/i18n.js?v=1"></script></body></html>', "de", catalogs)
    out.encode("utf-8")
    block = re.search(r'id="i18n-catalog">(.*?)</script>', out, re.S)
    assert json.loads(block.group(1))["Save"] == "Speichern ü"


def test_a_text_whose_placeholders_differ_from_the_english_shows_in_english(tmp_path, caplog):
    write(tmp_path, "de.json", {
        "Delete after {minutes} minutes": "Nach Minuten löschen",
        "Hello {0}": "Hallo {0} {0}",
        "Sent {0} of {1}": "{1}: {0} gesendet",
        "Wait {minutes} minutes": "{minutes} Minuten warten",
        "{0} day|{0} days": {"one": "ein Tag", "other": "{0} Tage"},
        "file|files": {"one": "Datei {0}", "other": "Dateien"},
    })
    catalog = i18n.load_catalogs(tmp_path)["de"]
    assert sorted(catalog) == ["Sent {0} of {1}", "Wait {minutes} minutes", "{0} day|{0} days"]
    assert "3 texts are shown in English" in caplog.text


@pytest.fixture
def pages(monkeypatch, tmp_path):
    def frontend_open(path, *args, **kwargs):
        if str(path).startswith("/app/frontend/"):
            path = FRONTEND / str(path)[len("/app/frontend/"):]
        return builtins.open(path, *args, **kwargs)

    write(tmp_path, "de.json", {"Messages": "Nachrichten"})
    monkeypatch.setattr(main_module, "open", frontend_open, raising=False)
    monkeypatch.setattr(main_module, "stamp_asset_versions", lambda html, _: stamp_asset_versions(html, str(FRONTEND)))
    monkeypatch.setattr(i18n, "_catalogs", i18n.load_catalogs(tmp_path))
    monkeypatch.setattr(settings._inner, "auth_enabled", False)
    monkeypatch.setattr(settings._inner, "oauth2_enabled", False)
    return TestClient(main_module.app, follow_redirects=False)


@pytest.mark.parametrize("path", ["/", "/messages", "/login"])
def test_pages_vary_by_language(pages, monkeypatch, path):
    monkeypatch.setattr(settings._inner, "basic_auth_enabled", path == "/login")
    english = pages.get(path)
    assert english.status_code == 200
    assert '<html lang="en" data-languages="en de"' in english.text
    assert "i18n-catalog" not in english.text
    assert english.headers["cache-control"] == ("no-cache" if path == "/login" else "private, no-cache")
    assert {"Cookie", "Accept-Language"} <= {v.strip() for v in english.headers["vary"].split(",")}

    german = pages.get(path, headers={"Accept-Language": "de-AT,de;q=0.9"})
    assert '<html lang="de" data-languages="en de"' in german.text
    assert '"Messages": "Nachrichten"' in german.text
    assert german.text.index('id="i18n-catalog"') < german.text.index('/static/i18n.js')

    pages.cookies.set("lang", "en")
    assert '<html lang="en"' in pages.get(path, headers={"Accept-Language": "de"}).text


def test_a_text_with_a_line_break_or_an_unsendable_character_shows_in_english(tmp_path, caplog):
    write(tmp_path, "de.json", r'{"Close": "Schlie\u00dfen", "Save": "Spei\nchern", "Open": "\u00d6ff\u2028nen", '
                               r'"Sent {0}": "Gesendet {0} \ud800", "{0} day|{0} days": {"one": "{0} Tag", "other": "{0}\rTage"}}')
    assert i18n.load_catalogs(tmp_path)["de"] == {"Close": "Schließen"}
    assert "4 texts are shown in English because they contain a line break" in caplog.text


def test_speaking_sets_the_language_and_restores_it_after_nesting_and_errors(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"de": {"Close": "Schließen"}, "fr": {"Close": "Fermer"}})
    i18n.use_language("fr")
    with i18n.speaking("de"):
        assert i18n.t("Close") == "Schließen"
        with pytest.raises(RuntimeError):
            with i18n.speaking("en"):
                assert i18n.t("Close") == "Close"
                raise RuntimeError
        assert i18n.current_language() == "de"
    assert i18n.current_language() == "fr"
    i18n.use_language("en")


def test_the_system_language_falls_back_to_english_when_it_is_not_offered(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"de": {"Close": "Schließen"}})
    monkeypatch.setattr(settings._inner, "app_language", "de")
    assert i18n.system_language() == "de"
    monkeypatch.setattr(settings._inner, "app_language", "ru")
    assert i18n.system_language() == "en"
