import re
import types
from pathlib import Path

import pytest
from fastapi import HTTPException

import app.config as cfg
from app.config import EDITABLE_SETTING_KEYS, Settings, get_env_locked_keys
from app.theme_colors import THEME_COLOR_DEFAULTS, THEME_COLOR_PARTS, theme_color_css, with_theme_colors
from test_app_time_zone_settings import _put, store  # noqa: F401

PAGE = "<html><head><title>T</title></head><body></body></html>"
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
UI_CSS = FRONTEND / "assets" / "css" / "ui.css"
SETTINGS_JS = FRONTEND / "settings.js"


def colors(**changed):
    return types.SimpleNamespace(**{**THEME_COLOR_DEFAULTS, **changed})


def test_every_color_is_an_editable_setting_with_its_default():
    assert set(THEME_COLOR_DEFAULTS) <= EDITABLE_SETTING_KEYS
    for key, default in THEME_COLOR_DEFAULTS.items():
        assert Settings.model_fields[key].default == default


@pytest.mark.parametrize("mode, selector", [("light", ":root"), ("dark", ".dark")])
def test_the_defaults_are_the_colors_of_the_stylesheet(mode, selector):
    css = UI_CSS.read_text(encoding="utf-8")
    block = re.search(re.escape(selector) + r" \{(.*?)\n\}", css, re.S).group(1)
    tokens = dict(re.findall(r"(--ui-[a-z-]+): (#[0-9A-F]{6});", block))
    for part, token in (("content", "--ui-bg"), ("panels", "--ui-panel"), ("lines", "--ui-line"),
                        ("text", "--ui-ink"), ("secondary_text", "--ui-muted")):
        assert THEME_COLOR_DEFAULTS[f"color_{mode}_{part}"] == tokens[token]


def test_the_settings_preview_paints_the_same_tokens_as_the_server():
    js = SETTINGS_JS.read_text(encoding="utf-8")
    block = re.search(r"const SETTINGS_THEME_TOKENS = \{(.*?)\n\};", js, re.S).group(1)
    tokens = {part: tuple(re.findall(r"'(--ui-[a-z-]+)'", names)) for part, names in re.findall(r"(\w+): \[([^\]]*)\]", block)}

    assert tokens == THEME_COLOR_PARTS


def test_default_colors_leave_the_page_alone():
    assert theme_color_css(colors()) == ""
    assert with_theme_colors(PAGE, colors()) == PAGE


def test_a_changed_dark_color_sets_only_the_dark_theme():
    css = theme_color_css(colors(color_dark_page="#111827"))

    assert css.startswith("html.dark{")
    assert "html:not(.dark)" not in css
    assert "--ui-page:#111827;" in css
    assert "--ui-bg" not in css


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_a_changed_color_leaves_the_other_tokens_to_the_stylesheet(mode):
    css = theme_color_css(colors(**{f"color_{mode}_lines": "#445566"}))

    assert "--ui-line:#445566;" in css
    assert f"--ui-page:{THEME_COLOR_DEFAULTS[f'color_{mode}_page']};" in css
    for token in ("--ui-side-ink", "--ui-side-muted", "--ui-ink", "--ui-bg", "--ui-panel"):
        assert token not in css


def test_a_changed_text_color_sets_every_text_token():
    css = theme_color_css(colors(color_light_text="#202020"))

    assert css.startswith("html:not(.dark){")
    for token in ("--ui-ink", "--ui-accent", "--ui-side-ink", "--ui-side-on"):
        assert f"{token}:#202020;" in css
    assert "--ui-page:#F4F6F5;" in css


def test_the_colors_go_into_the_head_of_the_page():
    html = with_theme_colors(PAGE, colors(color_dark_lines="#334455"))

    assert html.count('<style id="theme-colors">') == 1
    assert html.index('<style id="theme-colors">') < html.index("</head>")


def test_a_value_that_is_not_a_color_never_reaches_the_page():
    css = theme_color_css(colors(color_dark_page="#111827</style><script>alert(1)</script>"))

    assert "<" not in css
    assert css == ""


@pytest.mark.parametrize("value, expected", [
    ("#abcdef", "#ABCDEF"), (" #112233 ", "#112233"), ("", "#080A0A"), ("red", "#080A0A"),
    ("#12345", "#080A0A"), ("112233", "#080A0A"),
])
def test_a_color_setting_is_a_hex_color_or_the_default(value, expected):
    assert Settings(color_dark_page=value).color_dark_page == expected


def test_saving_a_color_stores_it_in_capitals(store):
    _put({"color_dark_page": "#11182a"})

    assert store.data["color_dark_page"] == "#11182A"
    assert cfg.settings.color_dark_page == "#11182A"


@pytest.mark.parametrize("value", ["blue", "#1234", "", "#11182G"])
def test_saving_a_value_that_is_not_a_color_is_refused(store, value):
    with pytest.raises(HTTPException) as refused:
        _put({"color_light_panels": value, "app_title": "Mail logs"})

    assert refused.value.status_code == 400
    assert "color_light_panels" in refused.value.detail
    assert store.data == {}


def test_env_wins_and_locks_a_color(store, monkeypatch):
    store.data.update(color_dark_content="#101010")
    monkeypatch.setenv("COLOR_DARK_CONTENT", "#202020")
    cfg.reload_settings(object())

    assert "color_dark_content" in get_env_locked_keys()
    assert cfg.settings.color_dark_content == "#202020"
