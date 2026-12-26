import re
from typing import Optional

THEME_MODES = ("light", "dark")

THEME_COLOR_PARTS = {
    "page": ("--ui-page",),
    "content": ("--ui-bg", "--ui-raise", "--ui-side", "--ui-on-accent", "--ui-side-on-ink"),
    "panels": ("--ui-panel", "--ui-side-card"),
    "lines": ("--ui-line",),
    "text": ("--ui-ink", "--ui-accent", "--ui-side-ink", "--ui-side-on"),
    "secondary_text": ("--ui-muted", "--ui-side-muted"),
}

THEME_COLOR_DEFAULTS = {
    "color_light_page": "#F4F6F5",
    "color_light_content": "#FFFFFF",
    "color_light_panels": "#F4F6F5",
    "color_light_lines": "#E3E7E5",
    "color_light_text": "#111814",
    "color_light_secondary_text": "#5E6863",
    "color_dark_page": "#080A0A",
    "color_dark_content": "#0E1110",
    "color_dark_panels": "#171B19",
    "color_dark_lines": "#262C29",
    "color_dark_text": "#F2F5F3",
    "color_dark_secondary_text": "#97A29C",
}

_MODE_SELECTORS = {"light": "html:not(.dark)", "dark": "html.dark"}
_HEX_COLOR = re.compile(r"#[0-9A-Fa-f]{6}")


def normalize_theme_color(value) -> Optional[str]:
    text = str(value if value is not None else "").strip()
    return text.upper() if _HEX_COLOR.fullmatch(text) else None


def theme_color_css(source) -> str:
    rules = []
    for mode in THEME_MODES:
        keys = {part: f"color_{mode}_{part}" for part in THEME_COLOR_PARTS}
        values = {part: normalize_theme_color(getattr(source, key, None)) or THEME_COLOR_DEFAULTS[key]
                  for part, key in keys.items()}
        changed = [part for part, key in keys.items() if values[part] != THEME_COLOR_DEFAULTS[key]]
        if not changed:
            continue
        parts = ["page"] + [part for part in changed if part != "page"]
        declarations = "".join(f"{token}:{values[part]};" for part in parts for token in THEME_COLOR_PARTS[part])
        rules.append(f"{_MODE_SELECTORS[mode]}{{{declarations}}}")
    return "".join(rules)


def with_theme_colors(html: str, source) -> str:
    css = theme_color_css(source)
    if not css:
        return html
    return html.replace("</head>", f'<style id="theme-colors">{css}</style></head>', 1)
