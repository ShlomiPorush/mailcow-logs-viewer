import json
import logging
import re
from collections import Counter
from contextvars import ContextVar
from functools import cache
from pathlib import Path
from typing import Callable, Optional

from babel import Locale, UnknownLocaleError
from starlette.datastructures import Headers, MutableHeaders

logger = logging.getLogger(__name__)

CATALOG_DIR = Path("/app/frontend/i18n")
DEFAULT_LANGUAGE = "en"
PLURAL_FORMS = frozenset({"zero", "one", "two", "few", "many", "other"})
CATALOG_BEFORE = '<script src="/static/i18n.js'

_CANONICAL_TAG = re.compile(r"[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-(?:[A-Z]{2}|[0-9]{3}))?")
_RANGE = re.compile(r"[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*")
_WEIGHT = re.compile(r"q=(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)")
_HTML_TAG = '<html lang="en"'
_PLACEHOLDER = re.compile(r"\{[A-Za-z0-9_]+\}")


def _valid_value(value) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    return (
        isinstance(value, dict)
        and bool(value)
        and set(value) <= PLURAL_FORMS
        and all(isinstance(form, str) and form.strip() for form in value.values())
    )


def _placeholders(text: str) -> Counter:
    return Counter(_PLACEHOLDER.findall(text))


def _keeps_placeholders(key: str, value) -> bool:
    if isinstance(value, str):
        return _placeholders(value) == _placeholders(key)
    english = _placeholders(key.split("|")[-1])
    return all(_placeholders(form) <= english for form in value.values())


def load_catalogs(directory: Path) -> dict[str, dict]:
    catalogs = {}
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        code = path.stem
        if code == DEFAULT_LANGUAGE:
            continue
        if not _CANONICAL_TAG.fullmatch(code):
            logger.warning("Translation %s is not offered: the file name is not a language tag such as de or pt-BR", path.name)
            continue
        try:
            catalog = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as error:
            logger.warning("Translation %s is not offered: %s", path.name, error)
            continue
        if not isinstance(catalog, dict) or not all(_valid_value(v) for v in catalog.values()):
            logger.warning("Translation %s is not offered: every value must be text or a set of plural forms", path.name)
            continue
        kept = {key: value for key, value in catalog.items() if _keeps_placeholders(key, value)}
        if len(kept) < len(catalog):
            logger.warning(
                "Translation %s: %d texts are shown in English because their {...} placeholders differ from the English text",
                path.name, len(catalog) - len(kept),
            )
        catalogs[code] = kept
    return catalogs


_catalogs: Optional[dict[str, dict]] = None


def catalogs() -> dict[str, dict]:
    global _catalogs
    if _catalogs is None:
        _catalogs = load_catalogs(CATALOG_DIR)
    return _catalogs


def offered(available: dict[str, dict]) -> list[str]:
    return [DEFAULT_LANGUAGE, *sorted(available)]


def _ranges(accept_language: str) -> list[str]:
    weighted = []
    for position, entry in enumerate(accept_language.split(",")):
        parts = [part.strip() for part in entry.split(";")]
        tag = parts[0]
        if not _RANGE.fullmatch(tag):
            continue
        weight = 1.0
        if len(parts) > 1:
            match = _WEIGHT.fullmatch(parts[1].replace(" ", ""))
            if len(parts) > 2 or not match:
                continue
            weight = float(match.group(1))
        if weight > 0:
            weighted.append((-weight, position, tag))
    return [tag for _, _, tag in sorted(weighted)]


def _lookup(tag: str, codes: dict[str, str]) -> Optional[str]:
    subtags = tag.lower().split("-")
    while subtags:
        found = codes.get("-".join(subtags))
        if found:
            return found
        subtags.pop()
        if subtags and len(subtags[-1]) == 1:
            subtags.pop()
    return None


def choose_language(cookie: Optional[str], accept_language: Optional[str], available: dict[str, dict]) -> str:
    languages = offered(available)
    chosen = next((code for code in languages if code == cookie), None)
    if chosen:
        return chosen
    codes = {code.lower(): code for code in languages}
    for tag in _ranges(accept_language or ""):
        found = _lookup(tag, codes)
        if found:
            return found
    return DEFAULT_LANGUAGE


def render(html: str, language: str, available: dict[str, dict]) -> str:
    html = html.replace(_HTML_TAG, f'<html lang="{language}" data-languages="{" ".join(offered(available))}"', 1)
    if language == DEFAULT_LANGUAGE:
        return html
    data = json.dumps(available[language]).replace("<", "\\u003c")
    block = f'<script type="application/json" id="i18n-catalog">{data}</script>\n    '
    return html.replace(CATALOG_BEFORE, block + CATALOG_BEFORE, 1)


UI_LANGUAGE_HEADER = "X-UI-Language"
_FILL = re.compile(r"\{(\d+)\}")
_language: ContextVar[str] = ContextVar("ui_language", default=DEFAULT_LANGUAGE)


def current_language() -> str:
    return _language.get()


def use_language(language: str) -> None:
    _language.set(language)


def page_language(request) -> str:
    return choose_language(request.cookies.get("lang"), request.headers.get("accept-language"), catalogs())


def _fill(message: str, values: tuple) -> str:
    return _FILL.sub(lambda m: str(values[int(m.group(1))]) if int(m.group(1)) < len(values) else m.group(0), message)


def _entry(key: str):
    language = _language.get()
    if language == DEFAULT_LANGUAGE:
        return None
    return catalogs().get(language, {}).get(key)


@cache
def _plural_rule(language: str) -> Optional[Callable[[float], str]]:
    for tag in (language, language.split("-")[0]):
        try:
            return Locale.parse(tag, sep="-").plural_form
        except (ValueError, UnknownLocaleError):
            continue
    return None


def mark(key: str) -> str:
    return key


def t(key: str, *values) -> str:
    entry = _entry(key)
    return _fill(entry if isinstance(entry, str) else key, values)


def tn(count, one: str, many: str, *values) -> str:
    entry = _entry(f"{one}|{many}")
    message = one if count == 1 else many
    if isinstance(entry, str):
        message = entry
    elif isinstance(entry, dict):
        rule = _plural_rule(_language.get())
        form = entry.get(rule(count)) if rule else None
        if form:
            message = form
    return _fill(message, values)


class LanguageMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        asked = Headers(scope=scope).get(UI_LANGUAGE_HEADER)
        language = next((code for code in offered(catalogs()) if code == asked), DEFAULT_LANGUAGE)
        token = _language.set(language)
        api = scope["path"].startswith("/api/")

        async def send_varied(message):
            if api and message["type"] == "http.response.start":
                MutableHeaders(scope=message).add_vary_header(UI_LANGUAGE_HEADER)
            await send(message)

        try:
            await self.app(scope, receive, send_varied)
        finally:
            _language.reset(token)
