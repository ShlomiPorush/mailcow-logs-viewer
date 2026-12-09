import json
import logging
import re
from collections import Counter
from contextlib import contextmanager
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
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85  ")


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


def _sendable(value) -> bool:
    for form in [value] if isinstance(value, str) else value.values():
        if any(ch in _LINE_BREAKS for ch in form):
            return False
        try:
            form.encode("utf-8")
        except UnicodeEncodeError:
            return False
    return True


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
        sendable = {key: value for key, value in kept.items() if _sendable(value)}
        if len(sendable) < len(kept):
            logger.warning(
                "Translation %s: %d texts are shown in English because they contain a line break or a character that cannot be sent",
                path.name, len(kept) - len(sendable),
            )
        kept = sendable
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


def offered_code(value: Optional[str], available: dict[str, dict]) -> Optional[str]:
    return next((code for code in offered(available) if code == value), None)


def _primary_tag(accept_language: str) -> Optional[str]:
    parts = [part.strip() for part in accept_language.split(",")[0].split(";")]
    if not _RANGE.fullmatch(parts[0]) or len(parts) > 2:
        return None
    if len(parts) == 2:
        match = _WEIGHT.fullmatch(parts[1].replace(" ", ""))
        if not match or float(match.group(1)) == 0:
            return None
    return parts[0]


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


def choose_language(saved: Optional[str], accept_language: Optional[str], available: dict[str, dict], system: str) -> str:
    chosen = offered_code(saved, available)
    if chosen:
        return chosen
    tag = _primary_tag(accept_language or "")
    found = _lookup(tag, {code.lower(): code for code in offered(available)}) if tag else None
    return found or system


def render(html: str, language: str, available: dict[str, dict], menu: Optional[tuple] = None) -> str:
    choice = f' data-language-saved="{menu[0] or ""}" data-language-automatic="{menu[1]}"' if menu else ""
    html = html.replace(_HTML_TAG, f'<html lang="{language}" data-languages="{" ".join(offered(available))}"{choice}', 1)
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


def system_language() -> str:
    from .config import settings
    return settings.app_language if settings.app_language in offered(catalogs()) else DEFAULT_LANGUAGE


def page_choice(request, account: Optional[str] = None, has_account: bool = False) -> tuple[str, tuple]:
    available = catalogs()
    cookie = request.cookies.get("lang")
    accept = request.headers.get("accept-language")
    saved = account if has_account else cookie
    saved = offered_code(saved, available)
    automatic = choose_language(cookie if has_account else None, accept, available, system_language())
    return saved or automatic, (saved, automatic)


def page_language(request, account: Optional[str] = None, has_account: bool = False) -> str:
    return page_choice(request, account, has_account)[0]


@contextmanager
def speaking(language: str):
    token = _language.set(language)
    try:
        yield
    finally:
        _language.reset(token)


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


def mark_n(one: str, many: str) -> tuple[str, str]:
    return one, many


def t(key: str, *values) -> str:
    entry = _entry(key)
    return _fill(entry if isinstance(entry, str) else key, values)


def tn(count, one: str, many: str, *values) -> str:
    return tn_marked(count, (one, many), *values)


def tn_marked(count, forms: tuple[str, str], *values) -> str:
    one, many = forms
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
        language = offered_code(asked, catalogs()) or DEFAULT_LANGUAGE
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
