import ipaddress
import logging
from typing import NamedTuple, Optional
from urllib.parse import urlsplit

from sqlalchemy.dialects.postgresql import insert

from .. import i18n
from ..config import normalize_origin, settings
from ..database import get_db_context
from ..models import SystemSetting

logger = logging.getLogger(__name__)

LEARNED_ADDRESS_KEY = "learned_app_url"

_PAGES = {
    "dashboard": ("/", i18n.mark("Open Dashboard")),
    "security": ("/security", i18n.mark("Open Security")),
    "security_settings": ("/security/settings", i18n.mark("Open Security")),
    "blocklists": ("/status/blocklists", i18n.mark("Open Blocklists")),
    "domains": ("/domains", i18n.mark("Open Domains")),
    "status": ("/status", i18n.mark("Open Status")),
    "dmarc": ("/dmarc", i18n.mark("Open DMARC & TLS")),
}


class PageLink(NamedTuple):
    label: str
    url: str


def _is_loopback(origin: str) -> bool:
    host = (urlsplit(origin).hostname or "").rstrip(".")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost" or host.endswith(".localhost")


def learn(url: Optional[str]) -> None:
    parts = urlsplit(url or "")
    origin = normalize_origin(f"{parts.scheme}://{parts.netloc}")
    if origin is None or _is_loopback(origin):
        return
    with get_db_context() as db:
        db.execute(insert(SystemSetting).values(key=LEARNED_ADDRESS_KEY, value=origin).on_conflict_do_nothing())


def learned(db) -> str:
    row = db.query(SystemSetting).filter(SystemSetting.key == LEARNED_ADDRESS_KEY).first()
    return (row.value or "") if row else ""


def _address() -> str:
    if settings.app_url:
        return settings.app_url
    try:
        with get_db_context() as db:
            return learned(db)
    except Exception as e:
        logger.warning("Could not read the app's address, so this message has no link: %s", e)
        return ""


def page_link(page: str) -> Optional[PageLink]:
    path, label = _PAGES[page]
    address = _address()
    return PageLink(label, address + path) if address else None


def with_link(text: str, link: Optional[PageLink]) -> str:
    if link is None:
        return text
    first, _, rest = text.partition("\n")
    return f"{first}\n{link.url}" + (f"\n{rest}" if rest else "")
