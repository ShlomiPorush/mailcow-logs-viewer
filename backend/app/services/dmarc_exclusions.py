import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from sqlalchemy import func, text, true, tuple_
from sqlalchemy.orm import Session

from .. import i18n
from ..models import DMARCRecord, DMARCReport, SystemSetting

logger = logging.getLogger(__name__)
action_logger = logging.getLogger("mlv.actions")

EXCLUDED_SENDERS_KEY = "dmarc.excluded_senders"
EXCLUSIONS_LOCK = 0x4D4C5603
NOTE_MAX = 200
RANGE_MAX = 64


class ExclusionError(ValueError):
    pass


class ExclusionMissing(LookupError):
    pass


def _network(entry: dict):
    return ipaddress.ip_network(entry["range"])


def _as_ipv4(value: str) -> str:
    try:
        interface = ipaddress.IPv6Interface(value)
    except ValueError:
        return value
    mapped, prefix = interface.ip.ipv4_mapped, interface.network.prefixlen
    if mapped is None:
        return value
    if prefix < 96:
        raise ExclusionError(i18n.t("Enter {0} as an IPv4 range, like 192.0.2.0/24.", value))
    return f"{mapped}/{prefix - 96}"


def parse_range(value) -> str:
    value = str(value or "").strip()
    if not value:
        raise ExclusionError(i18n.t("Enter an IP address or a range."))
    if len(value) > RANGE_MAX or "%" in value or any(c.isspace() or not c.isprintable() for c in value):
        raise ExclusionError(i18n.t("Enter an IP address or a range, like 192.0.2.1 or 192.0.2.0/24."))
    value = _as_ipv4(value)
    try:
        return str(ipaddress.ip_network(value, strict=True))
    except ValueError:
        try:
            suggested = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ExclusionError(i18n.t("Enter an IP address or a range, like 192.0.2.1 or 192.0.2.0/24."))
        raise ExclusionError(i18n.t("{0} is not the start of a range. Use {1}.", value, str(suggested)))


def shown_range(value: str) -> str:
    network = ipaddress.ip_network(value)
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def _scope(value) -> Optional[str]:
    value = str(value or "").strip().lower().rstrip(".")
    return value or None


def _requested_domain(value) -> Optional[str]:
    if value is None:
        return None
    domain = _scope(value)
    if domain is None:
        raise ExclusionError(i18n.t("Enter a domain, or leave it out for every domain."))
    return domain


def _parse_domain(db: Session, value) -> Optional[str]:
    domain = _requested_domain(value)
    if domain is None:
        return None
    stored = func.rtrim(func.lower(DMARCReport.domain), ".")
    if len(domain) > 253 or not db.query(DMARCReport.id).filter(stored == domain).first():
        raise ExclusionError(i18n.t("There are no DMARC reports for {0}.", domain))
    return domain


def applies(entry: dict, domain) -> bool:
    return entry["domain"] is None or entry["domain"] == _scope(domain)


def load(db: Session) -> List[dict]:
    row = db.query(SystemSetting).filter(SystemSetting.key == EXCLUDED_SENDERS_KEY).first()
    if not row or not row.value:
        return []
    try:
        values = json.loads(row.value)
    except (TypeError, ValueError):
        logger.warning("The excluded DMARC senders are not valid JSON; treating the list as empty")
        return []
    entries = []
    for item in values if isinstance(values, list) else []:
        try:
            if isinstance(item, dict):
                _network(item)
                entries.append({**item, "domain": _scope(item.get("domain"))})
        except (KeyError, TypeError, ValueError):
            continue
    return entries


def keys(entries: List[dict]) -> List[str]:
    return sorted(f"{e['domain'] or '*'} {e['range']}" for e in entries)


def _save(db: Session, entries: List[dict]) -> None:
    value = json.dumps(sorted(entries, key=lambda e: (e["domain"] or "", _network(e).version, _network(e))))
    row = db.query(SystemSetting).filter(SystemSetting.key == EXCLUDED_SENDERS_KEY).first()
    if row:
        row.value = value
    else:
        db.add(SystemSetting(key=EXCLUDED_SENDERS_KEY, value=value))


def _lock(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": EXCLUSIONS_LOCK})


def add(db: Session, value, note, domain, actor: Optional[str]) -> None:
    network_text = parse_range(value)
    note = str(note or "").strip()
    if len(note) > NOTE_MAX:
        raise ExclusionError(i18n.t("The note is too long ({0} characters at most).", NOTE_MAX))
    if any(not c.isprintable() for c in note):
        raise ExclusionError(i18n.t("The note can only hold one line of text."))
    network = ipaddress.ip_network(network_text)
    try:
        domain = _parse_domain(db, domain)
        _lock(db)
        entries = load(db)
        for entry in entries:
            existing = _network(entry)
            shared = entry["domain"] is None or domain is None or entry["domain"] == domain
            if shared and existing.version == network.version and existing.overlaps(network):
                if existing != network:
                    raise ExclusionError(i18n.t("{0} overlaps {1}, which is already excluded.", shown_range(network_text),
                                                shown_range(entry["range"])))
                raise ExclusionError(i18n.t("{0} is already excluded for {1}.", shown_range(network_text), entry["domain"])
                                     if entry["domain"] else
                                     i18n.t("{0} is already excluded for every domain.", shown_range(network_text)))
        entry = {"range": network_text, "domain": domain, "note": note, "added_by": actor,
                 "added_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
        _save(db, entries + [entry])
        db.commit()
    except Exception:
        db.rollback()
        raise
    action_logger.info(f"Action by {actor or 'unknown'}: excluded DMARC sender {network_text} for {domain or 'every domain'}")


def remove(db: Session, value, domain, actor: Optional[str]) -> None:
    network_text = parse_range(value)
    domain = _requested_domain(domain)
    try:
        _lock(db)
        entries = load(db)
        kept = [e for e in entries if (e["range"], e["domain"]) != (network_text, domain)]
        if len(kept) == len(entries):
            raise ExclusionMissing(network_text)
        _save(db, kept)
        db.commit()
    except Exception:
        db.rollback()
        raise
    action_logger.info(f"Action by {actor or 'unknown'}: stopped excluding DMARC sender {network_text} "
                       f"for {domain or 'every domain'}")


def match(ip_text, entries: List[dict], domain) -> Optional[dict]:
    if not entries:
        return None
    try:
        address = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    for entry in entries:
        if applies(entry, domain) and address in _network(entry):
            return entry
    return None


def excluded(db: Session, entries: List[dict], *filters) -> List[Tuple[str, str]]:
    if not entries:
        return []
    rows = db.query(DMARCReport.domain, DMARCRecord.source_ip).join(
        DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id
    ).filter(*filters).distinct()
    return [(domain, ip) for domain, ip in rows if match(ip, entries, domain)]


def counted(pairs: List[Tuple[str, str]]):
    return tuple_(DMARCReport.domain, DMARCRecord.source_ip).notin_(pairs) if pairs else true()
