import hashlib
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

from sqlalchemy import text, true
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


def _unmapped(network):
    if network.version == 6 and network.network_address.ipv4_mapped and network.prefixlen >= 96:
        return ipaddress.ip_network(f"{network.network_address.ipv4_mapped}/{network.prefixlen - 96}")
    return network


def parse_range(value) -> str:
    value = str(value or "").strip()
    if not value:
        raise ExclusionError(i18n.t("Enter an IP address or a range."))
    if len(value) > RANGE_MAX or "%" in value or any(c.isspace() or not c.isprintable() for c in value):
        raise ExclusionError(i18n.t("Enter an IP address or a range, like 192.0.2.1 or 192.0.2.0/24."))
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        try:
            suggested = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ExclusionError(i18n.t("Enter an IP address or a range, like 192.0.2.1 or 192.0.2.0/24."))
        raise ExclusionError(i18n.t("{0} is not the start of a range. Use {1}.", value, str(_unmapped(suggested))))
    return str(_unmapped(network))


def shown_range(value: str) -> str:
    network = ipaddress.ip_network(value)
    return str(network.network_address) if network.num_addresses == 1 else str(network)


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
                entries.append(item)
        except (KeyError, TypeError, ValueError):
            continue
    return entries


def version(entries: List[dict]) -> str:
    return hashlib.sha256(json.dumps(sorted(e["range"] for e in entries)).encode()).hexdigest()[:16]


def _save(db: Session, entries: List[dict]) -> None:
    value = json.dumps(sorted(entries, key=lambda e: (_network(e).version, _network(e))))
    row = db.query(SystemSetting).filter(SystemSetting.key == EXCLUDED_SENDERS_KEY).first()
    if row:
        row.value = value
    else:
        db.add(SystemSetting(key=EXCLUDED_SENDERS_KEY, value=value))


def _lock(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": EXCLUSIONS_LOCK})


def add(db: Session, value, note, actor: Optional[str]) -> dict:
    network_text = parse_range(value)
    note = str(note or "").strip()
    if len(note) > NOTE_MAX:
        raise ExclusionError(i18n.t("The note is too long ({0} characters at most).", NOTE_MAX))
    if any(not c.isprintable() for c in note):
        raise ExclusionError(i18n.t("The note can only hold one line of text."))
    network = ipaddress.ip_network(network_text)
    try:
        _lock(db)
        entries = load(db)
        for entry in entries:
            existing = _network(entry)
            if existing.version == network.version and existing.overlaps(network):
                raise ExclusionError(i18n.t("{0} is already excluded. Stop excluding it first.", shown_range(entry["range"]))
                                     if existing == network else
                                     i18n.t("{0} overlaps {1}, which is already excluded.", shown_range(network_text),
                                            shown_range(entry["range"])))
        entry = {"range": network_text, "note": note, "added_by": actor,
                 "added_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
        _save(db, entries + [entry])
        db.commit()
    except Exception:
        db.rollback()
        raise
    action_logger.info(f"Action by {actor or 'unknown'}: excluded DMARC sender {network_text}")
    return entry


def remove(db: Session, value, actor: Optional[str]) -> None:
    network_text = parse_range(value)
    try:
        _lock(db)
        entries = load(db)
        kept = [e for e in entries if e["range"] != network_text]
        if len(kept) == len(entries):
            raise ExclusionMissing(network_text)
        _save(db, kept)
        db.commit()
    except Exception:
        db.rollback()
        raise
    action_logger.info(f"Action by {actor or 'unknown'}: stopped excluding DMARC sender {network_text}")


def match(ip_text, entries: List[dict]) -> Optional[dict]:
    if not entries:
        return None
    try:
        address = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    for entry in entries:
        if address in _network(entry):
            return entry
    return None


def matching(ip_texts: Iterable[str], entries: List[dict]) -> Dict[str, dict]:
    if not entries:
        return {}
    found = {}
    for ip in ip_texts:
        entry = match(ip, entries)
        if entry is not None:
            found[ip] = entry
    return found


def excluded_ips(db: Session, entries: List[dict], *filters) -> List[str]:
    if not entries:
        return []
    rows = db.query(DMARCRecord.source_ip).join(
        DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id
    ).filter(*filters).distinct()
    return sorted(matching((ip for (ip,) in rows), entries))


def counted(excluded: List[str]):
    return DMARCRecord.source_ip.notin_(excluded) if excluded else true()
