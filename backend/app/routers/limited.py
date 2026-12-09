import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any, List, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy import and_, func, literal, or_, select, text, true, String
from starlette.concurrency import run_in_threadpool

from .. import i18n
from ..app_time import app_tz, utc_naive
from ..correlation import occurrence_for, queue_occurrences
from ..mailcow_api import mailcow_api
from ..database import SessionLocal
from ..models import AliasStatistics, MailboxStatistics, MessageCorrelation, RawServiceLog, RspamdLog
from ..services import entity_values, excluded_addresses, mail_scope
from ..services.dovecot_parser import (dovecot_line_user, parse_dovecot_message, pick_worst_verdict,
                                       resolve_session_verdicts)
from ..user_access import NOT_PERMITTED
from ..utils import format_datetime_for_api as format_datetime_utc

STATUSES = ("delivered", "deferred", "bounced", "rejected", "spam", "discarded")
NOT_FOUND = "Message not found"
FILTER_REFUSED = i18n.mark("This filter is not available for your account.")
DETAILS_UNAVAILABLE = i18n.mark("The details of this message are not available.")
QUARANTINE_FIELDS = ("subject", "sender", "rcpt", "score", "action", "virus_flag", "created")
DOVECOT_BEFORE = timedelta(minutes=5)
DOVECOT_AFTER = timedelta(hours=6)
SASL_LOGIN = re.compile(r"\bsasl_username=([^,\s]+)")


def scope(principal) -> mail_scope.Scope:
    return mail_scope.scope_of(principal.limit_to)


def without_jit(db) -> None:
    db.execute(text("SET LOCAL jit = off"))


def refuse_filters(*values) -> None:
    if any(value not in (None, False, "") for value in values):
        raise HTTPException(status_code=422, detail=i18n.t(FILTER_REFUSED))


def _like(term: str):
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return func.lower(literal(f"%{escaped}%", String))


def _filters(mail, search: Optional[str], address: Optional[str]) -> list:
    conditions = []
    if isinstance(search, str) and search.strip():
        term = _like(search.strip())
        conditions.append(or_(func.lower(mail.c.subject).like(term, escape="\\"),
                              func.lower(mail.c.sender).like(term, escape="\\")))
    forms = _address_forms(address)
    if forms is not None:
        conditions.append(mail.c.address.in_(forms))
    return conditions


def _row(row) -> dict:
    return {
        "key": row.key, "time": format_datetime_utc(row.time), "role": row.role, "address": row.address,
        "sender": row.sender, "subject": row.subject, "score": row.score, "action": row.action,
        "status": row.status, "recipient_count": row.recipient_count,
    }


def messages(db, principal, page: int, limit: int, search, status, start, end, address, order: str) -> dict:
    without_jit(db)
    mail = mail_scope.annotated(scope(principal), start, end, every_status=bool(status))
    conditions = _filters(mail, search, address)
    if status:
        conditions.append(mail.c.status == status)
    ordering = (mail.c.time.asc(), mail.c.key.asc()) if order == "asc" else (mail.c.time.desc(), mail.c.key.desc())
    found = db.execute(select(mail, func.count().over().label("total")).where(*conditions).order_by(
        *ordering).offset((page - 1) * limit).limit(limit)).all()
    total = found[0].total if found else (
        db.execute(select(func.count()).select_from(mail).where(*conditions)).scalar() if page > 1 else 0)
    return {"total": total, "page": page, "limit": limit, "pages": math.ceil(total / limit) if total else 0,
            "data": [_row(row) for row in found]}


def facets(db, principal, search, status, start, end, ranges, address) -> dict:
    without_jit(db)
    mail = mail_scope.annotated(scope(principal), None if ranges else start, None if ranges else end, every_status=True)
    in_range = and_(true(), *([mail.c.time >= start] if start else []), *([mail.c.time <= end] if end else []))
    chosen = mail.c.status == status if status else true()
    counts = {("status", "all"): in_range}
    for value in STATUSES:
        counts[("status", value)] = and_(in_range, mail.c.status == value)
    if ranges:
        counts[("time", "all")] = chosen
        for name, at in ranges:
            counts[("time", name)] = and_(chosen, mail.c.time >= at)
    keys = list(counts)
    values = db.execute(select(*[func.count().filter(counts[key]) for key in keys]).where(
        *_filters(mail, search, address))).one()
    result: dict = {}
    for (group, name), count in zip(keys, values):
        result.setdefault(group, {})[name] = count
    return result


@dataclass(frozen=True)
class OpenedMessage:
    row: Any
    scan: Optional[RspamdLog]
    leg: Optional[MessageCorrelation]
    sent: bool
    scope: mail_scope.Scope


def opened_message(db, principal, key: str) -> OpenedMessage:
    second = mail_scope.key_second(key)
    if second is None:
        raise HTTPException(status_code=404, detail=i18n.t(NOT_FOUND))
    without_jit(db)
    own = scope(principal)
    mail = mail_scope.annotated(own, *mail_scope.second_bounds(second))
    target = next((row for row in db.execute(select(mail)).all() if row.key == key), None)
    if target is None:
        raise HTTPException(status_code=404, detail=i18n.t(NOT_FOUND))
    scan = db.get(RspamdLog, target.scan_id) if target.scan_id else None
    if target.leg_id:
        leg = db.get(MessageCorrelation, target.leg_id)
    else:
        legs = db.query(MessageCorrelation).filter(MessageCorrelation.rspamd_log_id == scan.id).limit(2).all() \
            if scan else []
        leg = legs[0] if len(legs) == 1 else None
    sent = bool(scan and scan.user and scan.user.lower() != "unknown"
                and mail_scope.owned_addresses(db, own, [scan.user], exact=True))
    return OpenedMessage(target, scan, leg, sent, own)


def _delivery(line) -> Tuple[Optional[str], Optional[str]]:
    message = line.message or ""
    to = re.match(mail_scope.TO_PATTERN, message)
    orig_to = re.match(mail_scope.ORIG_TO_PATTERN, message)
    return (to.group(1).lower() if to else None), (orig_to.group(1).lower() if orig_to else None)


def _queue_login(line) -> Optional[str]:
    found = SASL_LOGIN.search(line.message or "")
    return found.group(1).lower() if found else None


def shown_lines(db, opened: OpenedMessage) -> list:
    leg, message_id = opened.leg, opened.row.message_id
    if leg is None or not leg.queue_id:
        return []
    occurrence = occurrence_for(queue_occurrences(db, leg.queue_id), message_id, strict=True)
    if occurrence is None or occurrence.message_ids != {message_id}:
        return []
    lines = excluded_addresses.visible_postfix_lines(sorted(occurrence.lines, key=lambda line: (line.time, line.id)))
    if opened.sent:
        login = opened.scan.user.lower()
        return lines if any(_queue_login(line) == login for line in lines) else []
    deliveries = {line.id: _delivery(line) for line in lines}
    own_to = mail_scope.owned_addresses(db, opened.scope, [to for to, _ in deliveries.values()])
    own_orig_to = mail_scope.owned_addresses(db, opened.scope, [orig for _, orig in deliveries.values()], exact=True)
    kept = [line for line in lines if (
        "to=<" not in (line.message or "") if deliveries[line.id] == (None, None)
        else deliveries[line.id][0] in own_to or deliveries[line.id][1] in own_orig_to)]
    return kept if any(deliveries[line.id] != (None, None) for line in kept) else []


def without_queue_id(line) -> SimpleNamespace:
    message = line.message or ""
    prefix = f"{line.queue_id}: " if line.queue_id else None
    return SimpleNamespace(
        time=line.time, program=line.program, priority=line.priority, queue_id=line.queue_id,
        message=message[len(prefix):] if prefix and message.startswith(prefix) else message,
        status=line.status, relay=line.relay, delay=line.delay, dsn=line.dsn, recipient=line.recipient)


def shown_recipients(db, opened: OpenedMessage, lines: list) -> List[str]:
    listed = list(opened.scan.recipients_smtp or []) if opened.scan and isinstance(
        opened.scan.recipients_smtp, list) else []
    found = list(dict.fromkeys(a.lower() for a in (listed or [line.recipient for line in lines])
                               if isinstance(a, str) and a))
    if opened.sent:
        return found
    own = mail_scope.owned_addresses(db, opened.scope, found)
    return list(dict.fromkeys([opened.row.address] + [a for a in found if a in own]))


def _log_verdict(event) -> Optional[str]:
    if event is None:
        return None
    return "discarded" if event["verdict"] == "discard_pending" else event["verdict"]


def dovecot_outcome(db, opened: OpenedMessage) -> Optional[dict]:
    message_id, around = opened.row.message_id, opened.row.time
    escaped = message_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = db.query(RawServiceLog).filter(
        RawServiceLog.service == "dovecot",
        RawServiceLog.time >= around - DOVECOT_BEFORE,
        RawServiceLog.time <= around + DOVECOT_AFTER,
        RawServiceLog.raw_data["message"].astext.like(f"%msgid=<{escaped}>%", escape="\\"),
    ).order_by(RawServiceLog.time).all()
    found = []
    for row in rows:
        message = (row.raw_data or {}).get("message")
        event, user = parse_dovecot_message(message), dovecot_line_user(message)
        if (event is None or event["message_id"] == message_id) and not excluded_addresses.is_listed(user):
            found.append((row, message, user, event))
    own = mail_scope.owned_addresses(db, opened.scope, [user for _, _, user, _ in found])
    kept = [(row, message, event) for row, message, user, event in found if (user or "").lower() in own]
    if not kept:
        return None
    resolved = resolve_session_verdicts(
        [dict(event, time=row.time) for row, _, event in kept if event and event["verdict"]])
    status = pick_worst_verdict([event["verdict"] for event in resolved])
    winner = next((event for event in reversed(resolved) if event["verdict"] == status), {})
    return {
        "status": status, "mailbox": winner.get("mailbox"), "detail": winner.get("detail"),
        "logs": [{
            "time": format_datetime_utc(row.time), "priority": (row.raw_data or {}).get("priority"),
            "message": message,
            "verdict": _log_verdict(event),
            "recipient": event["recipient"] if event else None, "mailbox": event["mailbox"] if event else None,
        } for row, message, event in kept],
    }


def shown_symbols(opened: OpenedMessage) -> Optional[dict]:
    symbols = opened.scan.symbols if isinstance(opened.scan.symbols, dict) else None
    if opened.sent or symbols is None:
        return symbols
    return {name: {k: v for k, v in symbol.items() if k != "options"} if isinstance(symbol, dict) else symbol
            for name, symbol in symbols.items()}


def _owned_items(principal, items: List[dict]) -> List[dict]:
    db = SessionLocal()
    try:
        owned = mail_scope.owned_indexes(db, scope(principal), [item.get("rcpt") for item in items])
    finally:
        db.close()
    return [item for i, item in enumerate(items) if i in owned]


async def quarantine(principal, items: List[dict]) -> dict:
    owned = await run_in_threadpool(_owned_items, principal, items)
    data = [{"id": str(item.get("id")), **{field: item.get(field) for field in QUARANTINE_FIELDS}} for item in owned]
    return {"total": len(data), "data": data}


async def _owned_quarantine(principal, items: List[dict]) -> dict:
    return {str(item.get("id")): item for item in await run_in_threadpool(_owned_items, principal, items)}


async def check_quarantine_items(principal, ids: List[str]) -> None:
    owned = await _owned_quarantine(principal, await mailcow_api.get_quarantine())
    if not all(item_id in owned for item_id in ids):
        raise HTTPException(status_code=403, detail=NOT_PERMITTED)


async def quarantine_details(principal, item_id: str, items: List[dict]) -> dict:
    owned = await _owned_quarantine(principal, items)
    item = owned.get(item_id)
    if item is None:
        raise HTTPException(status_code=404, detail=i18n.t(NOT_FOUND))
    details = await mailcow_api.get_quarantine_details(item_id)
    rcpt = (item.get("rcpt") or "").strip().lower() if isinstance(item.get("rcpt"), str) else ""
    smtp = [r for r in (details.get("recipients") or []) if isinstance(r, dict) and r.get("type") == "smtp"] \
        if isinstance(details, dict) and isinstance(details.get("recipients"), list) else []
    if not rcpt or len(smtp) != 1 or not isinstance(smtp[0].get("address"), str) \
            or smtp[0]["address"].strip().lower() != rcpt:
        raise HTTPException(status_code=502, detail=i18n.t(DETAILS_UNAVAILABLE))
    symbols = details.get("symbols") if isinstance(details.get("symbols"), list) else []
    return {
        "subject": details.get("subject"), "env_from": details.get("env_from"),
        "header_from": details.get("header_from"), "rcpt": item.get("rcpt"), "created": item.get("created"),
        "recipients": [{"type": r.get("type"), "address": r.get("address")}
                       for r in details["recipients"] if isinstance(r, dict) and r.get("type") != "bcc"],
        "score": details.get("score"), "action": details.get("action"),
        "symbols": [{k: v for k, v in symbol.items() if k != "options"}
                    for symbol in symbols if isinstance(symbol, dict)],
        "fuzzy_hashes": details.get("fuzzy_hashes"),
        "text_plain": details.get("text_plain"), "text_html": details.get("text_html"),
    }


def _bucket(time_column, unit: str):
    if unit == "hour":
        return func.date_trunc("hour", time_column)
    return func.date(func.timezone(app_tz().key, func.timezone("UTC", time_column)))


def _address_forms(username) -> Optional[List[str]]:
    if not (isinstance(username, str) and username.strip()):
        return None
    try:
        return entity_values.address_forms(entity_values.normalize_address(username)[0])
    except entity_values.InvalidValue:
        return [username.strip().lower()]


def _entries(db, principal, domain=None, active_only=False, search=None, username=None) -> List[dict]:
    own = scope(principal)
    mailboxes = db.query(MailboxStatistics).filter(mail_scope.owns(own, MailboxStatistics.username))
    aliases = db.query(AliasStatistics).filter(mail_scope.owns(own, AliasStatistics.alias_address))
    if domain:
        mailboxes = mailboxes.filter(func.lower(MailboxStatistics.domain) == domain.strip().lower())
        aliases = aliases.filter(func.lower(AliasStatistics.domain) == domain.strip().lower())
    if active_only:
        mailboxes = mailboxes.filter(MailboxStatistics.active.is_(True))
        aliases = aliases.filter(AliasStatistics.active.is_(True))
    if isinstance(search, str) and search.strip():
        term = _like(search.strip())
        mailboxes = mailboxes.filter(or_(func.lower(MailboxStatistics.username).like(term, escape="\\"),
                                         func.lower(MailboxStatistics.name).like(term, escape="\\")))
        aliases = aliases.filter(func.lower(AliasStatistics.alias_address).like(term, escape="\\"))
    forms = _address_forms(username)
    if forms is not None:
        mailboxes = mailboxes.filter(func.lower(MailboxStatistics.username).in_(forms))
        aliases = aliases.filter(func.lower(AliasStatistics.alias_address).in_(forms))
    from .mailbox_stats import format_bytes, format_unix_timestamp
    out = []
    for mb in mailboxes.all():
        out.append({
            "kind": "mailbox", "address": mb.username, "domain": mb.domain, "name": mb.name, "active": mb.active,
            "is_catch_all": None, "login_disabled": bool(mb.login_disabled), "quota": float(mb.quota or 0),
            "quota_formatted": format_bytes(mb.quota), "quota_used": float(mb.quota_used or 0),
            "quota_used_formatted": format_bytes(mb.quota_used),
            "percent_in_use": round(float(mb.percent_in_use or 0), 1), "messages_in_mailbox": mb.messages or 0,
            "last_imap_login": format_unix_timestamp(mb.last_imap_login),
            "last_pop3_login": format_unix_timestamp(mb.last_pop3_login),
            "last_smtp_login": format_unix_timestamp(mb.last_smtp_login),
            "last_sogo_login": format_unix_timestamp(mb.last_sogo_login),
            "rl_value": mb.rl_value, "rl_frame": mb.rl_frame,
        })
    for alias in aliases.all():
        out.append({
            "kind": "alias", "address": alias.alias_address, "domain": alias.domain, "name": None,
            "active": alias.active, "is_catch_all": alias.is_catch_all, "login_disabled": None, "quota": None,
            "quota_formatted": None, "quota_used": None, "quota_used_formatted": None, "percent_in_use": None,
            "messages_in_mailbox": None, "last_imap_login": None, "last_pop3_login": None, "last_smtp_login": None,
            "last_sogo_login": None, "rl_value": None, "rl_frame": None,
        })
    return out


def _counts(db, principal, start: datetime, end: datetime, unit: Optional[str]) -> dict:
    rows = mail_scope.owned_rows(scope(principal), utc_naive(start), utc_naive(end))
    grouped = [rows.c.address, rows.c.role] + ([_bucket(rows.c.time, unit)] if unit else [])
    counts: dict = {}
    for row in db.execute(select(*grouped, func.count()).group_by(*grouped)).all():
        address, role = _address_forms(row[0])[0], ("sent" if row[1] == mail_scope.ROLE_SENDER else "received")
        bucket = row[2] if unit else None
        counts.setdefault(address, {}).setdefault(role, {})
        counts[address][role][bucket] = counts[address][role].get(bucket, 0) + row[-1]
    return counts


def _counts_of(counts: dict, address: str) -> dict:
    return counts.get(_address_forms(address)[0], {})


def _with_counts(entries: List[dict], counts: dict) -> None:
    for entry in entries:
        sides = _counts_of(counts, entry["address"])
        entry["sent"] = sum(sides.get("sent", {}).values())
        entry["received"] = sum(sides.get("received", {}).values())
        entry["total"] = entry["sent"] + entry["received"]


_SORTS = {"sent_total": "sent", "received_total": "received", "username": "address", "quota_used": "quota_used"}


def mailbox_stats(db, principal, domain, active_only, hide_zero, search, username, date_range, start, end,
                  sort_by, sort_order, page, page_size) -> dict:
    from .mailbox_stats import _activity_buckets
    without_jit(db)
    unit, buckets = _activity_buckets(start, end)
    counts = _counts(db, principal, start, end, unit)
    entries = _entries(db, principal, domain, active_only, search, username)
    _with_counts(entries, counts)
    field = _SORTS.get(sort_by, "total")
    entries.sort(key=lambda e: (e[field] is None, (e[field] or 0) if field != "address" else e[field].lower()),
                 reverse=sort_order.lower() == "desc")
    if hide_zero:
        entries = [e for e in entries if e["total"] > 0]
    shown = entries[(page - 1) * page_size:page * page_size]
    index = {bucket: i for i, bucket in enumerate(buckets)}
    for entry in shown:
        series = {"sent": [0] * len(buckets), "received": [0] * len(buckets)}
        for side, by_bucket in _counts_of(counts, entry["address"]).items():
            for bucket, count in by_bucket.items():
                if bucket in index:
                    series[side][index[bucket]] += count
        entry["activity"] = series
    keys = [format_datetime_utc(b) for b in buckets] if unit == "hour" else [b.isoformat() for b in buckets]
    return {
        "total": len(entries), "page": page, "page_size": page_size,
        "total_pages": (len(entries) + page_size - 1) // page_size, "date_range": date_range,
        "start_date": format_datetime_utc(start), "end_date": format_datetime_utc(end), "mailboxes": shown,
        "activity_unit": unit, "activity_buckets": keys,
    }


def mailbox_summary(db, principal, date_range, start, end) -> dict:
    without_jit(db)
    entries = _entries(db, principal)
    _with_counts(entries, _counts(db, principal, start, end, None))
    sent = sum(e["sent"] for e in entries)
    received = sum(e["received"] for e in entries)
    last_update = db.query(func.max(MailboxStatistics.updated_at)).filter(
        mail_scope.owns(scope(principal), MailboxStatistics.username)).scalar()
    return {"total_sent": sent, "total_received": received, "total_messages": sent + received,
            "date_range": date_range, "start_date": format_datetime_utc(start), "end_date": format_datetime_utc(end),
            "last_update": format_datetime_utc(last_update)}


def mailbox_domains(db, principal) -> dict:
    counts: dict = {}
    for entry in _entries(db, principal):
        if entry["domain"]:
            counts[entry["domain"]] = counts.get(entry["domain"], 0) + (1 if entry["kind"] == "mailbox" else 0)
    return {"domains": [{"domain": domain, "mailbox_count": counts[domain]} for domain in sorted(counts)]}
