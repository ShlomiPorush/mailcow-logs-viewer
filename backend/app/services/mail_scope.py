import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import (BigInteger, Integer, String, Text, and_, case, cast, exists, false, func, literal, null, or_,
                        select, true, union_all)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, aggregate_order_by
from sqlalchemy.orm import aliased

from .. import i18n
from ..correlation import POSTFIX_DELIVERY_AGENTS
from ..models import MessageCorrelation, PostfixLog, RspamdLog
from . import entity_values, excluded_addresses

MAX_ENTRIES = 100
ROLE_RECIPIENT = "recipient"
ROLE_SENDER = "sender"
ROLE_ALIAS = "alias"
RECEIVED_ROLES = (ROLE_RECIPIENT, ROLE_ALIAS)

_ADDR = r'(?:"(?:[^"\\]|\\.)*"|[^>"])*'
_DELIVERY_REST = r'(?:[a-z_]+=[^,\s<>]*, )*dsn=\d\.\d{1,3}\.\d{1,3}, status=\w+'
TO_PATTERN = r'^[0-9A-F]+: to=<(' + _ADDR + r')>, (?:orig_to=<' + _ADDR + r'>, )?' + _DELIVERY_REST
ORIG_TO_PATTERN = r'^[0-9A-F]+: to=<' + _ADDR + r'>, orig_to=<(' + _ADDR + r')>, ' + _DELIVERY_REST
_DOMAIN_PATTERN = '@([^@]*)$'
_PLUS_PATTERN = r'^([^@+]*)\+[^@]*(@[^@]*)$'
_KEY_SPLIT = "-"


class EntryError(ValueError):
    pass


def _entry_forms(entry: str) -> Tuple[bool, List[str]]:
    if entry.count("@") > 1:
        raise entity_values.InvalidValue(entry)
    if "@" in entry:
        normalized, _ = entity_values.normalize_address(entry)
        return True, [entry, *entity_values.address_forms(normalized)]
    return False, [entry, *entity_values.domain_forms(entity_values.normalize_domain(entry))]


def parse_entries(values: Iterable) -> List[str]:
    entries: List[str] = []
    seen = set()
    for value in values or []:
        entry = value.strip() if isinstance(value, str) else ""
        if not entry:
            continue
        try:
            _, forms = _entry_forms(entry)
        except entity_values.InvalidValue:
            raise EntryError(i18n.t("{0} is not an email address or a domain. Enter one such as alice@example.com "
                                    "or example.com.", entry[:80]))
        if forms[1] not in seen:
            seen.add(forms[1])
            entries.append(entry)
    if len(entries) > MAX_ENTRIES:
        raise EntryError(i18n.t("Enter at most {0} addresses and domains.", MAX_ENTRIES))
    return entries


def stored_entries(stored: Optional[str]) -> Optional[Tuple[str, ...]]:
    try:
        entries = parse_entries((stored or "").split())
    except EntryError:
        return None
    return tuple(entries) or None


def own_address(claim) -> Optional[str]:
    if not isinstance(claim, str) or "@" not in claim:
        return None
    try:
        entries = parse_entries([claim])
    except EntryError:
        return None
    return entries[0] if len(entries) == 1 else None


def list_key(entries: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(sorted(entries)).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Scope:
    addresses: Tuple[str, ...]
    domains: Tuple[str, ...]


def scope_of(entries: Sequence[str]) -> Scope:
    addresses: List[str] = []
    domains: List[str] = []
    for entry in entries or ():
        try:
            is_address, forms = _entry_forms(entry)
        except entity_values.InvalidValue:
            continue
        (addresses if is_address else domains).extend(forms)
    return Scope(tuple(dict.fromkeys(addresses)), tuple(dict.fromkeys(domains)))


def _lowered(values: Sequence[str]):
    return [func.lower(literal(value, String)) for value in values]


def owns(scope: Scope, column):
    conditions = []
    if scope.addresses:
        conditions.append(func.lower(column).in_(_lowered(scope.addresses)))
    if scope.domains:
        conditions.append(func.lower(func.substring(column, _DOMAIN_PATTERN)).in_(_lowered(scope.domains)))
    return or_(*conditions) if conditions else false()


def _plus_free(column):
    return func.regexp_replace(func.lower(column), _PLUS_PATTERN, r'\1\2')


def _owns_named(scope: Scope, column):
    return or_(owns(scope, column), owns(scope, _plus_free(column)))


def _names(column, plus_free_address):
    return _plus_free(column) == plus_free_address


def _array(column):
    return case((func.jsonb_typeof(column) == "array", column), else_=cast(literal("[]"), JSONB))


def _elements(column, name: str):
    return func.jsonb_array_elements_text(_array(column)).table_valued("value").render_derived(name=name)


def _delivery_agent(model):
    return or_(*[model.program.like(f"%/{agent}") for agent in POSTFIX_DELIVERY_AGENTS])


def delivery_to(model):
    return func.substring(model.message, TO_PATTERN)


def delivery_orig_to(model):
    return func.substring(model.message, ORIG_TO_PATTERN)


def _mentions(scope: Scope, column):
    domains = {form.rpartition("@")[2] for form in scope.addresses} | set(scope.domains)
    patterns = [func.lower(literal(f"%@{domain}>%", String)) for domain in sorted(domains) if domain]
    return or_(*[func.lower(column).like(pattern) for pattern in patterns]) if patterns else false()


def latest_line(message_id, address, with_dsn: bool = False):
    leg = aliased(MessageCorrelation)
    line = aliased(PostfixLog)
    to, orig_to = delivery_to(line), delivery_orig_to(line)
    named = _plus_free(address)
    ids = _elements(leg.postfix_log_ids, "leg_ids")
    shown = case((line.status == "sent", "delivered"), else_=line.status)
    latest = [func.array_agg(aggregate_order_by(column, line.time.desc(), line.id.desc()))[1].label(name)
              for name, column in ([("status", shown), ("dsn", line.dsn)] if with_dsn else [("status", shown)])]
    return select(*latest).select_from(leg).join(ids, true()).join(line, line.id == cast(ids.c.value, Integer)).where(
        message_id.isnot(None), message_id != "", leg.message_id == message_id,
        excluded_addresses.correlation_visible(leg), _delivery_agent(line), line.message.like("%: to=<%"),
        or_(_names(to, named), _names(orig_to, named)), excluded_addresses.postfix_line_visible(line))


def outcome(line_status, action):
    return func.coalesce(line_status, case((action == "reject", "rejected")))


def _bounds(column, start, end) -> list:
    out = []
    if start is not None:
        out.append(column >= start)
    if end is not None:
        out.append(column <= end)
    return out


def _row(role, scan_id, message_id, time, address, sender, subject, score, action, recipient_count):
    return (literal(role, String).label("role"), cast(scan_id, Integer).label("scan_id"),
            cast(message_id, String).label("message_id"), time.label("time"), cast(address, String).label("address"),
            cast(sender, String).label("sender"), cast(subject, Text).label("subject"),
            cast(score, RspamdLog.score.type).label("score"), cast(action, String).label("action"),
            cast(recipient_count, Integer).label("recipient_count"))


def _recipient_rows(scope: Scope, start, end):
    scan = aliased(RspamdLog)
    rcpt = _elements(scan.recipients_smtp, "rcpt")
    return select(*_row(ROLE_RECIPIENT, scan.id, scan.message_id, scan.time, func.lower(rcpt.c.value),
                        scan.sender_smtp, scan.subject, scan.score, scan.action, null())).select_from(scan).join(
        rcpt, true()).where(owns(scope, rcpt.c.value), excluded_addresses.rspamd_visible(scan),
                            *_bounds(scan.time, start, end)).distinct()


def _sender_rows(scope: Scope, start, end):
    scan = aliased(RspamdLog)
    return select(*_row(ROLE_SENDER, scan.id, scan.message_id, scan.time, func.lower(scan.user), scan.sender_smtp,
                        scan.subject, scan.score, scan.action, func.jsonb_array_length(_array(scan.recipients_smtp)))
                  ).where(scan.user.isnot(None), func.lower(scan.user) != "unknown", owns(scope, scan.user),
                          excluded_addresses.rspamd_visible(scan), *_bounds(scan.time, start, end))


def _scan_lists(scan, addresses, scope: Optional[Scope] = None):
    rcpt = _elements(scan.recipients_smtp, "scan_rcpt")
    listed = or_(*[and_(address.isnot(None),
                        func.lower(rcpt.c.value).in_([func.lower(address), _plus_free(address)]))
                   for address in addresses])
    return exists(select(literal(1)).select_from(rcpt).where(
        listed, owns(scope, rcpt.c.value) if scope is not None else true()))


def _alias_rows(scope: Scope, start, end):
    line = aliased(PostfixLog)
    candidates = select(line.id, line.queue_id, line.time, delivery_to(line).label("to"),
                        delivery_orig_to(line).label("orig_to")).where(
        _delivery_agent(line), line.message.like("%: to=<%"), _mentions(scope, line.message),
        *_bounds(line.time, start, end), excluded_addresses.postfix_line_visible(line),
    ).cte("alias_candidates").prefix_with("MATERIALIZED")
    to, orig_to = candidates.c.to, candidates.c.orig_to
    leg = aliased(MessageCorrelation)
    scan = aliased(RspamdLog)
    named = case((_owns_named(scope, to), func.lower(to)), else_=func.lower(orig_to))
    linked = and_(scan.id.isnot(None), _scan_lists(scan, [func.coalesce(orig_to, to)]))
    covered = and_(scan.id.isnot(None), _scan_lists(scan, [to, orig_to], scope))
    per_line = select(
        leg.id.label("leg_id"), leg.message_id.label("message_id"), candidates.c.time.label("time"),
        named.label("address"), scan.id.label("scan_id"), linked.label("linked"),
    ).select_from(candidates).join(
        leg, and_(leg.queue_id == candidates.c.queue_id,
                  leg.postfix_log_ids.op("@>")(func.to_jsonb(candidates.c.id)))
    ).outerjoin(scan, scan.id == leg.rspamd_log_id).where(
        to.isnot(None), or_(_owns_named(scope, to), _owns_named(scope, orig_to)),
        excluded_addresses.correlation_visible(leg), or_(scan.id.is_(None), excluded_addresses.rspamd_visible(scan)),
        ~covered,
    ).subquery("alias_lines")
    grouped = select(
        per_line.c.leg_id, per_line.c.message_id, per_line.c.address, per_line.c.scan_id,
        func.min(per_line.c.time).label("time"), func.bool_or(per_line.c.linked).label("linked"),
    ).group_by(per_line.c.leg_id, per_line.c.message_id, per_line.c.address, per_line.c.scan_id).subquery("alias_legs")
    shown = aliased(RspamdLog)
    on = grouped.c.linked
    return select(*_row(ROLE_ALIAS, case((on, shown.id)), grouped.c.message_id, grouped.c.time, grouped.c.address,
                        case((on, shown.sender_smtp)), case((on, shown.subject)), case((on, shown.score)),
                        case((on, shown.action)), null())).select_from(grouped).outerjoin(
        shown, shown.id == grouped.c.scan_id)


def owned_rows(scope: Scope, start=None, end=None):
    return union_all(_recipient_rows(scope, start, end), _sender_rows(scope, start, end),
                     _alias_rows(scope, start, end)).subquery("owned")


def row_key(rows):
    basis = func.concat_ws("|", rows.c.role, func.coalesce(rows.c.message_id, ""), cast(rows.c.time, String),
                           rows.c.address)
    digest = func.left(func.encode(func.sha256(func.convert_to(basis, "UTF8")), "hex"), 32)
    epoch = cast(func.floor(func.extract("epoch", rows.c.time)), BigInteger)
    return func.concat(cast(epoch, String), _KEY_SPLIT, digest)


def annotated(scope: Scope, start=None, end=None, every_status: bool = False):
    rows = owned_rows(scope, start, end)
    status = case((rows.c.role == ROLE_SENDER, null()),
                  else_=outcome(latest_line(rows.c.message_id, rows.c.address).scalar_subquery(), rows.c.action))
    mail = select(rows, status.label("status"), row_key(rows).label("key"))
    return mail.cte("mail").prefix_with("MATERIALIZED") if every_status else mail.subquery("mail")


def key_second(key) -> Optional[datetime]:
    if not isinstance(key, str) or len(key) > 60:
        return None
    epoch, split, digest = key.partition(_KEY_SPLIT)
    if not split or not epoch.isdigit() or len(epoch) > 12 or len(digest) != 32 \
            or any(c not in "0123456789abcdef" for c in digest):
        return None
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def second_bounds(second: datetime) -> Tuple[datetime, datetime]:
    return second, second + timedelta(microseconds=999999)


def owned_indexes(db, scope: Scope, values: Sequence) -> set:
    texts = [v if isinstance(v, str) else "" for v in values]
    if not texts:
        return set()
    table = func.unnest(cast(literal(texts, ARRAY(Text)), ARRAY(Text))).table_valued(
        "value", with_ordinality="position").render_derived(name="given")
    return {position - 1 for (position,) in db.execute(
        select(table.c.position).where(owns(scope, table.c.value))).all()}


def address_outcomes(db, message_id: Optional[str], action: Optional[str], addresses: Iterable[str]) -> List[dict]:
    out = []
    for address in addresses:
        latest = latest_line(literal(message_id, String), literal(address, String), with_dsn=True).subquery()
        status, dsn = db.execute(select(outcome(latest.c.status, literal(action, String)), latest.c.dsn)).one()
        out.append({"address": address, "status": status, "dsn": dsn})
    return out


def scan_recipients(db, scan_id: int) -> List[str]:
    scan = aliased(RspamdLog)
    rcpt = _elements(scan.recipients_smtp, "rcpt")
    found = db.execute(select(func.lower(rcpt.c.value)).select_from(scan).join(rcpt, true()).where(
        scan.id == scan_id)).scalars().all()
    return list(dict.fromkeys(found))
