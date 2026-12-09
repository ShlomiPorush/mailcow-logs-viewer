import hashlib
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import (Integer, String, Text, and_, case, cast, exists, false, func, literal, null, or_, select, true,
                        union_all)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import aliased

from .. import i18n
from ..correlation import POSTFIX_DELIVERY_AGENTS
from ..models import (POSTFIX_ALIAS_LINE, PLUS_TAG_PATTERN, MessageCorrelation, PostfixLog, RspamdLog, address_domain,
                      plus_free_address)
from . import entity_values, excluded_addresses

MAX_ENTRIES = 100
ROLE_RECIPIENT = "recipient"
ROLE_SENDER = "sender"
ROLE_ALIAS = "alias"

_ADDR = r'(?:"(?:[^"\\]|\\.)*"|[^>"])*'
_DELIVERY_REST = r'(?:[a-z_]+=[^,\s<>]*, )*dsn=\d\.\d{1,3}\.\d{1,3}, status=\w+'
TO_PATTERN = r'^[0-9A-F]+: to=<(' + _ADDR + r')>, (?:orig_to=<' + _ADDR + r'>, )?' + _DELIVERY_REST
ORIG_TO_PATTERN = r'^[0-9A-F]+: to=<' + _ADDR + r'>, orig_to=<(' + _ADDR + r')>, ' + _DELIVERY_REST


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
        conditions.append(address_domain(column).in_(_lowered(scope.domains)))
    return or_(*conditions) if conditions else false()


def owns_recipient(scope: Scope, column):
    return or_(owns(scope, column), owns(scope, plus_free_address(column)))


def _indexed_recipient_key(scope: Scope, column):
    keys = []
    if scope.addresses:
        keys.append(plus_free_address(column).in_([plus_free_address(literal(a, String)) for a in scope.addresses]))
    if scope.domains:
        keys.append(address_domain(column).in_(_lowered(scope.domains)))
    return or_(*keys) if keys else false()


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


def sent_by(scope: Scope):
    scan = aliased(RspamdLog)
    return exists(select(literal(1)).select_from(scan).where(
        scan.id == MessageCorrelation.rspamd_log_id, scan.user.isnot(None), func.lower(scan.user) != "unknown",
        owns(scope, scan.user)))


def _scan_recipients(scan, name: str):
    return func.jsonb_array_elements_text(_array(scan.recipients_smtp)).table_valued(
        "value", with_ordinality="position").render_derived(name=name)


def _own_delivery(scope: Scope, line):
    return and_(_delivery_agent(line), line.message.like("%: to=<%"), excluded_addresses.postfix_line_visible(line),
                or_(owns(scope, plus_free_address(delivery_to(line))), owns(scope, delivery_orig_to(line))))


def owned_leg(scope: Scope, leg=MessageCorrelation):
    scan = aliased(RspamdLog)
    rcpt = _scan_recipients(scan, "owned_rcpt")
    owned_scans = select(scan.id).where(or_(
        and_(scan.user.isnot(None), func.lower(scan.user) != "unknown", owns(scope, scan.user)),
        exists(select(literal(1)).select_from(rcpt).where(owns(scope, rcpt.c.value)))))
    return or_(leg.rspamd_log_id.in_(owned_scans), leg.id.in_(union_all(
        _legs_delivered(scope, lambda line: and_(line.recipient.isnot(None), _indexed_recipient_key(scope, line.recipient),
                                                 owns_recipient(scope, line.recipient))),
        _legs_delivered(scope, lambda line: and_(line.message.like(POSTFIX_ALIAS_LINE),
                                                 owns(scope, delivery_orig_to(line))))).subquery().select()))


def _legs_delivered(scope: Scope, named):
    line = aliased(PostfixLog)
    holder = aliased(MessageCorrelation)
    return select(holder.id).select_from(line).join(holder, and_(
        holder.queue_id == line.queue_id, holder.postfix_log_ids.op("@>")(func.to_jsonb(line.id)))).where(
        named(line), _own_delivery(scope, line))


def owned_leg_addresses(db, scope: Scope, leg_ids: Iterable[int]) -> Dict[int, List[str]]:
    ids = sorted({i for i in leg_ids if isinstance(i, int)})
    if not ids:
        return {}
    leg = aliased(MessageCorrelation)
    scan = aliased(RspamdLog)
    rcpt = _scan_recipients(scan, "rcpt")
    listed = db.execute(select(leg.id, rcpt.c.value).select_from(leg).join(scan, scan.id == leg.rspamd_log_id).join(
        rcpt, true()).where(leg.id.in_(ids), owns(scope, rcpt.c.value)).order_by(leg.id, rcpt.c.position)).all()
    line = aliased(PostfixLog)
    line_ids = _elements(leg.postfix_log_ids, "line_ids")
    orig_to = delivery_orig_to(line)
    delivered = db.execute(select(leg.id, case((owns(scope, orig_to), orig_to), else_=delivery_to(line))).select_from(
        leg).join(line_ids, true()).join(line, line.id == cast(line_ids.c.value, Integer)).where(
        leg.id.in_(ids), _own_delivery(scope, line)).order_by(leg.id, line.time, line.id)).all()
    found: Dict[int, List[str]] = {}
    for leg_id, address in [*listed, *delivered]:
        if isinstance(address, str) and address.lower() not in found.setdefault(leg_id, []):
            found[leg_id].append(address.lower())
    return found


def _bounds(column, start, end) -> list:
    out = []
    if start is not None:
        out.append(column >= start)
    if end is not None:
        out.append(column <= end)
    return out


def _has_message_id(scan):
    return scan.message_id != ""


def _row(role, scan_id, message_id, time, address, sender, subject, score, action, recipient_count, leg_id=None):
    return (cast(leg_id, Integer).label("leg_id"), literal(role, String).label("role"),
            cast(scan_id, Integer).label("scan_id"), cast(message_id, String).label("message_id"), time.label("time"), cast(address, String).label("address"),
            cast(sender, String).label("sender"), cast(subject, Text).label("subject"),
            cast(score, RspamdLog.score.type).label("score"), cast(action, String).label("action"),
            cast(recipient_count, Integer).label("recipient_count"))


def _recipient_rows(scope: Scope, start, end):
    scan = aliased(RspamdLog)
    rcpt = _elements(scan.recipients_smtp, "rcpt")
    return select(*_row(ROLE_RECIPIENT, scan.id, scan.message_id, scan.time, func.lower(rcpt.c.value),
                        scan.sender_smtp, scan.subject, scan.score, scan.action, null())).select_from(scan).join(
        rcpt, true()).where(owns(scope, rcpt.c.value), _has_message_id(scan), excluded_addresses.rspamd_visible(scan),
                            *_bounds(scan.time, start, end)).distinct()


def _sender_rows(scope: Scope, start, end):
    scan = aliased(RspamdLog)
    return select(*_row(ROLE_SENDER, scan.id, scan.message_id, scan.time, func.lower(scan.user), scan.sender_smtp,
                        scan.subject, scan.score, scan.action, func.jsonb_array_length(_array(scan.recipients_smtp)))
                  ).where(scan.user.isnot(None), func.lower(scan.user) != "unknown", owns(scope, scan.user),
                          _has_message_id(scan), excluded_addresses.rspamd_visible(scan),
                          *_bounds(scan.time, start, end))


def _scan_lists(scan, addresses):
    rcpt = _elements(scan.recipients_smtp, "scan_rcpt")
    listed = or_(*[and_(address.isnot(None),
                        func.lower(rcpt.c.value).in_([func.lower(address), plus_free_address(address)]))
                   for address in addresses])
    return exists(select(literal(1)).select_from(rcpt).where(listed))


def _scan_has(scan, address):
    rcpt = _elements(scan.recipients_smtp, "scan_has")
    return exists(select(literal(1)).select_from(rcpt).where(func.lower(rcpt.c.value) == address))


def _alias_rows(scope: Scope, start, end):
    line = aliased(PostfixLog)
    candidates = select(line.id, line.queue_id, line.time, delivery_to(line).label("to"),
                        delivery_orig_to(line).label("orig_to")).where(
        line.message.like(POSTFIX_ALIAS_LINE), _delivery_agent(line), *_bounds(line.time, start, end),
        excluded_addresses.postfix_line_visible(line),
    ).cte("alias_candidates").prefix_with("MATERIALIZED")
    to, orig_to = candidates.c.to, candidates.c.orig_to
    leg = aliased(MessageCorrelation)
    scan = aliased(RspamdLog)
    named = case((owns(scope, to), func.lower(to)), else_=func.lower(orig_to))
    linked = and_(scan.id.isnot(None), _scan_lists(scan, [orig_to]))
    covered = and_(scan.id.isnot(None), _scan_has(scan, named))
    per_line = select(
        leg.id.label("leg_id"), leg.message_id.label("message_id"), candidates.c.time.label("time"),
        named.label("address"), scan.id.label("scan_id"), linked.label("linked"),
    ).select_from(candidates).join(
        leg, and_(leg.queue_id == candidates.c.queue_id,
                  leg.postfix_log_ids.op("@>")(func.to_jsonb(candidates.c.id)))
    ).outerjoin(scan, scan.id == leg.rspamd_log_id).where(
        orig_to.isnot(None), or_(owns(scope, to), owns(scope, orig_to)),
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
                        case((on, shown.action)), null(), grouped.c.leg_id)).select_from(grouped).outerjoin(
        shown, shown.id == grouped.c.scan_id)


def owned_rows(scope: Scope, start=None, end=None):
    return union_all(_recipient_rows(scope, start, end), _sender_rows(scope, start, end),
                     _alias_rows(scope, start, end)).subquery("owned")


def owned_indexes(db, scope: Scope, values: Sequence) -> set:
    texts = [v if isinstance(v, str) else "" for v in values]
    if not texts:
        return set()
    table = func.unnest(cast(literal(texts, ARRAY(Text)), ARRAY(Text))).table_valued(
        "value", with_ordinality="position").render_derived(name="given")
    return {position - 1 for (position,) in db.execute(
        select(table.c.position).where(owns(scope, table.c.value))).all()}


def plus_free(address: str) -> str:
    return re.sub(PLUS_TAG_PATTERN, r"\1\2", address.lower())


def owned_addresses(db, scope: Scope, values: Iterable, exact: bool = False) -> set:
    given = list(dict.fromkeys(v.lower() for v in values if isinstance(v, str) and v))
    forms = given if exact else given + [plus_free(v) for v in given]
    return {given[i % len(given)] for i in owned_indexes(db, scope, forms)}
