import logging
from fastapi import APIRouter, Depends, Query, HTTPException, Request
from sqlalchemy.orm import Session, aliased
from sqlalchemy import Integer, and_, case, cast, desc, exists, func, literal, or_, select, true, tuple_
from datetime import datetime, timedelta, timezone
import re
from types import SimpleNamespace
from typing import List, Optional

from .. import i18n
from ..database import get_db
from ..models import MessageCorrelation, PostfixLog, RspamdLog, NetfilterLog, RawServiceLog
from ..correlation import derive_final_status, rspamd_marks_spam, shown_postfix_lines
from ..config import settings
from ..app_time import range_bound
from ..services import entity_values, excluded_addresses, mail_scope, written_recipients
from ..services.message_recipients import (legs_recipients, listed_recipients, resolve_recipients,
                                           union_recipients, written_address)
from ..services.dovecot_parser import dovecot_line_user, parse_dovecot_message
from ..utils import internal_error, format_datetime_for_api as format_datetime_utc, RangeStart, RangeEnd
from ..api_models import Invalid, documented
from ..api_models.messages import (MessageDetailsResponse, MessageFacetsResponse, MessageListResponse,
                                   NewMessagesResponse, NoMessageIdListResponse)
from ..services import no_message_id
from ..agent_access.scopes import READ
from ..user_access import caller_may, limited_viewer
from . import limited

logger = logging.getLogger(__name__)

router = APIRouter()

DOVECOT_LOOKUP_WINDOW = timedelta(hours=6)


def _get_dovecot_logs(
    db: Session,
    correlation: MessageCorrelation,
    single_leg: bool = True
) -> list:
    if not correlation.message_id or not correlation.first_seen:
        return []

    escaped = (
        correlation.message_id
        .replace('\\', '\\\\')
        .replace('%', '\\%')
        .replace('_', '\\_')
    )

    window_start = correlation.first_seen - timedelta(minutes=5)
    rows = db.query(RawServiceLog).filter(
        RawServiceLog.service == 'dovecot',
        RawServiceLog.time >= window_start,
        RawServiceLog.time <= correlation.first_seen + DOVECOT_LOOKUP_WINDOW,
        RawServiceLog.raw_data['message'].astext.like(f'%msgid=<{escaped}>%', escape='\\')
    ).order_by(RawServiceLog.time).limit(100).all()

    leg_recipient = (correlation.recipient or '').strip().lower()

    entries = []
    for row in rows:
        message = (row.raw_data or {}).get('message')
        if excluded_addresses.is_listed(dovecot_line_user(message)):
            continue
        parsed = parse_dovecot_message(message)
        line_recipient = (parsed.get('recipient') or '').strip().lower() if parsed else ''
        if not single_leg and leg_recipient and line_recipient and line_recipient != leg_recipient:
            continue
        verdict = parsed.get('verdict') if parsed else None
        if verdict == 'discard_pending':
            verdict = 'discarded'
        entries.append({
            "time": format_datetime_utc(row.time),
            "priority": (row.raw_data or {}).get('priority'),
            "message": message,
            "verdict": verdict,
            "recipient": parsed.get('recipient') if parsed else None,
            "mailbox": parsed.get('mailbox') if parsed else None,
        })
    return entries


def _postfix_line_identity(log) -> tuple:
    return (log.time, log.program, log.queue_id, log.message)


def _group_postfix_by_recipient(postfix_logs) -> dict:
    grouped = {}
    seen_messages = set()
    
    for log in postfix_logs:
        msg_key = _postfix_line_identity(log)
        if msg_key in seen_messages:
            continue
        seen_messages.add(msg_key)
        
        if log.recipient:
            group_key = log.recipient
        else:
            group_key = '_system'
        
        if group_key not in grouped:
            grouped[group_key] = []
        
        grouped[group_key].append({
            "time": format_datetime_utc(log.time),
            "program": log.program,
            "priority": log.priority,
            "message": log.message,
            "status": log.status,
            "relay": log.relay,
            "delay": log.delay,
            "dsn": log.dsn
        })
    
    return grouped


def message_group_key():
    return func.coalesce(func.nullif(MessageCorrelation.message_id, ""), MessageCorrelation.correlation_key)


def message_sort_time():
    return func.coalesce(MessageCorrelation.first_seen, MessageCorrelation.created_at, literal(datetime(1970, 1, 1)))


EXACT_DESCRIPTION = ("Match sender, recipient, user and ip exactly (an address in any case, the IP as written "
                     "canonically) instead of as a part. Off by default")
ADDRESS_DESCRIPTION = "Messages from or to this email address, matched whole in any case (the entity card's count)"
EXACT_IP_DESCRIPTION = ("Match ip whole (in any spelling of the address) while the other filters still match a part, "
                        "as the entity card opens Messages. Off by default")
DOMAIN_DESCRIPTION = ("Messages from or to an address on this domain: the part after the last @ is the domain, "
                      "so a subdomain is not included")
STATUS_DESCRIPTION = ("Messages with this outcome: delivered, deferred, bounced, rejected, spam, discarded or expired. "
                      "Separate several with commas, such as bounced,deferred, for messages with any of them")


def address_equals(column, value: str):
    try:
        forms = entity_values.address_forms(entity_values.normalize_address(value)[0])
    except entity_values.InvalidValue:
        forms = [value.strip().lower()]
    return func.lower(column).in_(forms)


def on_domain(column, value: str):
    from ..services.entity_summary import domain_match
    try:
        domain = entity_values.normalize_domain(value)
    except entity_values.InvalidValue:
        return literal(False)
    return domain_match(column, domain)


def _address_match(column, value: str, exact: bool):
    if not exact:
        return column.ilike(f"%{value}%")
    return address_equals(column, value)


def _ip_match(column, value: str, exact: bool):
    if not exact:
        return column.ilike(f"%{value}%")
    return column.in_(entity_values.spellings_of_typed_ip(value))


def _recipient_is(scope, value, match):
    if scope is None:
        return match
    return and_(match, or_(mail_scope.sent_by(scope), mail_scope.owns_recipient(scope, value)))


def _recipients_match(scope, match):
    written = written_recipients.any_value(MessageCorrelation.written_recipients, match)
    if scope is not None:
        written = or_(and_(mail_scope.sent_by(scope), written), written_recipients.any_value(
            MessageCorrelation.written_recipients, lambda v: and_(match(v), mail_scope.owns_recipient(scope, v))))
    return or_(_recipient_is(scope, MessageCorrelation.recipient, match(MessageCorrelation.recipient)), written)


def _filtered_messages_query(db, search=None, sender=None, recipient=None, direction=None, status=None,
                             user=None, ip=None, start_date=None, end_date=None, exact=False, base=None,
                             address=None, domain=None, exact_ip=False, scope=None):
    exact = exact is True
    exact_ip = exact_ip is True
    query = (base if base is not None else db.query(MessageCorrelation)).filter(excluded_addresses.correlation_visible())
    if scope is not None:
        query = query.filter(mail_scope.owned_leg(scope))

    if search:
        lowered_term = func.lower(f"%{search}%")

        def contains_term(column):
            return func.lower(column).like(lowered_term)

        correlation_filters = or_(
            contains_term(MessageCorrelation.sender),
            _recipients_match(scope, contains_term),
            contains_term(MessageCorrelation.subject),
            contains_term(MessageCorrelation.message_id),
            contains_term(MessageCorrelation.queue_id) if scope is None else literal(False)
        )

        rspamd_subquery = select(RspamdLog.id).where(
            or_(
                contains_term(RspamdLog.ip),
                contains_term(RspamdLog.user)
            )
        )
        
        query = query.filter(
            or_(
                correlation_filters,
                MessageCorrelation.rspamd_log_id.in_(rspamd_subquery)
            )
        )
    
    if sender:
        query = query.filter(_address_match(MessageCorrelation.sender, sender, exact))
    
    if recipient:
        query = query.filter(_recipients_match(scope, lambda v: _address_match(v, recipient, exact)))

    if isinstance(address, str) and address.strip():
        query = query.filter(or_(address_equals(MessageCorrelation.sender, address),
                                 _recipients_match(scope, lambda v: address_equals(v, address))))

    if isinstance(domain, str) and domain.strip():
        query = query.filter(or_(on_domain(MessageCorrelation.sender, domain),
                                 _recipient_is(scope, MessageCorrelation.recipient,
                                               on_domain(MessageCorrelation.recipient, domain))))

    if direction:
        query = query.filter(MessageCorrelation.direction == direction)
    
    if status:
        query = query.filter(_status_is(status))

    query = query.filter(*_first_seen_within(start_date, end_date))

    if user or ip:
        query = query.join(RspamdLog, MessageCorrelation.rspamd_log_id == RspamdLog.id)
    if user:
        query = query.filter(_address_match(RspamdLog.user, user, exact))
    if ip:
        query = query.filter(_ip_match(RspamdLog.ip, ip, exact or exact_ip))
    return query


def _status_is(status: str):
    chosen = dict.fromkeys(part.strip() for part in status.split(',') if part.strip())
    return or_(*(_one_status_is(value) for value in chosen)) if chosen else true()


def _one_status_is(status: str):
    if status == 'spam':
        spam_scanned = select(RspamdLog.id).where(RspamdLog.is_spam.is_(True))
        return or_(MessageCorrelation.final_status == 'spam', MessageCorrelation.rspamd_log_id.in_(spam_scanned))
    return MessageCorrelation.final_status == status


def _first_seen_within(start_date, end_date) -> list:
    bounds = []
    if start_date:
        bounds.append(MessageCorrelation.first_seen >= start_date)
    if end_date:
        bounds.append(MessageCorrelation.first_seen <= end_date)
    return bounds


def _shared_message_key():
    return case((MessageCorrelation.shares_message_id, message_group_key()))


def _count_messages(query):
    return _count_messages_matching(query, {"all": true()})["all"]


def _count_messages_matching(query, conditions: dict) -> dict:
    keys = list(conditions)
    shared_key = _shared_message_key()
    per_message = query.with_entities(
        shared_key.label("shared_key"),
        *(func.count().filter(conditions[key]).label(f"c{i}") for i, key in enumerate(keys))
    ).group_by(shared_key).subquery()
    whole_messages = per_message.c.shared_key.is_(None)
    counts = query.session.query(*(
        cast(func.coalesce(func.sum(case((whole_messages, per_message.c[f"c{i}"]),
                                         else_=func.least(per_message.c[f"c{i}"], 1))), 0), Integer)
        for i in range(len(keys))
    )).one()
    return dict(zip(keys, counts))


def since_ranges(since) -> list:
    ranges = []
    for item in since[:8]:
        name, _, iso = item.partition(':')
        if name == 'all' or not re.fullmatch(r'[a-z0-9]{1,16}', name):
            continue
        try:
            ranges.append((name, range_bound(iso, end=False)))
        except (ValueError, OverflowError):
            continue
    return ranges


FACET_STATUSES = ("delivered", "deferred", "bounced", "rejected", "spam", "discarded")
FACET_DIRECTIONS = ("inbound", "outbound", "internal")


@router.get("/messages/facets", responses=documented(MessageFacetsResponse, errors={422: Invalid, 500: None}))
def get_message_facets(
    search: Optional[str] = Query(None),
    sender: Optional[str] = Query(None),
    recipient: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    status: Optional[str] = Query(None, description=STATUS_DESCRIPTION),
    user: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    start_date: Optional[RangeStart] = Query(None),
    end_date: Optional[RangeEnd] = Query(None),
    since: List[str] = Query([], description="Time ranges to count, as name:start, an ISO instant or a YYYY-MM-DD day (e.g. today:2026-09-27T00:00:00Z)"),
    exact: bool = Query(False, description=EXACT_DESCRIPTION),
    address: Optional[str] = Query(None, max_length=320, description=ADDRESS_DESCRIPTION),
    domain: Optional[str] = Query(None, max_length=260, description=DOMAIN_DESCRIPTION),
    exact_ip: bool = Query(False, description=EXACT_IP_DESCRIPTION),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Message counts per outcome and per direction for the Messages facets.
    With since=name:start pairs it also counts each time range (every other
    filter applies, the chosen date range does not).

    Each outcome count applies every filter except the outcome itself, and each
    direction count every filter except the direction, so the numbers say what
    choosing that facet would show.

    A user limited to their own mail gets the same over their own mail, without other recipients of mail they
    received and without queue ids.
    """
    try:
        query = _filtered_messages_query(db, search=search, sender=sender, recipient=recipient, user=user, ip=ip,
                                         exact=exact, address=address, domain=domain, exact_ip=exact_ip,
                                         scope=limited.viewer_scope(request, db))
        in_range = and_(true(), *_first_seen_within(start_date, end_date))
        if not since:
            query = query.filter(in_range)
        chosen_direction = MessageCorrelation.direction == direction if direction else true()
        chosen_status = _status_is(status) if status else true()

        facets = {("status", "all"): and_(in_range, chosen_direction),
                  ("direction", "all"): and_(in_range, chosen_status)}
        for value in FACET_STATUSES:
            facets[("status", value)] = and_(in_range, chosen_direction, _status_is(value))
        for value in FACET_DIRECTIONS:
            facets[("direction", value)] = and_(in_range, chosen_status, MessageCorrelation.direction == value)
        if since:
            facets[("time", "all")] = and_(chosen_direction, chosen_status)
            for name, start in since_ranges(since):
                facets[("time", name)] = and_(chosen_direction, chosen_status, MessageCorrelation.first_seen >= start)

        result = {}
        for (group, name), count in _count_messages_matching(query, facets).items():
            result.setdefault(group, {})[name] = count
        return result
    except Exception as e:
        logger.error(f"Error counting message facets: {e}")
        raise internal_error(e)


def messages_watermark(db) -> int:
    return db.query(func.max(MessageCorrelation.id)).scalar() or 0


@router.get("/messages/new", responses=documented(NewMessagesResponse, errors={422: Invalid, 500: None}))
def count_new_messages(
    after_id: int = Query(..., ge=0, description="The watermark of the list shown"),
    search: Optional[str] = Query(None),
    sender: Optional[str] = Query(None),
    recipient: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    status: Optional[str] = Query(None, description=STATUS_DESCRIPTION),
    user: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    start_date: Optional[RangeStart] = Query(None),
    end_date: Optional[RangeEnd] = Query(None),
    exact: bool = Query(False, description=EXACT_DESCRIPTION),
    address: Optional[str] = Query(None, max_length=320, description=ADDRESS_DESCRIPTION),
    domain: Optional[str] = Query(None, max_length=260, description=DOMAIN_DESCRIPTION),
    exact_ip: bool = Query(False, description=EXACT_IP_DESCRIPTION),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    How many messages matching the filters came after a list was read: those
    with a matching delivery stored after its watermark and no delivery stored
    before it. A message that was there already, whose status changed or which
    got another delivery, is not new. Returns the count and the watermark now.

    A user limited to their own mail gets the same over their own mail, without other recipients of mail they
    received and without queue ids.
    """
    try:
        own = limited.viewer_scope(request, db)
        query = _filtered_messages_query(db, search, sender, recipient, direction, status, user, ip, start_date, end_date,
                                         exact=exact, address=address, domain=domain, exact_ip=exact_ip, scope=own)
        fresh = query.filter(MessageCorrelation.id > after_id).with_entities(
            MessageCorrelation.message_id.label("message_id"),
            message_group_key().label("group_key"),
        ).subquery()
        earlier = aliased(MessageCorrelation)
        was_there = exists().where(
            earlier.id <= after_id,
            func.nullif(fresh.c.message_id, "").isnot(None),
            earlier.message_id == fresh.c.message_id,
            *([mail_scope.owned_leg(own, earlier)] if own is not None else []),
        )
        count = db.query(func.count(func.distinct(fresh.c.group_key))).select_from(fresh).filter(~was_there).scalar() or 0
        return {"count": count, "watermark": messages_watermark(db)}
    except Exception as e:
        logger.error(f"Error counting new messages: {e}")
        raise internal_error(e)


@router.get("/messages", responses=documented(MessageListResponse, errors={422: Invalid, 500: None}))
def get_unified_messages(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(50, ge=1, le=500, description="Items per page"),
    search: Optional[str] = Query(None, description="Search query"),
    sender: Optional[str] = Query(None, description="Filter by sender"),
    recipient: Optional[str] = Query(None, description="Filter by recipient"),
    direction: Optional[str] = Query(None, description="Filter by direction"),
    status: Optional[str] = Query(None, description=STATUS_DESCRIPTION),
    user: Optional[str] = Query(None, description="Filter by authenticated user"),
    ip: Optional[str] = Query(None, description="Filter by source IP"),
    start_date: Optional[RangeStart] = Query(None, description="Start date"),
    end_date: Optional[RangeEnd] = Query(None, description="End date"),
    order: str = Query("desc", pattern="^(asc|desc)$", description="By time first seen: desc newest first, asc oldest first"),
    cursor: Optional[str] = Query(None, max_length=80, description="The next_cursor of the page before: the messages after it, instead of a page number"),
    upto_id: Optional[int] = Query(None, ge=0, description="The watermark of the list's first page: the next pages hold only what it held"),
    exact: bool = Query(False, description=EXACT_DESCRIPTION),
    address: Optional[str] = Query(None, max_length=320, description=ADDRESS_DESCRIPTION),
    domain: Optional[str] = Query(None, max_length=260, description=DOMAIN_DESCRIPTION),
    exact_ip: bool = Query(False, description=EXACT_IP_DESCRIPTION),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Get unified messages view (combines Postfix + Rspamd)

    A user limited to their own mail gets the same over their own mail, without other recipients of mail they
    received and without queue ids.
    """
    after = None
    if isinstance(cursor, str) and cursor:
        try:
            at, leg = cursor.rsplit("|", 1)
            after = (datetime.fromisoformat(at), int(leg))
        except ValueError:
            raise HTTPException(status_code=422, detail=i18n.t("Invalid cursor"))
    try:
        own = limited.viewer_scope(request, db)
        watermark = upto_id if isinstance(upto_id, int) else messages_watermark(db)
        query = _filtered_messages_query(db, search, sender, recipient, direction, status, user, ip, start_date, end_date,
                                         exact=exact, address=address, domain=domain, exact_ip=exact_ip, scope=own)
        query = query.filter(MessageCorrelation.id <= watermark)

        legs = query.with_entities(
            MessageCorrelation.id.label("leg_id"),
            MessageCorrelation.shares_message_id.label("shares_message_id"),
            message_sort_time().label("sort_time"),
            func.row_number().over(
                partition_by=_shared_message_key(),
                order_by=(
                    message_sort_time().asc(),
                    MessageCorrelation.id.asc()
                )
            ).label("leg_rank")
        ).subquery()

        def in_order(columns):
            return (columns.sort_time.asc(), columns.leg_id.asc()) if order == "asc" \
                else (desc(columns.sort_time), desc(columns.leg_id))

        first_legs = select(legs.c.leg_id, legs.c.sort_time, func.count().over().label("total")).where(
            or_(legs.c.shares_message_id.is_(False), legs.c.leg_rank == 1)).subquery()
        page_legs = select(first_legs)
        if after:
            mark = tuple_(first_legs.c.sort_time, first_legs.c.leg_id)
            page_legs = page_legs.where(mark > tuple_(*after) if order == "asc" else mark < tuple_(*after))
        on_page = page_legs.order_by(*in_order(first_legs.c)).offset(
            0 if after else (page - 1) * limit).limit(limit + 1).subquery()
        found = db.query(MessageCorrelation, on_page.c.sort_time, on_page.c.total).join(
            on_page, MessageCorrelation.id == on_page.c.leg_id
        ).order_by(*in_order(on_page.c)).all()
        total_before_filter = found[0][2] if found else (_count_messages(query) if after or page > 1 else 0)
        more = len(found) > limit
        found = found[:limit]
        messages = [row[0] for row in found]

        message_ids = {msg.message_id for msg in messages if msg.message_id}
        legs_of = {}
        if message_ids:
            for leg in db.query(MessageCorrelation).filter(
                MessageCorrelation.message_id.in_(message_ids), excluded_addresses.correlation_visible(),
                *([mail_scope.owned_leg(own)] if own is not None else [])
            ).all():
                legs_of.setdefault(leg.message_id, []).append(leg)

        page_legs = {leg.correlation_key: leg for leg in messages}
        page_legs.update({leg.correlation_key: leg for legs in legs_of.values() for leg in legs})
        hidden = excluded_addresses.hidden_deliveries(db, list(page_legs.values()))
        if any(msg.correlation_key in hidden for msg in messages):
            stale = {msg.message_id for msg in messages if msg.correlation_key in hidden and msg.message_id}
            visible = {}
            if stale:
                for leg in query.filter(MessageCorrelation.message_id.in_(stale)).order_by(
                        message_sort_time().asc(), MessageCorrelation.id.asc()).all():
                    if leg.correlation_key not in hidden:
                        visible.setdefault(leg.message_id, leg)
            messages = [msg if msg.correlation_key not in hidden else visible.get(msg.message_id)
                        for msg in messages]
            messages = [msg for msg in messages if msg is not None]
        row_legs = {msg.correlation_key: [msg] + [leg for leg in legs_of.get(msg.message_id, [])
                                                  if leg.correlation_key != msg.correlation_key
                                                  and leg.correlation_key not in hidden]
                    for msg in messages}
        all_legs = list({leg.correlation_key: leg for legs in row_legs.values() for leg in legs}.values())
        rspamd_ids = {leg.rspamd_log_id for leg in all_legs if leg.rspamd_log_id}
        rspamd_logs = {row.id: row for row in db.query(RspamdLog).filter(
            RspamdLog.id.in_(list(rspamd_ids))).all()} if rspamd_ids else {}
        recipients = legs_recipients(db, all_legs, rspamd_logs)

        result_messages = []
        for msg in messages:
            rspamd_log = rspamd_logs.get(msg.rspamd_log_id)
            recipient_count = len(union_recipients(recipients[leg.correlation_key]
                                                   for leg in row_legs[msg.correlation_key]))
            result_messages.append({
                "correlation_key": msg.correlation_key,
                "message_id": msg.message_id,
                "queue_id": msg.queue_id,
                "sender": msg.sender,
                "recipient": written_recipients.shown(msg.recipient, msg.written_recipients),
                "recipient_count": recipient_count,
                "subject": msg.subject,
                "direction": msg.direction,
                "final_status": msg.final_status,
                "is_complete": msg.is_complete,
                "first_seen": format_datetime_utc(msg.first_seen),
                "last_seen": format_datetime_utc(msg.last_seen),
                "dovecot_status": msg.dovecot_status,
                "dovecot_mailbox": msg.dovecot_mailbox,
                "deliveries": len(row_legs[msg.correlation_key]),
                "spam_score": rspamd_log.score if rspamd_log else None,
                "is_spam": rspamd_log.is_spam if rspamd_log else None,
                "user": rspamd_log.user if rspamd_log else None,
                "ip": rspamd_log.ip if rspamd_log else None
            })
        if own is not None:
            limited.mask_rows(db, own, result_messages, messages, row_legs, rspamd_logs)

        return {
            "total": total_before_filter,
            "page": page,
            "limit": limit,
            "pages": (total_before_filter + limit - 1) // limit if total_before_filter > 0 else 0,
            "data": result_messages,
            "next_cursor": f"{found[-1][1].isoformat()}|{found[-1][0].id}" if more and found else None,
            "watermark": watermark,
        }
    except Exception as e:
        logger.error(f"Error fetching unified messages: {e}")
        raise internal_error(e)


@router.get("/messages/without-message-id",
            responses=documented(NoMessageIdListResponse, errors={422: Invalid, 500: None}))
def get_messages_without_message_id(
    limit: int = Query(50, ge=1, le=500, description="Items per page"),
    search: Optional[str] = Query(None, max_length=320, description="Part of an address, the queue id, or the "
                                                                    "client's name, IP or user"),
    start_date: Optional[RangeStart] = Query(None, description="Received at or after"),
    end_date: Optional[RangeEnd] = Query(None, description="Received at or before"),
    order: str = Query("desc", pattern="^(asc|desc)$", description="By time received: desc newest first, asc oldest first"),
    cursor: Optional[str] = Query(None, max_length=80, description="The next_cursor of the page before"),
    since: List[str] = Query([], description="Time ranges to count as well, as in GET /api/messages/facets "
                                             "(name:start); the search applies, start_date and end_date do not"),
    db: Session = Depends(get_db)
):
    """
    Messages whose header held no usable Message-ID (an empty one, or none), described from their
    Postfix lines. The Messages list joins Postfix and Rspamd by Message-ID, so these are not in it:
    they have no subject and no spam score. Open one with GET /api/message/{correlation_key}/details.
    A message to or from an excluded address is left out. The total of a first page with limit=1 is
    how many there are.
    """
    after = None
    if isinstance(cursor, str) and cursor:
        try:
            at, anchor = cursor.rsplit("|", 1)
            after = (datetime.fromisoformat(at), int(anchor))
        except ValueError:
            raise HTTPException(status_code=422, detail=i18n.t("Invalid cursor"))
    filters = dict(start=start_date if isinstance(start_date, datetime) else None,
                   end=end_date if isinstance(end_date, datetime) else None,
                   search=search if isinstance(search, str) else None)
    try:
        if since:
            total, by_time = no_message_id.counts_since(db, since_ranges(since), **filters)
        else:
            total = no_message_id.count(db, **filters)
        found, more = no_message_id.page(db, limit=limit, order=order, cursor=after, **filters)
        instances = no_message_id.instance_lines(db, found)
        rows = [no_message_id.summary(anchor, instances[anchor.id][1], instances[anchor.id][0], format_datetime_utc)
                for anchor, _ in found]
        last = found[-1][0] if found else None
        result = {
            "total": total,
            "data": rows,
            "next_cursor": f"{last.time.isoformat()}|{last.id}" if more and last else None,
        }
        if since:
            result["time"] = by_time
        return result
    except Exception as e:
        logger.error(f"Error fetching messages without a Message-ID: {e}")
        raise internal_error(e)


def _no_message_id_details(db: Session, key: str, with_security: bool = True) -> dict:
    found = no_message_id.find(db, key)
    if not found:
        raise HTTPException(status_code=404, detail=i18n.t("Message not found"))
    anchor, reused = found
    lines, reused = no_message_id.instance_lines(db, [(anchor, reused)])[anchor.id]
    row = no_message_id.summary(anchor, reused, lines, format_datetime_utc)
    seen, postfix_logs = set(), []
    for log in lines:
        if _postfix_line_identity(log) not in seen:
            seen.add(_postfix_line_identity(log))
            postfix_logs.append(log)
    who = None if reused else no_message_id.located(no_message_id.client(postfix_logs))
    recipients = no_message_id.recipients(postfix_logs)
    return {
        "correlation_key": row["correlation_key"],
        "message_id": None,
        "queue_id": anchor.queue_id,
        "sender": row["sender"],
        "recipient": row["recipient"],
        "recipients": recipients,
        "recipient_count": len(recipients),
        "subject": None,
        "direction": None,
        "final_status": row["final_status"],
        "is_complete": row["is_complete"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "related_deliveries": [],
        "rspamd": None,
        "dovecot": None,
        "postfix_by_recipient": _group_postfix_by_recipient(postfix_logs),
        "postfix": [
            {
                "time": format_datetime_utc(log.time),
                "program": log.program,
                "priority": log.priority,
                "message": log.message,
                "status": log.status,
                "relay": log.relay,
                "delay": log.delay,
                "dsn": log.dsn,
                "recipient": log.recipient,
            }
            for log in postfix_logs
        ],
        "netfilter": [
            {
                "time": format_datetime_utc(log.time),
                "ip": log.ip,
                "username": log.username,
                "auth_method": log.auth_method,
                "action": log.action,
                "attempts_left": log.attempts_left,
                "message": log.message,
            }
            for log in (no_message_id.netfilter_events(db, anchor, who) if with_security else [])
        ],
        "client": who,
        "queue_id_reused": bool(reused),
    }


def _limited_message_details(db: Session, viewer, key: str) -> dict:
    opened = limited.opened_message(db, viewer, key)
    row, scan, leg = opened.row, opened.scan, opened.leg
    lines = limited.shown_lines(db, opened)
    recipients = limited.shown_recipients(db, opened, lines)
    dovecot = limited.dovecot_outcome(db, opened, lines)
    shown = [limited.without_queue_id(line) for line in lines]
    times = [line.time for line in lines if line.time] + ([row.time] if row.time else [])
    return {
        "correlation_key": leg.correlation_key,
        "message_id": row.message_id,
        "queue_id": None,
        "sender": leg.sender,
        "recipient": row.address,
        "recipients": recipients,
        "recipient_count": len(recipients),
        "subject": leg.subject or (scan.subject if scan else None),
        "direction": leg.direction,
        "final_status": derive_final_status(
            lines, SimpleNamespace(action=scan.action, is_spam=rspamd_marks_spam(scan)) if scan else None,
            dovecot["status"] if dovecot else None, None),
        "is_complete": leg.is_complete,
        "first_seen": format_datetime_utc(min(times)) if times else None,
        "last_seen": format_datetime_utc(max(times)) if times else None,
        "related_deliveries": [],
        "rspamd": {
            "time": format_datetime_utc(scan.time),
            "score": scan.score,
            "required_score": scan.required_score,
            "action": scan.action,
            "symbols": limited.shown_symbols(opened),
            "is_spam": rspamd_marks_spam(scan),
            "direction": scan.direction,
            "ip": scan.ip,
            "user": scan.user,
            "has_auth": scan.has_auth,
            "size": scan.size,
            "country_code": scan.country_code,
            "country_name": scan.country_name,
            "city": scan.city,
            "asn": scan.asn,
            "asn_org": scan.asn_org
        } if scan else None,
        "dovecot": dovecot,
        "postfix_by_recipient": _group_postfix_by_recipient(shown),
        "postfix": [
            {
                "time": format_datetime_utc(line.time),
                "program": line.program,
                "priority": line.priority,
                "message": line.message,
                "status": line.status,
                "relay": line.relay,
                "delay": line.delay,
                "dsn": line.dsn,
                "recipient": line.recipient
            }
            for line in shown
        ],
        "netfilter": [],
    }


@router.get("/message/{correlation_key}/details",
            responses=documented(MessageDetailsResponse, errors={404: None, 500: None}))
def get_message_full_details(
    correlation_key: str,
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Get complete message details with all related logs
    Including Postfix, Rspamd, and Netfilter logs. A noid- key (GET /api/messages/without-message-id)
    opens a message without a Message-ID: its Postfix lines only, rspamd and dovecot null.
    The Netfilter events belong to Security: empty for a caller without View for Security.
    A user limited to their own mail gets the same over their own mail, without other recipients of mail they
    received and without queue ids.
    """
    viewer = limited_viewer(request)
    if viewer is not None:
        try:
            return _limited_message_details(db, viewer, correlation_key)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error fetching limited message details: {e}")
            raise internal_error(e)
    with_security = caller_may(request, "security", READ)
    try:
        if no_message_id.is_key(correlation_key):
            return _no_message_id_details(db, correlation_key, with_security)
        correlation = db.query(MessageCorrelation).filter(
            MessageCorrelation.correlation_key == correlation_key
        ).first()
        
        if not correlation or excluded_addresses.correlation_listed(correlation):
            raise HTTPException(status_code=404, detail=i18n.t("Message not found"))

        rspamd_log = None
        if correlation.rspamd_log_id:
            rspamd_log = db.query(RspamdLog).filter(
                RspamdLog.id == correlation.rspamd_log_id
            ).first()

        postfix_logs = shown_postfix_lines(db, correlation)

        seen_messages = set()
        deduplicated_postfix_logs = []
        for log in postfix_logs:
            msg_key = _postfix_line_identity(log)
            if msg_key not in seen_messages:
                seen_messages.add(msg_key)
                deduplicated_postfix_logs.append(log)
        queue_lines = excluded_addresses.queue_lines(db, correlation.queue_id)
        if excluded_addresses.delivery_hidden(
                correlation, deduplicated_postfix_logs if queue_lines is None else queue_lines):
            raise HTTPException(status_code=404, detail=i18n.t("Message not found"))
        postfix_logs = excluded_addresses.visible_postfix_lines(deduplicated_postfix_logs, queue_lines)
        if not correlation.queue_id and postfix_logs and excluded_addresses.listed():
            visible = {line_id for (line_id,) in db.query(PostfixLog.id).filter(
                PostfixLog.id.in_([log.id for log in postfix_logs]),
                excluded_addresses.postfix_line_visible_among(
                    list({log.queue_id for log in postfix_logs if log.queue_id}))).all()}
            postfix_logs = [log for log in postfix_logs if log.id in visible]
        
        netfilter_logs = []
        if with_security and rspamd_log and rspamd_log.ip and rspamd_log.time:
            window = timedelta(hours=1)
            netfilter_logs = db.query(NetfilterLog).filter(
                NetfilterLog.ip == rspamd_log.ip,
                NetfilterLog.time >= rspamd_log.time - window,
                NetfilterLog.time <= rspamd_log.time + window,
            ).order_by(NetfilterLog.time.desc()).limit(100).all()

        related_deliveries = []
        other_legs = []
        other_recipients = {}
        if correlation.message_id:
            other_legs = db.query(MessageCorrelation).filter(
                MessageCorrelation.message_id == correlation.message_id,
                MessageCorrelation.correlation_key != correlation.correlation_key
            ).order_by(MessageCorrelation.first_seen).all()
            hidden = excluded_addresses.hidden_deliveries(db, other_legs)
            other_legs = [leg for leg in other_legs if leg.correlation_key not in hidden]
            if other_legs:
                other_recipients = legs_recipients(db, other_legs)
            related_deliveries = [
                {
                    "correlation_key": leg.correlation_key,
                    "sender": leg.sender,
                    "recipient": written_recipients.shown(leg.recipient, leg.written_recipients),
                    "direction": leg.direction,
                    "final_status": leg.final_status,
                    "first_seen": format_datetime_utc(leg.first_seen),
                    "queue_id": leg.queue_id,
                    "dovecot_status": leg.dovecot_status,
                    "dovecot_mailbox": leg.dovecot_mailbox,
                    "recipients": other_recipients[leg.correlation_key],
                }
                for leg in other_legs
            ]

        subject = correlation.subject
        if not subject and correlation.message_id:
            subject = next((leg.subject for leg in other_legs if leg.subject), None)

        dovecot_logs = _get_dovecot_logs(
            db, correlation, single_leg=not related_deliveries
        )

        recipients = written_recipients.shown_list(
            listed_recipients(rspamd_log, (log.recipient for log in postfix_logs)), correlation.written_recipients)
        own = resolve_recipients(
            recipients, [(log.recipient, written_address(log.recipient, log.message)) for log in postfix_logs],
            correlation.recipient)
        recipient_count = len(union_recipients([own] + [other_recipients[leg.correlation_key] for leg in other_legs]))

        return {
            "correlation_key": correlation.correlation_key,
            "message_id": correlation.message_id,
            "queue_id": correlation.queue_id,
            "sender": correlation.sender,
            "recipient": written_recipients.shown(correlation.recipient, correlation.written_recipients),
            "recipients": recipients,
            "recipient_count": recipient_count,
            "subject": subject,
            "direction": correlation.direction,
            "final_status": correlation.final_status,
            "is_complete": correlation.is_complete,
            "first_seen": format_datetime_utc(correlation.first_seen),
            "last_seen": format_datetime_utc(correlation.last_seen),
            "related_deliveries": related_deliveries,
            "rspamd": {
                "time": format_datetime_utc(rspamd_log.time),
                "score": rspamd_log.score,
                "required_score": rspamd_log.required_score,
                "action": rspamd_log.action,
                "symbols": rspamd_log.symbols,
                "is_spam": rspamd_log.is_spam,
                "direction": rspamd_log.direction,
                "ip": rspamd_log.ip,
                "user": rspamd_log.user,
                "has_auth": rspamd_log.has_auth,
                "size": rspamd_log.size,
                "country_code": rspamd_log.country_code,
                "country_name": rspamd_log.country_name,
                "city": rspamd_log.city,
                "asn": rspamd_log.asn,
                "asn_org": rspamd_log.asn_org
            } if rspamd_log else None,
            "dovecot": {
                "status": correlation.dovecot_status,
                "mailbox": correlation.dovecot_mailbox,
                "detail": correlation.dovecot_detail,
                "logs": dovecot_logs,
            } if (correlation.dovecot_status or dovecot_logs) else None,
            "postfix_by_recipient": _group_postfix_by_recipient(postfix_logs),
            "postfix": [
                {
                    "time": format_datetime_utc(log.time),
                    "program": log.program,
                    "priority": log.priority,
                    "message": log.message,
                    "status": log.status,
                    "relay": log.relay,
                    "delay": log.delay,
                    "dsn": log.dsn,
                    "recipient": log.recipient
                }
                for log in postfix_logs
            ],
            "netfilter": [
                {
                    "time": format_datetime_utc(log.time),
                    "ip": log.ip,
                    "username": log.username,
                    "auth_method": log.auth_method,
                    "action": log.action,
                    "attempts_left": log.attempts_left,
                    "message": log.message
                }
                for log in netfilter_logs
            ]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching message details: {e}")
        raise internal_error(e)