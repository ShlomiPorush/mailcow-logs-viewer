import asyncio
import logging
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from sqlalchemy import func, case, and_, or_
from datetime import datetime, timezone, timedelta
from typing import Dict, Iterable, List, Optional, Set, Union

from .. import i18n
from ..app_time import app_tz, as_utc, day_bounds, local_today, to_local, utc_naive
from ..config import settings
from ..database import SessionLocal, get_db
from ..mailcow_api import mailcow_api
from ..models import MailboxStatistics, AliasStatistics, MessageCorrelation, RawServiceLog

from ..utils import format_datetime_for_api as format_datetime_utc, internal_error
from ..api_models import Invalid, documented
from ..api_models import mailboxes as m
from ..api_models.limited import LimitedMailboxPage, LimitedMailboxSummary
from ..user_access import limited_viewer
from . import limited

logger = logging.getLogger(__name__)

from app.services.alias_domains import get_alias_domain_map, expand_address
from app.services import entity_values, excluded_addresses
from app.services.dovecot_parser import parse_dovecot_forward

NEEDS_ATTENTION_PERCENT = 95
INTERNAL_TARGETS = frozenset({"null@localhost", "spam@localhost", "ham@localhost"})
router = APIRouter()


def format_bytes(bytes_value) -> str:
    if bytes_value is None:
        return "0 B"
    
    bytes_value = float(bytes_value)
    
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(bytes_value) < 1024.0:
            return f"{bytes_value:.0f} {unit}" if unit == 'B' else f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024.0
    return f"{bytes_value:.1f} PB"


def format_unix_timestamp(timestamp: Optional[int]) -> Optional[str]:
    if timestamp is None or timestamp == 0:
        return None
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return dt.replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    except (ValueError, OSError):
        return None


def parse_date_range(date_range: str, start_date: Optional[str] = None, end_date: Optional[str] = None) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)

    if date_range == "custom" and start_date and end_date:
        try:
            start = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            if start.tzinfo is None:
                start = as_utc(day_bounds(start.date())[0])
            else:
                start = as_utc(start)

            end = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            if end.tzinfo is None:
                end = as_utc(day_bounds(end.date())[1]) - timedelta(microseconds=1)
            else:
                end = as_utc(end)

            return start, end
        except ValueError:
            logger.warning(f"Failed to parse custom date range: {start_date} - {end_date}, falling back to 30 days")
            start = now - timedelta(days=30)
            end = now
    elif date_range == "today":
        start = as_utc(day_bounds(local_today())[0])
        end = now
    elif date_range == "7days":
        start = now - timedelta(days=7)
        end = now
    elif date_range == "30days":
        start = now - timedelta(days=30)
        end = now
    elif date_range == "90days":
        start = now - timedelta(days=90)
        end = now
    else:
        start = now - timedelta(days=30)
        end = now
    
    return start, end


def _empty_counts() -> dict:
    return {
        "sent_total": 0, "sent_delivered": 0, "sent_bounced": 0,
        "sent_rejected": 0, "sent_deferred": 0, "sent_expired": 0,
        "sent_failed": 0, "received_total": 0, "total_messages": 0,
        "failure_rate": 0.0,
        "direction_inbound": 0, "direction_outbound": 0, "direction_internal": 0
    }


def _counts_from_raw(sent_by_status: dict, received_total: int, direction_counts: dict) -> dict:
    sent_total = sum(sent_by_status.values())
    sent_failed = sent_by_status.get('bounced', 0) + sent_by_status.get('rejected', 0)
    total = sent_total + received_total
    failure_rate = round((sent_failed / sent_total * 100) if sent_total > 0 else 0, 1)
    return {
        "sent_total": sent_total,
        "sent_delivered": sent_by_status.get('delivered', 0) + sent_by_status.get('sent', 0),
        "sent_bounced": sent_by_status.get('bounced', 0),
        "sent_rejected": sent_by_status.get('rejected', 0),
        "sent_deferred": sent_by_status.get('deferred', 0),
        "sent_expired": sent_by_status.get('expired', 0),
        "sent_failed": sent_failed,
        "received_total": received_total,
        "total_messages": total,
        "failure_rate": failure_rate,
        "direction_inbound": direction_counts.get('inbound', 0),
        "direction_outbound": direction_counts.get('outbound', 0),
        "direction_internal": direction_counts.get('internal', 0)
    }


_STATUS_PREFERENCE = ['delivered', 'sent', 'deferred', 'spam',
                      'discarded', 'bounced', 'rejected', 'expired']


def _representative_legs(db: Session, address_column, emails_lower: list,
                         start_date: datetime, end_date: datetime):
    email = func.lower(address_column)
    message_key = func.coalesce(
        func.nullif(MessageCorrelation.message_id, ""), MessageCorrelation.correlation_key
    )
    status_rank = case(
        *[(MessageCorrelation.final_status == status, rank)
          for rank, status in enumerate(_STATUS_PREFERENCE)],
        else_=99
    )
    return db.query(
        email.label('email'),
        MessageCorrelation.final_status.label('final_status'),
        MessageCorrelation.direction.label('direction'),
        MessageCorrelation.first_seen.label('first_seen'),
        func.row_number().over(
            partition_by=(email, message_key),
            order_by=(status_rank, MessageCorrelation.id.asc())
        ).label('leg_rank')
    ).filter(
        email.in_(emails_lower),
        MessageCorrelation.first_seen >= start_date,
        MessageCorrelation.first_seen <= end_date
    ).subquery()


def get_message_legs(db: Session, emails: list, start_date: datetime, end_date: datetime,
                     with_activity: bool = True) -> dict:
    emails_lower = list({e.lower() for e in emails})
    legs_by_side = {'sent': [], 'received': []}
    if not emails_lower:
        return legs_by_side
    for side, column in (('sent', MessageCorrelation.sender), ('received', MessageCorrelation.recipient)):
        legs = _representative_legs(db, column, emails_lower, start_date, end_date)
        grouped = [legs.c.email, legs.c.direction]
        if side == 'sent':
            grouped.append(legs.c.final_status)
        if with_activity and _activity_unit(start_date, end_date) == 'hour':
            grouped.append(func.date_trunc('hour', legs.c.first_seen).label('bucket'))
        elif with_activity:
            grouped.append(func.date(func.timezone(app_tz().key, func.timezone('UTC', legs.c.first_seen))).label('bucket'))
        legs_by_side[side] = db.query(*grouped, func.count().label('cnt')).filter(
            legs.c.leg_rank == 1).group_by(*grouped).all()
    return legs_by_side


def get_bulk_message_counts(legs_by_side: dict, emails: list) -> dict:
    if not emails:
        return {}

    emails_lower = list({e.lower() for e in emails})
    sent_rows, recv_rows = legs_by_side['sent'], legs_by_side['received']

    sent_data = {}
    dir_data_sent = {}
    for row in sent_rows:
        em = row.email
        status = row.final_status or 'unknown'
        direction = row.direction or 'unknown'
        sent_data.setdefault(em, {})
        sent_data[em][status] = sent_data[em].get(status, 0) + row.cnt
        dir_data_sent.setdefault(em, {})
        dir_data_sent[em][direction] = dir_data_sent[em].get(direction, 0) + row.cnt

    recv_data = {}
    dir_data_recv = {}
    for row in recv_rows:
        em = row.email
        direction = row.direction or 'unknown'
        recv_data[em] = recv_data.get(em, 0) + row.cnt
        dir_data_recv.setdefault(em, {})
        dir_data_recv[em][direction] = dir_data_recv[em].get(direction, 0) + row.cnt

    result = {}
    for em in emails_lower:
        sent_by_status = sent_data.get(em, {})
        received_total = recv_data.get(em, 0)
        dir_counts = {}
        for d, c in dir_data_sent.get(em, {}).items():
            dir_counts[d] = dir_counts.get(d, 0) + c
        for d, c in dir_data_recv.get(em, {}).items():
            dir_counts[d] = dir_counts.get(d, 0) + c
        result[em] = _counts_from_raw(sent_by_status, received_total, dir_counts)

    return result


def _activity_unit(start_date: datetime, end_date: datetime) -> str:
    return 'hour' if end_date - start_date <= timedelta(days=2) else 'day'


def _activity_buckets(start_date: datetime, end_date: datetime) -> tuple:
    unit = _activity_unit(start_date, end_date)
    buckets = []
    if unit == 'hour':
        cursor = utc_naive(start_date).replace(minute=0, second=0, microsecond=0)
        last = utc_naive(end_date)
        while cursor <= last:
            buckets.append(cursor)
            cursor += timedelta(hours=1)
    else:
        day, last_day = to_local(start_date).date(), to_local(end_date).date()
        while day <= last_day:
            buckets.append(day)
            day += timedelta(days=1)
    return unit, buckets


def get_bulk_activity(legs_by_side: dict, addresses_by_mailbox: dict, start_date: datetime, end_date: datetime) -> dict:
    unit, buckets = _activity_buckets(start_date, end_date)
    owner = {}
    for mailbox, addresses in addresses_by_mailbox.items():
        for address in addresses:
            owner.setdefault(address.lower(), mailbox)
    series = {mailbox: {'sent': [0] * len(buckets), 'received': [0] * len(buckets)}
              for mailbox in addresses_by_mailbox}
    index = {bucket: i for i, bucket in enumerate(buckets)}
    if owner:
        for side in ('sent', 'received'):
            for row in legs_by_side[side]:
                i = index.get(row.bucket)
                mailbox = owner.get(row.email)
                if i is not None and mailbox:
                    series[mailbox][side][i] += row.cnt
    if unit == 'hour':
        keys = [format_datetime_utc(b) for b in buckets]
    else:
        keys = [b.isoformat() for b in buckets]
    return {'unit': unit, 'buckets': keys, 'series': series}


@router.get("/mailbox-stats/summary", responses=documented(Union[m.MailboxSummaryResponse, LimitedMailboxSummary]))
def get_mailbox_stats_summary(
    date_range: str = Query("30days", description="Date range: today, 7days, 30days, 90days, custom"),
    start_date: Optional[str] = Query(None, description="Custom start date (YYYY-MM-DD) - required when date_range is 'custom'"),
    end_date: Optional[str] = Query(None, description="Custom end date (YYYY-MM-DD) - required when date_range is 'custom'"),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Get summary statistics for all mailboxes

    A user limited to their own mail gets the totals of their own mailboxes and aliases.
    """
    viewer = limited_viewer(request)
    if viewer is not None:
        return limited.mailbox_summary(db, viewer, date_range, *parse_date_range(date_range, start_date, end_date))
    try:
        parsed_start, parsed_end = parse_date_range(date_range, start_date, end_date)
        
        total_mailboxes = db.query(func.count(MailboxStatistics.id)).scalar() or 0
        active_mailboxes = db.query(func.count(MailboxStatistics.id)).filter(
            MailboxStatistics.active == True
        ).scalar() or 0
        
        total_aliases = db.query(func.count(AliasStatistics.id)).scalar() or 0
        active_aliases = db.query(func.count(AliasStatistics.id)).filter(
            AliasStatistics.active == True
        ).scalar() or 0
        
        unique_domains = db.query(func.count(func.distinct(MailboxStatistics.domain))).scalar() or 0
        
        total_quota_used = db.query(func.sum(MailboxStatistics.quota_used)).scalar() or 0
        
        last_update = db.query(func.max(MailboxStatistics.updated_at)).scalar()
        
        mailbox_emails = [m.username.lower() for m in db.query(MailboxStatistics.username).all()]
        alias_emails = [a.alias_address.lower() for a in db.query(AliasStatistics.alias_address).all()]
        all_local_emails = set(mailbox_emails + alias_emails)
        alias_domain_map = get_alias_domain_map(db)
        if alias_domain_map:
            for email in list(all_local_emails):
                all_local_emails.update(expand_address(email, alias_domain_map))
        
        total_sent = 0
        total_received = 0
        total_sent_failed = 0
        
        if all_local_emails:
            emails = list(all_local_emails)
            per_email_counts = get_bulk_message_counts(
                get_message_legs(db, emails, parsed_start, parsed_end, with_activity=False), emails)
            for counts in per_email_counts.values():
                total_sent += counts['sent_total']
                total_received += counts['received_total']
                total_sent_failed += counts['sent_failed']

        total_messages = total_sent + total_received
        failure_rate = round((total_sent_failed / total_sent * 100) if total_sent > 0 else 0, 1)
        
        return {
            "total_sent": total_sent,
            "total_received": total_received,
            "total_messages": total_messages,
            "sent_failed": total_sent_failed,
            "failure_rate": failure_rate,
            "date_range": date_range,
            "start_date": format_datetime_utc(parsed_start),
            "end_date": format_datetime_utc(parsed_end),
            "last_update": format_datetime_utc(last_update)
        }
    except Exception as e:
        logger.error(f"Error fetching mailbox stats summary: {e}")
        return {"error": "Unable to load mailbox statistics. Check the application logs.", "total_mailboxes": 0}


@router.get("/mailbox-stats/all",
            responses=documented(Union[m.MailboxStatsResponse, LimitedMailboxPage], errors={422: Invalid}))
def get_all_mailbox_stats(
    domain: Optional[str] = None,
    active_only: bool = True,
    hide_zero: bool = False,
    almost_full: bool = False,
    search: Optional[str] = None,
    username: Optional[str] = Query(None, max_length=320, description="Only this mailbox: its address, whole, in any case and in either form of an IDN domain (the entity card's Open mailbox). Off by default"),
    date_range: str = Query("30days", description="Date range: today, 7days, 30days, 90days, custom"),
    start_date: Optional[str] = Query(None, description="Custom start date (YYYY-MM-DD) - required when date_range is 'custom'"),
    end_date: Optional[str] = Query(None, description="Custom end date (YYYY-MM-DD) - required when date_range is 'custom'"),
    sort_by: str = "sent_total",
    sort_order: str = "desc",
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=10, le=100, description="Items per page"),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Get all mailbox statistics with message counts and aliases (paginated)

    A user limited to their own mail gets only the mailboxes and aliases on their list, each with the scans
    its login sent and the user's message rows to it.
    """
    viewer = limited_viewer(request)
    if viewer is not None:
        parsed_start, parsed_end = parse_date_range(date_range, start_date, end_date)
        return limited.mailbox_stats(db, viewer, domain, active_only, hide_zero, almost_full, search, username, date_range,
                                     parsed_start, parsed_end, sort_by, sort_order, page, page_size)
    try:
        parsed_start, parsed_end = parse_date_range(date_range, start_date, end_date)
        
        query = db.query(MailboxStatistics)
        
        if domain:
            target = get_alias_domain_map(db).get(domain.lower(), domain)
            query = query.filter(MailboxStatistics.domain == target)
        
        if active_only:
            query = query.filter(MailboxStatistics.active == True)

        if almost_full:
            query = query.filter(MailboxStatistics.percent_in_use >= limited.ALMOST_FULL_PERCENT)
        
        if search:
            mailbox_search_term = f"%{search}%"
            
            alias_matched_usernames = db.query(AliasStatistics.primary_mailbox).filter(
                AliasStatistics.alias_address.ilike(mailbox_search_term)
            ).distinct().scalar_subquery()
            
            query = query.filter(
                or_(
                    MailboxStatistics.username.ilike(mailbox_search_term),
                    MailboxStatistics.name.ilike(mailbox_search_term),
                    MailboxStatistics.username.in_(alias_matched_usernames)
                )
            )
        
        if isinstance(username, str) and username.strip():
            query = query.filter(func.lower(MailboxStatistics.username).in_(_address_forms(username)))

        mailboxes = query.all()
        
        all_aliases = db.query(AliasStatistics).all()
        aliases_by_mailbox = {}
        for alias in all_aliases:
            aliases_by_mailbox.setdefault(alias.primary_mailbox, []).append(alias)
        
        alias_domain_map = get_alias_domain_map(db)
        domain_alias_addresses = {}
        all_emails = [mb.username for mb in mailboxes]
        for mb in mailboxes:
            variants = list(expand_address(mb.username, alias_domain_map))
            for alias in aliases_by_mailbox.get(mb.username, []):
                all_emails.append(alias.alias_address)
                variants.extend(expand_address(alias.alias_address, alias_domain_map))
            domain_alias_addresses[mb.username] = variants
            all_emails.extend(variants)
        
        legs_by_side = get_message_legs(db, all_emails, parsed_start, parsed_end)
        bulk_counts = get_bulk_message_counts(legs_by_side, all_emails)
        
        result = []
        for mb in mailboxes:
            counts = bulk_counts.get(mb.username.lower(), _empty_counts())
            
            aliases = aliases_by_mailbox.get(mb.username, [])
            
            alias_list = []
            alias_sent_total = 0
            alias_received_total = 0
            alias_failed_total = 0
            alias_internal_total = 0
            alias_delivered_total = 0
            
            for alias in aliases:
                alias_counts = bulk_counts.get(alias.alias_address.lower(), _empty_counts())
                alias_sent_total += alias_counts['sent_total']
                alias_received_total += alias_counts['received_total']
                alias_failed_total += alias_counts['sent_failed']
                alias_internal_total += alias_counts['direction_internal']
                alias_delivered_total += alias_counts['sent_delivered']
                
                alias_list.append({
                    "alias_address": alias.alias_address,
                    "active": alias.active,
                    "is_catch_all": alias.is_catch_all,
                    **alias_counts
                })
            
            for variant in domain_alias_addresses.get(mb.username, []):
                variant_counts = bulk_counts.get(variant, _empty_counts())
                if variant_counts['sent_total'] == 0 and variant_counts['received_total'] == 0:
                    continue
                alias_sent_total += variant_counts['sent_total']
                alias_received_total += variant_counts['received_total']
                alias_failed_total += variant_counts['sent_failed']
                alias_internal_total += variant_counts['direction_internal']
                alias_delivered_total += variant_counts['sent_delivered']
                alias_list.append({
                    "alias_address": variant,
                    "active": True,
                    "is_catch_all": False,
                    "is_domain_alias": True,
                    **variant_counts
                })

            combined_sent = counts['sent_total'] + alias_sent_total
            combined_received = counts['received_total'] + alias_received_total
            combined_total = combined_sent + combined_received
            combined_failed = counts['sent_failed'] + alias_failed_total
            combined_failure_rate = round((combined_failed / combined_sent * 100) if combined_sent > 0 else 0, 1)
            combined_internal = counts['direction_internal'] + alias_internal_total
            combined_delivered = counts['sent_delivered'] + alias_delivered_total
            combined_inbound = counts['direction_inbound']
            combined_outbound = counts['direction_outbound']
            
            result.append({
                "id": mb.id,
                "username": mb.username,
                "domain": mb.domain,
                "name": mb.name,
                "active": mb.active,
                "login_disabled": bool(mb.login_disabled),
                "quota": float(mb.quota or 0),
                "quota_formatted": format_bytes(mb.quota),
                "quota_used": float(mb.quota_used or 0),
                "quota_used_formatted": format_bytes(mb.quota_used),
                "percent_in_use": round(float(mb.percent_in_use or 0), 1),
                "messages_in_mailbox": mb.messages or 0,
                "last_imap_login": format_unix_timestamp(mb.last_imap_login),
                "last_pop3_login": format_unix_timestamp(mb.last_pop3_login),
                "last_smtp_login": format_unix_timestamp(mb.last_smtp_login),
                "last_sogo_login": format_unix_timestamp(mb.last_sogo_login),
                "rl_value": mb.rl_value,
                "rl_frame": mb.rl_frame,
                "attributes": mb.attributes or {},
                "mailbox_counts": counts,
                "aliases": alias_list,
                "alias_count": len(alias_list),
                "combined_sent": combined_sent,
                "combined_received": combined_received,
                "combined_total": combined_total,
                "combined_failed": combined_failed,
                "combined_failure_rate": combined_failure_rate,
                "combined_internal": combined_internal,
                "combined_delivered": combined_delivered,
                "combined_inbound": combined_inbound,
                "combined_outbound": combined_outbound,
                "created": format_datetime_utc(mb.created_at),
                "modified": format_datetime_utc(mb.updated_at)
            })
        
        reverse = sort_order.lower() == "desc"
        if sort_by == "sent_total":
            result.sort(key=lambda x: x['combined_sent'], reverse=reverse)
        elif sort_by == "received_total":
            result.sort(key=lambda x: x['combined_received'], reverse=reverse)
        elif sort_by == "failure_rate":
            result.sort(key=lambda x: x['combined_failure_rate'], reverse=reverse)
        elif sort_by == "username":
            result.sort(key=lambda x: x['username'].lower(), reverse=reverse)
        elif sort_by == "quota_used":
            result.sort(key=lambda x: x['quota_used'], reverse=reverse)
        else:
            result.sort(key=lambda x: x['combined_total'], reverse=reverse)
        
        if hide_zero:
            result = [r for r in result if r['combined_total'] > 0]
        
        total_pages = (len(result) + page_size - 1) // page_size
        start_index = (page - 1) * page_size
        end_index = start_index + page_size
        paginated_result = result[start_index:end_index]

        activity = get_bulk_activity(legs_by_side, {
            mb['username']: [mb['username']] + [a['alias_address'] for a in mb['aliases']]
            for mb in paginated_result
        }, parsed_start, parsed_end)
        for mb in paginated_result:
            mb['activity'] = activity['series'][mb['username']]

        return {
            "total": len(result),
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "date_range": date_range,
            "start_date": format_datetime_utc(parsed_start),
            "end_date": format_datetime_utc(parsed_end),
            "mailboxes": paginated_result,
            "activity_unit": activity['unit'],
            "activity_buckets": activity['buckets']
        }
    except Exception as e:
        logger.error(f"Error fetching all mailbox stats: {e}")
        return {"error": "Unable to load mailbox statistics. Check the application logs.", "total": 0, "mailboxes": []}


@router.get("/mailbox-stats/almost-full", responses=documented(m.AlmostFullMailboxes, errors={500: None}))
def get_almost_full_mailboxes(db: Session = Depends(get_db)):
    """
    Active mailboxes at 95% of their quota or more, the fullest first
    """
    try:
        rows = db.query(MailboxStatistics.username, MailboxStatistics.percent_in_use).filter(
            MailboxStatistics.active.is_(True),
            MailboxStatistics.percent_in_use >= NEEDS_ATTENTION_PERCENT,
        ).order_by(MailboxStatistics.percent_in_use.desc(), MailboxStatistics.username).all()
        return {"mailboxes": [{"username": username, "percent_in_use": round(percent, 1)} for username, percent in rows]}
    except Exception as e:
        logger.error(f"Error fetching almost full mailboxes: {e}")
        raise internal_error(e)


def _domain_forms(domain: str) -> List[str]:
    try:
        return entity_values.domain_forms(entity_values.normalize_domain(domain))
    except entity_values.InvalidValue:
        return [domain.strip().lower()]


def _address_forms(address: str) -> List[str]:
    if address.startswith("@"):
        return [f"@{form}" for form in _domain_forms(address[1:])]
    try:
        return entity_values.address_forms(entity_values.normalize_address(address)[0])
    except entity_values.InvalidValue:
        return [address.strip().lower()]


def _outside_targets(source: str, targets: Iterable[str], hosted: Set[str]) -> Dict[str, str]:
    if excluded_addresses.any_listed(*_address_forms(source)):
        return {}
    outside = {}
    for target in sorted(targets):
        forms = _address_forms(target)
        if ("@" in target and forms[0] not in INTERNAL_TARGETS
                and _domain_forms(target.rpartition("@")[2])[0] not in hosted
                and not excluded_addresses.any_listed(*forms)):
            outside.setdefault(forms[0], target)
    return outside


def _load_rule_forwards() -> Dict[str, Dict[str, datetime]]:
    message = RawServiceLog.raw_data["message"].astext
    with SessionLocal() as db:
        rows = db.query(message, RawServiceLog.time).filter(
            RawServiceLog.service == "dovecot",
            RawServiceLog.time >= datetime.utcnow() - timedelta(days=settings.raw_logs_retention_days),
            message.like("%forwarded to %"),
        ).all()
    latest = {}
    for text, time in rows:
        forward = parse_dovecot_forward(text)
        if forward:
            times = latest.setdefault(forward[0].lower(), {})
            times[forward[1]] = max(time, times.get(forward[1], time))
    return latest


def _forwards_worker(aliases: List[dict], hosted: Set[str]) -> List[dict]:
    forwards = []
    for alias in aliases:
        if alias["active"] != 1:
            continue
        outside = _outside_targets(alias["address"], [t.strip() for t in alias["goto"].split(",")], hosted)
        if outside:
            forwards.append({"source": alias["address"], "type": "alias", "targets": list(outside.values()),
                             "last_forwarded": None})
    for mailbox, times in _load_rule_forwards().items():
        outside = _outside_targets(mailbox, times, hosted)
        if outside:
            last = max(time for target, time in times.items() if _address_forms(target)[0] in outside)
            forwards.append({"source": mailbox, "type": "rule", "targets": list(outside.values()),
                             "last_forwarded": format_datetime_utc(last)})
    return sorted(forwards, key=lambda forward: (forward["source"].lower(), forward["type"]))


@router.get("/mailbox-stats/forwarding", responses=documented(m.Forwards, errors={403: None, 500: None, 502: None}))
async def get_forwarding():
    """
    Aliases and mailbox rules that send mail outside the server

    Aliases, domains and alias domains are read live from mailcow. A mailbox rule is listed by what it forwarded in
    the kept Dovecot log.
    """
    if not settings.is_feature_enabled('mailbox-stats'):
        raise HTTPException(status_code=403, detail=i18n.t("Mailbox Stats is off in Settings > Features."))
    try:
        aliases, domains, alias_domains = await asyncio.gather(
            mailcow_api.get_aliases(strict=True),
            mailcow_api.get_domains(strict=True),
            mailcow_api.get_alias_domains(strict=True)
        )
        names = [d["domain_name"] for d in domains] + [d["alias_domain"] for d in alias_domains]
        hosted = {_domain_forms(name)[0] for name in names}
        return {"forwards": await asyncio.to_thread(_forwards_worker, aliases, hosted)}
    except Exception as e:
        logger.error(f"Error fetching forwards: {e}")
        raise internal_error(e)


@router.get("/mailbox-stats/domains", responses=documented(m.MailboxDomainsResponse))
def get_mailbox_domains(db: Session = Depends(get_db), request: Request = None):
    """
    Get list of all domains for filtering

    A user limited to their own mail gets only the domains of their mailboxes and aliases.
    """
    viewer = limited_viewer(request)
    if viewer is not None:
        return limited.mailbox_domains(db, viewer)
    try:
        domains = db.query(
            MailboxStatistics.domain,
            func.count(MailboxStatistics.id).label('count')
        ).group_by(
            MailboxStatistics.domain
        ).order_by(
            MailboxStatistics.domain
        ).all()
        
        entries = [
            {"domain": d.domain, "mailbox_count": d.count}
            for d in domains
        ]
        alias_domain_map = get_alias_domain_map(db)
        counts_by_domain = {d.domain: d.count for d in domains}
        for alias in sorted(alias_domain_map):
            target = alias_domain_map[alias]
            if target in counts_by_domain and alias not in counts_by_domain:
                entries.append({"domain": alias, "mailbox_count": counts_by_domain[target],
                                "alias_of": target})
        entries.sort(key=lambda x: x["domain"])
        return {"domains": entries}
    except Exception as e:
        logger.error(f"Error fetching mailbox domains: {e}")
        return {"error": "Unable to load mailbox statistics. Check the application logs.", "domains": []}


@router.get("/mailbox-stats/refresh", responses=documented(m.MailboxRefreshResponse))
def refresh_mailbox_stats(db: Session = Depends(get_db)):
    """
    Get last update time for mailbox statistics
    """
    try:
        last_mailbox_update = db.query(func.max(MailboxStatistics.updated_at)).scalar()
        last_alias_update = db.query(func.max(AliasStatistics.updated_at)).scalar()
        
        return {
            "last_mailbox_update": format_datetime_utc(last_mailbox_update),
            "last_alias_update": format_datetime_utc(last_alias_update)
        }
    except Exception as e:
        logger.error(f"Error getting refresh info: {e}")
        return {"error": "Unable to load mailbox statistics. Check the application logs."}
