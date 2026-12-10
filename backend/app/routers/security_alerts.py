import logging
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Body, Depends, Query, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, false, func, true, update
from sqlalchemy.orm import Session

from .. import i18n, stored_texts
from ..database import get_db
from ..models import SecurityAlert, MessageCorrelation, NetfilterLog, SMTPAbuseAction
from ..config import settings
from ..correlation import authenticated_submissions, submitting_mailbox
from ..services import excluded_addresses
from ..services.stored_alerts import ACTIVITY_TYPES, ALERT_AREAS, TITLE_MAX, bounded_title
from ..agent_access.scopes import READ, WRITE
from ..user_access import NOT_PERMITTED, caller_is_admin, caller_may
from ..utils import internal_error, format_datetime_for_api as format_datetime_utc
from ..api_models import Invalid, documented
from ..api_models import security as m

logger = logging.getLogger(__name__)

router = APIRouter()

MAX_ACK_IDS = 10000


def _types(request: Request, kind: str) -> List[str]:
    return sorted(t for t, area in ALERT_AREAS.items() if caller_may(request, area, kind))


def _allowed(request: Request, kind: str):
    if caller_is_admin(request):
        return true()
    types = _types(request, kind)
    return SecurityAlert.alert_type.in_(types) if types else false()


def _may(request: Request, alert_type: str, kind: str) -> bool:
    area = ALERT_AREAS.get(alert_type)
    return caller_is_admin(request) if area is None else caller_may(request, area, kind)


STATED_NUMBERS = {
    "alerts.volume_spike": {"window_minutes": 2, "baseline_days": 6},
    "alerts.auth_burst": {"window_minutes": 3},
    "alerts.smtp_block": {"window_minutes": 2},
    "alerts.smtp_block_revoked": {"app_passwords_revoked": 0},
    "alerts.smtp_block_unchanged": {"app_passwords_revoked": 0},
}
DETAIL_WINDOW_RE = re.compile(r"in the last (\d+) minutes")
DETAIL_BASELINE_RE = re.compile(r"over the past (\d+) days")
BLOCK_WINDOW_RE = re.compile(r"\bin (\d+) minutes?\b")
REVOKED_RE = re.compile(r"App passwords revoked: (\d+)")


def _numbers_in_english(alert: SecurityAlert) -> dict:
    patterns = {
        "window_minutes": BLOCK_WINDOW_RE if alert.alert_type == 'smtp_abuse_block' else DETAIL_WINDOW_RE,
        "baseline_days": DETAIL_BASELINE_RE,
        "app_passwords_revoked": REVOKED_RE,
    }
    found = {name: pattern.search(alert.detail or "") for name, pattern in patterns.items()}
    return {name: int(match.group(1)) for name, match in found.items() if match}


def _stated_numbers(alert: SecurityAlert) -> dict:
    detail = stored_texts.stored(alert.detail)
    if not isinstance(detail, dict):
        return _numbers_in_english(alert)
    parts = detail.get("parts")
    numbers = {}
    for part in parts if isinstance(parts, list) else [detail]:
        if not isinstance(part, dict):
            continue
        values = part.get("values")
        for name, index in STATED_NUMBERS.get(part.get("code"), {}).items():
            value = values[index] if isinstance(values, list) and index < len(values) else None
            if isinstance(value, int) and not isinstance(value, bool):
                numbers[name] = value
    return numbers


def _title(a: SecurityAlert) -> str:
    title = str(stored_texts.render_stored(a.title) or "")
    return title[:TITLE_MAX] if a.alert_type in ACTIVITY_TYPES else bounded_title(title)


def _dns_changes(a: SecurityAlert) -> Optional[List[dict]]:
    detail = stored_texts.stored(a.detail)
    changes = detail.get("changes") if isinstance(detail, dict) else None
    if a.alert_type != 'dns_change' or not isinstance(changes, list):
        return None
    return [{"type": change["type"], "before": stored_texts.render(change["before"]),
             "now": stored_texts.render(change["now"])} for change in changes]


def _serialize(a: SecurityAlert) -> dict:
    numbers = _stated_numbers(a)
    return {
        "id": a.id,
        "alert_type": a.alert_type,
        "severity": a.severity,
        "subject": a.subject,
        "title": _title(a),
        "detail": stored_texts.render_stored(a.detail),
        "metric_value": a.metric_value,
        "baseline_value": a.baseline_value,
        "window_minutes": numbers.get("window_minutes"),
        "app_passwords_revoked": numbers.get("app_passwords_revoked"),
        "changes": _dns_changes(a),
        "acknowledged": a.acknowledged,
        "created_at": format_datetime_utc(a.created_at),
    }


@router.get("/security-alerts", responses=documented(m.SecurityAlertsResponse, errors={422: Invalid, 500: None}))
def list_security_alerts(
    request: Request,
    acknowledged: Optional[bool] = Query(None, description="Filter by acknowledged state"),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """List the alerts of the areas the caller may view (newest first), with how
    many are open and which open ones the caller may dismiss. Without View for
    any of Security, Domains and DMARC & TLS the list is empty."""
    try:
        readable = _allowed(request, READ)
        writable = _allowed(request, WRITE)
        is_open = SecurityAlert.acknowledged == False  # noqa: E712
        db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        q = db.query(SecurityAlert).filter(readable)
        if acknowledged is not None:
            q = q.filter(SecurityAlert.acknowledged == acknowledged)
        alerts = q.order_by(SecurityAlert.created_at.desc()).limit(limit).all()

        def newest_ids(condition):
            return [row[0] for row in db.query(SecurityAlert.id).filter(condition, is_open).order_by(
                SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).limit(MAX_ACK_IDS + 1).all()]

        open_ids = newest_ids(readable)
        unacked = len(open_ids) if len(open_ids) <= MAX_ACK_IDS else db.query(SecurityAlert).filter(
            readable, is_open).count()
        critical = db.query(SecurityAlert).filter(readable, is_open, SecurityAlert.severity == 'critical').count()
        writable_ids = newest_ids(and_(readable, writable))

        return {
            "enabled": settings.anomaly_detection_enabled,
            "alerts": [_serialize(a) for a in alerts],
            "unacknowledged_count": unacked,
            "unacknowledged_critical": critical,
            "unacknowledged_ids": open_ids[:MAX_ACK_IDS],
            "writable_ids": writable_ids[:MAX_ACK_IDS],
        }
    except Exception as e:
        logger.error(f"Error listing security alerts: {e}")
        raise internal_error(e)


def _acknowledge(db: Session, condition) -> dict:
    receipt = uuid.uuid4()
    ids = [row[0] for row in db.execute(
        update(SecurityAlert)
        .where(condition, SecurityAlert.acknowledged == False)  # noqa: E712
        .values(acknowledged=True, ack_batch=receipt)
        .returning(SecurityAlert.id)
    ).all()]
    db.commit()
    return {"status": "success", "acknowledged": len(ids), "ids": sorted(ids), "receipt": str(receipt) if ids else None}


class AcknowledgeIds(BaseModel):
    ids: List[int] = Field(..., min_length=1, max_length=MAX_ACK_IDS)


@router.post("/security-alerts/{alert_id}/acknowledge", responses=documented(m.AcknowledgeResponse, errors={403: None, 404: None, 422: Invalid, 500: None}))
def acknowledge_alert(alert_id: int, request: Request, db: Session = Depends(get_db)):
    """Mark a single alert as acknowledged. The answer's receipt undoes it; an
    alert that was already acknowledged (by another tab) gives no receipt.
    404 for an alert of an area the caller may not view, 403 for one it may
    view but not act in."""
    try:
        row = db.query(SecurityAlert.alert_type).filter(SecurityAlert.id == alert_id).first()
        if not row or not _may(request, row[0], READ):
            raise HTTPException(status_code=404, detail=i18n.t("Alert not found"))
        if not _may(request, row[0], WRITE):
            raise HTTPException(status_code=403, detail=NOT_PERMITTED)
        return _acknowledge(db, and_(SecurityAlert.id == alert_id, _allowed(request, WRITE)))
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error acknowledging alert: {e}")
        raise internal_error(e)


@router.post("/security-alerts/acknowledge-all", responses=documented(m.AcknowledgeResponse, errors={422: Invalid, 500: None}))
def acknowledge_all_alerts(request: Request, body: Optional[AcknowledgeIds] = Body(None), db: Session = Depends(get_db)):
    """Acknowledge the open alerts whose ids are given (the list's
    writable_ids), or, with no body, every open alert, of the areas the caller
    may act in; any other id is left as it is. The answer's receipt undoes
    exactly what changed."""
    try:
        condition = SecurityAlert.id.in_(set(body.ids)) if body else SecurityAlert.id.isnot(None)
        return _acknowledge(db, and_(condition, _allowed(request, WRITE)))
    except Exception as e:
        db.rollback()
        logger.error(f"Error acknowledging all alerts: {e}")
        raise internal_error(e)


@router.post("/security-alerts/acknowledgements/{receipt}/undo", responses=documented(m.UndoAcknowledgeResponse, errors={422: Invalid, 500: None}))
def undo_acknowledgement(receipt: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Re-open the alerts a dismissal acknowledged, by its receipt: only those
    still acknowledged under it (a second undo changes nothing), and of those
    only the ones of the areas the caller may act in now. The others keep the
    receipt, for someone who may."""
    try:
        ids = [row[0] for row in db.execute(
            update(SecurityAlert)
            .where(SecurityAlert.ack_batch == receipt, SecurityAlert.acknowledged == True,  # noqa: E712
                   _allowed(request, WRITE))
            .values(acknowledged=False, ack_batch=None)
            .returning(SecurityAlert.id)
        ).all()]
        db.commit()
        return {"status": "success", "restored": len(ids), "ids": sorted(ids)}
    except Exception as e:
        db.rollback()
        logger.error(f"Error undoing an acknowledgement: {e}")
        raise internal_error(e)


BUCKET_MINUTES = 15
AFTER_HOURS = 2
SENT_MAIL_ALERTS = ('volume_spike', 'smtp_abuse_block')
BLOCK_ACTION_MATCH = timedelta(minutes=5)
UNKNOWN_WINDOW_MINUTES = 60


def _events(db: Session, alert: SecurityAlert, start, end):
    subject = (alert.subject or '').lower()
    if alert.alert_type in SENT_MAIL_ALERTS:
        return authenticated_submissions(
            db.query(MessageCorrelation.first_seen, MessageCorrelation.recipient,
                     MessageCorrelation.final_status, MessageCorrelation.subject)).filter(
            MessageCorrelation.direction == 'outbound',
            submitting_mailbox() == subject,
            MessageCorrelation.first_seen >= start, MessageCorrelation.first_seen < end,
            excluded_addresses.correlation_visible(),
        ).all()
    return db.query(NetfilterLog.time, NetfilterLog.ip, NetfilterLog.country_name, NetfilterLog.asn_org).filter(
        func.lower(NetfilterLog.username) == subject,
        NetfilterLog.time >= start, NetfilterLog.time < end,
    ).all()


def _block_window(db: Session, alert: SecurityAlert) -> Optional[int]:
    at = alert.created_at
    actions = db.query(SMTPAbuseAction.created_at, SMTPAbuseAction.window_minutes).filter(
        SMTPAbuseAction.email == (alert.subject or '').lower(),
        SMTPAbuseAction.action == 'blocked',
        SMTPAbuseAction.created_at >= at - BLOCK_ACTION_MATCH,
        SMTPAbuseAction.created_at <= at + BLOCK_ACTION_MATCH,
    ).all()
    if not actions:
        return None
    return max(min(actions, key=lambda r: abs(r[0] - at))[1], 1)


def _at_least_one(value: Optional[int]) -> Optional[int]:
    return max(value, 1) if value is not None else None


def _top(counter: Counter, limit: int = 6) -> list:
    return [{'name': name, 'count': count} for name, count in counter.most_common(limit)]


@router.get("/security-alerts/{alert_id}/activity", responses=documented(m.AlertActivityResponse, errors={404: None, 422: Invalid, 500: None}))
def alert_activity(alert_id: int, request: Request = None, db: Session = Depends(get_db)):
    """
    The history behind an alert: counts per 15 minutes from the baseline period
    before it to two hours after, and what happened around it (from the check
    window before the alert to an hour after): recipient domains, delivery
    results and subjects for a volume spike or an SMTP block; source addresses, countries and
    networks for an auth failure burst. Recipient domains, results and subjects
    are mail from Messages: empty for a caller without View for Messages.
    Only these three kinds of alert have activity: 404 for any other.
    """
    with_messages = caller_may(request, "messages", READ)
    try:
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
        if not alert or alert.alert_type not in ACTIVITY_TYPES:
            raise HTTPException(status_code=404, detail=i18n.t("Alert not found"))
        at = alert.created_at
        numbers = _stated_numbers(alert)
        if alert.alert_type == 'smtp_abuse_block':
            window = _block_window(db, alert)
        else:
            window = _at_least_one(numbers.get("window_minutes"))
        baseline_days = (_at_least_one(numbers.get("baseline_days"))
                         or max(int(settings.anomaly_baseline_days or 7), 1))
        start = (at - timedelta(days=baseline_days)).replace(minute=0, second=0, microsecond=0)
        end = at + timedelta(hours=AFTER_HOURS)
        rows = _events(db, alert, start, end)

        step = timedelta(minutes=BUCKET_MINUTES)
        counts = Counter(int((row[0] - start) / step) for row in rows if row[0])
        seen_to = min(end, datetime.utcnow())
        buckets = []
        t, i = start, 0
        while t < seen_to:
            buckets.append({'start': format_datetime_utc(t), 'count': counts.get(i, 0),
                            'partial': t + step > seen_to})
            t += step
            i += 1

        around_from, around_to = at - timedelta(minutes=window or UNKNOWN_WINDOW_MINUTES), at + timedelta(hours=1)
        near = [row for row in rows if row[0] and around_from <= row[0] <= around_to]
        if alert.alert_type in SENT_MAIL_ALERTS and not with_messages:
            around = {'recipient_domains': [], 'results': [], 'subjects': []}
        elif alert.alert_type in SENT_MAIL_ALERTS:
            around = {
                'recipient_domains': _top(Counter((r[1] or '?').split('@')[-1].lower() for r in near)),
                'results': _top(Counter((r[2] or 'unknown') for r in near)),
                'subjects': _top(Counter((r[3] or '(no subject)') for r in near), 5),
            }
        else:
            around = {
                'addresses': _top(Counter(r[1] or '?' for r in near)),
                'address_count': len({r[1] or '?' for r in near}),
                'countries': _top(Counter(r[2] or 'Unknown' for r in near)),
                'networks': _top(Counter(r[3] or 'Unknown' for r in near)),
            }
        return {
            'alert': _serialize(alert),
            'bucket_minutes': BUCKET_MINUTES,
            'window_minutes': window,
            'baseline_days': baseline_days,
            'buckets': buckets,
            'data_end': seen_to.isoformat(timespec='microseconds') + 'Z',
            'around': {'from': around_from.isoformat(timespec='microseconds') + 'Z', 'to': around_to.isoformat(timespec='microseconds') + 'Z',
                       'total': len(near), **around},
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error building the activity of an alert: {e}")
        raise internal_error(e)
