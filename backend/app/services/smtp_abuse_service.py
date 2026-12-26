import asyncio
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from sqlalchemy import func

from .. import i18n, stored_texts
from ..config import settings
from ..correlation import authenticated_submissions, submitting_mailbox
from ..database import get_db_context
from ..mailcow_api import (MailcowShownError, MailcowWriteUnknownError, mailcow_api, mailcow_handled_items,
                           mailcow_reply)
from ..models import (
    MessageCorrelation,
    SecurityAlert,
    SMTPAbuseAction,
    SMTPAbuseWhitelist,
)
from .stored_alerts import TITLE_MAX

logger = logging.getLogger(__name__)


def normalize(email: str) -> str:
    return (email or "").strip().lower()


def fetch_outbound_counts(window_minutes: int, limit: Optional[int] = None) -> Dict[str, int]:
    cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
    mailbox = submitting_mailbox()
    with get_db_context() as db:
        q = authenticated_submissions(db.query(
            mailbox.label("email"),
            func.count(MessageCorrelation.id).label("count"),
        )).filter(
            func.lower(MessageCorrelation.direction) == "outbound",
            MessageCorrelation.first_seen >= cutoff,
            mailbox.isnot(None),
            mailbox != "",
        ).group_by(mailbox).order_by(
            func.count(MessageCorrelation.id).desc()
        )
        if limit:
            q = q.limit(limit)
        return {row.email: int(row.count) for row in q.all()}


def fetch_whitelist(active_only: bool = True) -> List[Dict]:
    with get_db_context() as db:
        q = db.query(SMTPAbuseWhitelist)
        if active_only:
            q = q.filter(SMTPAbuseWhitelist.active.is_(True))
        return [
            {"email": r.email, "notes": r.notes, "active": r.active}
            for r in q.order_by(SMTPAbuseWhitelist.email).all()
        ]


def fetch_latest_actions() -> Dict[str, Dict]:
    with get_db_context() as db:
        latest = db.query(
            SMTPAbuseAction.email.label("email"),
            func.max(SMTPAbuseAction.created_at).label("ts"),
        ).group_by(SMTPAbuseAction.email).subquery()

        rows = db.query(SMTPAbuseAction).join(
            latest,
            (SMTPAbuseAction.email == latest.c.email)
            & (SMTPAbuseAction.created_at == latest.c.ts),
        ).all()
        return {
            normalize(r.email): {
                "action": r.action,
                "created_at": r.created_at,
                "automatic": r.automatic,
                "operator": r.operator,
                "message_count": r.message_count,
            }
            for r in rows
        }


def record_action(email: str, count: int, action: str, automatic: bool,
                  operator: str, app_passwords_revoked: int = 0) -> None:
    with get_db_context() as db:
        db.add(SMTPAbuseAction(
            email=normalize(email),
            message_count=count,
            threshold=settings.smtp_abuse_threshold,
            window_minutes=settings.smtp_abuse_window_minutes,
            action=action,
            automatic=automatic,
            operator=operator,
            app_passwords_revoked=app_passwords_revoked,
            created_at=datetime.utcnow(),
        ))
        db.commit()


def record_security_alert(email: str, count: int, revoked: int, automatic: bool) -> None:
    detail = stored_texts.joined(
        stored_texts.text("alerts.smtp_block", email, count, settings.smtp_abuse_window_minutes,
                          settings.smtp_abuse_threshold),
        "\n\n",
        stored_texts.text("alerts.smtp_block_revoked" if revoked else "alerts.smtp_block_unchanged", revoked),
        "\n",
        stored_texts.text("alerts.smtp_block_advice"),
    )
    with get_db_context() as db:
        db.add(SecurityAlert(
            alert_type="smtp_abuse_block",
            severity="critical",
            subject=normalize(email),
            title=stored_texts.encode(stored_texts.text("alerts.smtp_block_title", email), size=TITLE_MAX),
            detail=stored_texts.encode(detail),
            metric_value=float(count),
            baseline_value=float(settings.smtp_abuse_threshold),
            created_at=datetime.utcnow(),
        ))
        db.commit()


def set_whitelist(emails: List[str]) -> List[str]:
    wanted = {normalize(e) for e in emails if normalize(e)}
    with get_db_context() as db:
        existing = {r.email: r for r in db.query(SMTPAbuseWhitelist).all()}
        for email, row in existing.items():
            row.active = email in wanted
        for email in wanted - set(existing):
            db.add(SMTPAbuseWhitelist(email=email, active=True))
        db.commit()
    return sorted(wanted)


def upsert_whitelist_entry(email: str, notes: Optional[str]) -> None:
    email = normalize(email)
    with get_db_context() as db:
        row = db.query(SMTPAbuseWhitelist).filter(SMTPAbuseWhitelist.email == email).first()
        if row:
            row.active = True
            row.notes = notes
        else:
            db.add(SMTPAbuseWhitelist(email=email, notes=notes, active=True))
        db.commit()


def deactivate_whitelist_entry(email: str) -> bool:
    email = normalize(email)
    with get_db_context() as db:
        row = db.query(SMTPAbuseWhitelist).filter(SMTPAbuseWhitelist.email == email).first()
        if not row:
            return False
        row.active = False
        db.commit()
        return True


def in_unblock_grace(latest: Optional[Dict]) -> bool:
    if not latest or latest.get("action") != "unblocked":
        return False
    grace = settings.smtp_abuse_unblock_grace_minutes
    if grace <= 0:
        return False
    unblocked_at = latest.get("created_at")
    if not unblocked_at:
        return False
    return datetime.utcnow() - unblocked_at < timedelta(minutes=grace)


def find_candidates() -> List[Dict]:
    counts = fetch_outbound_counts(settings.smtp_abuse_window_minutes)
    whitelist = {e["email"] for e in fetch_whitelist()}
    latest_actions = fetch_latest_actions()

    candidates = []
    for email, count in counts.items():
        if count <= settings.smtp_abuse_threshold:
            continue
        if email in whitelist:
            continue
        latest = latest_actions.get(email)
        if latest and latest.get("action") == "blocked":
            continue
        if in_unblock_grace(latest):
            logger.info("[SMTP ABUSE] %s is over the limit but was recently "
                        "re-enabled by an operator - skipping (grace period)", email)
            continue
        candidates.append({"email": email, "count": count})
    return candidates


async def _revoke_app_passwords(email: str) -> int:
    entries = await mailcow_api.get_app_passwords(email)
    ids = [str(e["id"]) for e in entries
           if isinstance(e, dict) and e.get("id") is not None]
    if ids:
        await mailcow_api.delete_app_passwords(ids)
    return len(ids)


async def _notify_user_blocked(email: str, count: int, revoked: int = 0) -> None:
    if not settings.notification_smtp_configured:
        logger.info("SMTP not configured - skipping user notification for %s", email)
        return
    from .smtp_service import send_notification_email
    from . import email_layout as e

    window = settings.smtp_abuse_window_minutes
    limit = settings.smtp_abuse_threshold
    with i18n.speaking(i18n.system_language()):
        subject = i18n.t("Security alert: outgoing mail has been paused for your account")
        contact = settings.smtp_abuse_help_address or settings.admin_email or i18n.t("your administrator")
        text = "\n\n".join([
            i18n.t("Sending has been temporarily disabled for {0}.", email),
            i18n.t("We detected {0} outgoing messages in the last {1} minutes, above the limit of {2}. "
                   "This usually means the account is compromised.", count, window, limit),
            i18n.t("You can still receive mail. Your app passwords were removed, so a mail app "
                   "that used one needs a new one.")
            if revoked else i18n.t("You can still receive and read mail."),
            i18n.t("Please change your password and revoke any app passwords you no "
                   "longer use, then contact {0} to restore sending.", contact),
        ])
        html = e.render(
            title=i18n.t("Sending is paused for your account"), topic=i18n.t('Security'), tone='fail',
            intro=i18n.t("Your account {0} sent {1} messages in {2} minutes, above the limit of {3}. "
                         "This usually means someone else is using the account.", email, count, window, limit),
            blocks=[
                e.banner('ok', i18n.t('You can still receive and read mail'),
                         i18n.t('Only sending is paused. Your app passwords were removed, so a mail app that '
                                'used one needs a new one.') if revoked else i18n.t('Only sending is paused.')),
                e.panel(i18n.t('What to do'), e.panel_text("\n".join([
                    i18n.t("1. Change your password."),
                    i18n.t("2. Remove any app passwords you no longer use."),
                    i18n.t("3. Contact {0} to turn sending back on.", contact),
                ]))),
            ],
            footer=i18n.t("This message was sent to you automatically by your mail server."))
    await asyncio.to_thread(send_notification_email, email, subject, text, html)


_REFUSED = {"disable SMTP": "mailcow.smtp_off_refused", "re-enable SMTP": "mailcow.smtp_on_refused"}


def _ensure_mailcow_success(email: str, response, action: str) -> None:
    if mailcow_handled_items(response, [email]):
        return
    refusal = next((item.get("msg") for item in mailcow_reply(response)
                    if item.get("type") != "success" and item.get("msg")), None)
    if refusal:
        raise MailcowShownError(stored_texts.text(_REFUSED[action], email, str(refusal)))
    raise MailcowWriteUnknownError(f"{action} for {email}: {response}")


async def _notify_operator_blocked(email: str, count: int, revoked: int) -> None:
    from .app_address import page_link, with_link
    from .notification_service import notify
    from . import email_layout as e

    link = await asyncio.to_thread(
        page_link, 'security_settings' if settings.is_feature_enabled('netfilter') else 'dashboard')
    window = settings.smtp_abuse_window_minutes
    limit = settings.smtp_abuse_threshold
    with i18n.speaking(i18n.system_language()):
        subject = i18n.t("[Security] {0}", i18n.t("SMTP disabled (abuse protection): {0}", email))
        text = (
            i18n.t("{0} sent {1} outbound messages in {2} minutes (limit: {3}).", email, count, window, limit)
            + "\n\n"
            + i18n.t("SMTP has been disabled for this mailbox. App passwords revoked: {0}.", revoked)
            + "\n"
            + (i18n.t("The mailbox still receives mail; mail apps that signed in with a revoked app password "
                      "stop working.")
               if revoked else i18n.t("The mailbox still receives mail, and IMAP access is unchanged."))
            + " "
            + i18n.t("Re-enable from Security → Settings → Outgoing spam after securing the account.")
        )
        html = e.render(
            title=i18n.t("Sending is off for {0}", email), topic=i18n.t('Security'), tone='fail',
            intro=i18n.t("The mailbox sent {0} messages in {1} minutes, above the limit of {2}. "
                         "Abuse protection turned SMTP off.", count, window, limit),
            blocks=[
                e.stats([
                    (i18n.t('Sent'), count, 'fail', i18n.t("in {0} minutes", window)),
                    (i18n.t('Limit'), limit),
                    (i18n.t('App passwords revoked'), revoked),
                ]),
                e.banner('warn', i18n.t('What to do'),
                         i18n.t("Secure the account, then turn sending back on from Security, Settings, "
                                "Outgoing spam.")
                         + " "
                         + (i18n.t("Its app passwords were revoked, so mail apps that used one need a new one.")
                            if revoked else i18n.t("Receiving mail (IMAP) still works."))),
            ],
            link=link, footer=i18n.t("Outgoing spam protection is on in Settings, Outgoing spam."))
    await asyncio.to_thread(notify, subject, with_link(text, link), html, None, "security")


async def block_mailbox(email: str, count: int, automatic: bool = False,
                        operator: str = "system") -> Dict:
    email = normalize(email)

    response = await mailcow_api.edit_mailbox(email, {"smtp_access": "0"})
    _ensure_mailcow_success(email, response, "disable SMTP")

    revoked = 0
    if settings.smtp_abuse_revoke_app_passwords:
        try:
            revoked = await _revoke_app_passwords(email)
        except Exception as e:
            logger.error("Could not revoke app passwords for %s: %s", email, e)

    await asyncio.to_thread(record_action, email, count, "blocked", automatic, operator, revoked)
    try:
        await asyncio.to_thread(record_security_alert, email, count, revoked, automatic)
    except Exception as e:
        logger.error("Could not record security alert for %s: %s", email, e)

    try:
        await _notify_operator_blocked(email, count, revoked)
    except Exception as e:
        logger.error("Could not notify operator about %s: %s", email, e)
    try:
        await _notify_user_blocked(email, count, revoked)
    except Exception as e:
        logger.error("Could not notify %s: %s", email, e)

    logger.warning("[SMTP ABUSE] SMTP disabled for %s (%s messages, %s app passwords revoked)",
                   email, count, revoked)
    return {
        "email": email,
        "smtp_access": False,
        "app_passwords_revoked": revoked,
        "message_count": count,
    }


async def unblock_mailbox(email: str, operator: str = "manual") -> Dict:
    email = normalize(email)
    response = await mailcow_api.edit_mailbox(email, {"smtp_access": "1"})
    _ensure_mailcow_success(email, response, "re-enable SMTP")
    await asyncio.to_thread(record_action, email, 0, "unblocked", False, operator, 0)
    logger.info("[SMTP ABUSE] SMTP re-enabled for %s by %s (grace: %s min)",
                email, operator, settings.smtp_abuse_unblock_grace_minutes)
    return {"email": email, "smtp_access": True}


async def run_abuse_protection() -> Dict:
    if not settings.smtp_abuse_enabled:
        return {"status": "disabled"}
    if not mailcow_api.has_rw_key:
        logger.warning("[SMTP ABUSE] Enabled but no Read-Write mailcow API key - skipping")
        return {"status": "no_rw_key"}

    candidates = await asyncio.to_thread(find_candidates)
    blocked = []
    failed = []
    for candidate in candidates:
        try:
            await block_mailbox(candidate["email"], candidate["count"],
                                automatic=True, operator="smtp-abuse")
            blocked.append(candidate["email"])
        except Exception as e:
            failed.append(candidate["email"])
            logger.error("[SMTP ABUSE] Failed to block %s: %s", candidate["email"], e)
    return {"status": "ok", "blocked": blocked, "failed": failed, "checked": len(candidates)}
