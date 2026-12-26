import logging
from typing import List, Dict

from .. import i18n, stored_texts
from ..config import settings
from . import email_layout as e
from . import stored_alerts
from .app_address import page_link, with_link
from .smtp_service import get_notification_email
from .notification_service import notify, any_channel_configured

logger = logging.getLogger(__name__)

_FOOTER = i18n.mark("Import errors go to the address set in Settings, Notifications.")


def send_dmarc_error_notification(failed_emails: List[Dict], sync_id: int) -> bool:
    if not failed_emails:
        return True

    stored_alerts.record_dmarc_import_failed(failed_emails)

    recipient = get_notification_email(settings.dmarc_error_email)
    if not recipient and not any_channel_configured():
        logger.warning("No notification channel configured (DMARC_ERROR_EMAIL/ADMIN_EMAIL or webhook)")
        return False

    link = page_link('dmarc')
    with i18n.speaking(i18n.system_language()):
        subject = i18n.t("DMARC & TLS: {0}", _title(failed_emails))
        text_content = with_link(_create_text_content(failed_emails, sync_id), link)
        html_content = _create_html_content(failed_emails, sync_id, link)

    results = notify(subject, text_content, html_content, email_recipient=recipient,
                     alert_type="dmarc_errors")
    return results['email'] or results['channels_sent'] > 0


def _title(failed_emails: List[Dict]) -> str:
    n = len(failed_emails)
    return i18n.tn(n, "{0} report email could not be imported", "{0} report emails could not be imported", n)


def _intro(sync_id: int) -> str:
    return i18n.t("The import from the DMARC mailbox (sync #{0}) skipped these emails. "
                  "The reports in them are not in the app.", sync_id)


def _create_text_content(failed_emails: List[Dict], sync_id: int) -> str:
    unknown = i18n.t("unknown")
    lines = [
        _title(failed_emails),
        _intro(sync_id),
        i18n.t("Date: {0}", e.format_date(e.local_now(), time=True)),
        "",
    ]

    for i, email_data in enumerate(failed_emails, 1):
        lines.append(i18n.t("{0}. Email ID: {1}", i, email_data.get('email_id', unknown)))
        if email_data.get('folder'):
            lines.append("   " + i18n.t("Folder: {0}", email_data['folder']))
        lines.append("   " + i18n.t("Message-ID: {0}", email_data.get('message_id', unknown)))
        lines.append("   " + i18n.t("Subject: {0}", email_data.get('subject', unknown)))
        lines.append("   " + i18n.t("Error: {0}", stored_texts.render_stored(email_data.get('error', unknown))))
        lines.append("")

    lines.append(i18n.t(_FOOTER))

    return "\n".join(lines)


def _create_html_content(failed_emails: List[Dict], sync_id: int, link=None) -> str:
    unknown = i18n.t("unknown")
    blocks = [
        e.panel(
            email_data.get('subject') or i18n.t('(no subject)'),
            e.kv([
                (i18n.t('Error'), stored_texts.render_stored(email_data.get('error', unknown)), 'fail'),
                ('Message-ID', e.mono(email_data.get('message_id', unknown))),
                (i18n.t('Email ID'), email_data.get('email_id', unknown)),
            ] + ([(i18n.t('Folder'), email_data['folder'])] if email_data.get('folder') else [])),
        )
        for email_data in failed_emails
    ]
    advice = i18n.t("Open the emails in the DMARC mailbox to check them.")
    if settings.dmarc_manual_upload_enabled:
        advice += " " + i18n.t("If one is a valid report, you can upload it by hand on the DMARC & TLS page.")
    blocks.append(e.paragraph(advice, muted=True))
    return e.render(
        title=_title(failed_emails), topic='DMARC & TLS', tone='fail',
        intro=_intro(sync_id), blocks=blocks, link=link, footer=i18n.t(_FOOTER))
