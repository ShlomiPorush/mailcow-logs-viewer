import asyncio
import logging
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from .. import i18n, leader, stored_texts
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple

from ..database import get_db_context
from ..app_time import as_utc, zone_label
from ..config import settings
from ..services.smtp_service import send_notification_email
from ..utils import format_datetime_for_api
from ..api_models import Invalid, documented
from ..api_models import mailboxes as m

from .mailbox_stats import get_mailbox_stats_summary, get_all_mailbox_stats
from .blacklist import get_monitored_hosts
from .status import get_mailcow_info, get_storage_status
from .domains import load_domains_with_dns

logger = logging.getLogger(__name__)

router = APIRouter()

def _get_summary_statistics_worker():
    with get_db_context() as db:
        traffic = get_mailbox_stats_summary(date_range="7days", db=db)
        failures = get_all_mailbox_stats(
            date_range="7days",
            sort_by="failure_rate",
            sort_order="desc",
            page=1,
            page_size=20,
            active_only=True,
            hide_zero=True,
            db=db,
        )
        failed = traffic.get('error') or failures.get('error')
        if failed:
            raise RuntimeError(failed)
        return traffic, failures


async def _count(read) -> Optional[int]:
    try:
        return len(await read())
    except Exception as e:
        logger.error(f"Failed to fetch queue/quarantine data: {e}")
        return None


async def get_system_summary_data() -> Dict[str, Any]:
    traffic_data, top_failures_response = await asyncio.to_thread(_get_summary_statistics_worker)
    
    system_data = await get_mailcow_info()
    
    storage_data = await get_storage_status()
    
    blacklist_data = await asyncio.to_thread(get_monitored_hosts)
    
    hosts = blacklist_data.get('hosts', [])
    listed_hosts = [h for h in hosts if h.get('status') == 'listed']
    blacklist_summary = {
        "status": "listed" if listed_hosts else "clean",
        "listed_count": len(listed_hosts),
        "total_hosts": len(hosts),
        "hosts": hosts
    }

    raw_top_failures = top_failures_response.get('mailboxes', [])
    top_failures = [m for m in raw_top_failures if m.get('combined_failed', 0) > 0][:5]
    
    domains_response = await load_domains_with_dns()
    all_domains = domains_response.get('domains', [])
    
    issues_list = []
    for d in all_domains:
        if not d.get('active'):
            continue
            
        domain_name = d.get('domain_name')
        checks = d.get('dns_checks', {}) or {}
        domain_issues = []
        
        spf = checks.get('spf', {}) or {}
        if spf.get('status') == 'error' or (spf.get('valid') is False and spf.get('status') != 'warning'):
             domain_issues.append(("SPF", spf.get('message') or spf.get('error')))

        dkim = checks.get('dkim', {}) or {}
        if dkim.get('status') == 'error' or (dkim.get('match') is False and dkim.get('status') != 'warning'):
             domain_issues.append(("DKIM", dkim.get('message')))
             
        dmarc = checks.get('dmarc', {}) or {}
        if dmarc.get('status') == 'error':
             domain_issues.append(("DMARC", dmarc.get('message')))
        
        if domain_issues:
            issues_list.append({
                "domain": domain_name,
                "issues": domain_issues
            })

    from ..mailcow_api import mailcow_api
    queue_count, quarantine_count = await asyncio.gather(
        _count(mailcow_api.get_queue), _count(mailcow_api.get_quarantine))

    return {
        "timestamp": format_datetime_for_api(datetime.now(timezone.utc)),
        "traffic": traffic_data,
        "system": system_data,
        "storage": storage_data,
        "blacklist": blacklist_summary,
        "top_failures": top_failures,
        "dns_issues": issues_list,
        "queue": {"count": queue_count},
        "quarantine": {"count": quarantine_count}
    }

@router.get("/system/summary", responses=documented(m.SystemSummaryResponse, errors={500: None, 502: None}))
async def get_summary_report():
    """
    Get the weekly summary report data
    """
    data = await get_system_summary_data()
    return {key: _api_dns_issues(value) if key == "dns_issues" else value for key, value in data.items()}


def _api_dns_issues(issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{**issue, "issues": [f"{label}: {stored_texts.render(message) or 'Invalid'}" for label, message in issue["issues"]]}
            for issue in issues]

@router.post("/system/summary/email", dependencies=[Depends(leader.require_leader)], responses=documented(m.SummaryEmailResponse, errors={422: Invalid, 503: None}))
def send_summary_report_email(
    background_tasks: BackgroundTasks, 
    force: bool = False
):
    """
    Trigger sending the weekly summary email
    """
    if not settings.enable_weekly_summary and not force:
        return {"status": "skipped", "reason": "Weekly summary disabled"}
        
    background_tasks.add_task(_send_in_background)
    return {"status": "queued", "message": "Weekly summary email generation started"}

_STATUS_TAGS = {'clean': i18n.mark('Clean'), 'error': i18n.mark('Error'), 'unknown': i18n.mark('Unknown')}
_STATUS_WORDS = {'listed': i18n.mark('listed'), 'clean': i18n.mark('clean'), 'error': i18n.mark('error'),
                 'unknown': i18n.mark('unknown')}


def _n(value) -> str:
    if value is None:
        return i18n.t('Unknown')
    return f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value)


def _listed_on(host) -> List[str]:
    return [str(r.get('name', i18n.t('Unknown'))) for r in host.get('results', []) if r.get('listed')]


def _status_tag(status) -> str:
    label = _STATUS_TAGS.get(status)
    return i18n.t(label) if label else str(status).capitalize()


def _status_word(status) -> str:
    word = _STATUS_WORDS.get(status)
    return i18n.t(word) if word else str(status)


def _issue_line(issue) -> str:
    label, message = issue
    message = stored_texts.render(message)
    return f"{label}: {message}" if message else i18n.t('{0}: Invalid', label)


def _summary_window(traffic: Dict[str, Any], now: datetime) -> Tuple[datetime, datetime]:
    try:
        return tuple(datetime.fromisoformat(traffic[key].replace('Z', '+00:00'))
                     for key in ('start_date', 'end_date'))
    except (KeyError, AttributeError, TypeError, ValueError):
        moment = as_utc(now)
        return moment - timedelta(days=7), moment


def build_summary_email(data: Dict[str, Any], now: datetime = None, link=None) -> Tuple[str, str, str]:
    with i18n.speaking(i18n.system_language()):
        message = _summary_email(data, now, link)
    return message


def _summary_email(data: Dict[str, Any], now: Optional[datetime], link) -> Tuple[str, str, str]:
    from ..services import email_layout as e
    from ..services.app_address import with_link

    now = now or e.local_now()
    system = data['system']
    traffic = data['traffic']
    storage = data['storage']
    hosts = data['blacklist'].get('hosts', [])
    top_failures = data['top_failures']
    dns_issues = data['dns_issues']
    queue = data['queue']['count']
    quarantine = data['quarantine']['count']

    start, end = _summary_window(traffic, now)
    same_zone = zone_label(start) == zone_label(end)
    period = i18n.t('{0} to {1}', e.format_date(start, time=True, zone=not same_zone), e.format_date(end, time=True))
    listed = [h for h in hosts if h.get('status') == 'listed']
    rate = traffic.get('failure_rate', 0) or 0
    rate_high = rate > 5

    attention = []
    if listed:
        attention.append(i18n.tn(len(listed), '{0} host on a blacklist', '{0} hosts on a blacklist', len(listed)))
    if dns_issues:
        attention.append(i18n.tn(len(dns_issues), 'DNS issues on {0} domain', 'DNS issues on {0} domains', len(dns_issues)))
    if rate_high:
        attention.append(i18n.t('a failure rate of {0}%', rate))
    if attention:
        intro = i18n.t('{0}. Needs a look: {1}.', period, ', '.join(attention))
    else:
        intro = i18n.t('{0}. Nothing needs your attention.', period)
    footer = i18n.t('The weekly summary is on in Settings, Notifications.')
    no_hosts = i18n.t('No hosts are monitored')

    blocks = [
        e.stats([
            (i18n.t('Sent'), _n(traffic.get('total_sent', 0))),
            (i18n.t('Received'), _n(traffic.get('total_received', 0))),
            (i18n.t('Failed'), _n(traffic.get('sent_failed', 0)), 'fail' if traffic.get('sent_failed') else None),
            (i18n.t('Failure rate'), f"{rate}%", 'fail' if rate_high else 'ok',
             i18n.t('Above 5%') if rate_high else i18n.t('Under 5%')),
            (i18n.t('Queue'), _n(queue), 'warn' if queue else None),
            (i18n.t('Quarantine'), _n(quarantine), 'warn' if quarantine else None),
        ]),
        e.panel(i18n.t('System'), e.kv([
            (i18n.t('Mailboxes'), _n(system['mailboxes']['active'])),
            (i18n.t('Aliases'), _n(system['aliases']['active'])),
            (i18n.t('Domains'), _n(system['domains']['active'])),
            (i18n.t('Storage used'), storage['used_percent']),
        ])),
        e.panel(i18n.t('Blacklists'), e.table([i18n.t('Host'), i18n.t('Status'), i18n.t('Listed on')], [
            [h.get('hostname'),
             e.tag(i18n.t('Listed'), 'fail') if h.get('status') == 'listed' else e.tag(_status_tag(h.get('status', 'unknown')), 'ok' if h.get('status') == 'clean' else 'muted'),
             ', '.join(_listed_on(h)) if h.get('status') == 'listed' else '-']
            for h in hosts
        ], empty=no_hosts), count=len(hosts) or None),
    ]
    if dns_issues:
        blocks.append(e.panel(i18n.t('DNS issues'), e.table(
            [i18n.t('Domain'), i18n.t('Issue')],
            [[i['domain'], '\n'.join(_issue_line(issue) for issue in i['issues'])] for i in dns_issues]),
            count=len(dns_issues)))
    if top_failures:
        blocks.append(e.panel(i18n.t('Mailboxes with the most failures'), e.table(
            [i18n.t('Mailbox'), (i18n.t('Received'), 'right'), (i18n.t('Sent'), 'right'), (i18n.t('Failed'), 'right'),
             (i18n.t('Rate'), 'right')],
            [[m.get('username'), _n(m.get('combined_received', 0)), _n(m.get('combined_sent', 0)),
              e.strong(_n(m.get('combined_failed', 0)), 'fail'), e.strong(f"{m.get('combined_failure_rate', 0)}%", 'fail')]
             for m in top_failures])))

    title = i18n.t('Your server this week')
    html_content = e.render(
        title=title, topic=i18n.t('Weekly summary'), tone='info', intro=intro, blocks=blocks,
        link=link, footer=footer, when=now)

    lines = [title, intro, '',
             i18n.t('Sent: {0}', _n(traffic.get('total_sent', 0))),
             i18n.t('Received: {0}', _n(traffic.get('total_received', 0))),
             i18n.t('Failed: {0}', _n(traffic.get('sent_failed', 0))),
             i18n.t('Failure rate: {0}%', rate),
             i18n.t('Queue: {0}', _n(queue)),
             i18n.t('Quarantine: {0}', _n(quarantine)), '',
             i18n.t('Mailboxes: {0}', _n(system['mailboxes']['active'])),
             i18n.t('Aliases: {0}', _n(system['aliases']['active'])),
             i18n.t('Domains: {0}', _n(system['domains']['active'])),
             i18n.t('Storage used: {0}', storage['used_percent']), '', i18n.t('Blacklists:')]
    lines += [f"  {h.get('hostname')}: {_status_word(h.get('status', 'unknown'))}"
              + (f" ({', '.join(_listed_on(h))})" if h.get('status') == 'listed' else '') for h in hosts] or [f"  {no_hosts}"]
    if dns_issues:
        lines += ['', i18n.t('DNS issues:')] + [
            f"  {i['domain']}: {'; '.join(_issue_line(issue) for issue in i['issues'])}" for i in dns_issues]
    if top_failures:
        lines += ['', i18n.t('Mailboxes with the most failures:')] + [
            '  ' + i18n.t('{0}: {1} failed ({2}%)', m.get('username'), _n(m.get('combined_failed', 0)),
                          m.get('combined_failure_rate', 0))
            for m in top_failures]
    lines += ['', footer]

    subject = i18n.t('Weekly summary: {0}', period)
    return subject, with_link('\n'.join(lines), link), html_content


async def generate_and_send_email():
    from ..services.app_address import page_link
    data = await get_system_summary_data()
    link = await asyncio.to_thread(page_link, 'dashboard')
    subject, text_content, html_content = build_summary_email(data, link=link)
    if not settings.admin_email:
        logger.warning("Weekly summary enabled but no ADMIN_EMAIL configured.")
        return
    sent = await asyncio.get_running_loop().run_in_executor(
        None, send_notification_email, settings.admin_email, subject, text_content, html_content)
    if not sent:
        raise RuntimeError("The email could not be sent. Check the application logs.")
    logger.info(f"Weekly summary report sent to {settings.admin_email}")


async def _send_in_background():
    try:
        await generate_and_send_email()
    except Exception as e:
        logger.error(f"Failed to generate/send weekly summary: {e}", exc_info=True)
