import json
import logging
import asyncio
import hashlib
import threading
import re
import httpx
import ipaddress
from collections.abc import MutableMapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Set, Optional, List, Dict, Any, NamedTuple
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.cron import CronTrigger
from packaging.version import Version
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import i18n, stored_texts
from .app_time import UTC, app_tz, format_clock
from .config import settings, set_cached_active_domains, cached_domains_known, local_domains_complete, is_hosted_domain
from .database import get_db_context, SessionLocal
from .mailcow_api import MailcowWriteUnknownError, mailbox_state, mailcow_api, mailcow_handled_items
from .services.suppression_events import disabled_by_hand, record_bounces, record_stuck
from .services.suppression_rows_lock import lock_suppression_rows
from .services.bounce_policy import cleanup_blocks, code_excluded, codes_in_text, handling_on, hard_action, soft_action, rspamd_sync_on
from .services.rspamd_map_lock import map_write_lock_async
from .services.netfilter_address import mailcowauth_failure, netfilter_address
from .services.db_values import add_rows, strip_nul
from .models import EasDevice, PostfixLog, RspamdLog, NetfilterLog, MessageCorrelation, DMARCSync, DomainDNSCheck, MailboxStatistics, AliasStatistics, MonitoredHost, BlacklistCheck, DMARCReport, DMARCRecord, TLSReport, TLSReportPolicy, SpamSuppression, SuppressionEvent, RawServiceLog, SystemSetting
from .correlation import (
    detect_direction,
    parse_postfix_message,
    POSTFIX_DELIVERY_AGENTS,
)
from .services.dovecot_parser import (
    DISCARDED_COPY,
    NON_DELIVERY_VERDICTS,
    belongs_to_another_delivery,
    lmtp_reply_sessions,
    parse_dovecot_message,
    pick_worst_verdict,
    resolve_session_verdicts,
    stored_copy_folder,
)
from .routers.domains import check_domain_dns, store_dns_check_worker, init_server_ip
from .routers.suppressions import auto_suppression_address, AUTOMATIC_SOURCES, RSPAMD_SOURCE
from .services.dmarc_imap_service import sync_dmarc_reports_from_imap
from .services.dmarc_notifications import send_dmarc_error_notification
from .services import geoip_service, correlation_jobs, excluded_addresses, server_identity, written_recipients
from .services.job_status import job_status, update_job_status
from .services.mailcow_watch import watch_mailcow

from .services.geoip_downloader import is_geoip_configured
from .services.dmarc_cache import clear_dmarc_cache

logger = logging.getLogger(__name__)

_thread_pool_executor = ThreadPoolExecutor(max_workers=settings.scheduler_workers, thread_name_prefix="imap_sync")


def get_thread_pool_executor():
    return _thread_pool_executor


def reschedule_interval_jobs():
    global _thread_pool_executor
    if not scheduler.running:
        return
    try:
        for job in _scheduled_jobs():
            registered = scheduler.get_job(job.id)
            if registered is None:
                if job.enabled():
                    _add_scheduled_job(job)
                    logger.info(f"[SCHEDULER] {job.name} started")
                continue
            trigger = job.trigger()
            if isinstance(trigger, IntervalTrigger) and trigger.interval != registered.trigger.interval:
                scheduler.reschedule_job(job.id, trigger=trigger)
        new_workers = getattr(settings, 'scheduler_workers', 4)
        if _thread_pool_executor._max_workers != new_workers:
            old_executor = _thread_pool_executor
            _thread_pool_executor = ThreadPoolExecutor(max_workers=new_workers, thread_name_prefix="imap_sync")
            try:
                old_executor.shutdown(wait=False)
            except Exception:
                pass
            logger.info(f"Scheduler thread pool updated to {new_workers} workers")
        logger.info(f"Rescheduled interval jobs: fetch={settings.fetch_interval}s, correlation={settings.correlation_check_interval}s")
        try:
            from .raw_logs_worker import reschedule_raw_logs_jobs
            reschedule_raw_logs_jobs()
        except Exception as e:
            logger.warning(f"Failed to reschedule raw logs jobs: {e}")

        apply_app_time_zone()

    except Exception as e:
        logger.warning("Failed to reschedule interval jobs: %s", e)


_blacklist_last_listed_actionable_count = 0
_blacklist_check_lock = asyncio.Lock()


BLACKLIST_HOST_WAIT_SECONDS = 300
_blacklist_full_scan_pending = False


def blacklist_check_lock() -> asyncio.Lock:
    return _blacklist_check_lock


def blacklist_check_admits() -> bool:
    return not blacklist_check_lock().locked() and not _blacklist_full_scan_pending


JOB_SKIPPED = "skipped"
JOB_STATUS_SET = "status_set"


def _transient(error: BaseException) -> bool:
    if isinstance(error, httpx.TransportError):
        return True
    return bool(getattr(error, 'transient', False))

def get_job_status():
    return job_status

app_version_cache = {
    "checked_at": None,
    "current_version": None,
    "latest_version": None,
    "update_available": False,
    "changelog": None
}

def is_version_newer(latest_version: str, current_version: str) -> bool:
    return Version(latest_version) > Version(current_version)

async def check_app_version_update():
    update_job_status('check_app_version', 'running')
    
    global app_version_cache
    
    try:
        from .version import __version__
        current_version = __version__
        app_version_cache["current_version"] = current_version
    except Exception as e:
        logger.error(f"Failed to read current version: {e}")
        update_job_status('check_app_version', 'failed', stored_texts.error_text(e))
        return
    
    logger.info("Checking app version and updates from GitHub...")
    
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(
                "https://api.github.com/repos/ShlomiPorush/mailcow-logs-viewer/releases/latest"
            )
            
            if response.status_code == 200:
                release_data = response.json()
                latest_version = release_data.get('tag_name', 'unknown')
                if latest_version.startswith('v'):
                    latest_version = latest_version[1:]
                changelog = release_data.get('body', '')
                
                app_version_cache["latest_version"] = latest_version
                app_version_cache["changelog"] = changelog
                
                app_version_cache["update_available"] = is_version_newer(latest_version, current_version)
                
                logger.info(f"App version check: Current={current_version}, Latest={latest_version}, Update Available={app_version_cache['update_available']}")
                update_job_status('check_app_version', 'success')
            else:
                logger.warning(f"GitHub API returned status {response.status_code}")
                app_version_cache["latest_version"] = "unknown"
                app_version_cache["update_available"] = False
                update_job_status('check_app_version', 'failed', stored_texts.text("jobs.github_status", response.status_code))
                
    except Exception as e:
        logger.error(f"Failed to check GitHub for app updates: {e}")
        app_version_cache["latest_version"] = "unknown"
        app_version_cache["update_available"] = False
        update_job_status('check_app_version', 'failed', stored_texts.error_text(e))
    
    app_version_cache["checked_at"] = datetime.now(timezone.utc)

def get_app_version_cache():
    return app_version_cache

scheduler = AsyncIOScheduler(
    timezone=UTC,
    job_defaults={
        'misfire_grace_time': 30,
        'coalesce': True,
    }
)

CLOCK_JOBS = {
    'cleanup_logs': {'hour': 2, 'minute': 0},
    'cleanup_dmarc_reports': {'hour': 2, 'minute': 15},
    'update_geoip': {'day_of_week': 'sun', 'hour': 3, 'minute': 0},
    'cleanup_eas_devices': {'hour': 3, 'minute': 30},
    'blacklist_check': {'hour': 5, 'minute': 0},
    'send_weekly_summary': {'day_of_week': 'mon', 'hour': 9, 'minute': 0},
    'cleanup_raw_logs': {'hour': 3, 'minute': 0},
}
_WEEKDAY_NAMES = {'mon': 'Monday', 'sun': 'Sunday'}


def every(**interval) -> IntervalTrigger:
    return IntervalTrigger(timezone=UTC, **interval)


def clock_trigger(job_id: str) -> CronTrigger:
    return CronTrigger(timezone=app_tz(), **CLOCK_JOBS[job_id])


def clock_schedule(job_id: str) -> str:
    spec = CLOCK_JOBS[job_id]
    at = format_clock(spec['hour'], spec['minute'])
    day = spec.get('day_of_week')
    when = f"Weekly, {_WEEKDAY_NAMES[day]} at {at}" if day else f"Daily at {at}"
    return f"{when} ({app_tz().key})"


def clock_parts(job_id: str) -> dict:
    spec = CLOCK_JOBS[job_id]
    day = spec.get('day_of_week')
    return {'hour': spec['hour'], 'minute': spec['minute'],
            'weekday': _WEEKDAY_NAMES[day] if day else None, 'zone': app_tz().key}


def apply_app_time_zone() -> None:
    from .raw_logs_worker import raw_logs_scheduler
    zone = app_tz()
    for sched in (scheduler, raw_logs_scheduler):
        sched.timezone = zone
        if not sched.running:
            continue
        for job in sched.get_jobs():
            if job.id in CLOCK_JOBS and str(job.trigger.timezone) != zone.key:
                sched.reschedule_job(job.id, trigger=clock_trigger(job.id))
                logger.info(f"[SCHEDULER] {job.id}: {clock_schedule(job.id)}")

seen_postfix: Set[str] = set()
_postfix_ingest_lock = threading.Lock()
seen_rspamd: Set[str] = set()
_rspamd_ingest_lock = threading.Lock()
seen_netfilter: Set[str] = set()
_netfilter_ingest_lock = threading.Lock()
_correlation_link_lock = threading.Lock()

class StoredResumeOffsets(MutableMapping):
    SOURCES = ('postfix', 'rspamd')

    def __iter__(self):
        return iter(self.SOURCES)

    def __len__(self) -> int:
        return len(self.SOURCES)

    def __delitem__(self, source: str) -> None:
        self[source] = 0

    def _key(self, source: str) -> str:
        return f'{source}_import_resume_offset'

    def __getitem__(self, source: str) -> int:
        with get_db_context() as db:
            row = db.get(SystemSetting, self._key(source))
            try:
                return int(row.value) if row and row.value else 0
            except ValueError:
                return 0

    def __setitem__(self, source: str, offset: int) -> None:
        with get_db_context() as db:
            db.execute(pg_insert(SystemSetting).values(
                key=self._key(source), value=str(offset), updated_at=datetime.utcnow(),
            ).on_conflict_do_update(index_elements=['key'], set_={'value': str(offset), 'updated_at': datetime.utcnow()}))


_resume_offset = StoredResumeOffsets()


def _store_page(store, logs, source: str, next_offset: int):
    counts = store(logs)
    page_new = counts[0]
    _resume_offset[source] = next_offset if page_new else 0
    return counts

last_fetch_run_time: Dict[str, Optional[datetime]] = {
    'postfix': None,
    'rspamd': None,
    'netfilter': None
}

def is_blacklisted(email: Optional[str]) -> bool:
    return excluded_addresses.is_listed(email)


def _column_length(model, name: str) -> Optional[int]:
    column = model.__table__.columns.get(name)
    return getattr(column.type, 'length', None) if column is not None else None


def _fit_columns(model, values: Dict[str, Any]) -> Dict[str, Any]:
    for name, value in values.items():
        value = strip_nul(value)
        if isinstance(value, str):
            length = _column_length(model, name)
            if length and len(value) > length:
                value = value[:length]
        values[name] = value
    return values


def _fit_addresses(addresses):
    if not isinstance(addresses, list):
        return addresses
    length = _column_length(MessageCorrelation, 'recipient')
    return [a[:length] if isinstance(a, str) and length else a for a in addresses]


_log_count_cache: Dict[str, tuple] = {}
_LOG_COUNT_CACHE_TTL = 300


async def _discover_total_logs(log_type: str) -> int:
    cached = _log_count_cache.get(log_type)
    if cached:
        count, cached_at = cached
        age = (datetime.now(timezone.utc) - cached_at).total_seconds()
        if age < _LOG_COUNT_CACHE_TTL:
            logger.debug(f"[{log_type.upper()}] Using cached log count: {count} (age: {int(age)}s)")
            return count

    position = 0
    try:
        for step in [100000, 10000, 1000, 100, 10, 1]:
            while True:
                probe_pos = position + step
                exists = await mailcow_api.probe_log_position(log_type, probe_pos)
                if exists:
                    position = probe_pos
                else:
                    break
    except asyncio.CancelledError:
        logger.warning(f"[{log_type.upper()}] Log discovery cancelled (task timeout or shutdown)")
        return 0

    count = position + 1 if log_type == 'rspamd-history' else position
    _log_count_cache[log_type] = (count, datetime.now(timezone.utc))
    return count


async def fetch_and_store_postfix():
    last_fetch_run_time['postfix'] = datetime.now(timezone.utc)
    
    page_size = settings.fetch_count_postfix
    max_pages = settings.fetch_max_pages
    offset = _resume_offset['postfix']
    total_new = 0
    total_skipped = 0
    total_blacklisted = 0
    page_num = 0
    
    try:
        total_available = await _discover_total_logs('postfix')
        
        if total_available == 0:
            logger.debug("[POSTFIX] No logs available in mailcow")
            return
        
        if offset >= total_available:
            offset = 0
            _resume_offset['postfix'] = 0
        
        remaining = total_available - offset
        total_pages_needed = (remaining + page_size - 1) // page_size
        pages_to_fetch = min(total_pages_needed, max_pages)
        
        if offset > 0:
            logger.info(f"[POSTFIX] Resuming from offset {offset}")
        logger.info(f"[POSTFIX] Total available: ~{total_available}, pages to fetch: {pages_to_fetch}/{total_pages_needed}")
        
        while page_num < pages_to_fetch:
            page_num += 1
            logs = await mailcow_api.get_postfix_logs_page(page_size=page_size, offset=offset)
            
            if not logs:
                _resume_offset['postfix'] = 0
                break
            
            page_new, page_skipped, page_blacklisted = await asyncio.get_running_loop().run_in_executor(
                get_thread_pool_executor(), _store_page, _store_postfix_page, logs, 'postfix', offset + len(logs)
            )

            total_new += page_new
            total_skipped += page_skipped
            total_blacklisted += page_blacklisted
            
            pct = round(page_num / pages_to_fetch * 100)
            if page_new > 0:
                logger.info(f"[POSTFIX] Page {page_num}/{pages_to_fetch} ({pct}%): imported {page_new} new, skipped {page_skipped} duplicates")
            
            if page_new == 0:
                logger.info(f"[POSTFIX] Page {page_num}/{pages_to_fetch}: all duplicates/blacklisted, caught up - stopping early")
                _resume_offset['postfix'] = 0
                break
            
            offset += len(logs)
        
        else:
            if pages_to_fetch < total_pages_needed:
                logger.info(f"[POSTFIX] Completed {pages_to_fetch}/{total_pages_needed} pages, will resume from offset {offset} next cycle")
            else:
                _resume_offset['postfix'] = 0
        
        if total_new > 0 or total_skipped > 0:
            msg = f"[OK] Imported {total_new} Postfix logs across {page_num} page(s)"
            if total_skipped > 0:
                msg += f" (skipped {total_skipped} duplicates)"
            if total_blacklisted > 0:
                msg += f" (skipped {total_blacklisted} blacklisted)"
            logger.info(msg)
        
        await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _trim_postfix_cache
        )
    
    except Exception as e:
        logger.error(f"[ERROR] Postfix fetch error: {e}")
        raise


def _geo_values(ip) -> Dict[str, Any]:
    if not ip or not geoip_service.is_geoip_available():
        return {}
    geo_info = geoip_service.lookup_ip(ip)
    return {key: geo_info.get(key) for key in ('country_code', 'country_name', 'city', 'asn', 'asn_org')}


def _text_or_none(value) -> Optional[str]:
    return None if value is None else str(value)


def _clean_entries(logs):
    return [strip_nul(entry) if isinstance(entry, dict) else entry for entry in logs]


def _postfix_entry_listed(parsed: Dict[str, Any], message: str) -> bool:
    return excluded_addresses.postfix_line_listed(
        parsed.get('sender'), parsed.get('recipient'), message, parsed.get('orig_to'))


def _postfix_entry_time(log_entry) -> datetime:
    return datetime.fromtimestamp(int(log_entry.get('time', 0)), tz=timezone.utc).replace(tzinfo=None)


def _postfix_line_key(time_val: int, program: Optional[str], queue_id: Optional[str],
                      message: Optional[str]) -> str:
    digest = hashlib.blake2b((message or '').encode('utf-8', 'surrogatepass'), digest_size=16).hexdigest()
    return f"{int(time_val)}|{program or ''}|{queue_id or ''}|{digest}"


def _store_postfix_page(logs):
    logs = _clean_entries(logs)
    with _postfix_ingest_lock:
        page_new = 0
        page_queue_ids = set()
        page_skipped = 0
        page_blacklisted = 0
        page_seen: Set[str] = set()

        with get_db_context() as db:
            excluded_addresses.forget_old_queues(datetime.utcnow())
            listed_occurrences = []
            page_removed: Dict[str, list] = {}
            page_times: Dict[str, list] = {}

            for log_entry in logs:
                message = log_entry.get('message', '') or ''
                parsed = parse_postfix_message(message)
                queue_id = parsed.get('queue_id')
                if queue_id:
                    page_times.setdefault(queue_id, []).append(_postfix_entry_time(log_entry))
                    if excluded_addresses.is_removed(log_entry.get('program'), message, queue_id):
                        page_removed.setdefault(queue_id, []).append(_postfix_entry_time(log_entry))
                if not _postfix_entry_listed(parsed, message):
                    continue
                if queue_id:
                    listed_occurrences.append((queue_id, _postfix_entry_time(log_entry)))

            if listed_occurrences:
                deleted_count, _ = excluded_addresses.delete_queue_occurrences(db, listed_occurrences, page_removed)

                if deleted_count > 0:
                    logger.info(f"[BLACKLIST] Deleted {deleted_count} Postfix logs of excluded addresses' queues")

                db.commit()

            remembered = excluded_addresses.remembered_listed(page_times)
            known_removed = excluded_addresses.stored_ends(
                db, {q: page_times[q] for q in remembered}) if remembered else {}
            for queue_id, times in page_removed.items():
                known_removed.setdefault(queue_id, []).extend(times)

            existing_in_db: Set[str] = set()
            times_in_batch = set()
            for log_entry in logs:
                times_in_batch.add(datetime.fromtimestamp(int(log_entry.get('time', 0)), tz=timezone.utc))

            if times_in_batch:
                existing_rows = db.query(
                    PostfixLog.time, PostfixLog.program, PostfixLog.queue_id, PostfixLog.message
                ).filter(
                    PostfixLog.time.in_(list(times_in_batch))
                ).all()
                for row in existing_rows:
                    dt = row.time.replace(tzinfo=timezone.utc) if row.time.tzinfo is None else row.time
                    existing_in_db.add(_postfix_line_key(
                        int(dt.timestamp()), row.program, row.queue_id, row.message))

            new_rows = []
            for log_entry in logs:
                try:
                    time_val = int(log_entry.get('time', 0))
                    message = log_entry.get('message', '')
                    parsed = parse_postfix_message(message)
                    queue_id = parsed.get('queue_id')
                    as_stored = _fit_columns(PostfixLog, dict(program=log_entry.get('program'), queue_id=queue_id))
                    unique_id = _postfix_line_key(time_val, as_stored['program'], as_stored['queue_id'], message)

                    if unique_id in seen_postfix or unique_id in page_seen:
                        page_skipped += 1
                        continue

                    if _postfix_entry_listed(parsed, message) or excluded_addresses.queue_was_listed(
                            queue_id, _postfix_entry_time(log_entry), known_removed.get(queue_id, ())):
                        if excluded_addresses.is_removed(log_entry.get('program'), message, queue_id):
                            excluded_addresses.remember_removed(queue_id, _postfix_entry_time(log_entry))
                        page_blacklisted += 1
                        page_seen.add(unique_id)
                        continue

                    timestamp = datetime.fromtimestamp(time_val, tz=timezone.utc)

                    if unique_id in existing_in_db:
                        page_seen.add(unique_id)
                        page_skipped += 1
                        continue

                    sender = parsed.get('sender')
                    recipient = parsed.get('recipient')

                    values = _fit_columns(PostfixLog, dict(
                        time=timestamp,
                        program=log_entry.get('program'),
                        priority=log_entry.get('priority'),
                        message=message,
                        queue_id=queue_id,
                        message_id=parsed.get('message_id'),
                        sender=sender,
                        recipient=recipient,
                        status=parsed.get('status'),
                        relay=parsed.get('relay'),
                        delay=parsed.get('delay'),
                        dsn=parsed.get('dsn'),
                        raw_data=log_entry
                    ))

                    new_rows.append(values)
                    page_seen.add(unique_id)
                    page_new += 1

                except Exception as e:
                    logger.error(f"Error processing Postfix log: {e}")
                    continue

            stored = add_rows(db, PostfixLog, new_rows, 'Postfix log line')
            page_queue_ids.update(
                values['queue_id'] for values, ok in zip(new_rows, stored) if ok and values.get('queue_id'))
            delivery_queue_ids = {values['queue_id'] for values, ok in zip(new_rows, stored)
                                  if ok and values.get('queue_id') and values.get('recipient')}

            db.commit()
            seen_postfix.update(page_seen)

            if delivery_queue_ids:
                written_recipients.record_for_queues(db, delivery_queue_ids)
                db.commit()

            if page_queue_ids:
                try:
                    refreshed, skipped_refresh = correlation_jobs.refresh_correlations_for_queue_ids(
                        db, page_queue_ids)
                    if refreshed or skipped_refresh:
                        db.commit()
                        logger.info(
                            f"[STATUS] Refreshed {refreshed} correlation(s) from "
                            f"{len(page_queue_ids)} arriving queue(s), "
                            f"skipped {skipped_refresh}"
                        )
                except Exception as e:
                    db.rollback()
                    logger.warning(f"[STATUS] Correlation refresh failed for this page: {e}")
        return page_new, page_skipped, page_blacklisted


def _trim_postfix_cache():
    with _postfix_ingest_lock:
        if len(seen_postfix) > 10000:
            seen_postfix.clear()


async def fetch_and_store_rspamd():
    if not local_domains_complete(mailcow_api.base_url):
        await sync_local_domains()
        if not local_domains_complete(mailcow_api.base_url):
            logger.warning("[RSPAMD] Waiting for the list of this server's domains, not importing this run")
            return
    last_fetch_run_time['rspamd'] = datetime.now(timezone.utc)
    
    page_size = settings.fetch_count_rspamd
    max_pages = settings.fetch_max_pages
    offset = _resume_offset['rspamd']
    total_new = 0
    total_skipped = 0
    total_blacklisted = 0
    page_num = 0
    
    try:
        total_available = await _discover_total_logs('rspamd-history')
        
        if total_available == 0:
            logger.debug("[RSPAMD] No logs available in mailcow")
            return
        
        if offset >= total_available:
            offset = 0
            _resume_offset['rspamd'] = 0
        
        remaining = total_available - offset
        total_pages_needed = (remaining + page_size - 1) // page_size
        pages_to_fetch = min(total_pages_needed, max_pages)
        
        if offset > 0:
            logger.info(f"[RSPAMD] Resuming from offset {offset}")
        logger.info(f"[RSPAMD] Total available: ~{total_available}, pages to fetch: {pages_to_fetch}/{total_pages_needed}")
        
        while page_num < pages_to_fetch:
            page_num += 1
            logs = await mailcow_api.get_rspamd_logs_page(page_size=page_size, offset=offset)
            
            if not logs:
                _resume_offset['rspamd'] = 0
                break
            
            page_new, page_skipped, page_blacklisted = await asyncio.get_running_loop().run_in_executor(
                get_thread_pool_executor(), _store_page, _store_rspamd_page, logs, 'rspamd', offset + len(logs)
            )

            total_new += page_new
            total_skipped += page_skipped
            total_blacklisted += page_blacklisted
            
            pct = round(page_num / pages_to_fetch * 100)
            if page_new > 0:
                logger.info(f"[RSPAMD] Page {page_num}/{pages_to_fetch} ({pct}%): imported {page_new} new, skipped {page_skipped} duplicates")
            
            if page_new == 0:
                logger.info(f"[RSPAMD] Page {page_num}/{pages_to_fetch}: all duplicates/blacklisted, caught up - stopping early")
                _resume_offset['rspamd'] = 0
                break
            
            offset += len(logs)
        
        else:
            if pages_to_fetch < total_pages_needed:
                logger.info(f"[RSPAMD] Completed {pages_to_fetch}/{total_pages_needed} pages, will resume from offset {offset} next cycle")
            else:
                _resume_offset['rspamd'] = 0
        
        if total_new > 0:
            msg = f"[OK] Imported {total_new} Rspamd logs across {page_num} page(s)"
            if total_skipped > 0:
                msg += f" (skipped {total_skipped} duplicates)"
            if total_blacklisted > 0:
                msg += f" (skipped {total_blacklisted} blacklisted)"
            logger.info(msg)
        
        await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _trim_rspamd_cache
        )
    
    except Exception as e:
        logger.error(f"[ERROR] Rspamd fetch error: {e}")
        raise



def _store_rspamd_page(logs):
    logs = _clean_entries(logs)
    with _postfix_ingest_lock, _rspamd_ingest_lock:
        page_new = 0
        page_skipped = 0
        page_blacklisted = 0
        page_seen: Set[str] = set()
        message_id_max = _column_length(RspamdLog, 'message_id')

        with get_db_context() as db:
            blacklisted_message_ids: Set[str] = set()

            existing_in_db: Set[str] = set()
            times_in_batch = set()
            for log_entry in logs:
                times_in_batch.add(datetime.fromtimestamp(log_entry.get('unix_time', 0), tz=timezone.utc))

            if times_in_batch:
                existing_rows = db.query(
                    RspamdLog.time, RspamdLog.message_id
                ).filter(
                    RspamdLog.time.in_(list(times_in_batch))
                ).all()
                for row in existing_rows:
                    dt = row.time.replace(tzinfo=timezone.utc) if row.time.tzinfo is None else row.time
                    time_val = int(dt.timestamp())
                    db_key = f"{time_val}:{row.message_id if row.message_id else 'no-id'}"
                    existing_in_db.add(db_key)

            new_rows = []
            for log_entry in logs:
                try:
                    unix_time = log_entry.get('unix_time', 0)
                    message_id = log_entry.get('message-id', '')
                    if message_id == 'undef' or not message_id:
                        message_id = None
                    elif isinstance(message_id, str):
                        message_id = message_id[:message_id_max]
                    sender = log_entry.get('sender_smtp')
                    recipients = log_entry.get('rcpt_smtp', [])

                    unique_id = f"{unix_time}:{message_id if message_id else 'no-id'}"

                    if unique_id in seen_rspamd or unique_id in existing_in_db or unique_id in page_seen:
                        page_seen.add(unique_id)
                        page_skipped += 1
                        continue

                    if is_blacklisted(sender):
                        page_blacklisted += 1
                        page_seen.add(unique_id)
                        if message_id:
                            blacklisted_message_ids.add(message_id)
                        continue

                    if recipients and any(is_blacklisted(r) for r in recipients):
                        page_blacklisted += 1
                        page_seen.add(unique_id)
                        if message_id:
                            blacklisted_message_ids.add(message_id)
                        continue

                    timestamp = datetime.fromtimestamp(unix_time, tz=timezone.utc)
                    direction = detect_direction(log_entry)

                    values = _fit_columns(RspamdLog, dict(
                        time=timestamp,
                        message_id=message_id,
                        sender_smtp=sender,
                        sender_mime=log_entry.get('sender_mime', sender),
                        recipients_smtp=_fit_addresses(recipients),
                        recipients_mime=_fit_addresses(log_entry.get('rcpt_mime', recipients)),
                        subject=log_entry.get('subject'),
                        score=log_entry.get('score', 0.0),
                        required_score=log_entry.get('required_score', 15.0),
                        action=log_entry.get('action', 'unknown'),
                        symbols=log_entry.get('symbols', {}),
                        is_spam=(
                            log_entry.get('action') in ['reject', 'add header', 'rewrite subject'] or
                            'SPAM_TRAP' in log_entry.get('symbols', {})
                        ),
                        has_auth=('MAILCOW_AUTH' in log_entry.get('symbols', {})),
                        direction=direction,
                        ip=log_entry.get('ip'),
                        user=log_entry.get('user'),
                        size=log_entry.get('size'),
                        raw_data=log_entry
                    ))
                    values.update(_geo_values(values.get('ip')))

                    new_rows.append(values)
                    page_seen.add(unique_id)
                    page_new += 1

                except Exception as e:
                    logger.error(f"Error processing Rspamd log: {e}")
                    continue

            add_rows(db, RspamdLog, new_rows, 'Rspamd log entry')

            if blacklisted_message_ids:
                _delete_blacklisted_messages(db, blacklisted_message_ids)

            db.commit()
            seen_rspamd.update(page_seen)
        return page_new, page_skipped, page_blacklisted


def _delete_blacklisted_messages(db, blacklisted_message_ids) -> None:
    candidates = db.query(MessageCorrelation).filter(
        MessageCorrelation.message_id.in_(blacklisted_message_ids)
    ).all()
    seen_at = {c.id: c.first_seen or c.created_at for c in candidates}
    candidate_queues = {c.queue_id for c in candidates if c.queue_id}
    listed_lines = []
    ends = {q: excluded_addresses.remembered_removed(q) for q in candidate_queues}
    if candidate_queues:
        for queue_id, time, program, p_sender, p_recipient, p_message in db.query(
                PostfixLog.queue_id, PostfixLog.time, PostfixLog.program, PostfixLog.sender,
                PostfixLog.recipient, PostfixLog.message,
        ).filter(PostfixLog.queue_id.in_(candidate_queues)).all():
            if excluded_addresses.postfix_line_listed(p_sender, p_recipient, p_message):
                listed_lines.append((queue_id, time))
            elif excluded_addresses.is_removed(program, p_message, queue_id):
                ends[queue_id].append(time)

    def listed_near(c) -> list:
        at = seen_at.get(c.id)
        if not c.queue_id or at is None:
            return []
        return [(q, t) for q, t in listed_lines
                if q == c.queue_id and excluded_addresses.same_message(t, at, ends[q])]

    correlations_to_delete = [
        c for c in candidates
        if is_blacklisted(c.sender) or is_blacklisted(c.recipient) or listed_near(c)
    ]

    deleted_corr = 0
    if correlations_to_delete:
        deleted_corr = db.query(MessageCorrelation).filter(
            MessageCorrelation.id.in_([c.id for c in correlations_to_delete])
        ).delete(synchronize_session=False)

    occurrences = []
    for c in correlations_to_delete:
        near = listed_near(c)
        if near:
            occurrences.extend(near)
        elif c.queue_id and seen_at.get(c.id) is not None:
            occurrences.append((c.queue_id, seen_at[c.id]))
    if occurrences:
        deleted_postfix, _ = excluded_addresses.delete_queue_occurrences(db, occurrences)

        if deleted_postfix > 0:
            logger.info(f"[BLACKLIST] Deleted {deleted_postfix} Postfix logs linked to blacklisted messages")

    if deleted_corr > 0:
        logger.info(f"[BLACKLIST] Deleted {deleted_corr} correlations for blacklisted message IDs")


def _trim_rspamd_cache():
    with _rspamd_ingest_lock:
        if len(seen_rspamd) > 10000:
            seen_rspamd.clear()


_WEB_LOGIN_FAILURES = (
    re.compile(r'^\S+ matched rule id \d+ \(mailcow UI: Invalid password for (.*?)(?: \(second factor\))? '
               r'by [0-9a-f.:]+\)\Z', re.S),
    re.compile(r"^\S+ matched rule id \d+ \((?:\[\d+\]: )?SOGo.*? Login from '[0-9a-f.:, ]+' for user '(.*)' "
               r"might not have worked", re.S),
)


def _web_login_failure(message: str):
    for pattern in _WEB_LOGIN_FAILURES:
        match = pattern.match(message)
        if match:
            return match
    return None


def parse_netfilter_message(message: str, priority: Optional[str] = None) -> Dict[str, Any]:

    result = {}
    message_lower = message.lower()

    ip = netfilter_address(message)
    if ip:
        result['ip'] = ip

    rule_match = re.match(r'\S+ matched rule id (\d+) \(', message)
    if rule_match:
        result['rule_id'] = int(rule_match.group(1))
        result['action'] = 'warning'
        failure = mailcowauth_failure(message)
        if failure:
            if failure[0]:
                result['username'] = failure[0]
            return result
        web_login = _web_login_failure(message)
        if web_login:
            if web_login.group(1):
                result['username'] = web_login.group(1)
            return result
        username_match = re.search(r'sasl_username=([^\s,\)]+)', message)
        if username_match:
            result['username'] = username_match.group(1)
        auth_match = re.search(r'SASL\s+(\w+)', message)
        if auth_match:
            result['auth_method'] = f"SASL {auth_match.group(1)}"
        return result

    attempts_match = re.match(r'(\d+) more attempts? in the next', message)
    if attempts_match:
        result['attempts_left'] = int(attempts_match.group(1))
    
    if re.search(r'\bunban(?:ning)?\b', message_lower):
        result['action'] = 'unban'
    elif 'removed' in message_lower and 'denylist' in message_lower:
        result['action'] = 'unban'
    elif 'added' in message_lower and 'denylist' in message_lower:
        result['action'] = 'ban'
    elif re.search(r'\bban(?:ning|ned)\b', message_lower):
        if 'more attempts' in message_lower:
            result['action'] = 'warning'
        else:
            result['action'] = 'ban'
    elif priority and priority.lower() == 'crit':
        result['action'] = 'ban'
    elif 'warning' in message_lower:
        result['action'] = 'warning'
    else:
        result['action'] = 'info'
    
    return result


async def fetch_and_store_netfilter():
    if not settings.is_feature_enabled('netfilter'):
        return
    last_fetch_run_time['netfilter'] = datetime.now(timezone.utc)
    
    try:
        logger.debug(f"[NETFILTER] Starting fetch (count: {settings.fetch_count_netfilter})")
        logs = await mailcow_api.get_netfilter_logs(count=settings.fetch_count_netfilter)
        
        if not logs:
            logger.debug("[NETFILTER] No logs returned from API")
            return
        
        logger.debug(f"[NETFILTER] Received {len(logs)} logs from API")
        
        await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _store_netfilter_logs, logs
        )

    except Exception as e:
        logger.error(f"[ERROR] Netfilter fetch error: {e}", exc_info=True)
        raise


def _store_netfilter_logs(logs):
    logs = _clean_entries(logs)
    with _netfilter_ingest_lock:
        with get_db_context() as db:
            new_count = 0
            skipped_count = 0
            batch_seen: Set[str] = set()
            new_rows = []
            
            for log_entry in logs:
                try:
                    time_val = log_entry.get('time', 0)
                    message = log_entry.get('message', '')
                    priority = log_entry.get('priority', 'info')
                    unique_id = f"{time_val}:{priority}:{message}"
                    
                    if unique_id in seen_netfilter or unique_id in batch_seen:
                        skipped_count += 1
                        continue
                    
                    timestamp = datetime.fromtimestamp(time_val, tz=timezone.utc)
                    existing = db.query(NetfilterLog).filter(
                        NetfilterLog.message == message,
                        NetfilterLog.time == timestamp,
                        NetfilterLog.priority == priority
                    ).first()
                    
                    if existing:
                        skipped_count += 1
                        batch_seen.add(unique_id)
                        continue
                    
                    parsed = parse_netfilter_message(message, priority=priority)
                    
                    values = _fit_columns(NetfilterLog, dict(
                        time=timestamp,
                        priority=priority,
                        message=message,
                        ip=parsed.get('ip'),
                        username=parsed.get('username'),
                        auth_method=parsed.get('auth_method'),
                        action=parsed.get('action'),
                        rule_id=parsed.get('rule_id'),
                        attempts_left=parsed.get('attempts_left'),
                        raw_data=log_entry
                    ))
                    values.update(_geo_values(values.get('ip')))
                    
                    new_rows.append(values)
                    batch_seen.add(unique_id)
                    
                except SQLAlchemyError:
                    raise
                except Exception as e:
                    logger.error(f"[NETFILTER] Error processing log entry: {e}")
                    continue
            
            new_count = sum(add_rows(db, NetfilterLog, new_rows, 'Netfilter log line'))
            db.commit()
            seen_netfilter.update(batch_seen)
            
            if new_count > 0:
                logger.info(f"[OK] Imported {new_count} Netfilter logs (skipped {skipped_count} duplicates)")
            elif skipped_count > 0:
                logger.debug(f"[NETFILTER] All {skipped_count} logs were duplicates, nothing new to import")
            
            if len(seen_netfilter) > 10000:
                logger.debug("[NETFILTER] Clearing seen_netfilter cache (size > 10000)")
                seen_netfilter.clear()


async def fetch_all_logs():
    try:
        update_job_status('fetch_logs', 'running')
        logger.debug("[FETCH] Starting fetch_all_logs")
        
        importers = {'Postfix': fetch_and_store_postfix, 'Rspamd': fetch_and_store_rspamd}
        if settings.is_feature_enabled('netfilter'):
            importers['Netfilter'] = fetch_and_store_netfilter

        async with _protection_lock:
            results = await asyncio.gather(*(fetch() for fetch in importers.values()), return_exceptions=True)
            protection_due = settings.is_feature_enabled('netfilter')
            if protection_due:
                await _run_protection_rules_locked()
        
        failed = [f"{name}: {result}" for name, result in zip(importers, results) if isinstance(result, Exception)]
        logger.debug("[FETCH] Completed fetch_all_logs")
        if failed:
            update_job_status('fetch_logs', 'failed', stored_texts.text("jobs.import_failed", '; '.join(failed)))
        else:
            update_job_status('fetch_logs', 'success')

    except asyncio.CancelledError:
        logger.info("[FETCH] Log fetch cancelled (application shutting down)")
        return
    except Exception as e:
        update_job_status('fetch_logs', 'failed', stored_texts.error_text(e))
        logger.error(f"[ERROR] Fetch all logs error: {e}", exc_info=True)



_protection_context_cache = {'at': None, 'context': None}
_PROTECTION_CONTEXT_TTL = timedelta(minutes=5)


async def _protection_context():
    from .services.protection_rules import ProtectionContext
    cached = _protection_context_cache
    if cached['context'] is not None and cached['at'] and datetime.utcnow() - cached['at'] < _PROTECTION_CONTEXT_TTL:
        return cached['context']
    allowlist, protected = [], set()
    try:
        f2b = await mailcow_api.get_fail2ban() or {}
        allowlist = [e.strip() for e in re.split(r'[\s,]+', str(f2b.get('whitelist') or '')) if e.strip()]
    except Exception as e:
        logger.warning(f"Protection rules: could not read the Fail2ban allowlist: {e}")
    try:
        host_ip = await mailcow_api.get_status_host_ip()
        if host_ip:
            protected.add(host_ip)
    except Exception as e:
        logger.warning(f"Protection rules: could not read the mailcow host address: {e}")
    try:
        import ipaddress as _ipaddress
        with get_db_context() as db:
            for (hostname,) in db.query(MonitoredHost.hostname).filter(MonitoredHost.active.is_(True)).all():
                try:
                    protected.add(str(_ipaddress.ip_address(hostname)))
                except ValueError:
                    continue
    except Exception as e:
        logger.warning(f"Protection rules: could not read the monitored hosts: {e}")
    context = ProtectionContext(allowlist=allowlist, protected_ips=protected)
    _protection_context_cache.update({'at': datetime.utcnow(), 'context': context})
    return context


class BreachFound(NamedTuple):
    hit_id: int
    ip: str
    rule: str
    reason: str
    usernames: tuple


def _run_protection_rules_sync(context):
    from .services import protection_rules
    with get_db_context() as db:
        created = protection_rules.evaluate(db, context)
        notify_on = protection_rules.load_rules(db)['breach'].get('notify', True)
        return [BreachFound(h.id, h.ip, h.rule, h.reason, tuple(h.usernames or ()))
                for h in created if h.rule == 'breach' and notify_on]


def _store_protection_alerts(breaches, failed):
    from .services import stored_alerts
    for breach in breaches:
        stored_alerts.record_protection_breach(breach.ip, breach.usernames)
    if failed:
        stored_alerts.record_protection_ban_failed(f[0] for f in failed)


def _notify_protection(banned, failed, alerts):
    from .services.app_address import page_link, with_link
    from .services.notification_service import notify
    from .services import email_layout as e

    def addresses(n):
        return i18n.tn(n, '{0} address', '{0} addresses', n)

    with i18n.speaking(i18n.system_language()):
        alerts = [(ip, rule, stored_texts.render_stored(reason)) for ip, rule, reason in alerts]
        banned = [(ip, rule, stored_texts.render_stored(reason), notify) for ip, rule, reason, notify in banned]
        failed = [(ip, rule, stored_texts.render_stored(reason), notify) for ip, rule, reason, notify in failed]
        lines = []
        if alerts:
            lines.append(i18n.t('Possible stolen password:'))
            lines += [f'  {reason} ({ip})' for ip, rule, reason in alerts]
        if banned:
            lines.append(i18n.t('Banned {0}:', addresses(len(banned))))
            lines += [f'  {ip}: {reason}' for ip, rule, reason, _ in banned]
        if failed:
            lines.append(i18n.t('Could not ban {0}; the next run tries again:', addresses(len(failed))))
            lines += [f'  {ip}: {reason}' for ip, rule, reason, _ in failed]
        if not lines:
            return
        subject = (i18n.t('Possible stolen password') if alerts
                   else i18n.t('Protection rules banned addresses') if banned
                   else i18n.t('Protection rules could not ban'))
        review = i18n.t('Review them on the Security page, Overview tab.')
        lines.append('')
        lines.append(review)

        if banned and failed:
            done = i18n.t('The protection rules banned {0} and could not ban {1}.',
                          addresses(len(banned)), addresses(len(failed)))
        elif banned:
            done = i18n.t('The protection rules banned {0}.', addresses(len(banned)))
        elif failed:
            done = i18n.t('The protection rules could not ban {0}.', addresses(len(failed)))
        else:
            done = ''
        intro = ' '.join(filter(None, [
            i18n.t('A mailbox may be used by someone else.') if alerts else '',
            done,
        ]))
        blocks = [e.banner('fail', reason, i18n.t('Address: {0}', ip)) for ip, rule, reason in alerts]
        if banned:
            blocks.append(e.panel(i18n.t('Banned'), e.table(
                [i18n.t('Address'), i18n.t('Reason')], [[e.mono(ip), reason] for ip, rule, reason, _ in banned]),
                count=len(banned)))
        if failed:
            blocks.append(e.panel(i18n.t('Could not ban'), e.table(
                [i18n.t('Address'), i18n.t('Reason')], [[e.mono(ip), reason] for ip, rule, reason, _ in failed]),
                count=len(failed), note=i18n.t('The next run tries again.')))
        blocks.append(e.paragraph(review, muted=True))
        link = page_link('security')
        html = e.render(title=subject, topic=i18n.t('Security'), tone='fail' if alerts or failed else 'warn',
                        intro=intro or None, blocks=blocks, link=link,
                        footer=i18n.t('The protection rules are set on the Security page, Settings tab.'))
    notify(subject, with_link('\n'.join(lines), link), html_content=html, alert_type='security')


_protection_lock = asyncio.Lock()


async def run_protection_rules():
    async with _protection_lock:
        await _run_protection_rules_locked()


async def _run_protection_rules_locked():
    from .services.protection_rules import ProtectionContext, RULE_NAMES, load_rules
    update_job_status('protection_rules', 'running')
    try:
        with get_db_context() as db:
            rules = load_rules(db)
        active = any(rules[name]['enabled'] for name in RULE_NAMES)
        context = await _protection_context() if active else ProtectionContext()
        context = ProtectionContext(
            allowlist=context.allowlist, protected_ips=context.protected_ips,
            geoip=geoip_service.is_geoip_available(),
            raw_logs='dovecot' in settings.raw_logs_collected_list,
        )
        breaches = await asyncio.to_thread(_run_protection_rules_sync, context)
        if breaches:
            await asyncio.to_thread(_store_protection_alerts, breaches, [])
        alerts = [(b.ip, b.rule, b.reason) for b in breaches]
        banned, failed = [], []
        enforce_error = None
        if mailcow_api.has_rw_key:
            from .services.protection_rules import enforce
            try:
                result = await enforce(mailcow_api)
            except Exception as e:
                enforce_error = e
            else:
                banned = [b for b in result['banned'] if b[3]]
                failed = [f for f in result['failed'] if isinstance(f, tuple) and f[3]]
                if failed:
                    await asyncio.to_thread(_store_protection_alerts, [], failed)
        if alerts or banned or failed:
            try:
                await asyncio.to_thread(_notify_protection, banned, failed, alerts)
            except Exception as e:
                logger.warning(f"Protection rules: could not send the notification: {e}")
        if enforce_error is not None:
            raise enforce_error
        update_job_status('protection_rules', 'success')
    except asyncio.CancelledError:
        raise
    except Exception as e:
        update_job_status('protection_rules', 'failed', stored_texts.error_text(e))
        logger.error(f"[ERROR] Protection rules failed: {e}", exc_info=True)


async def cleanup_blacklisted_queues():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _cleanup_blacklisted_queues_sync
    )


def _cleanup_blacklisted_queues_sync():
    if not excluded_addresses.listed():
        return
    request = excluded_addresses.full_pass_due()
    if request is None:
        return
    try:
        with _postfix_ingest_lock, _rspamd_ingest_lock, get_db_context() as db:
            counts = excluded_addresses.cleanup(db)
        if counts is None:
            logger.info("[BLACKLIST] The excluded addresses changed during the cleanup; it runs again")
            return
        excluded_addresses.full_pass_done(request)
        if any(counts.values()):
            logger.info(f"[BLACKLIST] Removed for excluded addresses: {counts['deliveries']} deliveries, "
                        f"{counts['postfix']} Postfix lines, {counts['rspamd']} Rspamd entries")
    except Exception as e:
        logger.error(f"[ERROR] Excluded addresses cleanup error: {e}")


def cleanup_blacklisted_data():
    excluded_addresses.request_full_pass()
    _cleanup_blacklisted_queues_sync()


async def run_correlation():
    await cleanup_blacklisted_queues()
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _run_correlation_sync
    )


def _run_correlation_sync():
    with _correlation_link_lock:
        return correlation_jobs.run_correlation()


async def complete_incomplete_correlations():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _complete_incomplete_correlations_sync
    )


def _complete_incomplete_correlations_sync():
    with _correlation_link_lock:
        return correlation_jobs.complete_incomplete_correlations()


async def expire_old_correlations():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), correlation_jobs.expire_old_correlations
    )


async def update_final_status_for_correlations():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), correlation_jobs.update_final_status_for_correlations
    )


DOVECOT_WATERMARK_KEY = 'dovecot_correlation_last_id'
DOVECOT_BATCH_SIZE = 2000
DOVECOT_PENDING_MAX_AGE = timedelta(minutes=15)

DOVECOT_PENDING_KEY = 'dovecot_correlation_pending'

_dovecot_pending: Dict[str, Dict[str, Any]] = {}
_dovecot_correlation_lock = threading.Lock()


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _from_iso(value: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(value) if value else None


def _stored_dovecot_pending(db: Session) -> Dict[str, Dict[str, Any]]:
    row = db.get(SystemSetting, DOVECOT_PENDING_KEY)
    try:
        stored = json.loads(row.value) if row and row.value else {}
        return {
            msgid: {'first_seen': _from_iso(parked['first_seen']),
                    'events': [{**event, 'time': _from_iso(event.get('time'))} for event in parked['events']]}
            for msgid, parked in stored.items()
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        logger.warning("[DOVECOT] The stored waiting events could not be read; starting without them")
        return {}


def _store_dovecot_pending(db: Session) -> None:
    value = json.dumps({
        msgid: {'first_seen': _iso(parked['first_seen']),
                'events': [{**event, 'time': _iso(event.get('time'))} for event in parked['events']]}
        for msgid, parked in _dovecot_pending.items()
    })
    db.execute(pg_insert(SystemSetting).values(
        key=DOVECOT_PENDING_KEY, value=value, updated_at=datetime.utcnow(),
    ).on_conflict_do_update(index_elements=['key'], set_={'value': value, 'updated_at': datetime.utcnow()}))


def dovecot_correlation_available() -> bool:
    return 'dovecot' in settings.raw_logs_collected_list


def _apply_dovecot_verdict(correlation: MessageCorrelation) -> None:
    if correlation.dovecot_status != 'discarded':
        return
    if correlation.final_status in ('bounced', 'rejected', 'deferred'):
        return
    correlation.final_status = 'discarded'


def _leg_for_dovecot_event(
    legs: List[MessageCorrelation],
    event: Dict[str, Any],
    lmtp_sessions: Optional[Dict[str, Dict[str, set]]] = None
) -> Optional[MessageCorrelation]:
    sessions = lmtp_sessions or {}
    session = event.get('session')
    if session:
        named = [leg for leg in legs
                 if any(session in found for found in sessions.get(leg.correlation_key, {}).values())]
        if len(named) == 1:
            return named[0]
    recipient = (event.get('recipient') or '').strip().lower()
    if recipient:
        matches = [leg for leg in legs if (leg.recipient or '').strip().lower() == recipient]
        if len(matches) > 1:
            return _latest_leg_before(matches, event.get('time'))
        if matches:
            return matches[0]
    if len(legs) == 1:
        return legs[0]
    return None


def _lmtp_sessions(db: Session, keys: List[str]) -> Dict[str, Dict[str, set]]:
    messages: Dict[str, List[str]] = {}
    for i in range(0, len(keys), 500):
        for key, message in db.query(PostfixLog.correlation_key, PostfixLog.message).filter(
            PostfixLog.correlation_key.in_(keys[i:i + 500]), PostfixLog.status == 'sent'
        ):
            messages.setdefault(key, []).append(message)
    return {key: lmtp_reply_sessions(found) for key, found in messages.items()}


def _stored_copy_folder(
    correlation: MessageCorrelation,
    legs: List[MessageCorrelation],
    events: List[Dict[str, Any]],
    resolved: List[Dict[str, Any]]
) -> Optional[str]:
    stored_legs = [{'verdict': 'stored', 'recipient': leg.recipient, 'mailbox': leg.dovecot_mailbox}
                   for leg in legs
                   if leg is not correlation and leg.dovecot_status == 'stored' and leg.dovecot_mailbox]
    return stored_copy_folder(resolved, resolve_session_verdicts(events) + stored_legs)


def _latest_leg_before(legs: List[MessageCorrelation], when: Optional[datetime]) -> MessageCorrelation:
    reached = [leg for leg in legs if leg.final_status not in ('rejected', 'bounced')] or legs
    started = [leg for leg in reached if leg.first_seen and (when is None or leg.first_seen <= when)]
    if started:
        return max(started, key=lambda leg: leg.first_seen)
    return min(reached, key=lambda leg: leg.first_seen or datetime.max)


async def correlate_dovecot_logs():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _run_dovecot_correlation_worker
    )


def _run_dovecot_correlation_worker():
    with _dovecot_correlation_lock:
        _correlate_dovecot_logs_sync()


def _correlate_dovecot_logs_sync():
    update_job_status('correlate_dovecot', 'running')

    if not dovecot_correlation_available():
        update_job_status('correlate_dovecot', 'success')
        return

    try:
        with get_db_context() as db:
            watermark_row = db.query(SystemSetting).filter(
                SystemSetting.key == DOVECOT_WATERMARK_KEY
            ).first()
            try:
                watermark = int(watermark_row.value) if watermark_row and watermark_row.value else 0
            except (TypeError, ValueError):
                watermark = 0

            _dovecot_pending.clear()
            _dovecot_pending.update(_stored_dovecot_pending(db))

            now = datetime.utcnow()
            for msgid in [m for m, p in _dovecot_pending.items()
                          if p['first_seen'] < now - DOVECOT_PENDING_MAX_AGE]:
                del _dovecot_pending[msgid]

            rows = db.query(RawServiceLog.id, RawServiceLog.time, RawServiceLog.raw_data).filter(
                RawServiceLog.service == 'dovecot',
                RawServiceLog.id > watermark,
                RawServiceLog.raw_data['message'].astext.like('%msgid=%')
            ).order_by(RawServiceLog.id).limit(DOVECOT_BATCH_SIZE).all()

            events_by_msgid: Dict[str, List[Dict[str, Any]]] = {}
            max_id = watermark
            for row_id, row_time, raw_data in rows:
                if row_id > max_id:
                    max_id = row_id
                event = parse_dovecot_message((raw_data or {}).get('message'))
                if not event:
                    continue
                event['time'] = row_time
                events_by_msgid.setdefault(event['message_id'], []).append(event)

            for msgid, parked in _dovecot_pending.items():
                events_by_msgid.setdefault(msgid, []).extend(parked['events'])

            updated_count = 0

            if events_by_msgid:
                msgids = list(events_by_msgid.keys())
                correlations: Dict[str, List[MessageCorrelation]] = {}
                for i in range(0, len(msgids), 500):
                    chunk = msgids[i:i + 500]
                    for corr in db.query(MessageCorrelation).filter(
                        MessageCorrelation.message_id.in_(chunk)
                    ).order_by(MessageCorrelation.id).all():
                        correlations.setdefault(corr.message_id, []).append(corr)
                lmtp_sessions = _lmtp_sessions(
                    db, [leg.correlation_key for legs in correlations.values() for leg in legs])

                for message_id, events in events_by_msgid.items():
                    legs = correlations.get(message_id)
                    if not legs:
                        parked = _dovecot_pending.setdefault(
                            message_id, {'first_seen': now, 'events': []}
                        )
                        parked['events'] = events
                        continue

                    waiting = _dovecot_pending.pop(message_id, None)

                    events_per_leg: Dict[str, Any] = {}
                    unlinked: List[Dict[str, Any]] = []
                    for event in events:
                        leg = _leg_for_dovecot_event(legs, event, lmtp_sessions)
                        if leg is None:
                            logger.debug(
                                f"[DOVECOT] {message_id[:40]} has {len(legs)} delivery legs and "
                                f"none matches recipient {event.get('recipient')} - event skipped"
                            )
                            continue
                        if belongs_to_another_delivery(event, lmtp_sessions.get(leg.correlation_key, {})):
                            unlinked.append(event)
                            continue
                        events_per_leg.setdefault(leg.correlation_key, (leg, []))[1].append(event)

                    if unlinked:
                        _dovecot_pending[message_id] = {
                            'first_seen': waiting['first_seen'] if waiting else now, 'events': unlinked
                        }

                    for correlation, leg_events in events_per_leg.values():
                        resolved = resolve_session_verdicts(leg_events)
                        if not resolved:
                            continue

                        verdict = pick_worst_verdict([e['verdict'] for e in resolved])
                        if not verdict:
                            continue

                        winner = next((e for e in reversed(resolved) if e['verdict'] == verdict), resolved[-1])

                        previous_status = correlation.dovecot_status
                        previous_final = correlation.final_status

                        mailbox = winner.get('mailbox')
                        if verdict == 'discarded':
                            folder = _stored_copy_folder(correlation, legs, events, resolved)
                            if folder:
                                verdict, mailbox = DISCARDED_COPY, folder
                        correlation.dovecot_status = verdict
                        correlation.dovecot_mailbox = mailbox[:255] if mailbox else None
                        correlation.dovecot_detail = winner.get('detail')

                        if verdict != 'discarded' and previous_final == 'discarded':
                            correlation_jobs.recompute_correlation_from_postfix(db, correlation)
                        else:
                            _apply_dovecot_verdict(correlation)

                        if previous_status != verdict or previous_final != correlation.final_status:
                            updated_count += 1
                            if verdict in NON_DELIVERY_VERDICTS:
                                logger.info(
                                    f"[DOVECOT] {message_id[:40]} -> {verdict}"
                                    f"{' (' + correlation.dovecot_detail + ')' if correlation.dovecot_detail else ''}"
                                )

            if max_id > watermark:
                if watermark_row:
                    watermark_row.value = str(max_id)
                else:
                    db.add(SystemSetting(key=DOVECOT_WATERMARK_KEY, value=str(max_id)))

            _store_dovecot_pending(db)
            db.commit()

            if updated_count > 0:
                logger.info(f"[DOVECOT] Applied delivery verdict to {updated_count} messages")

        update_job_status('correlate_dovecot', 'success')

    except Exception as e:
        logger.error(f"[ERROR] Dovecot correlation error: {e}")
        update_job_status('correlate_dovecot', 'failed', stored_texts.error_text(e))


def _persist_geoip_license_status():
    from .services.settings_store import save_maxmind_validation_status

    with get_db_context() as db:
        save_maxmind_validation_status(db, {
            "configured": True,
            "valid": True,
            "error": None
        })


CREDENTIAL_CHECK_HOURS = 6
_credential_check_runs = 0
_CREDENTIAL_LABELS = {'mailcow_rw_key': i18n.mark('Read-Write API key'), 'rspamd_password': i18n.mark('Rspamd password')}
_CREDENTIAL_FAILURES = {
    'unchecked': ("credentials.unchecked_first", "credentials.unchecked"),
    'connection': ("credentials.unreachable_first", "credentials.unreachable"),
    'rejected': ("credentials.rejected_first", "credentials.rejected"),
    'read_only': ("credentials.read_only_first", "credentials.read_only"),
    'other': ("credentials.not_accepted_first", "credentials.not_accepted"),
}


def _credential_failures_text(failed) -> dict:
    parts = []
    for reason, name in failed:
        codes = _CREDENTIAL_FAILURES[reason]
        parts += ["; "] if parts else []
        parts.append(stored_texts.text(codes[1] if parts else codes[0], stored_texts.marked(_CREDENTIAL_LABELS[name])))
    return stored_texts.text("credentials.see_settings", stored_texts.joined(*parts))


async def check_credentials_job():
    from .routers.settings import _CREDENTIAL_CHECKS, _validate_credential
    global _credential_check_runs
    names = [name for name, check in _CREDENTIAL_CHECKS.items() if check["configured"]()]
    if not names:
        return
    _credential_check_runs += 1
    run = _credential_check_runs
    update_job_status('check_credentials', 'running')
    failed = []
    unanswered = refused = False
    for name in names:
        try:
            result = await _validate_credential(name)
        except Exception as e:
            logger.warning(f"[CREDENTIALS] Could not check the {_CREDENTIAL_LABELS[name]}: {e}")
            failed.append(('unchecked', name))
            refused = True
            continue
        if result.get("stale"):
            continue
        if result.get("configured") and not result.get("valid"):
            error = result.get("error")
            failed.append((error if error in ('connection', 'rejected', 'read_only') else 'other', name))
            http_status = result.get("http_status")
            if error in ('rejected', 'read_only'):
                refused = True
            elif error == 'connection' or (error == 'unexpected' and isinstance(http_status, int) and http_status >= 500):
                unanswered = True
    if run != _credential_check_runs:
        return JOB_STATUS_SET
    if failed:
        update_job_status('check_credentials', 'failed', _credential_failures_text(failed),
                          retryable=unanswered and not refused)
    else:
        update_job_status('check_credentials', 'success')
    return JOB_STATUS_SET


_GEOIP_DOWNLOAD_ERRORS = {
    'maxmind': {'both': "geoip.download_failed_both", 'City': "geoip.download_failed_location",
                'ASN': "geoip.download_failed_network"},
    'ip2location': {'both': "geoip.ip2location_failed_both", 'City': "geoip.ip2location_failed_location",
                    'ASN': "geoip.ip2location_failed_network"},
}


def geoip_download_error(names, source: str) -> dict:
    failed = 'both' if 'City' in names and 'ASN' in names else 'City' if 'City' in names else 'ASN'
    return stored_texts.text(_GEOIP_DOWNLOAD_ERRORS[source][failed])


async def update_geoip_database():
    from .services.geoip_downloader import (
        update_geoip_database_if_needed,
        is_geoip_configured
    )
    
    try:
        update_job_status('update_geoip', 'running')
        source = settings.active_geoip_source
        
        if not is_geoip_configured():
            update_job_status('update_geoip', 'idle', stored_texts.text("jobs.geoip_not_configured"))
            return JOB_STATUS_SET
        
        loop = asyncio.get_event_loop()
        status = await loop.run_in_executor(None, update_geoip_database_if_needed, source)
        
        if status['City']['updated'] or status['ASN']['updated']:
            await asyncio.to_thread(geoip_service.reload_geoip_readers)
            logger.info("GeoIP readers reloaded after database update")
        elif geoip_service.get_geoip_db_valid() is not True:
            await asyncio.to_thread(geoip_service.reload_geoip_readers)
        missing = [name for name in ('City', 'ASN') if status[name].get('failed')]
        if missing:
            update_job_status('update_geoip', 'failed', geoip_download_error(missing, source))
        else:
            update_job_status('update_geoip', 'success')
        
        if not missing and source == 'maxmind' and (status['City']['available'] or status['ASN']['available']):
            try:
                await asyncio.get_running_loop().run_in_executor(
                    get_thread_pool_executor(), _persist_geoip_license_status
                )
            except Exception as e:
                logger.debug(f"Failed to persist license status after GeoIP update: {e}")
        return JOB_STATUS_SET

    except asyncio.CancelledError:
        logger.info("GeoIP update cancelled by shutdown")
        raise
    except Exception as e:
        logger.error(f"GeoIP update failed: {e}")
        update_job_status('update_geoip', 'failed', stored_texts.error_text(e))
        return JOB_STATUS_SET


_BLACKLIST_TODO = i18n.mark("Find out why the host was listed and fix the cause, then ask each blacklist to remove it. "
                             "You get another email when fewer hosts are listed.")
_BLACKLIST_FOOTER = i18n.mark("Blacklist alerts go to the address set in Settings, Notifications.")


def _blacklist_alert_host_html(display_name, extra_info, listed_count, listed_bls) -> str:
    from .services import email_layout as e
    return e.panel(
        display_name,
        e.kv([(i18n.t('Listed on'), i18n.tn(listed_count, '{0} blacklist', '{0} blacklists', listed_count), 'fail')]),
        e.table([i18n.t('Blacklist'), i18n.t('Zone'), ''], [
            [bl.get('name', ''), e.mono(bl.get('zone', '')), e.link(i18n.t('Look up'), bl.get('info_url'))]
            for bl in listed_bls
        ]),
        note=str(extra_info).strip().strip('()') or None,
    )


async def check_monitored_hosts_job(force: bool = False, send_notification: bool = True):
    if not settings.is_feature_enabled('blacklist'):
        logger.debug("[BLACKLIST] Feature disabled, skipping")
        return
    global _blacklist_last_listed_actionable_count
    global _blacklist_full_scan_pending
    if _blacklist_full_scan_pending:
        logger.info("[BLACKLIST] Check already in progress, skipping this trigger")
        return JOB_SKIPPED
    if _blacklist_check_lock.locked():
        logger.info("[BLACKLIST] A single address check is running, waiting for it")
    _blacklist_full_scan_pending = True
    try:
        try:
            await asyncio.wait_for(_blacklist_check_lock.acquire(), timeout=BLACKLIST_HOST_WAIT_SECONDS)
        except asyncio.TimeoutError:
            logger.warning("[BLACKLIST] A single address check still runs, skipping this trigger")
            return JOB_SKIPPED
        try:
            await _run_check_monitored_hosts(force, send_notification)
        finally:
            _blacklist_check_lock.release()
    finally:
        _blacklist_full_scan_pending = False


def _load_blacklist_hosts_worker():
    from .services.blacklist_service import reconcile_monitored_hosts

    with get_db_context() as db:
        reconcile_monitored_hosts(db)
        db_hosts = db.query(MonitoredHost).filter(MonitoredHost.active == True).all()
        return [{'hostname': h.hostname, 'source': h.source} for h in db_hosts]


async def _run_check_monitored_hosts(force: bool, send_notification: bool):
    global _blacklist_last_listed_actionable_count
    update_job_status('blacklist_check', 'running')

    try:
        from .services.blacklist_service import (
            get_blacklist_check_results,
            get_listed_blacklists,
            get_cached_blacklist_check,
            start_batch_scan,
            end_batch_scan,
            update_batch_status,
            mark_host_as_processed_batch,
            IGNORED_NOTIFICATION_BLACKLISTS
        )
        from .services.smtp_service import send_notification_email, get_notification_email

        logger.info(f"Starting blacklist check job (send_notification={send_notification})...")

        monitored_hosts = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _load_blacklist_hosts_worker
        )

        if not monitored_hosts:
            logger.warning("Cannot check blacklists: No monitored hosts available")
            update_job_status('blacklist_check', 'failed', stored_texts.text("jobs.no_monitored_hosts"))
            return

        listed_hosts = []
        total_checks = 0

        start_batch_scan(len(monitored_hosts))
        
        try:
            for i, host in enumerate(monitored_hosts):
                hostname = host['hostname']
                source = host['source']
                
                logger.info(f"Processing host {i+1}/{len(monitored_hosts)}: {hostname} (Source: {source})")
                target_ip = hostname
                try:
                    ipaddress.ip_address(target_ip)
                except ValueError:
                    try:
                        from app.services.dns_resolver import resolve as dns_resolve
                        answers = await dns_resolve(target_ip, 'A', timeout=5)
                        if answers:
                            resolved_ip = str(answers[0])
                            logger.info(f"Resolved {target_ip} to {resolved_ip}")
                            target_ip = resolved_ip
                    except Exception as e:
                        logger.warning(f"Could not resolve hostname {hostname}: {e}")
                        continue

                cached = await asyncio.get_running_loop().run_in_executor(
                    get_thread_pool_executor(), get_cached_blacklist_check, target_ip
                )
                if cached and not force:
                    logger.info(f"Blacklist check for {hostname}: Using cached data")
                    if cached.get('listed_count', 0) > 0:
                         listed_hosts.append({
                            'hostname': hostname,
                            'ip': target_ip,
                            'source': source,
                            'results': cached
                        })
                    total_checks += 1
                    mark_host_as_processed_batch()
                    continue
                
                logger.info(f"Running fresh blacklist check for {target_ip}...")
                results = await get_blacklist_check_results(force=True, ip=target_ip)
                logger.info(f"Finished blacklist check for {target_ip}. Results: listed={results.get('listed_count')}")
                total_checks += 1
                
                listed_cnt = results.get('listed_count', 0)
                if listed_cnt > 0:
                    listed_hosts.append({
                        'hostname': hostname,
                        'ip': target_ip,
                        'source': source,
                        'results': results
                    })
                
                if i < len(monitored_hosts) - 1:
                    logger.info("Waiting 10s before next check...")
                    update_batch_status(stored_texts.text("blocklist.cooldown", monitored_hosts[i+1]['hostname']))
                    await asyncio.sleep(10)

            logger.info(f"Blacklist check complete for {total_checks} hosts. {len(listed_hosts)} listed.")
            
            actionable_listed_hosts = []
            for host_data in listed_hosts:
                results = host_data.get('results', {}).get('results', [])
                for res in results:
                    if res.get('listed') and not res.get('ignored') and res.get('name') not in IGNORED_NOTIFICATION_BLACKLISTS:
                        actionable_listed_hosts.append(host_data)
                        break
            actionable_count = len(actionable_listed_hosts)
            should_alert = actionable_count > 0
            prev_listed = _blacklist_last_listed_actionable_count
            if listed_hosts and send_notification and not should_alert:
                logger.info("Hosts are listed, but only on ignored blacklists (e.g. UCEPROTECT). Suppressing notification.")

            if listed_hosts and send_notification and should_alert:
                blacklist_alert_email = settings.blacklist_alert_email if hasattr(settings, 'blacklist_alert_email') else None
                notification_email = get_notification_email(blacklist_alert_email)
                from .services.notification_service import any_channel_configured

                logger.info(f"Found listed hosts. Attempting to send alert to: {notification_email} (Source: {blacklist_alert_email})")

                if notification_email or any_channel_configured():
                    from .services import email_layout as e
                    from .services.app_address import page_link, with_link
                    link = await asyncio.to_thread(page_link, 'blocklists')
                    with i18n.speaking(i18n.system_language()):
                        title = i18n.tn(actionable_count, "{0} host is on a blacklist", "{0} hosts are on a blacklist",
                                        actionable_count)
                        subject = i18n.t("Blacklist: {0}", title)
                        intro = i18n.tn(actionable_count,
                                        "Servers that use these blacklists may reject or junk mail from this host.",
                                        "Servers that use these blacklists may reject or junk mail from these hosts.")
                        todo = i18n.t(_BLACKLIST_TODO)
                        footer = i18n.t(_BLACKLIST_FOOTER)

                        text_content = f"{title}. {intro}\n\n"

                        html_rows = ""

                        for host_data in actionable_listed_hosts:
                            hostname = host_data['hostname']
                            ip = host_data['ip']
                            source = host_data.get('source', '')
                            results = host_data['results']
                            listed_count = results.get('listed_count', 0)
                            total_bl = results.get('total_blacklists', 0)

                            display_name = hostname
                            extra_info = ""

                            if hostname == ip:
                                if ':' in source:
                                    _, fqdn = source.split(':', 1)
                                    if fqdn and fqdn != ip:
                                        extra_info = f" ({fqdn})"
                                elif source and source != 'system' and source != ip:
                                    extra_info = f" ({source})"
                            else:
                                if hostname != ip:
                                    extra_info = f" ({ip})"

                            listed_bls = [r for r in results.get('results', []) if r.get('listed') and not r.get('ignored')]
                            bl_text_list = "\n".join([f"  - {bl['name']} ({bl['zone']})" for bl in listed_bls])

                            text_content += i18n.t("Host: {0}{1}", display_name, extra_info) + "\n"
                            text_content += i18n.t("Listed on: {0}/{1} blacklists", listed_count, total_bl) + "\n"
                            text_content += i18n.t("Blacklists:") + f"\n{bl_text_list}\n\n"

                            html_rows += _blacklist_alert_host_html(display_name, extra_info, listed_count, listed_bls)

                        text_content += i18n.t("What to do:") + f"\n{todo}\n\n{footer}"

                        html_content = e.render(
                            title=title, topic=i18n.t('Blacklist'), tone='fail', intro=intro,
                            blocks=[e.Safe(html_rows), e.banner('warn', i18n.t('What to do'), todo)],
                            link=link, footer=footer)

                    logger.info("Sending blacklist alert (email + webhook)...")
                    from .services.notification_service import notify
                    results = await asyncio.get_running_loop().run_in_executor(
                        _thread_pool_executor,
                        notify, subject, with_link(text_content, link), html_content, notification_email, "blacklist"
                    )
                    sent = results['email'] or results['channels_sent'] > 0
                    if sent:
                        logger.info(f"Blacklist alert sent to {notification_email}")
                    else:
                        logger.error(f"Failed to send blacklist alert to {notification_email}. Check SMTP settings.")
                        from .services.smtp_service import SmtpService
                        svc = SmtpService()
                        logger.warning(f"SMTP Configured: {svc.is_configured()}")
                        logger.warning(f"SMTP Host: {svc.host}:{svc.port}, User: {svc.user}, From: {svc.from_address}")
                else:
                    logger.error("Blacklist alert: No notification email configured (both blacklist_alert_email and admin_email are missing)")
            elif listed_hosts and not send_notification:
                logger.info(f"Blacklist check completed with listed hosts ({len(listed_hosts)}), but notification is suppressed (by job param).")

            if prev_listed > actionable_count and send_notification:
                blacklist_alert_email = settings.blacklist_alert_email if hasattr(settings, 'blacklist_alert_email') else None
                notification_email = get_notification_email(blacklist_alert_email)
                from .services.notification_service import any_channel_configured
                if notification_email or any_channel_configured():
                    from .services import email_layout as e
                    from .services.app_address import page_link, with_link
                    link = await asyncio.to_thread(page_link, 'blocklists')
                    with i18n.speaking(i18n.system_language()):
                        footer = i18n.t(_BLACKLIST_FOOTER)
                        if actionable_count == 0:
                            subject = i18n.t("Blacklist: all hosts are clear")
                            host_list = ", ".join(h["hostname"] for h in monitored_hosts)
                            intro = i18n.t("No monitored host is on a blacklist any more.")
                            text_content = f"{intro}\n\n" + i18n.t("Monitored hosts: {0}", host_list) + f"\n\n{footer}"
                            html_content = e.render(
                                title=i18n.t("All hosts are off the blacklists"), topic=i18n.t('Blacklist'), tone='ok',
                                intro=intro,
                                blocks=[e.panel(i18n.t('Monitored hosts'), e.table(
                                    [i18n.t('Host'), i18n.t('Status')],
                                    [[h["hostname"], e.tag(i18n.t('Clean'), 'ok')] for h in monitored_hosts]),
                                    count=len(monitored_hosts))],
                                link=link, footer=footer)
                        else:
                            subject = i18n.tn(actionable_count, "Blacklist: {0} host still listed (was {1})",
                                              "Blacklist: {0} hosts still listed (was {1})", actionable_count, prev_listed)
                            still_listed = ", ".join(h["hostname"] for h in actionable_listed_hosts)
                            intro = i18n.tn(actionable_count, "{0} host is still listed, down from {1}.",
                                            "{0} hosts are still listed, down from {1}.", actionable_count, prev_listed)
                            text_content = f"{intro}\n\n" + i18n.t("Still listed: {0}", still_listed) + f"\n\n{footer}"
                            html_content = e.render(
                                title=i18n.t("Fewer hosts are on a blacklist"), topic=i18n.t('Blacklist'), tone='info',
                                intro=intro,
                                blocks=[
                                    e.stats([(i18n.t('Before'), prev_listed), (i18n.t('Now'), actionable_count, 'fail')],
                                            per_row=2),
                                    e.panel(i18n.t('Still listed'), e.table(
                                        [i18n.t('Host'), i18n.t('Status')],
                                        [[h["hostname"], e.tag(i18n.t('Listed'), 'fail')] for h in actionable_listed_hosts]),
                                        count=actionable_count),
                                ],
                                link=link, footer=footer)
                    from .services.notification_service import notify
                    results = await asyncio.get_running_loop().run_in_executor(
                        _thread_pool_executor,
                        notify, subject, with_link(text_content, link), html_content, notification_email, "blacklist"
                    )
                    sent = results['email'] or results['channels_sent'] > 0
                    if sent:
                        logger.info(f"Blacklist count change notification sent to {notification_email} (was {prev_listed}, now {actionable_count})")
                    else:
                        logger.error(f"Failed to send blacklist count change notification to {notification_email}")
                else:
                    logger.error("Blacklist count change: No notification email configured.")

            _blacklist_last_listed_actionable_count = actionable_count
            
            update_job_status('blacklist_check', 'success')

        finally:
            end_batch_scan()
        
    except asyncio.CancelledError:
        logger.info("Blacklist check cancelled by shutdown")
        try:
            end_batch_scan()
        except Exception:
            pass
        return
    except Exception as e:
        logger.error(f"Blacklist check failed: {e}")
        update_job_status('blacklist_check', 'failed', stored_texts.error_text(e))
        try:
            end_batch_scan()
        except Exception:
            pass


async def dmarc_imap_sync_job():
    if not settings.is_feature_enabled('dmarc'):
        logger.debug("[DMARC] Feature disabled, skipping IMAP sync")
        return
    if not settings.dmarc_imap_enabled:
        logger.debug("DMARC IMAP sync is disabled, skipping")
        return

    update_job_status('dmarc_imap_sync', 'running')
    
    try:
        logger.info("Starting DMARC IMAP sync...")
        
        result = await asyncio.get_event_loop().run_in_executor(
            _thread_pool_executor,
            sync_dmarc_reports_from_imap,
            'auto'
        )
        
        if result.get('status') == 'error':
            error_msg = stored_texts.stored(result.get('error_message')) or stored_texts.text("dmarc.unknown_error")
            logger.error(f"DMARC IMAP sync failed: {stored_texts.english(error_msg)}")
            update_job_status('dmarc_imap_sync', 'failed', error_msg)
            
            failed_emails = result.get('failed_emails')
            if failed_emails and not result.get('notified'):
                try:
                    await asyncio.get_running_loop().run_in_executor(
                        _thread_pool_executor,
                        send_dmarc_error_notification, failed_emails, result.get('sync_id')
                    )
                except Exception as e:
                    logger.error(f"Failed to send error notification: {e}")
        elif result.get('status') == 'disabled':
            logger.debug("DMARC IMAP sync is disabled")
            update_job_status('dmarc_imap_sync', 'disabled')
        elif result.get('status') == 'already_running':
            logger.info("DMARC IMAP sync already running, skipped this run")
            return JOB_SKIPPED
        else:
            logger.info(f"DMARC IMAP sync completed: {result.get('reports_created', 0)} created")
            update_job_status('dmarc_imap_sync', 'success')
            
    except Exception as e:
        logger.error(f"DMARC IMAP sync job error: {e}", exc_info=True)
        update_job_status('dmarc_imap_sync', 'failed', stored_texts.error_text(e))
    finally:
        logger.debug("DMARC IMAP sync job cycle finished")


async def cleanup_old_logs():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _cleanup_old_logs_sync
    )


def _cleanup_old_logs_sync():
    update_job_status('cleanup_logs', 'running')
    try:
        with get_db_context() as db:
            cutoff_date = datetime.now(timezone.utc) - timedelta(
                days=settings.retention_days
            )
            
            postfix_deleted = db.query(PostfixLog).filter(
                PostfixLog.time < cutoff_date
            ).delete()
            
            rspamd_deleted = db.query(RspamdLog).filter(
                RspamdLog.time < cutoff_date
            ).delete()
            
            netfilter_deleted = db.query(NetfilterLog).filter(
                NetfilterLog.time < cutoff_date
            ).delete()
            
            correlation_deleted = db.query(MessageCorrelation).filter(
                MessageCorrelation.first_seen < cutoff_date
            ).delete()

            stale_hosts_cutoff = datetime.now(timezone.utc) - timedelta(days=30)
            stale_hosts_deleted = db.query(MonitoredHost).filter(
                MonitoredHost.active == False,
                MonitoredHost.last_seen.isnot(None),
                MonitoredHost.last_seen < stale_hosts_cutoff
            ).delete()

            db.commit()

            total = (postfix_deleted + rspamd_deleted + netfilter_deleted
                     + correlation_deleted + stale_hosts_deleted)
            
            if total > 0:
                logger.info(f"[CLEANUP] Cleaned up {total} old entries")
            
            update_job_status('cleanup_logs', 'success')
    
    except Exception as e:
        logger.error(f"[ERROR] Cleanup error: {e}")
        update_job_status('cleanup_logs', 'failed', stored_texts.error_text(e))


async def cleanup_old_dmarc_reports():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _cleanup_old_dmarc_reports_sync
    )


def _cleanup_old_dmarc_reports_sync():
    if not settings.is_feature_enabled('dmarc'):
        logger.debug("[DMARC] Feature disabled, skipping report cleanup")
        return
    update_job_status('cleanup_dmarc_reports', 'running')
    try:
        with get_db_context() as db:
            cutoff_date = datetime.now(timezone.utc) - timedelta(
                days=settings.dmarc_retention_days
            )

            old_dmarc_ids = [
                row[0]
                for row in db.query(DMARCReport.id).filter(
                    DMARCReport.created_at < cutoff_date
                ).all()
            ]
            dmarc_records_deleted = 0
            if old_dmarc_ids:
                dmarc_records_deleted = db.query(DMARCRecord).filter(
                    DMARCRecord.dmarc_report_id.in_(old_dmarc_ids)
                ).delete(synchronize_session=False)
                dmarc_reports_deleted = db.query(DMARCReport).filter(
                    DMARCReport.created_at < cutoff_date
                ).delete()
            else:
                dmarc_reports_deleted = 0

            old_tls_ids = [
                row[0]
                for row in db.query(TLSReport.id).filter(
                    TLSReport.created_at < cutoff_date
                ).all()
            ]
            tls_policies_deleted = 0
            if old_tls_ids:
                tls_policies_deleted = db.query(TLSReportPolicy).filter(
                    TLSReportPolicy.tls_report_id.in_(old_tls_ids)
                ).delete(synchronize_session=False)
                tls_reports_deleted = db.query(TLSReport).filter(
                    TLSReport.created_at < cutoff_date
                ).delete()
            else:
                tls_reports_deleted = 0

            db.commit()

            total = dmarc_records_deleted + dmarc_reports_deleted + tls_policies_deleted + tls_reports_deleted
            if total > 0:
                logger.info(
                    f"[CLEANUP DMARC] Removed {dmarc_reports_deleted} DMARC reports (+ {dmarc_records_deleted} records), "
                    f"{tls_reports_deleted} TLS reports (+ {tls_policies_deleted} policies) older than {settings.dmarc_retention_days} days"
                )
                clear_dmarc_cache(db)

            update_job_status('cleanup_dmarc_reports', 'success')
    except Exception as e:
        logger.error(f"[ERROR] DMARC cleanup error: {e}")
        update_job_status('cleanup_dmarc_reports', 'failed', stored_texts.error_text(e))


async def check_all_domains_dns_background():
    if not settings.is_feature_enabled('domains'):
        logger.debug("[DNS] Domains feature disabled, skipping DNS check")
        return
    logger.info("Starting background DNS check...")
    update_job_status('dns_check', 'running')
    try:
        try:
            await server_identity.check_server_identity()
        except Exception as e:
            logger.error(f"[SERVER] Could not check the server's certificate and reverse DNS: {e}")

        domains = await mailcow_api.get_domains()
        
        if not domains:
            update_job_status('dns_check', 'success')
            return JOB_STATUS_SET

        checked_count = 0

        from .routers.domains import get_spf_source_ips
        spf_source_ips = await get_spf_source_ips()

        names = [d.get('domain_name') for d in domains
                 if d.get('domain_name') and d.get('active', 0) == 1]
        alias_error = None
        try:
            alias_map = await mailcow_api.get_alias_domain_map()
            names.extend(a for a in sorted(alias_map.keys()) if a not in names)
        except Exception as e:
            logger.warning(f"[DNS] Could not fetch alias domains for the check: {e}")
            alias_error = e

        for domain_name in names:
            try:
                dns_data = await check_domain_dns(domain_name, spf_source_ips)

                await asyncio.get_running_loop().run_in_executor(
                    get_thread_pool_executor(), store_dns_check_worker, domain_name, dns_data, True
                )

                checked_count += 1
                await asyncio.sleep(0.5)

            except asyncio.CancelledError:
                logger.info("DNS check interrupted by shutdown")
                return
            except Exception as e:
                logger.error(f"Failed DNS check for {domain_name}: {e}")
        
        logger.info(f"DNS check completed: {checked_count} domains")
        if alias_error is not None and _transient(alias_error):
            update_job_status('dns_check', 'failed',
                              stored_texts.text("jobs.alias_domains_unread", stored_texts.error_text(alias_error)),
                              retryable=True)
        else:
            update_job_status('dns_check', 'success')
        return JOB_STATUS_SET
        
    except asyncio.CancelledError:
        logger.info("Background DNS check cancelled by shutdown")
        return
    except Exception as e:
        logger.error(f"Background DNS check failed: {e}")
        update_job_status('dns_check', 'failed', stored_texts.error_text(e), retryable=_transient(e))
        return JOB_STATUS_SET


def _persist_local_domain_aliases(alias_map):
    from .services.alias_domains import persist_alias_domain_map

    with get_db_context() as db:
        persist_alias_domain_map(db, alias_map)
        db.commit()


async def sync_local_domains():
    logger.info("Starting background local domains sync...")
    update_job_status('sync_local_domains', 'running')
    
    try:
        source = mailcow_api.base_url
        domains = await mailcow_api.get_domains(strict=True)
        active_domains = [d['domain_name'] for d in domains if d.get('active') == 1 and d.get('domain_name')]
        alias_map = await mailcow_api.get_alias_domain_map(strict=True)
        alias_domains = sorted(alias_map.keys())
        all_domains = list(dict.fromkeys((active_domains or []) + (alias_domains or [])))
        hosted = list(dict.fromkeys(all_domains + [d['domain_name'] for d in domains if d.get('domain_name')]))
        complete_for = source if mailcow_api.base_url == source else None
        if all_domains:
            set_cached_active_domains(all_domains, complete_for=complete_for, hosted=hosted)
            try:
                from .services.alias_domains import set_cached_alias_domain_map
                await asyncio.get_running_loop().run_in_executor(
                    get_thread_pool_executor(), _persist_local_domain_aliases, alias_map
                )
                set_cached_alias_domain_map(alias_map)
            except Exception as e:
                logger.warning(f"Could not persist the alias domain map: {e}")
            logger.info(f"✓ Local domains synced: {len(active_domains or [])} primary, {len(alias_domains or [])} alias → {len(all_domains)} total")
            update_job_status('sync_local_domains', 'success')
            return JOB_STATUS_SET
        else:
            if hosted or not (local_domains_complete(source) and cached_domains_known()):
                set_cached_active_domains([], complete_for=complete_for, hosted=hosted)
            logger.warning("⚠ No active domains retrieved")
            update_job_status('sync_local_domains', 'failed', stored_texts.text("jobs.no_domains"))
            return JOB_STATUS_SET
    except Exception as e:
        logger.error(f"✗ Failed to sync local domains: {e}")
        update_job_status('sync_local_domains', 'failed', stored_texts.error_text(e), retryable=_transient(e))
        return JOB_STATUS_SET

def safe_int(value, default=0):
    if value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        if value in ('', '-', '- '):
            return default
        try:
            return int(value)
        except (ValueError, TypeError):
            return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default

_LAST_LOGIN_MAX = 253402300799


def login_time(value):
    if isinstance(value, (bool, float)):
        return None
    seconds = safe_int(value, 0)
    return seconds if 0 < seconds <= _LAST_LOGIN_MAX else None

def safe_float(value, default=0.0):
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        value = value.strip()
        if value in ('', '-', '- '):
            return default
        try:
            return float(value)
        except (ValueError, TypeError):
            return default
    try:
        return float(value)
    except (ValueError, TypeError):
        return default

def _mailbox_sync_needed() -> bool:
    return (settings.is_feature_enabled('mailbox-stats')
            or settings.is_feature_enabled('rate-limits'))


def _store_mailbox_statistics(mailboxes):
    api_mailbox_usernames = {mb.get('username') for mb in mailboxes if mb.get('username')}

    with get_db_context() as db:
        updated = 0
        created = 0
        deleted = 0

        db_mailboxes = db.query(MailboxStatistics).all()
        for db_mb in db_mailboxes:
            if db_mb.username not in api_mailbox_usernames:
                if db_mb.active:
                    logger.info(f"Marking deleted mailbox as inactive: {db_mb.username}")
                    db_mb.active = False
                    db_mb.updated_at = datetime.now(timezone.utc)
                    deleted += 1

        for mb in mailboxes:
            try:
                username = mb.get('username')
                if not username:
                    continue

                domain = username.split('@')[-1] if '@' in username else ''

                existing = db.query(MailboxStatistics).filter(
                    MailboxStatistics.username == username
                ).first()

                attributes = mb.get('attributes', {})
                rl_data = mb.get('rl')
                if isinstance(rl_data, dict):
                    rl_value_raw = rl_data.get('value')
                    rl_frame_raw = rl_data.get('frame')
                else:
                    rl_value_raw = mb.get('rl_value')
                    rl_frame_raw = mb.get('rl_frame')

                rl_value = safe_int(rl_value_raw) if rl_value_raw not in (None, '', '-', '- ') else None
                rl_frame = rl_frame_raw if rl_frame_raw not in (None, '', '-', '- ') else None

                if existing:
                    existing.domain = domain
                    existing.name = mb.get('name', '') or ''
                    existing.quota = safe_int(mb.get('quota'), 0)
                    existing.quota_used = safe_int(mb.get('quota_used'), 0)
                    existing.percent_in_use = safe_float(mb.get('percent_in_use'), 0.0)
                    existing.messages = safe_int(mb.get('messages'), 0)
                    existing.active, existing.login_disabled = mailbox_state(mb)
                    existing.last_imap_login = login_time(mb.get('last_imap_login'))
                    existing.last_pop3_login = login_time(mb.get('last_pop3_login'))
                    existing.last_smtp_login = login_time(mb.get('last_smtp_login'))
                    existing.last_sogo_login = login_time(mb.get('last_sogo_login'))
                    existing.spam_aliases = safe_int(mb.get('spam_aliases'), 0)
                    existing.rl_value = rl_value
                    existing.rl_frame = rl_frame
                    existing.attributes = attributes
                    existing.updated_at = datetime.now(timezone.utc)
                    updated += 1
                else:
                    new_mailbox = MailboxStatistics(
                        username=username,
                        domain=domain,
                        name=mb.get('name', '') or '',
                        quota=safe_int(mb.get('quota'), 0),
                        quota_used=safe_int(mb.get('quota_used'), 0),
                        percent_in_use=safe_float(mb.get('percent_in_use'), 0.0),
                        messages=safe_int(mb.get('messages'), 0),
                        active=mailbox_state(mb)[0],
                        login_disabled=mailbox_state(mb)[1],
                        last_imap_login=login_time(mb.get('last_imap_login')),
                        last_pop3_login=login_time(mb.get('last_pop3_login')),
                        last_smtp_login=login_time(mb.get('last_smtp_login')),
                        last_sogo_login=login_time(mb.get('last_sogo_login')),
                        spam_aliases=safe_int(mb.get('spam_aliases'), 0),
                        rl_value=rl_value,
                        rl_frame=rl_frame,
                        attributes=attributes
                    )
                    db.add(new_mailbox)
                    created += 1

            except Exception as e:
                logger.error(f"Error processing mailbox {mb.get('username', 'unknown')}: {e}")
                continue

        db.commit()
    return updated, created, deleted


async def update_mailbox_statistics():
    if not _mailbox_sync_needed():
        logger.debug("[MAILBOX] Mailbox Stats and Rate Limits are both disabled, skipping mailbox statistics")
        return
    update_job_status('mailbox_stats', 'running')
    logger.info("Starting mailbox statistics update...")
    
    try:
        mailboxes = await mailcow_api.get_mailboxes()
        
        if not mailboxes:
            logger.warning("No mailboxes retrieved from mailcow API")
            update_job_status('mailbox_stats', 'success')
            return
        
        updated, created, deleted = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _store_mailbox_statistics, mailboxes
        )
        logger.info(f"Mailbox statistics updated: {updated} updated, {created} created, {deleted} deactivated")
        update_job_status('mailbox_stats', 'success')
    
    except Exception as e:
        logger.error(f"Failed to update mailbox statistics: {e}")
        update_job_status('mailbox_stats', 'failed', stored_texts.error_text(e))


EAS_DEVICES_BATCH_SIZE = 5000
EAS_DEVICES_WATERMARK_KEY = 'eas_devices:last_raw_id'


def _store_eas_devices() -> int:
    from .services.eas_devices import collect_devices, store_devices
    written = 0
    with get_db_context() as db:
        mark_row = db.query(SystemSetting).filter(SystemSetting.key == EAS_DEVICES_WATERMARK_KEY).first()
        try:
            mark = int(mark_row.value) if mark_row and mark_row.value else 0
        except (TypeError, ValueError):
            mark = 0
        while True:
            rows = db.query(RawServiceLog.id, RawServiceLog.raw_data).filter(
                RawServiceLog.service == 'sogo',
                RawServiceLog.id > mark,
                RawServiceLog.raw_data['message'].astext.like('%Microsoft-Server-ActiveSync%'),
            ).order_by(RawServiceLog.id).limit(EAS_DEVICES_BATCH_SIZE).all()
            if not rows:
                break
            written += store_devices(db, collect_devices(raw for _, raw in rows))
            mark = rows[-1][0]
            if mark_row is None:
                mark_row = SystemSetting(key=EAS_DEVICES_WATERMARK_KEY, value=str(mark))
                db.add(mark_row)
            else:
                mark_row.value = str(mark)
            db.commit()
            if len(rows) < EAS_DEVICES_BATCH_SIZE:
                break
    return written


async def update_eas_devices():
    if not settings.is_feature_enabled('devices'):
        return
    update_job_status('eas_devices', 'running')
    try:
        stored = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _store_eas_devices
        )
        if stored:
            logger.debug(f"[DEVICES] Recorded {stored} ActiveSync device(s)")
        update_job_status('eas_devices', 'success')
    except Exception as e:
        logger.error(f"[DEVICES] Failed to update ActiveSync devices: {e}")
        update_job_status('eas_devices', 'failed', stored_texts.error_text(e))


def _cleanup_eas_devices_worker():
    from .services.eas_devices import delete_stale_devices
    with get_db_context() as db:
        return delete_stale_devices(db, settings.eas_devices_retention_days)


async def cleanup_eas_devices():
    if not settings.is_feature_enabled('devices'):
        return
    update_job_status('cleanup_eas_devices', 'running')
    try:
        deleted = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _cleanup_eas_devices_worker
        )
        if deleted:
            logger.info(f"[DEVICES] Removed {deleted} device(s) not seen for "
                        f"{settings.eas_devices_retention_days} days")
        update_job_status('cleanup_eas_devices', 'success')
    except Exception as e:
        logger.error(f"[DEVICES] Cleanup failed: {e}")
        update_job_status('cleanup_eas_devices', 'failed', stored_texts.error_text(e))


def _store_alias_statistics(aliases):
    api_alias_addresses = {alias.get('address') for alias in aliases if alias.get('address')}

    with get_db_context() as db:
        updated = 0
        created = 0
        deleted = 0

        db_aliases = db.query(AliasStatistics).all()
        for db_alias in db_aliases:
            if db_alias.alias_address not in api_alias_addresses:
                if db_alias.active:
                    logger.info(f"Marking deleted alias as inactive: {db_alias.alias_address}")
                    db_alias.active = False
                    db_alias.updated_at = datetime.now(timezone.utc)
                    deleted += 1

        for alias in aliases:
            try:
                alias_address = alias.get('address')
                if not alias_address:
                    continue

                if alias.get('is_catch_all') is None and not alias.get('goto'):
                    continue

                domain = alias_address.split('@')[-1] if '@' in alias_address else ''

                goto = alias.get('goto', '')

                primary_mailbox = None
                if goto:
                    goto_list = [g.strip() for g in goto.split(',') if g.strip()]
                    if goto_list:
                        primary_mailbox = goto_list[0]

                existing = db.query(AliasStatistics).filter(
                    AliasStatistics.alias_address == alias_address
                ).first()

                is_catch_all = alias.get('is_catch_all', 0) == 1
                is_active = alias.get('active', 1) == 1

                if existing:
                    existing.goto = goto
                    existing.domain = domain
                    existing.active = is_active
                    existing.is_catch_all = is_catch_all
                    existing.primary_mailbox = primary_mailbox
                    existing.updated_at = datetime.now(timezone.utc)
                    updated += 1
                else:
                    new_alias = AliasStatistics(
                        alias_address=alias_address,
                        goto=goto,
                        domain=domain,
                        active=is_active,
                        is_catch_all=is_catch_all,
                        primary_mailbox=primary_mailbox
                    )
                    db.add(new_alias)
                    created += 1

            except Exception as e:
                logger.error(f"Error processing alias {alias.get('address', 'unknown')}: {e}")
                continue

        db.commit()
    return updated, created, deleted


async def update_alias_statistics():
    if not settings.is_feature_enabled('mailbox-stats'):
        logger.debug("[ALIAS] Feature disabled, skipping alias statistics")
        return
    update_job_status('alias_stats', 'running')
    logger.info("Starting alias statistics update...")
    
    try:
        aliases = await mailcow_api.get_aliases()
        
        if not aliases:
            logger.warning("No aliases retrieved from mailcow API")
            update_job_status('alias_stats', 'success')
            return
        
        updated, created, deleted = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _store_alias_statistics, aliases
        )
        logger.info(f"Alias statistics updated: {updated} updated, {created} created, {deleted} deactivated")
        update_job_status('alias_stats', 'success')
    
    except Exception as e:
        logger.error(f"Failed to update alias statistics: {e}")
        update_job_status('alias_stats', 'failed', stored_texts.error_text(e))



def parse_nexthop_host(host_input: str) -> str:
    host_clean = host_input.strip().lower()
    bracket_match = re.match(r'^\[([^\]]+)\](?::\d+)?$', host_clean)
    if bracket_match:
        return bracket_match.group(1)
    return host_clean.split(':')[0]


def _store_monitored_hosts(hosts_to_monitor):
    with get_db_context() as db:
        existing_hosts = {h.hostname: h for h in db.query(MonitoredHost).all()}

        added_count = 0
        updated_count = 0

        for ip_addr, source in hosts_to_monitor.items():
            if ip_addr in existing_hosts:
                host = existing_hosts[ip_addr]
                host.last_seen = datetime.utcnow()
                if not host.active or host.source != source:
                    host.active = True
                    host.source = source
                    updated_count += 1
            else:
                new_host = MonitoredHost(
                    hostname=ip_addr,
                    source=source,
                    active=True,
                    last_seen=datetime.utcnow()
                )
                db.add(new_host)
                added_count += 1

        deactivated_count = 0
        for hostname, host in existing_hosts.items():
            if hostname not in hosts_to_monitor and host.active:
                host.active = False
                deactivated_count += 1

        db.commit()

    return added_count, updated_count, deactivated_count


async def sync_transports_job():
    if not settings.is_feature_enabled('blacklist'):
        logger.debug("[TRANSPORTS] Blacklist feature disabled, skipping transport sync")
        return
    update_job_status('sync_transports', 'running')
    try:
        if not settings.mailcow_api_key or not settings.mailcow_url:
            logger.warning("mailcow API not configured, skipping transport sync")
            update_job_status('sync_transports', 'failed', stored_texts.text("jobs.api_not_configured"))
            return JOB_STATUS_SET

        wan_ip = None
        if settings.blacklist_source_server_ip:
            from .routers.domains import load_server_ip
            wan_ip = await load_server_ip()

        transports_data = await mailcow_api.get_transports() if settings.blacklist_source_transports else []
        relayhosts_data = await mailcow_api.get_relayhosts() if settings.blacklist_source_relayhosts else []

        hosts_to_monitor = {}

        async def resolve_and_validate(host_input: str, source_type: str) -> List[tuple]:
            host_clean = parse_nexthop_host(host_input)
            if not host_clean:
                return []

            try:
                try:
                    ip_objs = [ipaddress.ip_address(host_clean)]
                    fqdn = None
                except ValueError:
                    from .services.dns_resolver import resolve as dns_resolve
                    try:
                        answers = await dns_resolve(host_clean, 'A')
                        ip_objs = [ipaddress.ip_address(str(rr)) for rr in answers]
                        fqdn = host_clean
                    except Exception:
                        logger.warning(f"Could not resolve host: {host_clean}")
                        return []

                final_source = f"{source_type}:{fqdn}" if fqdn else source_type
                results = []
                for ip_obj in ip_objs:
                    if ip_obj.is_private or ip_obj.is_loopback:
                        logger.info(f"Skipping private/loopback IP: {ip_obj} ({host_clean})")
                        continue
                    results.append((str(ip_obj), final_source))
                return results

            except Exception as e:
                logger.error(f"Error validating host {host_clean}: {e}")
                return []

        for t in transports_data:
            if str(t.get('active', '0')) == '1':
                nexthop = t.get('nexthop', '').strip()
                for ip_addr, source in await resolve_and_validate(nexthop, 'transport'):
                    hosts_to_monitor[ip_addr] = source

        for r in relayhosts_data:
            if str(r.get('active', '0')) == '1':
                hostname = r.get('hostname', '').strip()
                for ip_addr, source in await resolve_and_validate(hostname, 'relayhost'):
                    hosts_to_monitor[ip_addr] = source
        
        for entry in settings.blacklist_source_manual_hosts_list:
            try:
                ipaddress.ip_address(entry)
                hosts_to_monitor[entry] = 'config'
                continue
            except ValueError:
                pass
            resolved = await resolve_and_validate(entry, 'config')
            if resolved:
                for ip_addr, source in resolved:
                    hosts_to_monitor[ip_addr] = source
            else:
                hosts_to_monitor[entry] = 'config'

        if wan_ip and wan_ip not in hosts_to_monitor:
            hosts_to_monitor[wan_ip] = 'system'

        added_count, updated_count, deactivated_count = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _store_monitored_hosts, hosts_to_monitor
        )

        summary = f"Synced monitored hosts: {added_count} added, {updated_count} updated, {deactivated_count} deactivated (filtered private IPs)"
        logger.info(summary)
        update_job_status('sync_transports', 'success')

        logger.info("Triggering post-sync blacklist check...")
        await check_monitored_hosts_job(force=False, send_notification=False)

    except Exception as e:
        logger.error(f"Sync transports failed: {e}")
        update_job_status('sync_transports', 'failed', stored_texts.error_text(e), retryable=_transient(e))
    return JOB_STATUS_SET


async def smtp_abuse_job():
    if not settings.smtp_abuse_enabled or not mailcow_api.has_rw_key:
        return
    update_job_status('smtp_abuse', 'running')
    try:
        from .services.smtp_abuse_service import run_abuse_protection
        result = await run_abuse_protection()
        failed = result.get('failed')
        if failed:
            update_job_status('smtp_abuse', 'failed', stored_texts.text("jobs.smtp_not_turned_off", list(failed)))
        else:
            update_job_status('smtp_abuse', 'success')
        return JOB_STATUS_SET
    except Exception as e:
        logger.error(f"[SMTP ABUSE] Job failed: {e}", exc_info=True)
        update_job_status('smtp_abuse', 'failed', stored_texts.error_text(e))


async def anomaly_detection_job():
    if not settings.anomaly_detection_enabled:
        return
    update_job_status('anomaly_detection', 'running')
    try:
        from .services.anomaly_service import run_anomaly_detection
        result = await asyncio.get_running_loop().run_in_executor(
            _thread_pool_executor, run_anomaly_detection
        )
        update_job_status('anomaly_detection', 'success')
        return result
    except Exception as e:
        logger.error(f"Anomaly detection job failed: {e}")
        update_job_status('anomaly_detection', 'failed', stored_texts.error_text(e))


async def send_weekly_summary_email_job():
    from .routers.reporting import generate_and_send_email

    update_job_status('send_weekly_summary', 'running')
    try:
        if not settings.enable_weekly_summary:
            update_job_status('send_weekly_summary', 'skipped')
            return
        if not settings.admin_email or not settings.notification_smtp_configured:
            update_job_status('send_weekly_summary', 'idle', stored_texts.text("jobs.summary_not_set_up"))
            return

        await generate_and_send_email()
        update_job_status('send_weekly_summary', 'success')
        
    except Exception as e:
        logger.error(f"Weekly summary job failed: {e}")
        update_job_status('send_weekly_summary', 'failed', stored_texts.error_text(e))



def _blocks_now(suppression) -> bool:
    return bool(suppression.active) and (suppression.expires_at is None or suppression.expires_at > datetime.utcnow())


def _kept_as_set(suppression, off_by_hand: set) -> bool:
    if suppression.id in off_by_hand:
        return True
    return _blocks_now(suppression) and (
        suppression.source not in AUTOMATIC_SOURCES or suppression.expires_at is None)


def _automatic_expiry(suppression) -> datetime:
    days = min(settings.suppression_base_expiry_days * suppression.bounce_count,
               settings.suppression_max_expiry_days)
    expiry = datetime.utcnow() + timedelta(days=days)
    return max(expiry, suppression.expires_at) if suppression.expires_at else expiry


def _list_writable(db) -> bool:
    from .routers.suppressions import import_pending
    return rspamd_sync_on() and not import_pending(db)


def _store_deferred_suppressions_worker(recipients_to_suppress, uncovered: Optional[set] = None):
    items = [r if isinstance(r, dict) else {'email': r} for r in recipients_to_suppress]
    by_email = {}
    seen = set()
    for item in items:
        key = (item['email'], item.get('queue_id'), item.get('arrived'))
        if item.get('queue_id') and key in seen:
            continue
        seen.add(key)
        by_email.setdefault(item['email'], []).append(item)
    suppress_count = 0
    captured = []
    note = f'Deferred in queue > {settings.queue_cleanup_threshold_minutes}m'

    with get_db_context() as db:
        lock_suppression_rows(db)
        if not _list_writable(db):
            return 0
        by_email = {email: group for email, group in by_email.items() if not _left_alone([email])}
        kept_messages = {item['queue_id'] for group in by_email.values() for item in group
                         if item.get('queue_id') and _excluded_now(
                             item['codes'] if 'codes' in item else codes_in_text(item.get('reason')))}
        by_email = {email: kept for email, kept in (
            (email, [item for item in group if item.get('queue_id') not in kept_messages]) for email, group in by_email.items()) if kept}
        existing_by_email = {s.email: s for s in db.query(SpamSuppression).filter(
            SpamSuppression.email.in_(list(by_email))).all()}
        off_by_hand = disabled_by_hand(db, [s.id for s in existing_by_email.values() if not s.active])
        kept = set()
        queue_ids = {item['queue_id'] for group in by_email.values() for item in group if item.get('queue_id')}
        if existing_by_email and queue_ids:
            kept = {(e.suppression_id, e.queue_id, e.message_time) for e in db.query(
                SuppressionEvent.suppression_id, SuppressionEvent.queue_id, SuppressionEvent.message_time).filter(
                SuppressionEvent.suppression_id.in_([s.id for s in existing_by_email.values()]),
                SuppressionEvent.kind == 'deferred_stuck',
                SuppressionEvent.queue_id.in_(queue_ids)).all()}

        for email, group in by_email.items():
            existing = existing_by_email.get(email)
            if existing and kept:
                group = [item for item in group
                         if not item.get('queue_id') or (existing.id, item['queue_id'], item.get('arrived')) not in kept]
                if not group:
                    continue
            if existing is not None and existing.source == RSPAMD_SOURCE:
                if uncovered is not None and not _blocks_now(existing):
                    uncovered.add(email)
                continue
            if existing:
                existing.bounce_count = (existing.bounce_count or 0) + 1
                existing.soft_bounce_count = (existing.soft_bounce_count or 0) + 1
                existing.last_bounce_message = note
                existing.updated_at = datetime.utcnow()

                if _kept_as_set(existing, off_by_hand):
                    outcome = 'kept'
                else:
                    existing.reason = 'deferred_stuck'
                    outcome = 'extended'
                    if not existing.active or (existing.expires_at and existing.expires_at < datetime.utcnow()):
                        outcome = 'activated'
                        existing.active = True
                        existing.synced_to_rspamd = False
                    existing.expires_at = _automatic_expiry(existing)
                entry = existing
            else:
                new_entry = SpamSuppression(
                    email=email,
                    type='email',
                    reason='deferred_stuck',
                    source='auto',
                    bounce_count=1,
                    hard_bounce_count=0,
                    soft_bounce_count=1,
                    last_bounce_dsn='4.x.x',
                    last_bounce_message=note,
                    active=True,
                    synced_to_rspamd=False,
                    expires_at=datetime.utcnow() + timedelta(days=settings.suppression_base_expiry_days),
                    correlation_key=None
                )
                db.add(new_entry)
                entry, outcome = new_entry, 'created'
            suppress_count += 1
            captured.extend((entry, {**item, 'note': note}, outcome, entry.expires_at) for item in group if item.get('queue_id'))

        record_stuck(db, captured)
        db.commit()

    return suppress_count


def _blocked_now(emails) -> set:
    if not emails:
        return set()
    with get_db_context() as db:
        rows = db.query(SpamSuppression).filter(SpamSuppression.email.in_(list(emails))).all()
        return {r.email for r in rows if _blocks_now(r)}


_PROTECT_MATCH_SECONDS = 0.1
_protect_warned = set()


def _protected_now(emails) -> set:
    if not emails:
        return set()
    from .routers.suppressions import suppression_map_line
    with get_db_context() as db:
        off = db.query(SpamSuppression).filter(
            or_(SpamSuppression.source.is_(None), SpamSuppression.source != RSPAMD_SOURCE),
            SpamSuppression.active == False,  # noqa: E712
            SpamSuppression.id.in_(db.query(SuppressionEvent.suppression_id).filter(
                SuppressionEvent.kind == 'disabled'))).all()
        off_by_hand = disabled_by_hand(db, [r.id for r in off])
        rows = [(r.email, suppression_map_line(r))
                for r in db.query(SpamSuppression).filter(SpamSuppression.source == RSPAMD_SOURCE).all()
                if not _blocks_now(r)]
        rows += [(r.email, suppression_map_line(r)) for r in off if r.id in off_by_hand]
    import regex
    protected = set()
    for value, map_line in rows:
        line = re.match(r'^/(.*)/([A-Za-z]*)$', map_line, re.S)
        for email in emails:
            if email == value:
                protected.add(email)
                continue
            if not line:
                continue
            try:
                if regex.search(line.group(1), email, regex.IGNORECASE if 'i' in line.group(2) else 0,
                                timeout=_PROTECT_MATCH_SECONDS):
                    protected.add(email)
            except (TimeoutError, regex.error) as e:
                protected.add(email)
                if (value, type(e).__name__) not in _protect_warned:
                    _protect_warned.add((value, type(e).__name__))
                    logger.warning(f"[QUEUE] Could not match the block {value!r} ({type(e).__name__}): "
                                   f"queued mail it may cover is kept")
    return protected


def _queue_item_addresses(item) -> Optional[List[str]]:
    raws = item.get('recipients') if isinstance(item, dict) else None
    if not isinstance(raws, list) or not raws:
        return None
    addresses = []
    for raw in raws:
        address = auto_suppression_address(raw.split(' ')[0].strip('<>')) if isinstance(raw, str) else None
        if not address:
            return None
        addresses.append(address)
    return addresses


def _queue_item_reasons(item) -> List[Optional[str]]:
    return [(raw.split(' ', 1)[1].strip().strip('()') or None) if isinstance(raw, str) and ' ' in raw else None
            for raw in (item.get('recipients') or [])]


def _queue_item_codes(item) -> List[str]:
    return [code for reason in _queue_item_reasons(item) for code in codes_in_text(reason)]


def _queue_item_arrived(item) -> Optional[datetime]:
    try:
        arrived = item.get('arrival_time')
        return datetime.fromtimestamp(arrived, tz=timezone.utc).replace(tzinfo=None) if arrived else None
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _logged_deferral_codes(arrived_by_queue_id: Dict[str, Optional[datetime]],
                           waiting: Dict[str, List[str]]) -> Dict[str, List[str]]:
    if not arrived_by_queue_id:
        return {}
    with get_db_context() as db:
        rows = db.query(PostfixLog.queue_id, PostfixLog.recipient, PostfixLog.dsn, PostfixLog.time).filter(
            PostfixLog.queue_id.in_(list(arrived_by_queue_id)),
            PostfixLog.status == 'deferred',
            PostfixLog.recipient.isnot(None),
            PostfixLog.dsn.isnot(None),
            or_(*[PostfixLog.program.like(f'%/{agent}') for agent in _BOUNCE_AGENTS]),
        ).all()
    codes = {}
    for queue_id, recipient, dsn, logged in rows:
        arrived = arrived_by_queue_id.get(queue_id)
        if arrived is not None and logged is not None and logged < arrived - timedelta(minutes=1):
            continue
        address = auto_suppression_address(recipient.strip('<>'))
        if address not in (waiting.get(queue_id) or ()):
            continue
        codes.setdefault(queue_id, []).append(dsn)
    return codes


async def _add_logged_codes(item_codes: Dict[str, List[str]], arrived: Dict[str, Optional[datetime]],
                            waiting: Dict[str, List[str]]) -> None:
    logged = await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _logged_deferral_codes, arrived, waiting)
    for queue_id, codes in logged.items():
        item_codes.setdefault(queue_id, []).extend(codes)


def _excluded_now(codes) -> bool:
    return any(code_excluded(code) for code in codes or ())


def _queue_delete_confirmed(reply) -> None:
    entries = reply if isinstance(reply, list) else [reply]
    if not entries or any(not isinstance(e, dict) or e.get('type') != 'success' for e in entries):
        refused = next((e.get('msg') for e in entries if isinstance(e, dict) and e.get('type') != 'success'), None)
        raise stored_texts.TextError(stored_texts.text("jobs.queue_delete_not_confirmed", str(refused or reply)))


def _left_alone(addresses) -> bool:
    whitelist = settings.suppression_whitelist_domains_list
    return any(a.split('@')[-1] in whitelist or is_hosted_domain(a.split('@')[-1]) for a in addresses)


_LOCAL_DELIVERY_AGENTS = ('lmtp', 'local', 'virtual')
_BOUNCE_AGENTS = tuple(a for a in POSTFIX_DELIVERY_AGENTS if a not in _LOCAL_DELIVERY_AGENTS)
_DOMAINS_WAIT = stored_texts.text("jobs.domains_wait")


async def _local_domains_known(job: str) -> Optional[str]:
    if not local_domains_complete(mailcow_api.base_url):
        await sync_local_domains()
    if local_domains_complete(mailcow_api.base_url):
        return mailcow_api.base_url
    update_job_status(job, 'failed', _DOMAINS_WAIT)
    return None


def _still_on(source: str) -> bool:
    return mailcow_api.base_url == source and local_domains_complete(source)


def _cleanup_deletable(items: Dict[str, List[str]], blocking: bool) -> List[str]:
    if not handling_on() or not settings.queue_cleanup_enabled or not mailcow_api.has_rw_key:
        return []
    every = set().union(*items.values()) if items else set()
    protected = _protected_now(every)
    blocked = _blocked_now(every) if blocking else set()
    return [queue_id for queue_id, addresses in items.items()
            if not _left_alone(addresses) and not (set(addresses) & protected)
            and (not blocking or all(a in blocked for a in addresses))]


def _hard_deletable(items: Dict[str, List[str]], block: set, delete: set) -> List[str]:
    if not handling_on() or not settings.suppression_auto_detect or not mailcow_api.has_rw_key \
            or hard_action() == 'ignore':
        return []
    every = set().union(*items.values()) if items else set()
    protected = _protected_now(every)
    blocked = _blocked_now(every & block)
    return [queue_id for queue_id, addresses in items.items()
            if all(a in block or a in delete for a in addresses)
            and not _left_alone(addresses) and not (set(addresses) & protected)
            and all(a in blocked for a in addresses if a in block)]


async def _spam_blocks_loaded(job: str) -> bool:
    from .routers.suppressions import import_pending, import_managed_worker

    if not rspamd_sync_on():
        return settings.is_feature_enabled('suppressions')

    def pending():
        with get_db_context() as db:
            return import_pending(db)

    loop = asyncio.get_running_loop()
    try:
        if not await loop.run_in_executor(get_thread_pool_executor(), pending):
            return settings.is_feature_enabled('suppressions')
        result = await loop.run_in_executor(get_thread_pool_executor(), import_managed_worker)
        if result.get('reason') == 'no_password':
            update_job_status(job, 'failed', stored_texts.text("jobs.spam_blocks_no_password"))
            return False
        if result.get('sync_off'):
            return settings.is_feature_enabled('suppressions')
        return not result.get('pending') and not result.get('feature_off') and settings.is_feature_enabled('suppressions')
    except Exception as e:
        logger.warning(f"[SUPPRESSION] This app's Rspamd blocks could not be loaded into the list yet: {e}")
        update_job_status(job, 'failed', stored_texts.text("jobs.spam_blocks_wait", stored_texts.error_text(e)))
        return False


async def cleanup_deferred_queue_job():
    if not handling_on() or not settings.queue_cleanup_enabled:
        return
    if not mailcow_api.has_rw_key:
        return
    source = await _local_domains_known('cleanup_deferred_queue')
    if not source:
        return
    blocking = cleanup_blocks()
    if blocking and not await _spam_blocks_loaded('cleanup_deferred_queue'):
        return

    update_job_status('cleanup_deferred_queue', 'running')

    try:
        queue = await mailcow_api.get_queue()
        if not _still_on(source):
            update_job_status('cleanup_deferred_queue', 'failed', _DOMAINS_WAIT)
            return
        if not queue:
            update_job_status('cleanup_deferred_queue', 'success')
            return

        now_ts = datetime.now(timezone.utc).timestamp()
        threshold_seconds = settings.queue_cleanup_threshold_minutes * 60

        items = {}
        item_codes = {}
        arrived_by_queue_id = {}
        recipients_to_suppress = []

        for item in queue:
            queue_name = (item.get('queue_name') or '').lower()
            if queue_name != 'deferred':
                continue

            arrival_time = item.get('arrival_time')
            if not arrival_time:
                continue

            age_seconds = now_ts - arrival_time
            if age_seconds < threshold_seconds:
                continue

            queue_id = item.get('queue_id')
            if not queue_id:
                continue

            addresses = _queue_item_addresses(item)
            if addresses is None:
                logger.info(f"[QUEUE CLEANUP] Deferred item {queue_id} has a recipient that cannot be read - left in the queue")
                continue
            if _left_alone(addresses):
                continue
            reasons = _queue_item_reasons(item)
            item_codes[queue_id] = _queue_item_codes(item)
            arrived_by_queue_id[queue_id] = _queue_item_arrived(item)
            items[queue_id] = addresses

            if blocking:
                arrived = datetime.fromtimestamp(arrival_time, tz=timezone.utc).replace(tzinfo=None)
                for reason, email in zip(reasons, addresses):
                    recipients_to_suppress.append({'email': email, 'queue_id': queue_id, 'sender': item.get('sender'),
                                                   'arrived': arrived, 'reason': reason})

            age_min = int(age_seconds / 60)
            logger.info(
                f"[QUEUE CLEANUP] Deferred item {queue_id} stuck for {age_min}m "
                f"(threshold: {settings.queue_cleanup_threshold_minutes}m) - "
                f"recipients: {', '.join(addresses)}"
            )

        if items:
            await _add_logged_codes(item_codes, arrived_by_queue_id, items)
        for queue_id in [queue_id for queue_id in items if _excluded_now(item_codes.get(queue_id))]:
            logger.info(f"[QUEUE CLEANUP] Deferred item {queue_id} failed with a code excluded in Settings - left in the queue")
            del items[queue_id]
        recipients_to_suppress = [{**r, 'codes': item_codes.get(r['queue_id'], [])}
                                  for r in recipients_to_suppress if r['queue_id'] in items]

        if not items:
            update_job_status('cleanup_deferred_queue', 'success')
            return

        if blocking:
            suppress_count = await asyncio.get_running_loop().run_in_executor(
                get_thread_pool_executor(),
                _store_deferred_suppressions_worker,
                recipients_to_suppress,
                set(),
            )
            logger.info(
                f"[QUEUE CLEANUP] Suppressed {suppress_count} recipient(s) for "
                f"{settings.suppression_base_expiry_days} day(s)"
            )

        delete_error = None
        try:
            async with map_write_lock_async():
                deletable = await asyncio.get_running_loop().run_in_executor(
                    get_thread_pool_executor(), _cleanup_deletable, items, blocking)
                deletable = [queue_id for queue_id in deletable if not _excluded_now(item_codes.get(queue_id))]
                if deletable and _still_on(source):
                    _queue_delete_confirmed(await mailcow_api.delete_queue(deletable))
                    logger.info(f"[QUEUE CLEANUP] Deleted {len(deletable)} stuck deferred item(s) from queue")
        except Exception as e:
            delete_error = e
            logger.error(f"[QUEUE CLEANUP] Failed to delete queue items (any blocks are kept; retried next run): {e}")

        if blocking and settings.suppression_rspamd_sync and settings.is_rspamd_configured:
            try:
                await sync_suppressions_to_rspamd_job()
                logger.info("[QUEUE CLEANUP] Triggered immediate Rspamd sync")
            except Exception as e:
                logger.warning(f"[QUEUE CLEANUP] Rspamd sync failed (will retry on schedule): {e}")

        if delete_error is not None:
            update_job_status('cleanup_deferred_queue', 'failed',
                              stored_texts.text("jobs.queue_delete_failed", stored_texts.error_text(delete_error)))
            return
        update_job_status('cleanup_deferred_queue', 'success')

    except asyncio.CancelledError:
        logger.info("[QUEUE CLEANUP] Job cancelled (shutdown)")
        raise
    except Exception as e:
        logger.error(f"[QUEUE CLEANUP] Error: {e}", exc_info=True)
        update_job_status('cleanup_deferred_queue', 'failed', stored_texts.error_text(e))


def _run_disabled_feature_cleanup(db: Session) -> None:
    from .models import SystemSetting
    from .routers.rate_limits import _RESETS_KEY

    mailbox_stats_off = not settings.is_feature_enabled('mailbox-stats')
    rate_limits_off = not settings.is_feature_enabled('rate-limits')
    deleted = {}

    if mailbox_stats_off:
        removed = db.query(AliasStatistics).delete(synchronize_session=False)
        if removed:
            deleted['alias_statistics'] = removed

    if mailbox_stats_off and rate_limits_off:
        removed = db.query(MailboxStatistics).delete(synchronize_session=False)
        if removed:
            deleted['mailbox_statistics'] = removed

    if not settings.is_feature_enabled('devices'):
        removed = db.query(EasDevice).delete(synchronize_session=False)
        if removed:
            deleted['eas_devices'] = removed
        db.query(SystemSetting).filter(SystemSetting.key == EAS_DEVICES_WATERMARK_KEY).delete(synchronize_session=False)

    from .raw_logs_worker import delete_uncollected_raw_logs
    removed = delete_uncollected_raw_logs(db)
    if removed:
        deleted['raw_service_logs'] = removed

    if rate_limits_off:
        removed = db.query(SystemSetting).filter(
            SystemSetting.key == _RESETS_KEY).delete(synchronize_session=False)
        if removed:
            deleted['rate_limit_resets'] = removed

    db.commit()
    if deleted:
        logger.info("[FEATURES] Removed data left behind by disabled features: "
                    + ", ".join(f"{table}={rows}" for table, rows in deleted.items()))


def cleanup_disabled_feature_data(db: Optional[Session] = None) -> Dict[str, str]:
    failed: Dict[str, str] = {}
    try:
        if db is not None:
            _run_disabled_feature_cleanup(db)
        else:
            with get_db_context() as own_db:
                _run_disabled_feature_cleanup(own_db)
    except Exception as e:
        logger.warning(f"[FEATURES] Could not clean up disabled feature data: {e}")
        failed['rebuildable data'] = str(e) or type(e).__name__
        if db is not None:
            try:
                db.rollback()
            except Exception:
                pass
    try:
        from .services.feature_data import purge_disabled_features
        failed.update({feature: error for feature, error in purge_disabled_features().items() if error})
    except Exception as e:
        logger.warning(f"[FEATURES] Could not delete the data of disabled features: {e}")
        failed['features'] = str(e) or type(e).__name__
    return failed


FEATURE_DATA_SWEEP_MINUTES = 10


async def trend_samples_job():
    update_job_status('trend_samples', 'running')
    try:
        from .services.figures import run_trend_samples
        written = await run_trend_samples()
        logger.info(f"[TRENDS] {written} figure(s) sampled")
        update_job_status('trend_samples', 'success')
    except Exception as e:
        logger.error(f"[TRENDS] Sampling failed: {e}")
        update_job_status('trend_samples', 'failed', stored_texts.error_text(e))


async def feature_data_sweep_job(load_spam_blocks: bool = True):
    update_job_status('feature_data_sweep', 'running')
    loop = asyncio.get_running_loop()
    errors = []
    try:
        if not settings.is_feature_enabled('netfilter'):
            from .services import protection_rules
            try:
                await protection_rules.release_temporary_bans(mailcow_api)
            except Exception as e:
                errors.append(stored_texts.text("jobs.temporary_bans_kept", stored_texts.error_text(e)))
        failed = await loop.run_in_executor(get_thread_pool_executor(), cleanup_disabled_feature_data)
        errors.extend(stored_texts.text("jobs.feature_data_kept", part, error) for part, error in failed.items())
        if load_spam_blocks and settings.is_feature_enabled('suppressions') \
                and not await _spam_blocks_loaded('feature_data_sweep') and settings.is_feature_enabled('suppressions'):
            return JOB_STATUS_SET
        if errors:
            update_job_status('feature_data_sweep', 'failed',
                              stored_texts.joined(*[part for error in errors for part in ("; ", error)][1:]))
        else:
            update_job_status('feature_data_sweep', 'success')
    except Exception as e:
        logger.error(f"[FEATURES] Sweep failed: {e}", exc_info=True)
        update_job_status('feature_data_sweep', 'failed', stored_texts.error_text(e))
    return JOB_STATUS_SET


def run_feature_data_sweep_soon() -> None:
    try:
        if scheduler.running:
            scheduler.add_job(feature_data_sweep_job, kwargs={'load_spam_blocks': False},
                              id='feature_data_sweep_now', name='Turned-Off Features (after a save)',
                              replace_existing=True, max_instances=1)
    except Exception as e:
        logger.warning(f"[FEATURES] Could not start the sweep now: {e}")


RETRY_FAILED_MINUTES = 5
_RETRY_TARGETS = {
    'sync_local_domains': ('sync_local_domains', None),
    'sync_transports': ('sync_transports', 'blacklist'),
    'dns_check': ('dns_check_background', 'domains'),
    'check_credentials': ('check_credentials', None),
}


async def retry_failed_jobs():
    from .routers.domains import get_cached_server_ip
    if get_cached_server_ip() is None:
        try:
            await init_server_ip()
        except Exception as e:
            logger.warning(f"[RETRY] Could not read the server IP: {e}")

    for key, (job_id, feature) in _RETRY_TARGETS.items():
        try:
            state = job_status.get(key) or {}
            if state.get('status') != 'failed' or not state.get('retryable'):
                continue
            if feature and not settings.is_feature_enabled(feature):
                continue
            if scheduler.get_job(job_id) is not None:
                scheduler.modify_job(job_id, next_run_time=datetime.now(timezone.utc))
                logger.info(f"[RETRY] Running {key} again: {state.get('error')}")
        except Exception as e:
            logger.warning(f"[RETRY] Could not run {key} again: {e}")


class ScheduledJob(NamedTuple):
    id: str
    name: str
    func: Any
    trigger: Any = None
    gate: Any = None
    first_run: Optional[timedelta] = None

    def enabled(self) -> bool:
        return self.gate is None or self.gate()


def _scheduled_jobs():
    return (
        ScheduledJob('fetch_logs', 'Fetch mailcow Logs', fetch_all_logs,
                     lambda: every(seconds=settings.fetch_interval)),
        ScheduledJob('feature_data_sweep', 'Turned-Off Features', feature_data_sweep_job,
                     lambda: every(minutes=FEATURE_DATA_SWEEP_MINUTES), first_run=timedelta(0)),
        ScheduledJob('run_correlation', 'Correlate Logs', run_correlation, lambda: every(seconds=30)),
        ScheduledJob('complete_correlations', 'Complete Correlations', complete_incomplete_correlations,
                     lambda: every(seconds=settings.correlation_check_interval)),
        ScheduledJob('expire_correlations', 'Expire Old Correlations', expire_old_correlations,
                     lambda: every(seconds=60)),
        ScheduledJob('update_final_status', 'Update Final Status', update_final_status_for_correlations,
                     lambda: every(seconds=settings.correlation_check_interval)),
        ScheduledJob('correlate_dovecot', 'Correlate Dovecot Deliveries', correlate_dovecot_logs,
                     lambda: every(seconds=60), dovecot_correlation_available),
        ScheduledJob('trend_samples', 'Trend Samples', trend_samples_job,
                     lambda: every(hours=1), first_run=timedelta(minutes=1)),
        ScheduledJob('cleanup_logs', 'Cleanup Old Logs', cleanup_old_logs,
                     lambda: clock_trigger('cleanup_logs')),
        ScheduledJob('cleanup_dmarc_reports', 'Cleanup Old DMARC Reports', cleanup_old_dmarc_reports,
                     lambda: clock_trigger('cleanup_dmarc_reports'),
                     lambda: settings.is_feature_enabled('dmarc')),
        ScheduledJob('check_app_version', 'Check App Version Updates', check_app_version_update,
                     lambda: every(hours=6), first_run=timedelta(0)),
        ScheduledJob('check_credentials', 'Credential Checks', check_credentials_job,
                     lambda: every(hours=CREDENTIAL_CHECK_HOURS), first_run=timedelta(seconds=30)),
        ScheduledJob('smtp_abuse', 'SMTP Abuse Protection', smtp_abuse_job, lambda: every(minutes=1),
                     lambda: settings.smtp_abuse_enabled and mailcow_api.has_rw_key),
        ScheduledJob('anomaly_detection', 'Anomaly Detection', anomaly_detection_job,
                     lambda: every(minutes=settings.anomaly_check_interval),
                     lambda: settings.anomaly_detection_enabled),
        ScheduledJob('dns_check_background', 'DNS Check (All Domains)', check_all_domains_dns_background,
                     lambda: every(hours=6), lambda: settings.is_feature_enabled('domains')),
        ScheduledJob('sync_local_domains', 'Sync Local Domains', sync_local_domains,
                     lambda: every(hours=6), first_run=timedelta(0)),
        ScheduledJob('retry_failed_jobs', 'Retry Failed Jobs', retry_failed_jobs,
                     lambda: every(minutes=RETRY_FAILED_MINUTES)),
        ScheduledJob('watch_mailcow', 'Watch mailcow', watch_mailcow, lambda: every(minutes=1)),
        ScheduledJob('update_geoip', 'Update GeoIP', update_geoip_database,
                     lambda: clock_trigger('update_geoip'), is_geoip_configured),
        ScheduledJob('dmarc_imap_sync', 'DMARC IMAP Sync', dmarc_imap_sync_job,
                     lambda: every(seconds=settings.dmarc_imap_interval),
                     lambda: settings.is_feature_enabled('dmarc') and settings.dmarc_imap_enabled),
        ScheduledJob('mailbox_stats', 'Update Mailbox Statistics', update_mailbox_statistics,
                     lambda: every(minutes=5), _mailbox_sync_needed),
        ScheduledJob('alias_stats', 'Update Alias Statistics', update_alias_statistics,
                     lambda: every(minutes=5), lambda: settings.is_feature_enabled('mailbox-stats')),
        ScheduledJob('eas_devices', 'Update ActiveSync Devices', update_eas_devices,
                     lambda: every(minutes=1)),
        ScheduledJob('cleanup_eas_devices', 'Cleanup ActiveSync Devices', cleanup_eas_devices,
                     lambda: clock_trigger('cleanup_eas_devices')),
        ScheduledJob('blacklist_check', 'IP Blacklist Check (Daily)', check_monitored_hosts_job,
                     lambda: clock_trigger('blacklist_check'), lambda: settings.is_feature_enabled('blacklist')),
        ScheduledJob('sync_transports', 'Sync Transports & Relayhosts', sync_transports_job,
                     lambda: every(hours=6), lambda: settings.is_feature_enabled('blacklist')),
        ScheduledJob('send_weekly_summary', 'Send Weekly Summary', send_weekly_summary_email_job,
                     lambda: clock_trigger('send_weekly_summary')),
        ScheduledJob('sync_suppressions', 'Sync Suppressions to Rspamd', sync_suppressions_to_rspamd_job,
                     lambda: every(minutes=10), lambda: rspamd_sync_on() and settings.is_rspamd_configured),
        ScheduledJob('detect_suppressions', 'Detect Suppressions', detect_suppressions_job,
                     lambda: every(minutes=5), lambda: handling_on() and settings.suppression_auto_detect),
        ScheduledJob('expire_suppressions', 'Expire Suppressions', expire_suppressions_job,
                     lambda: every(hours=1), handling_on),
        ScheduledJob('cleanup_deferred_queue', 'Cleanup Deferred Queue', cleanup_deferred_queue_job,
                     lambda: every(minutes=5),
                     lambda: handling_on() and settings.queue_cleanup_enabled and mailcow_api.has_rw_key),
        ScheduledJob('process_quarantine_rules', 'Process Quarantine Rules', process_quarantine_rules_job,
                     lambda: every(minutes=settings.quarantine_rules_interval),
                     lambda: settings.is_feature_enabled('quarantine') and mailcow_api.has_rw_key),
    )


def _startup_runs():
    blacklist_on = lambda: settings.is_feature_enabled('blacklist')
    return (
        ScheduledJob('server_ip_startup', 'Server IP (Startup)', init_server_ip,
                     first_run=timedelta(seconds=5)),
        ScheduledJob('blacklist_check_startup', 'IP Blacklist Check (Startup)', check_monitored_hosts_job,
                     gate=blacklist_on, first_run=timedelta(seconds=15)),
        ScheduledJob('sync_transports_startup', 'Sync Transports & Relayhosts (Startup)', sync_transports_job,
                     gate=blacklist_on, first_run=timedelta(seconds=30)),
        ScheduledJob('dmarc_imap_sync_startup', 'DMARC IMAP Sync (Startup)', dmarc_imap_sync_job,
                     gate=lambda: settings.is_feature_enabled('dmarc') and settings.dmarc_imap_run_on_startup,
                     first_run=timedelta(seconds=30)),
        ScheduledJob('mailbox_stats_startup', 'Mailbox Statistics (Startup)', update_mailbox_statistics,
                     gate=_mailbox_sync_needed, first_run=timedelta(seconds=45)),
        ScheduledJob('alias_stats_startup', 'Alias Statistics (Startup)', update_alias_statistics,
                     gate=lambda: settings.is_feature_enabled('mailbox-stats'), first_run=timedelta(seconds=50)),
        ScheduledJob('dns_check_startup', 'DNS Check (Startup)', check_all_domains_dns_background,
                     gate=lambda: settings.is_feature_enabled('domains'), first_run=timedelta(seconds=60)),
        ScheduledJob('geoip_startup', 'GeoIP Check (Startup)', update_geoip_database,
                     gate=is_geoip_configured, first_run=timedelta(seconds=60)),
    )


def _add_scheduled_job(job: ScheduledJob, first_run_at: Optional[datetime] = None) -> None:
    first = {'next_run_time': first_run_at} if first_run_at else {}
    scheduler.add_job(job.func, trigger=job.trigger(), id=job.id, name=job.name,
                      replace_existing=True, max_instances=1, **first)


def start_scheduler():
    try:
        scheduler.timezone = app_tz()

        now = datetime.now(timezone.utc)
        for job in _scheduled_jobs():
            if job.enabled():
                _add_scheduled_job(job, now + job.first_run if job.first_run is not None else None)
        for run in _startup_runs():
            if run.enabled():
                scheduler.add_job(run.func, 'date', run_date=now + run.first_run, id=run.id, name=run.name)

        scheduler.start()

        logger.info("[OK] Scheduler started")
        logger.info(f"   [INFO] Import: every {settings.fetch_interval}s")
        logger.info(f"   [LINK] Correlation: every 30s")
        logger.info(f"   [COMPLETE] Incomplete correlations: every {settings.correlation_check_interval}s")
        logger.info(f"   [STATUS] Update final status: every {settings.correlation_check_interval}s (max age: {settings.max_correlation_age_minutes}min)")
        logger.info(f"   [EXPIRE] Old correlations: every 60s (expire after {settings.max_correlation_age_minutes}min)")
        logger.info(f"   [VERSION] Check app version updates: every 6 hours")
        logger.info(f"   [DNS] Check all domains DNS: every 6 hours")
        logger.info(f"   [GEOIP] Update GeoIP database: {clock_schedule('update_geoip')}")
        logger.info(f"   [BLACKLIST] Check IP blacklists: {clock_schedule('blacklist_check')}")
        logger.info(f"   [REPORT] Weekly Summary: {clock_schedule('send_weekly_summary')}")

        
        if settings.dmarc_imap_enabled:
            logger.info(f"   [DMARC] IMAP sync: every {settings.dmarc_imap_interval // 60} minutes")
        else:
            logger.info("   [DMARC] IMAP sync: disabled")
        
        blacklist = settings.blacklist_emails_list
        if blacklist:
            logger.info(f"   [INFO] Blacklist: {len(blacklist)} emails")
            for email in blacklist[:5]:
                logger.info(f"      - {email}")
            if len(blacklist) > 5:
                logger.info(f"      ... and {len(blacklist) - 5} more")
        else:
            logger.info("   [INFO] Blacklist: disabled (no emails configured)")
        
    except Exception as e:
        logger.error(f"[ERROR] Failed to start scheduler: {e}")
        raise


BOUNCE_WATERMARK_KEY = 'suppression_bounce_log_watermark'


def _detect_suppressions_worker():
    with get_db_context() as db:
        lock_suppression_rows(db)
        sync_on = rspamd_sync_on()
        if sync_on and not _list_writable(db):
            return 0, 0, [], []
        db.execute(pg_insert(SystemSetting).values(
            key=BOUNCE_WATERMARK_KEY, value='0', updated_at=datetime.utcnow(),
        ).on_conflict_do_nothing(index_elements=['key']))
        mark = db.query(SystemSetting).filter(
            SystemSetting.key == BOUNCE_WATERMARK_KEY).with_for_update().one()
        counted_up_to = int(mark.value or 0)

        cutoff = datetime.utcnow() - timedelta(minutes=10)

        statuses_to_check = ['bounced']
        if not settings.queue_cleanup_enabled:
            statuses_to_check.append('deferred')

        bounce_logs = db.query(PostfixLog).filter(
            PostfixLog.id > counted_up_to,
            PostfixLog.created_at >= cutoff,
            PostfixLog.status.in_(statuses_to_check),
            PostfixLog.recipient.isnot(None),
            PostfixLog.dsn.isnot(None),
            PostfixLog.queue_id.isnot(None),
            or_(*[PostfixLog.program.like(f'%/{agent}') for agent in _BOUNCE_AGENTS]),
        ).all()

        if not bounce_logs:
            return 0, 0, [], []
        mark.value = str(max(log.id for log in bounce_logs))
        hard, soft = hard_action(sync_on), soft_action(sync_on)

        off_by_hand, checked_off = set(), set()
        new_count = 0
        updated_count = 0
        emails_for_queue_cleanup = []
        emails_to_delete = set()
        pending_entries = {}
        captured = []

        for log in bounce_logs:
            if log.sender is not None:
                sender_val = log.sender.lower().strip()
                if not sender_val or sender_val.startswith('mailer-daemon'):
                    continue

            recipient = auto_suppression_address(log.recipient)
            if not recipient:
                continue

            if _left_alone([recipient]):
                continue

            dsn = log.dsn or ''
            is_hard = dsn.startswith('5.')
            is_soft = dsn.startswith('4.')
            if code_excluded(dsn):
                continue
            if is_hard:
                if hard == 'ignore':
                    continue
                if hard == 'delete':
                    emails_to_delete.add(recipient)
                    continue
            elif is_soft:
                if soft == 'ignore':
                    continue
            else:
                continue

            if is_hard:
                emails_for_queue_cleanup.append(recipient)

            existing = db.query(SpamSuppression).filter(
                SpamSuppression.email == recipient
            ).first()
            if existing is None:
                existing = pending_entries.get(recipient)
            if existing is not None and existing.source == RSPAMD_SOURCE:
                continue

            if existing:
                if existing.id is not None and not existing.active and existing.id not in checked_off:
                    checked_off.add(existing.id)
                    off_by_hand |= disabled_by_hand(db, [existing.id])
                kept_as_set = _kept_as_set(existing, off_by_hand)
                existing.bounce_count = (existing.bounce_count or 0) + 1
                if is_hard:
                    existing.hard_bounce_count = (existing.hard_bounce_count or 0) + 1
                    if not kept_as_set:
                        existing.reason = 'hard_bounce'
                elif is_soft:
                    existing.soft_bounce_count = (existing.soft_bounce_count or 0) + 1

                existing.last_bounce_dsn = dsn
                existing.last_bounce_message = log.message[:500] if log.message else None
                existing.updated_at = datetime.utcnow()

                if kept_as_set:
                    outcome = 'kept'
                else:
                    below_threshold = (is_soft and soft == 'count'
                                       and existing.soft_bounce_count < settings.suppression_soft_bounce_threshold)
                    outcome = 'extended' if existing.active else 'counted'
                    if (not existing.active or (existing.expires_at and existing.expires_at < datetime.utcnow())) \
                            and not below_threshold:
                        outcome = 'activated'
                        existing.active = True
                        existing.synced_to_rspamd = False
                    existing.expires_at = _automatic_expiry(existing)

                updated_count += 1
                captured.append((existing, log, outcome, existing.expires_at))
            else:
                reason = 'hard_bounce' if is_hard else 'soft_bounce'

                is_active = True
                if is_soft and soft == 'count':
                    is_active = settings.suppression_soft_bounce_threshold <= 1

                new_entry = SpamSuppression(
                    email=recipient,
                    type='email',
                    reason=reason,
                    source='auto',
                    bounce_count=1,
                    hard_bounce_count=1 if is_hard else 0,
                    soft_bounce_count=1 if is_soft else 0,
                    last_bounce_dsn=dsn,
                    last_bounce_message=log.message[:500] if log.message else None,
                    active=is_active,
                    synced_to_rspamd=False,
                    expires_at=datetime.utcnow() + timedelta(days=settings.suppression_base_expiry_days),
                    correlation_key=None
                )

                db.add(new_entry)
                pending_entries[recipient] = new_entry
                new_count += 1
                captured.append((new_entry, log, 'created' if is_active else 'counted', new_entry.expires_at))

        record_bounces(db, captured)
        db.commit()

    return new_count, updated_count, emails_for_queue_cleanup, sorted(emails_to_delete)


async def detect_suppressions_job():
    if not handling_on() or not settings.suppression_auto_detect:
        return
    source = await _local_domains_known('detect_suppressions')
    if not source:
        return
    if not await _spam_blocks_loaded('detect_suppressions'):
        return
    if not _still_on(source):
        update_job_status('detect_suppressions', 'failed', _DOMAINS_WAIT)
        return

    update_job_status('detect_suppressions', 'running')

    try:
        new_count, updated_count, to_block, to_delete = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _detect_suppressions_worker
        )

        if new_count > 0 or updated_count > 0:
            logger.info(f"[SUPPRESSION] Detected {new_count} new, {updated_count} updated suppressions")

            if settings.suppression_rspamd_sync and settings.is_rspamd_configured:
                try:
                    await sync_suppressions_to_rspamd_job()
                    logger.info("[SUPPRESSION] Triggered immediate Rspamd sync")
                except Exception as e:
                    logger.warning(f"[SUPPRESSION] Rspamd sync failed (will retry on schedule): {e}")

        delete_error = None
        to_block, to_delete = set(to_block), set(to_delete)
        targets = to_block | to_delete
        if targets and mailcow_api.has_rw_key:
            try:
                items, item_codes, arrived = {}, {}, {}
                for item in await mailcow_api.get_queue() or []:
                    queue_id = item.get('queue_id') if isinstance(item, dict) else None
                    addresses = _queue_item_addresses(item)
                    if queue_id and addresses and any(a in targets for a in addresses):
                        items[queue_id] = addresses
                        item_codes[queue_id] = _queue_item_codes(item)
                        arrived[queue_id] = _queue_item_arrived(item)
                if items:
                    await _add_logged_codes(item_codes, arrived, items)
                if items and settings.is_feature_enabled('suppressions'):
                    async with map_write_lock_async():
                        deletable = await asyncio.get_running_loop().run_in_executor(
                            get_thread_pool_executor(), _hard_deletable, items, to_block, to_delete)
                        deletable = [queue_id for queue_id in deletable if not _excluded_now(item_codes.get(queue_id))]
                        if deletable and _still_on(source):
                            _queue_delete_confirmed(await mailcow_api.delete_queue(deletable))
                            logger.info(
                                f"[SUPPRESSION] Cleaned up {len(deletable)} queue item(s) "
                                f"for {len(targets)} bounced address(es)"
                            )
            except Exception as e:
                delete_error = e
                logger.warning(f"[SUPPRESSION] Queue cleanup failed: {e}")

        if delete_error is not None:
            update_job_status('detect_suppressions', 'failed',
                              stored_texts.text("jobs.queue_delete_failed", stored_texts.error_text(delete_error)))
            return
        update_job_status('detect_suppressions', 'success')

    except Exception as e:
        logger.error(f"[SUPPRESSION] Detection error: {e}", exc_info=True)
        update_job_status('detect_suppressions', 'failed', stored_texts.error_text(e))


async def sync_suppressions_to_rspamd_job():
    if not settings.is_feature_enabled('suppressions'):
        return
    if not settings.suppression_rspamd_sync or not settings.is_rspamd_configured:
        return
    
    update_job_status('sync_suppressions', 'running')
    
    try:
        from app.routers.suppressions import sync_suppressions_worker
        result = await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), sync_suppressions_worker, True
        )
        if result.get('list_added') or result.get('list_removed'):
            logger.info(f"[SUPPRESSION] List updated from Rspamd: {result.get('list_added', 0)} added, "
                        f"{result.get('list_removed', 0)} deleted")
        if result.get('written'):
            logger.info(f"[SUPPRESSION] Rspamd sync complete: {result.get('synced', 0)} active entries")
        update_job_status('sync_suppressions', 'success')
    except Exception as e:
        logger.error(f"[SUPPRESSION] Sync error: {e}", exc_info=True)
        update_job_status('sync_suppressions', 'failed', stored_texts.error_text(e))


async def expire_suppressions_job():
    await asyncio.get_running_loop().run_in_executor(
        get_thread_pool_executor(), _expire_suppressions_sync
    )


def _expire_suppressions_sync():
    if not settings.is_feature_enabled('suppressions'):
        return
    if not settings.suppression_enabled:
        return
    
    update_job_status('expire_suppressions', 'running')
    
    try:
        with get_db_context() as db:
            lock_suppression_rows(db)
            now = datetime.utcnow()

            expired_count = db.query(SpamSuppression).filter(
                SpamSuppression.active == True,
                SpamSuppression.expires_at.isnot(None),
                SpamSuppression.expires_at <= now
            ).update({
                SpamSuppression.active: False,
                SpamSuppression.synced_to_rspamd: False,
            }, synchronize_session=False)
            db.commit()
            
            if expired_count:
                logger.info(f"[SUPPRESSION] Expired {expired_count} suppressions")
            
            update_job_status('expire_suppressions', 'success')
            
    except Exception as e:
        logger.error(f"[SUPPRESSION] Expiry error: {e}", exc_info=True)
        update_job_status('expire_suppressions', 'failed', stored_texts.error_text(e))


async def process_quarantine_rules_job():
    try:
        await asyncio.get_running_loop().run_in_executor(
            get_thread_pool_executor(), _process_quarantine_rules_worker
        )
    except Exception as e:
        logger.error(f"[QUARANTINE RULES] Worker error: {e}", exc_info=True)
        update_job_status('process_quarantine_rules', 'failed', stored_texts.error_text(e))


def _process_quarantine_rules_worker():
    async def run():
        try:
            await _process_quarantine_rules_in_worker()
        finally:
            await mailcow_api.aclose()

    asyncio.run(run())


async def _process_quarantine_rules_in_worker():
    if not settings.is_feature_enabled('quarantine'):
        return
    from .models import QuarantineRule, QuarantineRuleLog
    from .routers.quarantine_rules import _find_matching_rule
    import re
    
    if not mailcow_api.has_rw_key:
        return
    
    update_job_status('process_quarantine_rules', 'running')
    unconfirmed = None

    try:
        quarantine = await mailcow_api.get_quarantine()
        if not quarantine:
            update_job_status('process_quarantine_rules', 'success')
            return
        
        with get_db_context() as db:
            rules = db.query(QuarantineRule).filter(
                QuarantineRule.enabled == True
            ).all()
            
            if not rules:
                update_job_status('process_quarantine_rules', 'success')
                return
            
            actions_to_take = []
            max_actions = settings.quarantine_rules_max_actions
            
            for item in quarantine:
                if len(actions_to_take) >= max_actions:
                    break
                
                sender = (item.get('sender') or '').lower()
                rcpt = (item.get('rcpt') or '').lower()
                subject = item.get('subject') or ''
                sender_domain = sender.split('@')[-1] if '@' in sender else ''
                
                matched_rule = _find_matching_rule(rules, sender, sender_domain, rcpt, subject)
                if matched_rule:
                    actions_to_take.append((item, matched_rule))
            
            if not actions_to_take:
                update_job_status('process_quarantine_rules', 'success')
                return
            
            release_items = [(item, rule) for item, rule in actions_to_take if rule.action == 'release']
            delete_items = [(item, rule) for item, rule in actions_to_take if rule.action == 'delete']
            
            done = {'release': set(), 'delete': set()}

            if not settings.is_feature_enabled('quarantine'):
                update_job_status('process_quarantine_rules', 'success')
                return

            if release_items:
                release_ids = [str(item.get('id', '')) for item, _ in release_items]
                try:
                    reply = await mailcow_api.release_quarantine(release_ids)
                    done['release'] = mailcow_handled_items(reply, release_ids)
                    if len(done['release']) < len(release_ids):
                        logger.warning(f"[QUARANTINE RULES] mailcow did not release "
                                       f"{len(release_ids) - len(done['release'])} item(s): {reply}")
                except Exception as e:
                    if isinstance(e, MailcowWriteUnknownError):
                        unconfirmed = stored_texts.error_text(e)
                    logger.error(f"[QUARANTINE RULES] Release failed: {e}")

            if delete_items and settings.is_feature_enabled('quarantine'):
                delete_ids = [str(item.get('id', '')) for item, _ in delete_items]
                try:
                    reply = await mailcow_api.delete_quarantine(delete_ids)
                    done['delete'] = mailcow_handled_items(reply, delete_ids)
                    if len(done['delete']) < len(delete_ids):
                        logger.warning(f"[QUARANTINE RULES] mailcow did not delete "
                                       f"{len(delete_ids) - len(done['delete'])} item(s): {reply}")
                except Exception as e:
                    if isinstance(e, MailcowWriteUnknownError):
                        unconfirmed = stored_texts.error_text(e)
                    logger.error(f"[QUARANTINE RULES] Delete failed: {e}")
            released_count = len(done['release'])
            deleted_count = len(done['delete'])

            rule_hit_counts = {}
            log_rows = []
            for item, rule in actions_to_take:
                if str(item.get('id', '')) not in done.get(rule.action, ()):
                    continue
                log_rows.append(_fit_columns(QuarantineRuleLog, dict(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    action=rule.action,
                    quarantine_id=str(item.get('id', '')),
                    sender=_text_or_none(item.get('sender')),
                    recipient=_text_or_none(item.get('rcpt')),
                    subject=strip_nul(str(item.get('subject') or ''))[:500],
                    matched_field=rule.match_type,
                    matched_value=rule.match_value,
                )))
                rule_hit_counts[rule.id] = rule_hit_counts.get(rule.id, 0) + 1
            add_rows(db, QuarantineRuleLog, log_rows, 'quarantine rule history entry')

            now = datetime.utcnow()
            for rule_id, count in rule_hit_counts.items():
                rule = db.query(QuarantineRule).filter(QuarantineRule.id == rule_id).first()
                if rule:
                    rule.hit_count = (rule.hit_count or 0) + count
                    rule.last_hit_at = now
            
            retention_days = settings.quarantine_rules_log_retention_days
            if retention_days > 0:
                cutoff = datetime.utcnow() - timedelta(days=retention_days)
                db.query(QuarantineRuleLog).filter(
                    QuarantineRuleLog.created_at < cutoff
                ).delete(synchronize_session=False)
            
            db.commit()
            
            if released_count > 0 or deleted_count > 0:
                logger.info(
                    f"[QUARANTINE RULES] Processed: {released_count} released, {deleted_count} deleted "
                    f"(from {len(quarantine)} quarantine items, {len(rules)} rules)"
                )

        if unconfirmed:
            update_job_status('process_quarantine_rules', 'failed', unconfirmed)
        else:
            update_job_status('process_quarantine_rules', 'success')
        
    except Exception as e:
        logger.error(f"[QUARANTINE RULES] Processing error: {e}", exc_info=True)
        update_job_status('process_quarantine_rules', 'failed', stored_texts.error_text(e))


def stop_scheduler():
    try:
        if scheduler.running:
            scheduler.shutdown(wait=False)
            logger.info("Scheduler stopped")
    except Exception as e:
        logger.error(f"Error stopping scheduler: {e}")
