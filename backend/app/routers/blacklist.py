import logging
from fastapi import APIRouter, Depends, Query, HTTPException
from .. import i18n, leader, stored_texts
from pydantic import BaseModel
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Union
from sqlalchemy import desc

from app.services.blacklist_service import (
    get_blacklist_check_results,
    get_cached_blacklist_check,
    get_check_progress,
    BLACKLISTS,
    CACHE_TTL_HOURS,
    check_all_blacklists,
    apply_ignored_lists,
    shown_results
)
from app.services.ignore_lists import load_ignored, set_ignored, IGNORED_BLOCKLISTS_KEY
from app.routers.domains import get_cached_server_ip, init_server_ip
from app.database import get_db_context
from app.models import MonitoredHost, BlacklistCheck
from app.utils import format_datetime_for_api
from app.api_models import Invalid, documented
from app.api_models import security as m

logger = logging.getLogger(__name__)

router = APIRouter()

def format_datetime(dt: datetime) -> str:
    return format_datetime_for_api(dt) if dt else None

@router.get("/monitored", response_model=None, responses=documented(m.MonitoredHostsResponse))
def get_monitored_hosts() -> Dict[str, Any]:
    """
    Get list of all monitored hosts and their latest status.
    Sync def: the reconcile + per-host queries run in the threadpool,
    off the event loop.
    """
    try:
        with get_db_context() as db:
            from app.services.blacklist_service import reconcile_monitored_hosts
            reconcile_monitored_hosts(db)
            hosts = db.query(MonitoredHost).filter(MonitoredHost.active == True).all()
            ignored = load_ignored(db, IGNORED_BLOCKLISTS_KEY)
            results = []
            for host in hosts:
                check = db.query(BlacklistCheck).filter(
                    BlacklistCheck.server_ip == host.hostname
                ).order_by(desc(BlacklistCheck.checked_at)).first()
                
                status_data = {
                    "hostname": host.hostname,
                    "source": host.source,
                    "last_seen": format_datetime(host.last_seen),
                    "has_data": False,
                    "status": "unknown"
                }
                
                if check:
                    age = datetime.now(timezone.utc) - check.checked_at.replace(tzinfo=timezone.utc)
                    is_valid = age <= timedelta(hours=CACHE_TTL_HOURS)
                    
                    status_data.update({
                        "has_data": True,
                        "status": check.status,
                        "listed_count": check.listed_count,
                        "total_blacklists": check.total_blacklists,
                        "checked_at": format_datetime(check.checked_at),
                        "cache_valid": is_valid,
                        "results": shown_results(check.results)
                    })
                    status_data = apply_ignored_lists(status_data, ignored)

                results.append(status_data)
                
            return {"hosts": results}
    except Exception as e:
        logger.error(f"Error getting monitored hosts: {e}")
        return {"hosts": []}

BUSY_TEXT = i18n.mark("A blocklist check is already running. Try again when it is done.")


def _check_error(address: str, total: int, error: str) -> Dict[str, Any]:
    return {
        "server_ip": address,
        "checked_at": format_datetime_for_api(datetime.now(timezone.utc)),
        "total_blacklists": total,
        "listed_count": 0,
        "clean_count": 0,
        "error_count": 1,
        "timeout_count": 0,
        "status": "error",
        "error": error,
        "results": []
    }


async def _address_of(host: str) -> Union[str, None]:
    from app.services.dns_resolver import resolve
    for record_type in ('A', 'AAAA'):
        try:
            answers = await resolve(host, record_type, timeout=5)
        except Exception as e:
            logger.info(f"No {record_type} address for {host}: {e}")
            continue
        if answers:
            return str(answers[0])
    return None


@router.post("/check", response_model=None, responses=documented(Union[m.CheckStarted, m.CheckBusy, m.BlocklistCheck], description="Without a host: the check of every monitored address started in the background. With one: its check, from the cache unless force; status error when it could not run. status busy when a check (of any address, from any page or the schedule) is already running: nothing was started", errors={422: Invalid, 503: None}), dependencies=[Depends(leader.require_leader)])
async def check_blacklists(
    host: str = Query(None, description="Host/IP to check (default: system IP)"),
    force: bool = Query(False, description="Force new check ignoring cache")
) -> Dict[str, Any]:
    """
    Get IP blacklist check results for a specific host
    """
    target_ip = host
    from ..scheduler import blacklist_check_admits, blacklist_check_lock

    if not blacklist_check_admits():
        return {"status": "busy", "message": i18n.t(BUSY_TEXT)}

    if not target_ip:
        from ..scheduler import check_monitored_hosts_job
        import asyncio
        asyncio.create_task(check_monitored_hosts_job(force=force))
        return {"status": "started", "message": "Background check started for all hosts"}
        
    import ipaddress
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        target_ip = await _address_of(host)
        if target_ip is None:
            return _check_error(host, len(BLACKLISTS), i18n.t("No address could be found for {0}. Check the name and try again.", host))

    try:
        if not blacklist_check_admits():
            return {"status": "busy", "message": i18n.t(BUSY_TEXT)}
        async with blacklist_check_lock():
            results = await get_blacklist_check_results(force=force, ip=target_ip)
        return {**results, "results": shown_results(results.get("results"))}
    except Exception as e:
        logger.error(f"Error checking blacklists: {type(e).__name__} - {str(e)}")
        from app.services.blacklist_service import applicable_blacklists
        return _check_error(target_ip, len(applicable_blacklists(target_ip)), i18n.t("Unable to check blacklists. Check the application logs."))

@router.get("/progress", response_model=None, responses=documented(m.CheckProgress))
def get_progress() -> Dict[str, Any]:
    """
    Get current blacklist check progress (for UI progress bar)
    """
    progress = get_check_progress()
    return {
        "in_progress": progress["in_progress"],
        "current": progress["current"],
        "total": progress["total"],
        "current_blacklist": stored_texts.render(progress["current_blacklist"]),
        "percent": int((progress["current"] / progress["total"]) * 100) if progress["total"] > 0 else 0
    }

@router.get("/config", response_model=None, responses=documented(m.BlocklistConfig))
def get_blacklist_config() -> Dict[str, Any]:
    """
    Get blacklist check configuration and status
    """
    ip = get_cached_server_ip()
    cached = get_cached_blacklist_check(ip) if ip else None
    
    return {
        "total_blacklists": len(BLACKLISTS),
        "cache_ttl_hours": CACHE_TTL_HOURS,
        "cache_valid": cached is not None,
        "last_check": cached.get("checked_at") if cached else None,
        "server_ip": ip,
        "listed_count": cached.get("listed_count", 0) if cached else None,
        "status": cached.get("status") if cached else None
    }

@router.get("/summary", response_model=None, responses=documented(m.BlocklistSummary))
def get_blacklist_summary() -> Dict[str, Any]:
    """Compact blacklist status summary for the dashboard, with its figure (listed of
    all monitored addresses; valid with a fresh check) that the trend samples too."""
    from app.services.figures import blocklists_figure
    summary = blacklist_summary_data()
    figure = blocklists_figure(summary)
    summary['figure'] = {'value': figure['value'], 'of': figure['of'], 'valid': figure['valid']}
    return summary


def blacklist_summary_data() -> Dict[str, Any]:
    from sqlalchemy import func
    from app.services.blacklist_service import aggregate_blacklist_summary

    host_rows = []
    try:
        with get_db_context() as db:
            hosts = db.query(MonitoredHost.hostname, MonitoredHost.source).filter(
                MonitoredHost.active == True
            ).order_by(MonitoredHost.id).all()

            latest_by_ip = {}
            hostnames = [h.hostname for h in hosts]
            ignored = load_ignored(db, IGNORED_BLOCKLISTS_KEY)
            if hostnames:
                rn = func.row_number().over(
                    partition_by=BlacklistCheck.server_ip,
                    order_by=desc(BlacklistCheck.checked_at)
                ).label("rn")
                columns = [
                    BlacklistCheck.server_ip,
                    BlacklistCheck.status,
                    BlacklistCheck.listed_count,
                    BlacklistCheck.total_blacklists,
                    BlacklistCheck.checked_at,
                ]
                if ignored:
                    columns.append(BlacklistCheck.results)
                subq = db.query(*columns, rn).filter(BlacklistCheck.server_ip.in_(hostnames)).subquery()
                for row in db.query(subq).filter(subq.c.rn == 1).all():
                    latest_by_ip[row.server_ip] = row

            for h in hosts:
                check = latest_by_ip.get(h.hostname)
                status = check.status if check else None
                listed_count = check.listed_count if check else None
                if check and ignored:
                    adjusted = apply_ignored_lists({
                        "status": status, "listed_count": listed_count,
                        "total_blacklists": check.total_blacklists, "results": check.results or []
                    }, ignored)
                    status, listed_count = adjusted["status"], adjusted["listed_count"]
                host_rows.append({
                    "hostname": h.hostname,
                    "source": h.source,
                    "status": status,
                    "listed_count": listed_count,
                    "total_blacklists": check.total_blacklists if check else None,
                    "checked_at": check.checked_at if check else None
                })
    except Exception as e:
        logger.error(f"Error building blacklist summary: {e}")
        host_rows = []

    return aggregate_blacklist_summary(host_rows, server_ip=get_cached_server_ip())


class IgnoreRequest(BaseModel):
    ignored: bool


@router.get("/ignored", response_model=None, responses=documented(m.IgnoredListsResponse, errors={500: None}))
def get_ignored_blocklists() -> Dict[str, Any]:
    """Blocklists the admin chose to ignore (still checked, never counted or alerted)."""
    with get_db_context() as db:
        zones = load_ignored(db, IGNORED_BLOCKLISTS_KEY)
    return {"lists": [{"name": bl["name"], "zone": bl["zone"]} for bl in BLACKLISTS if bl["zone"] in zones]}


@router.put("/lists/{zone}/ignore", response_model=None, responses=documented(m.IgnoreChange, errors={404: None, 422: Invalid, 500: None}))
def ignore_blocklist(zone: str, body: IgnoreRequest) -> Dict[str, Any]:
    """Ignore or stop ignoring one blocklist for every monitored address."""
    known = {bl["zone"]: bl["name"] for bl in BLACKLISTS}
    if zone not in known:
        raise HTTPException(status_code=404, detail=i18n.t("Unknown blocklist."))
    with get_db_context() as db:
        set_ignored(db, IGNORED_BLOCKLISTS_KEY, zone, body.ignored)
    return {"zone": zone, "name": known[zone], "ignored": body.ignored}
