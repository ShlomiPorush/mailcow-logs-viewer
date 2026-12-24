import asyncio
import logging
import hashlib
import json
from typing import Annotated, List, Optional, Union
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File, BackgroundTasks, Query
from pydantic import BaseModel, Field
from .. import i18n, leader, stored_texts
from sqlalchemy.orm import Session, load_only
from sqlalchemy import func, and_, or_, not_, case, literal, cast, Float

from ..database import SessionLocal, get_db
from ..models import DMARCReport, DMARCRecord, DMARCSync, DomainDNSCheck, TLSReport, TLSReportPolicy
from ..agent_access.context import agent_call
from ..services import dmarc_exclusions as exclusions
from ..services.report_identity import ReportBudget, ReportRejectedError, report_kind
from ..services.report_store import conflicting_report_ids, prepare_report_file, report_sender, store_report
from ..services.geoip_service import enrich_dmarc_record
from ..services.dmarc_imap_service import sync_dmarc_reports_from_imap, is_sync_running
from ..services.imap_folders import describe_setting
from ..services.dmarc_cache import (
    get_dmarc_cache_key, 
    get_dmarc_cached, 
    set_dmarc_cache, 
    clear_dmarc_cache
)
from ..config import settings, get_cached_active_domains
from ..agent_access.scopes import READ
from ..user_access import caller_may, job_error
from ..scheduler import update_job_status
from .domains import get_cached_dns_check, check_dmarc_record, check_tls_rpt_record, parse_dmarc_record_tags, _public_cached_dns_result
from ..utils import internal_error, format_datetime_for_api
from ..app_time import app_tz, day_bounds, day_key, epoch, epoch_day_key, local_now, utc_naive
from ..api_models import Invalid, documented
from ..api_models import dmarc as m

logger = logging.getLogger(__name__)

router = APIRouter()


DMARC_PASSED = or_(DMARCRecord.spf_result == 'pass', DMARCRecord.dkim_result == 'pass')


def _sum_if(condition):
    return func.coalesce(func.sum(case((condition, DMARCRecord.count), else_=0)), 0)


def _pct(part, whole) -> float:
    return round(part / whole * 100, 2) if whole else 0


def _cutoff_epoch(days: int) -> int:
    return epoch(datetime.now(timezone.utc) - timedelta(days=days))


@router.post("/dmarc/cache/clear", response_model=None, responses=documented(m.StatusMessage, errors={500: None}))
def clear_cache(
    db: Session = Depends(get_db)
):
    """
    Clear all DMARC related cache
    """
    try:
        clear_dmarc_cache(db)
        return {"status": "success", "message": "Cache cleared"}
    except Exception as e:
        logger.error(f"Error clearing DMARC cache: {e}")
        raise internal_error(e)


@router.get("/dmarc/insights", response_model=None, responses=documented(Union[m.DomainInsights, m.AllInsights], description="With domain: that domain's insights. Without: every domain with reports in the window", errors={500: None}))
def get_dmarc_insights(
    domain: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    DMARC policy recommendations and new-source (spoofing) detection.
    Pass ?domain= for a single domain, or omit for all domains with data.
    """
    try:
        from ..services.dmarc_insights import compute_domain_insights, compute_all_insights
        if domain:
            return compute_domain_insights(db, domain)
        return compute_all_insights(db)
    except Exception as e:
        logger.error(f"Error computing DMARC insights: {e}")
        raise internal_error(e)


class ExclusionRequest(BaseModel):
    range: str = Field(description="An IP address or a network, such as 192.0.2.1 or 192.0.2.0/24")
    note: str = Field("", description="Why it is excluded, at most 200 characters")
    domain: Optional[str] = Field(None, description="The domain to exclude it for, one with DMARC reports; "
                                                    "null or left out for every domain")


def _caller_label(request: Request) -> Optional[str]:
    call = agent_call(request.scope)
    if call is not None and call.grant is not None:
        return f"agent {call.grant.name}"
    return getattr(getattr(request.state, 'principal', None), 'label', None)


def _exclusions_answer(entries) -> dict:
    return {'exclusions': [{**entry, 'shown': exclusions.shown_range(entry['range'])} for entry in entries]}


@router.get("/dmarc/exclusions", response_model=None, responses=documented(m.Exclusions))
def get_dmarc_exclusions(db: Session = Depends(get_db)):
    """Sending addresses and networks left out of DMARC pass rates, failing senders and the to-do list.
    Their mail still counts in message volumes."""
    return _exclusions_answer(exclusions.load(db))


@router.post("/dmarc/exclusions", response_model=None, responses=documented(m.Exclusions, errors={422: Invalid}))
def add_dmarc_exclusion(body: ExclusionRequest, request: Request, db: Session = Depends(get_db)):
    """Exclude an address or network from DMARC judgement, for one domain or for every domain. A network must
    not overlap one that is already excluded for the same domain or for every domain."""
    try:
        exclusions.add(db, body.range, body.note, body.domain, _caller_label(request))
    except exclusions.ExclusionError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return _exclusions_answer(exclusions.load(db))


@router.delete("/dmarc/exclusions", response_model=None, responses=documented(m.Exclusions, errors={404: None, 422: Invalid}))
def remove_dmarc_exclusion(request: Request,
                           value: str = Query(..., alias="range",
                                              description="The excluded address or network, as listed"),
                           domain: Optional[str] = Query(None, description="Its domain, as listed; "
                                                                           "left out for every domain"),
                           db: Session = Depends(get_db)):
    """Stop excluding an address or network."""
    try:
        exclusions.remove(db, value, domain, _caller_label(request))
    except exclusions.ExclusionError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except exclusions.ExclusionMissing:
        raise HTTPException(status_code=404, detail=i18n.t("That address or network is not excluded."))
    return _exclusions_answer(exclusions.load(db))


@router.get("/dmarc/reports/config", response_model=None, responses=documented(m.ReportsConfig))
def get_reports_management_config():
    """
    Get reports management configuration: deleting and uploading reports. The DMARC
    page reads it with View on DMARC & TLS alone (no Status View needed).
    """
    return {
        "allow_delete": settings.dmarc_allow_report_delete,
        "manual_upload_enabled": settings.dmarc_manual_upload_enabled,
    }


REPORT_SEARCH_MAX_LENGTH = 255


def _report_search_filters(search: Optional[str]):
    term = (search or "").strip()[:REPORT_SEARCH_MAX_LENGTH]
    if not term:
        return (), ()
    pattern = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    def match(*columns):
        return (or_(*(column.ilike(pattern, escape="\\") for column in columns)),)
    return (match(DMARCReport.domain, DMARCReport.org_name),
            match(TLSReport.policy_domain, TLSReport.organization_name))


REPORT_SORT_KEYS = ("created_at", "type", "domain", "reporter", "records", "period")


def _report_sort_value(sort_by: str, report_type: str):
    if sort_by == "type":
        return literal(report_type)
    if report_type == "dmarc":
        if sort_by == "domain":
            return func.lower(DMARCReport.domain)
        if sort_by == "reporter":
            return func.lower(DMARCReport.org_name)
        if sort_by == "period":
            return cast(DMARCReport.begin_date, Float)
    else:
        if sort_by == "domain":
            return func.lower(TLSReport.policy_domain)
        if sort_by == "reporter":
            return func.lower(TLSReport.organization_name)
        if sort_by == "period":
            return cast(func.extract("epoch", TLSReport.start_datetime), Float)
    return None


def _report_union(db: Session, dmarc_match, tls_match, sort_by: str = "created_at"):
    def branch(model, report_type, match, children):
        columns = [model.id.label("id"), literal(report_type).label("type"), model.created_at.label("created_at")]
        query = db.query(*columns).filter(*match)
        if sort_by == "records":
            parent = children.dmarc_report_id if report_type == "dmarc" else children.tls_report_id
            counts = db.query(parent.label("report_id"), func.count(children.id).label("n")).group_by(parent).subquery()
            query = db.query(*columns, func.coalesce(counts.c.n, 0).label("sort_value")).outerjoin(
                counts, counts.c.report_id == model.id).filter(*match)
        elif sort_by != "created_at":
            query = db.query(*columns, _report_sort_value(sort_by, report_type).label("sort_value")).filter(*match)
        return query
    return branch(DMARCReport, "dmarc", dmarc_match, DMARCRecord).union_all(
        branch(TLSReport, "tls", tls_match, TLSReportPolicy)).subquery()


@router.get("/dmarc/reports/all", response_model=None, responses=documented(Union[m.AllReportsPage, m.AllReports], description="With page: one page. Without: every matching report", errors={422: Invalid, 500: None}))
def get_all_reports(
    db: Session = Depends(get_db),
    page: Annotated[Optional[int], Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    search: Optional[str] = None,
    sort_by: Annotated[str, Query(pattern="^(" + "|".join(REPORT_SORT_KEYS) + ")$")] = "created_at",
    sort_dir: Annotated[str, Query(pattern="^(asc|desc)$")] = "desc",
):
    """
    Get report summaries. Omit page to preserve the legacy unpaginated response.
    search keeps the reports whose domain or reporter contains it (any case).
    sort_by and sort_dir order the paged list across both report types before paging.
    """
    try:
        reports = []
        selected = None
        dmarc_match, tls_match = _report_search_filters(search)
        if page is not None:
            total = db.query(func.count()).select_from(_report_union(db, dmarc_match, tls_match)).scalar()
            total_pages = max(1, (total + limit - 1) // limit)
            page = min(page, total_pages)
            combined = _report_union(db, dmarc_match, tls_match, sort_by)
            tiebreak = [combined.c.created_at.desc().nulls_last(), combined.c.type, combined.c.id.desc()]
            if sort_by == "created_at":
                primary = [combined.c.created_at.asc().nulls_last()] if sort_dir == "asc" else []
            else:
                value = combined.c.sort_value
                primary = [value.asc().nulls_last() if sort_dir == "asc" else value.desc().nulls_last()]
            selected = db.query(combined.c.id, combined.c.type).order_by(
                *primary, *tiebreak,
            ).offset((page - 1) * limit).limit(limit).all()
            dmarc_ids = [row.id for row in selected if row.type == "dmarc"]
            tls_ids = [row.id for row in selected if row.type == "tls"]
        
        record_counts = db.query(
            DMARCRecord.dmarc_report_id.label("report_id"),
            func.count(DMARCRecord.id).label("record_count"),
        )
        if selected is not None:
            record_counts = record_counts.filter(DMARCRecord.dmarc_report_id.in_(dmarc_ids))
        record_counts = record_counts.group_by(DMARCRecord.dmarc_report_id).subquery()
        dmarc_reports = db.query(
            DMARCReport, func.coalesce(record_counts.c.record_count, 0),
        ).options(load_only(
            DMARCReport.id, DMARCReport.domain, DMARCReport.org_name,
            DMARCReport.begin_date, DMARCReport.end_date, DMARCReport.created_at,
            DMARCReport.report_id,
        )).outerjoin(record_counts, record_counts.c.report_id == DMARCReport.id
        )
        if selected is not None:
            dmarc_reports = dmarc_reports.filter(DMARCReport.id.in_(dmarc_ids))
        else:
            dmarc_reports = dmarc_reports.filter(*dmarc_match)
        dmarc_reports = dmarc_reports.order_by(DMARCReport.created_at.desc()).all() if selected is None or dmarc_ids else []

        for report, record_count in dmarc_reports:
            
            reports.append({
                "id": report.id,
                "type": "dmarc",
                "domain": report.domain,
                "org_name": report.org_name,
                "begin_date": report.begin_date,
                "end_date": report.end_date,
                "record_count": record_count,
                "created_at": format_datetime_for_api(report.created_at),
                "report_id": report.report_id
            })
        
        policy_counts = db.query(
            TLSReportPolicy.tls_report_id.label("report_id"),
            func.count(TLSReportPolicy.id).label("policy_count"),
        )
        if selected is not None:
            policy_counts = policy_counts.filter(TLSReportPolicy.tls_report_id.in_(tls_ids))
        policy_counts = policy_counts.group_by(TLSReportPolicy.tls_report_id).subquery()
        tls_reports = db.query(
            TLSReport, func.coalesce(policy_counts.c.policy_count, 0),
        ).options(load_only(
            TLSReport.id, TLSReport.policy_domain, TLSReport.organization_name,
            TLSReport.start_datetime, TLSReport.end_datetime, TLSReport.created_at,
            TLSReport.report_id,
        )).outerjoin(policy_counts, policy_counts.c.report_id == TLSReport.id
        )
        if selected is not None:
            tls_reports = tls_reports.filter(TLSReport.id.in_(tls_ids))
        else:
            tls_reports = tls_reports.filter(*tls_match)
        tls_reports = tls_reports.order_by(TLSReport.created_at.desc()).all() if selected is None or tls_ids else []

        for report, policy_count in tls_reports:
            
            reports.append({
                "id": report.id,
                "type": "tls",
                "domain": report.policy_domain,
                "org_name": report.organization_name,
                "begin_date": epoch(report.start_datetime) if report.start_datetime else None,
                "end_date": epoch(report.end_datetime) if report.end_datetime else None,
                "record_count": policy_count,
                "created_at": format_datetime_for_api(report.created_at),
                "report_id": report.report_id
            })

        for kind, type_name in (("dmarc", "dmarc"), ("tls-rpt", "tls")):
            rows = [row for row in reports if row["type"] == type_name]
            shared = conflicting_report_ids(db, kind, (row["report_id"] for row in rows))
            for row in rows:
                row["shared_report_id"] = row["report_id"] in shared

        if selected is not None:
            positions = {(row.type, row.id): index for index, row in enumerate(selected)}
            reports.sort(key=lambda row: positions[row["type"], row["id"]])
            return {
                "reports": reports, "total": total, "page": page,
                "limit": limit, "total_pages": total_pages,
                "sort_by": sort_by, "sort_dir": sort_dir,
                "allow_delete": settings.dmarc_allow_report_delete,
            }

        reports.sort(key=lambda x: x["created_at"] or "", reverse=True)
        
        return {
            "reports": reports,
            "total": len(reports),
            "allow_delete": settings.dmarc_allow_report_delete
        }
        
    except Exception as e:
        logger.error(f"Error fetching all reports: {e}")
        raise internal_error(e)


def _report_domain_key(column):
    return func.lower(func.trim(column))


def _normalize_report_domain(domain: str) -> str:
    name = (domain or "").strip().lower()
    if not name or len(name) > 255:
        raise HTTPException(status_code=400, detail=i18n.t("A domain name is required"))
    return name


@router.get("/dmarc/reports/domains", response_model=None, responses=documented(m.ReportsByDomain, errors={500: None}))
def get_reports_by_domain(db: Session = Depends(get_db)):
    """
    How many DMARC and TLS reports each domain has, and the end of its latest report period.
    """
    try:
        dmarc_key = _report_domain_key(DMARCReport.domain).label("domain")
        dmarc_rows = db.query(
            dmarc_key, func.count(DMARCReport.id), func.max(DMARCReport.end_date),
        ).group_by(dmarc_key).all()
        tls_key = _report_domain_key(TLSReport.policy_domain).label("domain")
        tls_rows = db.query(
            tls_key, func.count(TLSReport.id), func.max(TLSReport.end_datetime),
        ).group_by(tls_key).all()

        domains = {}
        def entry(name):
            return domains.setdefault(name, {"domain": name, "dmarc_reports": 0, "tls_reports": 0, "last_report": None})
        for name, count, last in dmarc_rows:
            row = entry(name)
            row["dmarc_reports"] = count
            row["last_report"] = last
        for name, count, last in tls_rows:
            row = entry(name)
            row["tls_reports"] = count
            last = epoch(last) if last else None
            if last is not None and (row["last_report"] is None or last > row["last_report"]):
                row["last_report"] = last

        return {
            "domains": sorted(domains.values(), key=lambda row: row["domain"]),
            "allow_delete": settings.dmarc_allow_report_delete,
        }
    except Exception as e:
        logger.error(f"Error fetching reports by domain: {e}")
        raise internal_error(e)


@router.delete("/dmarc/reports/domains/{domain}", response_model=None, responses=documented(m.DomainReportsDeleted, errors={400: None, 403: None, 404: None, 500: None}))
def delete_domain_reports(domain: str, db: Session = Depends(get_db)):
    """
    Delete every DMARC and TLS report of one domain, with their records and policies
    """
    if not settings.dmarc_allow_report_delete:
        raise HTTPException(
            status_code=403,
            detail=i18n.t("Report deletion is disabled. Set DMARC_ALLOW_REPORT_DELETE=true to enable.")
        )
    name = _normalize_report_domain(domain)

    try:
        dmarc_ids = db.query(DMARCReport.id).filter(_report_domain_key(DMARCReport.domain) == name)
        tls_ids = db.query(TLSReport.id).filter(_report_domain_key(TLSReport.policy_domain) == name)

        dmarc_records = db.query(DMARCRecord).filter(
            DMARCRecord.dmarc_report_id.in_(dmarc_ids.scalar_subquery())
        ).delete(synchronize_session=False)
        dmarc_reports = db.query(DMARCReport).filter(
            _report_domain_key(DMARCReport.domain) == name
        ).delete(synchronize_session=False)
        tls_policies = db.query(TLSReportPolicy).filter(
            TLSReportPolicy.tls_report_id.in_(tls_ids.scalar_subquery())
        ).delete(synchronize_session=False)
        tls_reports = db.query(TLSReport).filter(
            _report_domain_key(TLSReport.policy_domain) == name
        ).delete(synchronize_session=False)

        if dmarc_reports == 0 and tls_reports == 0:
            db.rollback()
            raise HTTPException(status_code=404, detail=i18n.t("No reports found for this domain"))

        db.commit()
        clear_dmarc_cache(db)

        logger.info(
            f"Deleted all reports of {name}: {dmarc_reports} DMARC reports ({dmarc_records} records), "
            f"{tls_reports} TLS reports ({tls_policies} policies)"
        )
        return {
            "status": "success",
            "domain": name,
            "dmarc_reports": dmarc_reports,
            "dmarc_records": dmarc_records,
            "tls_reports": tls_reports,
            "tls_policies": tls_policies,
        }

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error deleting the reports of a domain: {e}")
        raise internal_error(e)


@router.delete("/dmarc/reports/{report_type}/{report_id}", response_model=None, responses=documented(m.StatusMessage, errors={400: None, 403: None, 404: None, 422: Invalid, 500: None}))
def delete_report(
    report_type: str,
    report_id: int,
    db: Session = Depends(get_db)
):
    """
    Delete a specific DMARC or TLS report
    """
    if not settings.dmarc_allow_report_delete:
        raise HTTPException(
            status_code=403, 
            detail=i18n.t("Report deletion is disabled. Set DMARC_ALLOW_REPORT_DELETE=true to enable.")
        )
    
    try:
        if report_type == "dmarc":
            db.query(DMARCRecord).filter(
                DMARCRecord.dmarc_report_id == report_id
            ).delete()
            
            result = db.query(DMARCReport).filter(DMARCReport.id == report_id).delete()
            
            if result == 0:
                raise HTTPException(status_code=404, detail=i18n.t("Report not found"))
                
        elif report_type == "tls":
            db.query(TLSReportPolicy).filter(
                TLSReportPolicy.tls_report_id == report_id
            ).delete()
            
            result = db.query(TLSReport).filter(TLSReport.id == report_id).delete()
            
            if result == 0:
                raise HTTPException(status_code=404, detail=i18n.t("Report not found"))
        else:
            raise HTTPException(status_code=400, detail=i18n.t("Invalid report type. Use 'dmarc' or 'tls'."))
        
        db.commit()
        
        clear_dmarc_cache(db)
        
        return {"status": "success", "message": f"{report_type.upper()} report deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error deleting report: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains", response_model=None, responses=documented(m.DomainsList, errors={500: None}))
async def get_domains_list():
    """
    Get list of all domains with DMARC and/or TLS-RPT reports and their statistics,
    each with the state of its DMARC and TLS-RPT records and how many senders fail
    DMARC. The records come from the stored DNS checks; a domain that has none (one
    that is not a mailcow domain) is looked up live, once per cache period.
    Each domain says whether it is a domain on this server (on_mailcow).
    """
    try:
        cache_key, entries, cached_result = await asyncio.to_thread(_cached_domains_list)
        if cached_result is not None:
            _mark_on_mailcow(cached_result['domains'])
            return cached_result

        response, stored = await asyncio.to_thread(_build_domains_list, entries)
        names = [d['domain'] for d in response['domains']]
        checks = await asyncio.gather(*(_live_record_checks(name, *stored.get(name, (None, None))) for name in names))
        checks = dict(zip(names, checks))
        for entry in response['domains']:
            dmarc_check, tls_check = checks[entry['domain']]
            entry['dmarc_record'] = _record_state(dmarc_check, with_policy=True)
            entry['tls_rpt_record'] = _record_state(tls_check)

        set_dmarc_cache(cache_key, response)
        _mark_on_mailcow(response['domains'])
        return response
    except Exception as e:
        logger.error(f"Error fetching domains list: {e}")
        raise internal_error(e)


def _on_mailcow_check():
    def norm(name):
        return (name or '').strip().rstrip('.').lower()
    active = {norm(name) for name in (get_cached_active_domains() or [])} - {''}
    return lambda domain: (norm(domain) in active) if active else None


def _mark_on_mailcow(entries):
    on_mailcow = _on_mailcow_check()
    for entry in entries:
        entry['on_mailcow'] = on_mailcow(entry['domain'])


def _cached_domains_list():
    with SessionLocal() as db:
        entries = exclusions.load(db)
        cache_key = get_dmarc_cache_key("domains_list", exclusions=exclusions.keys(entries))
        return cache_key, entries, get_dmarc_cached(cache_key, db)


async def _live_record_checks(domain: str, dmarc_check=None, tls_check=None):
    async def one(stored, check):
        if stored:
            return stored
        try:
            return await asyncio.wait_for(check(domain), timeout=8)
        except Exception as e:
            logger.debug(f"Live record check failed for {domain}: {e}")
            return None
    return tuple(await asyncio.gather(one(dmarc_check, check_dmarc_record), one(tls_check, check_tls_rpt_record)))


def _record_state(check, with_policy: bool = False) -> dict:
    if not check:
        state = {'checked': False, 'found': False, 'status': None}
    else:
        state = {'checked': True, 'found': bool(check.get('record')), 'status': check.get('status')}
    if with_policy:
        policy = (check or {}).get('policy') or ((check or {}).get('settings') or {}).get('policy')
        state['policy'] = str(policy).lower() if state['found'] and policy else None
    return state


def _build_domains_list(entries):
    with SessionLocal() as db:
        dmarc_domains = db.query(
            DMARCReport.domain,
            func.count(DMARCReport.id).label('report_count'),
            func.min(DMARCReport.begin_date).label('first_report'),
            func.max(DMARCReport.end_date).label('last_report')
        ).group_by(
            DMARCReport.domain
        ).all()
        
        tls_domains = db.query(
            TLSReport.policy_domain
        ).distinct().all()
        tls_domain_set = {d[0] for d in tls_domains}
        
        all_domains = set()
        dmarc_domain_data = {}
        
        for domain, report_count, first_report, last_report in dmarc_domains:
            all_domains.add(domain)
            dmarc_domain_data[domain] = {
                'report_count': report_count,
                'first_report': first_report,
                'last_report': last_report
            }
        
        all_domains.update(tls_domain_set)

        tls_period = {
            name: (first, last)
            for name, first, last in db.query(
                TLSReport.policy_domain, func.min(TLSReport.start_datetime), func.max(TLSReport.end_datetime)
            ).group_by(TLSReport.policy_domain).all()
        }

        def tls_ts(domain, i):
            value = tls_period.get(domain, (None, None))[i]
            return epoch(value) if value else None

        tls_rpt_status = {
            name: (check or {}).get('status')
            for name, check in db.query(DomainDNSCheck.domain_name, DomainDNSCheck.tls_rpt_check).all()
        }
        
        domains_list = []
        thirty_days_ago = _cutoff_epoch(30)
        thirty_days_ago_datetime = utc_naive(datetime.now(timezone.utc) - timedelta(days=30))
        counted = exclusions.counted(exclusions.excluded(db, entries, DMARCReport.begin_date >= thirty_days_ago))

        for domain in all_domains:

            tls_stats = db.query(
                func.count(TLSReport.id).label('tls_report_count'),
                func.sum(TLSReportPolicy.successful_session_count).label('tls_success'),
                func.sum(TLSReportPolicy.failed_session_count).label('tls_fail')
            ).join(
                TLSReportPolicy,
                TLSReportPolicy.tls_report_id == TLSReport.id
            ).filter(
                and_(
                    TLSReport.policy_domain == domain,
                    TLSReport.start_datetime >= thirty_days_ago_datetime
                )
            ).first()
            
            tls_report_count = tls_stats.tls_report_count or 0
            tls_success = tls_stats.tls_success or 0
            tls_fail = tls_stats.tls_fail or 0
            tls_total = tls_success + tls_fail
            tls_success_pct = round((tls_success / tls_total * 100) if tls_total > 0 else 100, 2)
            
            dmarc_data = dmarc_domain_data.get(domain)
            if dmarc_data:
                stats = db.query(
                    func.sum(DMARCRecord.count).label('total_messages'),
                    func.count(func.distinct(DMARCRecord.source_ip)).label('unique_ips'),
                    _sum_if(counted).label('evaluated'),
                    _sum_if(and_(counted, DMARC_PASSED)).label('dmarc_pass_count')
                ).join(
                    DMARCReport,
                    DMARCRecord.dmarc_report_id == DMARCReport.id
                ).filter(
                    and_(
                        DMARCReport.domain == domain,
                        DMARCReport.begin_date >= thirty_days_ago
                    )
                ).first()
                
                total_msgs = stats.total_messages or 0
                evaluated = int(stats.evaluated or 0)
                dmarc_pass = int(stats.dmarc_pass_count or 0)
                
                domains_list.append({
                    'domain': domain,
                    'report_count': dmarc_data['report_count'],
                    'tls_report_count': tls_report_count,
                    'first_report': dmarc_data['first_report'],
                    'last_report': dmarc_data['last_report'],
                    'has_dmarc': True,
                    'has_tls': domain in tls_domain_set,
                    'tls_rpt_status': tls_rpt_status.get(domain),
                    'tls_first_report': tls_ts(domain, 0),
                    'tls_last_report': tls_ts(domain, 1),
                    'stats_30d': {
                        'total_messages': total_msgs,
                        'evaluated': evaluated,
                        'dmarc_pass': dmarc_pass,
                        'unique_ips': stats.unique_ips or 0,
                        'dmarc_pass_pct': _pct(dmarc_pass, evaluated),
                        'tls_success_pct': tls_success_pct,
                        'tls_sessions': tls_total
                    }
                })
            else:
                tls_report = db.query(TLSReport).filter(
                    TLSReport.policy_domain == domain
                ).order_by(TLSReport.end_datetime.desc()).first()
                
                first_tls = db.query(func.min(TLSReport.start_datetime)).filter(
                    TLSReport.policy_domain == domain
                ).scalar()
                
                domains_list.append({
                    'domain': domain,
                    'report_count': 0,
                    'tls_report_count': tls_report_count,
                    'first_report': epoch(first_tls) if first_tls else None,
                    'last_report': epoch(tls_report.end_datetime) if tls_report and tls_report.end_datetime else None,
                    'has_dmarc': False,
                    'has_tls': True,
                    'tls_rpt_status': tls_rpt_status.get(domain),
                    'tls_first_report': tls_ts(domain, 0),
                    'tls_last_report': tls_ts(domain, 1),
                    'stats_30d': {
                        'total_messages': 0,
                        'evaluated': 0,
                        'dmarc_pass': 0,
                        'unique_ips': 0,
                        'dmarc_pass_pct': 0,
                        'tls_success_pct': tls_success_pct,
                        'tls_sessions': tls_total
                    }
                })
        
        failing = {}
        for name, total, passed in db.query(
            DMARCReport.domain,
            func.sum(DMARCRecord.count),
            func.sum(case((or_(DMARCRecord.spf_result == 'pass', DMARCRecord.dkim_result == 'pass'), DMARCRecord.count), else_=0))
        ).join(DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id).filter(
            DMARCReport.begin_date >= thirty_days_ago, counted
        ).group_by(DMARCReport.domain, DMARCRecord.source_ip).all():
            if total and (passed or 0) / total < 0.5:
                failing[name] = failing.get(name, 0) + 1
        for entry in domains_list:
            entry['failing_sources'] = failing.get(entry['domain'], 0)

        stored = {
            name: (_public_cached_dns_result(dmarc), _public_cached_dns_result(tls))
            for name, dmarc, tls in db.query(DomainDNSCheck.domain_name, DomainDNSCheck.dmarc_check, DomainDNSCheck.tls_rpt_check)
            .filter(DomainDNSCheck.domain_name.in_(all_domains)).all()
            if dmarc or tls
        }

        daily = {}
        for begin, total, passed, excluded in db.query(
            DMARCReport.begin_date, func.sum(DMARCRecord.count),
            _sum_if(and_(counted, DMARC_PASSED)), _sum_if(not_(counted))
        ).join(DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id).filter(
            DMARCReport.begin_date >= thirty_days_ago
        ).group_by(DMARCReport.id, DMARCReport.begin_date).all():
            day = epoch_day_key(begin)
            entry = daily.setdefault(day, {'date': day, 'total': 0, 'dmarc_pass': 0, 'dmarc_fail': 0, 'excluded': 0})
            entry['total'] += total or 0
            entry['dmarc_pass'] += passed or 0
            entry['excluded'] += excluded or 0
            entry['dmarc_fail'] += (total or 0) - (passed or 0) - (excluded or 0)

        domains_list.sort(key=lambda x: x['last_report'] or 0, reverse=True)

        return {'domains': domains_list, 'total': len(domains_list), 'daily': sorted(daily.values(), key=lambda d: d['date'])}, stored


@router.get("/dmarc/domains/{domain}/overview", response_model=None, responses=documented(m.DomainOverview, errors={422: Invalid, 500: None}))
async def get_domain_overview(domain: str, days: int = 30):
    """Get daily domain statistics and cached or live DMARC and TLS-RPT DNS status."""
    try:
        dmarc_record, tls_rpt_record = await asyncio.to_thread(_load_overview_dns, domain)
        if dmarc_record is None:
            dmarc_record = await check_dmarc_record(domain)
        if tls_rpt_record is None:
            tls_rpt_record = await check_tls_rpt_record(domain)
        overview = await asyncio.to_thread(_load_domain_overview, domain, days,
                                           stored_texts.render_check(dmarc_record), stored_texts.render_check(tls_rpt_record))
        overview['on_mailcow'] = _on_mailcow_check()(domain)
        return overview
    except Exception as e:
        logger.error(f"Error fetching domain overview: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/tls-rpt-record", response_model=None, responses=documented(m.TlsRptRecordResponse, errors={500: None}))
async def get_domain_tls_rpt_record(domain: str):
    """The domain's TLS-RPT record for the TLS tab: the cached check, or a live lookup when none is cached."""
    try:
        _, record = await asyncio.to_thread(_load_overview_dns, domain)
        if record is None:
            record = await check_tls_rpt_record(domain)
        return {'domain': domain, 'tls_rpt_record': stored_texts.render_check(record)}
    except Exception as e:
        logger.error(f"Error fetching the TLS-RPT record: {e}")
        raise internal_error(e)


def _load_overview_dns(domain: str):
    dmarc_record = tls_rpt_record = None
    with SessionLocal() as db:
        dns_checks = get_cached_dns_check(db, domain) or {}
        if dns_checks.get('dmarc'):
            dmarc_record = dns_checks['dmarc'].copy()
            if 'settings' not in dmarc_record and dmarc_record.get('record'):
                dmarc_record['settings'] = parse_dmarc_record_tags(dmarc_record['record'])
        if dns_checks.get('tls_rpt'):
            tls_rpt_record = dns_checks['tls_rpt']
    return dmarc_record, tls_rpt_record


def _load_domain_overview(domain: str, days: int, dmarc_record: dict, tls_rpt_record: dict):
    with SessionLocal() as db:
        cutoff_timestamp = _cutoff_epoch(days)
        
        reports = db.query(DMARCReport).filter(
            and_(
                DMARCReport.domain == domain,
                DMARCReport.begin_date >= cutoff_timestamp
            )
        ).all()
        
        if not reports:
            return {
                'domain': domain,
                'policy': None,
                'daily_stats': [],
                'totals': {
                    'total_messages': 0,
                    'evaluated': 0,
                    'excluded': 0,
                    'dmarc_pass': 0,
                    'dmarc_fail': 0,
                    'unique_ips': 0,
                    'unique_reporters': 0
                },
                'dmarc_record': dmarc_record,
                'tls_rpt_record': tls_rpt_record
            }
        
        latest_report = max(reports, key=lambda r: r.end_date)
        policy = latest_report.policy_published or {}
        excluded_ips = {ip for _, ip in exclusions.excluded(db, exclusions.load(db), DMARCReport.domain == domain,
                                                            DMARCReport.begin_date >= cutoff_timestamp)}

        daily_data = {}
        all_ips = set()
        all_reporters = set()

        for report in reports:
            report_date = epoch_day_key(report.begin_date)
            
            if report_date not in daily_data:
                daily_data[report_date] = {
                    'date': report_date,
                    'total': 0,
                    'dmarc_pass': 0,
                    'dmarc_fail': 0,
                    'spf_pass': 0,
                    'dkim_pass': 0,
                    'excluded': 0
                }

            all_reporters.add(report.org_name)

            records = db.query(DMARCRecord).filter(
                DMARCRecord.dmarc_report_id == report.id
            ).all()

            for record in records:
                all_ips.add(record.source_ip)

                daily_data[report_date]['total'] += record.count
                if record.source_ip in excluded_ips:
                    daily_data[report_date]['excluded'] += record.count
                    continue

                if record.spf_result == 'pass' or record.dkim_result == 'pass':
                    daily_data[report_date]['dmarc_pass'] += record.count
                else:
                    daily_data[report_date]['dmarc_fail'] += record.count
                
                if record.spf_result == 'pass':
                    daily_data[report_date]['spf_pass'] += record.count
                
                if record.dkim_result == 'pass':
                    daily_data[report_date]['dkim_pass'] += record.count
        
        daily_stats = sorted(daily_data.values(), key=lambda x: x['date'])
        
        total_messages = sum(d['total'] for d in daily_stats)
        total_excluded = sum(d['excluded'] for d in daily_stats)
        total_dmarc_pass = sum(d['dmarc_pass'] for d in daily_stats)
        total_dmarc_fail = sum(d['dmarc_fail'] for d in daily_stats)

        return {
            'domain': domain,
            'policy': {
                'p': policy.get('p', 'none'),
                'sp': policy.get('sp'),
                'pct': policy.get('pct', 100),
                'adkim': policy.get('adkim', 'r'),
                'aspf': policy.get('aspf', 'r')
            },
            'daily_stats': daily_stats,
            'totals': {
                'total_messages': total_messages,
                'evaluated': total_messages - total_excluded,
                'excluded': total_excluded,
                'dmarc_pass': total_dmarc_pass,
                'dmarc_pass_pct': _pct(total_dmarc_pass, total_messages - total_excluded),
                'dmarc_fail': total_dmarc_fail,
                'unique_ips': len(all_ips),
                'unique_reporters': len(all_reporters)
            },
            'dmarc_record': dmarc_record,
            'tls_rpt_record': tls_rpt_record
        }


MAX_CALENDAR_DAYS = 400


@router.get("/dmarc/domains/{domain}/calendar", response_model=None, responses=documented(m.DomainCalendar, errors={422: Invalid, 500: None}))
def get_domain_calendar(
    domain: str,
    days: Optional[int] = Query(None, ge=1, le=MAX_CALENDAR_DAYS, description="Whole days back from today; the DMARC retention by default"),
    db: Session = Depends(get_db),
):
    """A domain's messages and DMARC passes per day of the app's zone, for its
    calendar: whole calendar days from the first one to today (the same bounds
    as a day's own view), summed in one query whatever the number of reports.
    Reports go by import date (DMARC retention), so a day before the retention
    may miss some: maybe_incomplete_before says from which day back."""
    try:
        keep = max(1, int(settings.dmarc_retention_days or 60))
        count = days or min(MAX_CALENDAR_DAYS, keep)
        today = local_now().date()
        first = today - timedelta(days=count - 1)
        start, _ = day_bounds(first)
        zone = getattr(app_tz(), 'key', 'UTC')
        local_day = func.date(func.timezone(zone, func.to_timestamp(DMARCReport.begin_date)))
        counted = exclusions.counted(exclusions.excluded(db, exclusions.load(db), DMARCReport.domain == domain,
                                                         DMARCReport.begin_date >= epoch(start)))
        rows = db.query(local_day.label('day'), func.sum(DMARCRecord.count), _sum_if(and_(counted, DMARC_PASSED)),
                        _sum_if(not_(counted))).join(
            DMARCRecord, DMARCRecord.dmarc_report_id == DMARCReport.id
        ).filter(
            DMARCReport.domain == domain, DMARCReport.begin_date >= epoch(start)
        ).group_by(local_day).order_by(local_day).all()
        out = []
        for day, total, ok, excluded in rows:
            total, ok, excluded = int(total or 0), int(ok or 0), int(excluded or 0)
            if day is None or day < first or day > today:
                continue
            out.append({'date': day.isoformat(), 'total': total, 'pass': ok, 'fail': total - ok - excluded,
                        'excluded': excluded})
        return {
            'domain': domain, 'from': first.isoformat(), 'to': today.isoformat(), 'retention_days': keep,
            'maybe_incomplete_before': (today - timedelta(days=keep - 1)).isoformat(),
            'days': out,
        }
    except Exception as e:
        logger.error(f"Error building the DMARC calendar: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/reports", response_model=None, responses=documented(m.DomainReports, errors={422: Invalid, 500: None}))
def get_domain_reports(
    domain: str,
    days: int = 30,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """
    Get daily aggregated reports for a domain
    Groups multiple reports from same day together
    """
    try:
        cutoff_timestamp = _cutoff_epoch(days)
        
        reports = db.query(DMARCReport).filter(
            and_(
                DMARCReport.domain == domain,
                DMARCReport.begin_date >= cutoff_timestamp
            )
        ).all()
        excluded_ips = {ip for _, ip in exclusions.excluded(db, exclusions.load(db), DMARCReport.domain == domain,
                                                            DMARCReport.begin_date >= cutoff_timestamp)}

        daily_reports = {}
        
        for report in reports:
            report_date = epoch_day_key(report.begin_date)
            
            if report_date not in daily_reports:
                daily_reports[report_date] = {
                    'date': report_date,
                    'total_messages': 0,
                    'evaluated': 0,
                    'dmarc_pass': 0,
                    'spf_pass': 0,
                    'dkim_pass': 0,
                    'unique_ips': set(),
                    'reporters': set(),
                    'reports': []
                }
            
            records = db.query(DMARCRecord).filter(
                DMARCRecord.dmarc_report_id == report.id
            ).all()
            
            total_for_report = sum(r.count for r in records)
            judged = [r for r in records if r.source_ip not in excluded_ips]
            evaluated_for_report = sum(r.count for r in judged)
            dmarc_pass_for_report = sum(r.count for r in judged if r.spf_result == 'pass' or r.dkim_result == 'pass')
            spf_pass_for_report = sum(r.count for r in judged if r.spf_result == 'pass')
            dkim_pass_for_report = sum(r.count for r in judged if r.dkim_result == 'pass')
            
            daily_reports[report_date]['reports'].append({
                'report_id': report.report_id,
                'org_name': report.org_name,
                'begin_date': report.begin_date,
                'end_date': report.end_date,
                'volume': total_for_report,
                'evaluated': evaluated_for_report,
                'dmarc_pass_pct': _pct(dmarc_pass_for_report, evaluated_for_report)
            })
            
            daily_reports[report_date]['total_messages'] += total_for_report
            daily_reports[report_date]['evaluated'] += evaluated_for_report
            daily_reports[report_date]['dmarc_pass'] += dmarc_pass_for_report
            daily_reports[report_date]['spf_pass'] += spf_pass_for_report
            daily_reports[report_date]['dkim_pass'] += dkim_pass_for_report
            daily_reports[report_date]['reporters'].add(report.org_name)
            
            for record in records:
                daily_reports[report_date]['unique_ips'].add(record.source_ip)
        
        daily_list = []
        for date, data in daily_reports.items():
            evaluated = data['evaluated']
            daily_list.append({
                'date': date,
                'total_messages': data['total_messages'],
                'evaluated': evaluated,
                'dmarc_pass_pct': _pct(data['dmarc_pass'], evaluated),
                'spf_pass_pct': _pct(data['spf_pass'], evaluated),
                'dkim_pass_pct': _pct(data['dkim_pass'], evaluated),
                'unique_ips': len(data['unique_ips']),
                'reporters': list(data['reporters']),
                'reports': data['reports']
            })
        
        daily_list.sort(key=lambda x: x['date'], reverse=True)
        
        total = len(daily_list)
        start = (page - 1) * limit
        end = start + limit
        
        return {
            'domain': domain,
            'total': total,
            'page': page,
            'limit': limit,
            'pages': (total + limit - 1) // limit if total > 0 else 0,
            'data': daily_list[start:end]
        }
        
    except Exception as e:
        logger.error(f"Error fetching domain reports: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/reports/{report_date}/details", response_model=None, responses=documented(m.ReportDetails, errors={400: None, 404: None, 500: None}))
def get_report_details(
    domain: str,
    report_date: str,
    db: Session = Depends(get_db)
):
    """
    Get detailed information for a specific report date
    Shows all sources (IPs) that sent emails on that day
    """
    try:
        day_start, next_day = day_bounds(datetime.strptime(report_date, '%Y-%m-%d').date())

        reports = db.query(DMARCReport).filter(
            and_(
                DMARCReport.domain == domain,
                DMARCReport.begin_date >= epoch(day_start),
                DMARCReport.begin_date < epoch(next_day)
            )
        ).all()
        
        if not reports:
            raise HTTPException(status_code=404, detail=i18n.t("Report not found"))
        
        entries = exclusions.load(db)
        sources = {}
        total_messages = 0
        evaluated = 0
        dmarc_pass_count = 0
        spf_pass_count = 0
        dkim_pass_count = 0
        reporters = set()
        
        for report in reports:
            reporters.add(report.org_name)
            
            records = db.query(DMARCRecord).filter(
                DMARCRecord.dmarc_report_id == report.id
            ).all()
            
            for record in records:
                ip = record.source_ip
                key = (ip, report.org_name)
                
                if key not in sources:
                    source_data = enrich_dmarc_record({'source_ip': ip})
                    sources[key] = {
                        'source_ip': ip,
                        'source_name': source_data.get('asn_org', 'Unknown'),
                        'country_code': source_data.get('country_code'),
                        'country_name': source_data.get('country_name'),
                        'city': source_data.get('city'),
                        'asn': source_data.get('asn'),
                        'asn_org': source_data.get('asn_org'),
                        'header_from': record.header_from,
                        'envelope_from': record.envelope_from,
                        'reporter': report.org_name,
                        'volume': 0,
                        'dmarc_pass': 0,
                        'dmarc_fail': 0,
                        'spf_pass': 0,
                        'dkim_pass': 0,
                        'excluded_range': (exclusions.match(ip, entries, domain) or {}).get('range')
                    }
                
                judged = sources[key]['excluded_range'] is None
                sources[key]['volume'] += record.count
                total_messages += record.count
                if judged:
                    evaluated += record.count

                if record.spf_result == 'pass' or record.dkim_result == 'pass':
                    sources[key]['dmarc_pass'] += record.count
                    if judged:
                        dmarc_pass_count += record.count
                else:
                    sources[key]['dmarc_fail'] += record.count
                
                if record.spf_result == 'pass':
                    sources[key]['spf_pass'] += record.count
                    if judged:
                        spf_pass_count += record.count
                
                if record.dkim_result == 'pass':
                    sources[key]['dkim_pass'] += record.count
                    if judged:
                        dkim_pass_count += record.count
        
        sources_list = []
        for source_data in sources.values():
            volume = source_data['volume']
            sources_list.append({
                **source_data,
                'dmarc_pass_pct': round((source_data['dmarc_pass'] / volume * 100) if volume > 0 else 0, 2),
                'spf_pass_pct': round((source_data['spf_pass'] / volume * 100) if volume > 0 else 0, 2),
                'dkim_pass_pct': round((source_data['dkim_pass'] / volume * 100) if volume > 0 else 0, 2)
            })
        
        sources_list.sort(key=lambda x: x['volume'], reverse=True)
        
        return {
            'domain': domain,
            'date': report_date,
            'totals': {
                'total_messages': total_messages,
                'evaluated': evaluated,
                'dmarc_pass': dmarc_pass_count,
                'dmarc_pass_pct': _pct(dmarc_pass_count, evaluated),
                'spf_pass': spf_pass_count,
                'spf_pass_pct': _pct(spf_pass_count, evaluated),
                'dkim_pass': dkim_pass_count,
                'dkim_pass_pct': _pct(dkim_pass_count, evaluated),
                'unique_ips': len(sources_list),
                'reporters': list(reporters)
            },
            'sources': sources_list
        }
        
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(status_code=400, detail=i18n.t("Invalid date format. Use YYYY-MM-DD"))
    except Exception as e:
        logger.error(f"Error fetching report details: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/sources", response_model=None, responses=documented(m.DomainSources, errors={422: Invalid, 500: None}))
def get_domain_sources(
    domain: str,
    days: int = 30,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """
    Get aggregated sources (IPs) for a domain
    With GeoIP enrichment
    """
    try:
        cutoff_timestamp = _cutoff_epoch(days)
        
        records_query = db.query(
            DMARCRecord.source_ip,
            func.sum(DMARCRecord.count).label('total_count'),
            func.sum(
                case(
                    (or_(DMARCRecord.spf_result == 'pass', DMARCRecord.dkim_result == 'pass'), DMARCRecord.count),
                    else_=0
                )
            ).label('dmarc_pass_count'),
            func.sum(
                case(
                    (DMARCRecord.spf_result == 'pass', DMARCRecord.count),
                    else_=0
                )
            ).label('spf_pass_count'),
            func.sum(
                case(
                    (DMARCRecord.dkim_result == 'pass', DMARCRecord.count),
                    else_=0
                )
            ).label('dkim_pass_count')
        ).join(
            DMARCReport,
            DMARCRecord.dmarc_report_id == DMARCReport.id
        ).filter(
            and_(
                DMARCReport.domain == domain,
                DMARCReport.begin_date >= cutoff_timestamp
            )
        ).group_by(
            DMARCRecord.source_ip
        ).order_by(
            func.sum(DMARCRecord.count).desc()
        ).all()
        
        entries = exclusions.load(db)
        sources_list = []
        for ip, total, dmarc_pass, spf_pass, dkim_pass in records_query:
            source_data = enrich_dmarc_record({'source_ip': ip})
            excluded = exclusions.match(ip, entries, domain)
            
            sources_list.append({
                'source_ip': ip,
                'country_code': source_data.get('country_code'),
                'country_name': source_data.get('country_name'),
                'country_emoji': source_data.get('country_emoji', '🌍'),
                'city': source_data.get('city'),
                'asn': source_data.get('asn'),
                'asn_org': source_data.get('asn_org'),
                'total_count': total,
                'dmarc_pass': dmarc_pass,
                'dmarc_pass_pct': round((dmarc_pass / total * 100) if total > 0 else 0, 2),
                'spf_pass': spf_pass,
                'spf_pass_pct': round((spf_pass / total * 100) if total > 0 else 0, 2),
                'dkim_pass': dkim_pass,
                'dkim_pass_pct': round((dkim_pass / total * 100) if total > 0 else 0, 2),
                'excluded_range': excluded['range'] if excluded else None
            })
        
        total = len(sources_list)
        start = (page - 1) * limit
        end = start + limit
        page_rows = sources_list[start:end]

        reporters = {}
        for ip, org, count, passed in db.query(
            DMARCRecord.source_ip, DMARCReport.org_name, func.sum(DMARCRecord.count),
            func.sum(case((or_(DMARCRecord.spf_result == 'pass', DMARCRecord.dkim_result == 'pass'), DMARCRecord.count), else_=0))
        ).join(DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id).filter(
            DMARCReport.domain == domain,
            DMARCReport.begin_date >= cutoff_timestamp,
            DMARCRecord.source_ip.in_([row['source_ip'] for row in page_rows])
        ).group_by(DMARCRecord.source_ip, DMARCReport.org_name).all():
            reporters.setdefault(ip, []).append({'org_name': org, 'count': count or 0, 'dmarc_pass': passed or 0})
        for row in page_rows:
            row['reporters'] = sorted(reporters.get(row['source_ip'], []), key=lambda r: -r['count'])

        return {
            'domain': domain,
            'total': total,
            'page': page,
            'limit': limit,
            'pages': (total + limit - 1) // limit if total > 0 else 0,
            'data': page_rows
        }

    except Exception as e:
        logger.error(f"Error fetching domain sources: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/sources/{source_ip}/details", response_model=None, responses=documented(m.SourceDetails, errors={404: None, 422: Invalid, 500: None}))
def get_source_details(
    domain: str,
    source_ip: str,
    days: int = 30,
    db: Session = Depends(get_db)
):
    """
    Get detailed information for a specific source IP
    Shows all dates when this IP sent emails, grouped by envelope_from
    """
    try:
        cutoff_timestamp = _cutoff_epoch(days)
        
        records = db.query(DMARCRecord, DMARCReport).join(
            DMARCReport,
            DMARCRecord.dmarc_report_id == DMARCReport.id
        ).filter(
            and_(
                DMARCReport.domain == domain,
                DMARCRecord.source_ip == source_ip,
                DMARCReport.begin_date >= cutoff_timestamp
            )
        ).all()
        
        if not records:
            raise HTTPException(status_code=404, detail=i18n.t("Source not found"))
        
        source_data = enrich_dmarc_record({'source_ip': source_ip})
        excluded = exclusions.match(source_ip, exclusions.load(db), domain)
        
        envelope_from_groups = {}
        total_messages = 0
        dmarc_pass_count = 0
        spf_pass_count = 0
        dkim_pass_count = 0
        failed_by_disposition = {'reject': 0, 'quarantine': 0, 'none': 0}
        reporters = set()
        
        for record, report in records:
            envelope = record.envelope_from
            reporters.add(report.org_name)
            
            key = (envelope, report.org_name)
            
            if key not in envelope_from_groups:
                envelope_from_groups[key] = {
                    'envelope_from': envelope,
                    'header_from': record.header_from,
                    'reporter': report.org_name,
                    'volume': 0,
                    'dmarc_pass': 0,
                    'dmarc_fail': 0,
                    'spf_aligned': 0,
                    'dkim_aligned': 0,
                    'spf_result': record.spf_result,
                    'dkim_result': record.dkim_result
                }
            
            envelope_from_groups[key]['volume'] += record.count
            total_messages += record.count
            
            if record.spf_result == 'pass' or record.dkim_result == 'pass':
                envelope_from_groups[key]['dmarc_pass'] += record.count
                dmarc_pass_count += record.count
            else:
                envelope_from_groups[key]['dmarc_fail'] += record.count
                disposition = (record.disposition or '').strip().lower()
                if disposition in failed_by_disposition:
                    failed_by_disposition[disposition] += record.count
            
            if record.spf_result == 'pass':
                envelope_from_groups[key]['spf_aligned'] += record.count
                spf_pass_count += record.count
            
            if record.dkim_result == 'pass':
                envelope_from_groups[key]['dkim_aligned'] += record.count
                dkim_pass_count += record.count
        
        envelope_list = sorted(envelope_from_groups.values(), key=lambda x: x['volume'], reverse=True)
        
        return {
            'domain': domain,
            'source_ip': source_ip,
            'source_name': source_data.get('asn_org', 'Unknown'),
            'country_code': source_data.get('country_code'),
            'country_name': source_data.get('country_name'),
            'city': source_data.get('city'),
            'asn': source_data.get('asn'),
            'asn_org': source_data.get('asn_org'),
            'excluded_range': excluded['range'] if excluded else None,
            'totals': {
                'total_messages': total_messages,
                'dmarc_pass': dmarc_pass_count,
                'dmarc_pass_pct': round((dmarc_pass_count / total_messages * 100) if total_messages > 0 else 0, 2),
                'spf_pass': spf_pass_count,
                'spf_pass_pct': round((spf_pass_count / total_messages * 100) if total_messages > 0 else 0, 2),
                'dkim_pass': dkim_pass_count,
                'dkim_pass_pct': round((dkim_pass_count / total_messages * 100) if total_messages > 0 else 0, 2),
                'failed_refused': failed_by_disposition['reject'],
                'failed_quarantined': failed_by_disposition['quarantine'],
                'failed_let_through': failed_by_disposition['none'],
                'unique_envelopes': len(envelope_list),
                'reporters': list(reporters)
            },
            'envelope_from_groups': envelope_list
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching source details: {e}")
        raise internal_error(e)

@router.get("/dmarc/domains/{domain}/tls-reports", response_model=None, responses=documented(m.TlsReports, errors={422: Invalid, 500: None}))
def get_domain_tls_reports(
    domain: str,
    days: int = 30,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """
    Get TLS-RPT reports for a domain
    Returns list of TLS reports with organization, date range, success/fail counts
    """
    try:
        cutoff_date = utc_naive(datetime.now(timezone.utc) - timedelta(days=days))
        
        reports_query = db.query(TLSReport).filter(
            and_(
                TLSReport.policy_domain == domain,
                TLSReport.start_datetime >= cutoff_date
            )
        ).order_by(TLSReport.start_datetime.desc())
        
        total = reports_query.count()
        reports = reports_query.offset((page - 1) * limit).limit(limit).all()
        
        total_success = 0
        total_fail = 0
        organizations = set()
        
        reports_list = []
        for report in reports:
            policies = db.query(TLSReportPolicy).filter(
                TLSReportPolicy.tls_report_id == report.id
            ).all()
            
            report_success = sum(p.successful_session_count for p in policies)
            report_fail = sum(p.failed_session_count for p in policies)
            
            total_success += report_success
            total_fail += report_fail
            organizations.add(report.organization_name)
            
            policies_list = [{
                'policy_type': p.policy_type,
                'policy_domain': p.policy_domain,
                'mx_host': p.mx_host,
                'successful_sessions': p.successful_session_count,
                'failed_sessions': p.failed_session_count,
                'failure_details': p.failure_details
            } for p in policies]
            
            reports_list.append({
                'id': report.id,
                'report_id': report.report_id,
                'organization_name': report.organization_name,
                'contact_info': report.contact_info,
                'start_datetime': format_datetime_for_api(report.start_datetime),
                'end_datetime': format_datetime_for_api(report.end_datetime),
                'successful_sessions': report_success,
                'failed_sessions': report_fail,
                'total_sessions': report_success + report_fail,
                'success_rate': round((report_success / (report_success + report_fail) * 100) if (report_success + report_fail) > 0 else 100, 2),
                'policies': policies_list
            })
        
        return {
            'domain': domain,
            'total': total,
            'page': page,
            'limit': limit,
            'pages': (total + limit - 1) // limit if total > 0 else 0,
            'totals': {
                'total_reports': total,
                'total_successful_sessions': total_success,
                'total_failed_sessions': total_fail,
                'overall_success_rate': round((total_success / (total_success + total_fail) * 100) if (total_success + total_fail) > 0 else 100, 2),
                'unique_organizations': len(organizations)
            },
            'data': reports_list
        }
        
    except Exception as e:
        logger.error(f"Error fetching TLS reports for domain {domain}: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/tls-reports/daily", response_model=None, responses=documented(m.TlsDaily, errors={422: Invalid, 500: None}))
def get_domain_tls_daily_reports(
    domain: str,
    days: int = 30,
    page: int = Query(1, ge=1),
    limit: int = Query(30, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """
    Get TLS-RPT reports aggregated by date
    Groups multiple reports from same day together, like DMARC daily reports
    """
    try:
        cutoff_date = utc_naive(datetime.now(timezone.utc) - timedelta(days=days))
        
        reports = db.query(TLSReport).filter(
            and_(
                TLSReport.policy_domain == domain,
                TLSReport.start_datetime >= cutoff_date
            )
        ).order_by(TLSReport.start_datetime.desc()).all()
        
        daily_data = {}
        for report in reports:
            if report.start_datetime:
                date_key = day_key(report.start_datetime)
                if date_key not in daily_data:
                    daily_data[date_key] = {
                        'date': date_key,
                        'report_count': 0,
                        'organizations': set(),
                        'total_success': 0,
                        'total_fail': 0,
                        'reports': []
                    }
                
                policies = db.query(TLSReportPolicy).filter(
                    TLSReportPolicy.tls_report_id == report.id
                ).all()
                
                report_success = sum(p.successful_session_count for p in policies)
                report_fail = sum(p.failed_session_count for p in policies)
                
                daily_data[date_key]['report_count'] += 1
                daily_data[date_key]['organizations'].add(report.organization_name)
                daily_data[date_key]['total_success'] += report_success
                daily_data[date_key]['total_fail'] += report_fail
                daily_data[date_key]['reports'].append({
                    'id': report.id,
                    'organization_name': report.organization_name,
                    'successful_sessions': report_success,
                    'failed_sessions': report_fail
                })
        
        daily_list = []
        for date_key in sorted(daily_data.keys(), reverse=True):
            data = daily_data[date_key]
            total = data['total_success'] + data['total_fail']
            success_rate = round((data['total_success'] / total * 100) if total > 0 else 100, 2)
            
            daily_list.append({
                'date': date_key,
                'report_count': data['report_count'],
                'organizations': list(data['organizations']),
                'organization_count': len(data['organizations']),
                'total_success': data['total_success'],
                'total_fail': data['total_fail'],
                'total_sessions': total,
                'success_rate': success_rate,
                'reports': data['reports']
            })
        
        total = len(daily_list)
        start_idx = (page - 1) * limit
        end_idx = start_idx + limit
        paginated = daily_list[start_idx:end_idx]
        
        overall_success = sum(d['total_success'] for d in daily_list)
        overall_fail = sum(d['total_fail'] for d in daily_list)
        overall_total = overall_success + overall_fail
        
        return {
            'domain': domain,
            'total': total,
            'page': page,
            'limit': limit,
            'pages': (total + limit - 1) // limit if total > 0 else 0,
            'totals': {
                'total_days': total,
                'total_reports': sum(d['report_count'] for d in daily_list),
                'total_successful_sessions': overall_success,
                'total_failed_sessions': overall_fail,
                'overall_success_rate': round((overall_success / overall_total * 100) if overall_total > 0 else 100, 2)
            },
            'data': paginated
        }
        
    except Exception as e:
        logger.error(f"Error fetching TLS daily reports for domain {domain}: {e}")
        raise internal_error(e)


@router.get("/dmarc/domains/{domain}/tls-reports/{report_date}/details", response_model=None, responses=documented(m.TlsDetails, errors={400: None, 404: None, 500: None}))
def get_tls_report_details(
    domain: str,
    report_date: str,
    db: Session = Depends(get_db)
):
    """
    Get detailed TLS-RPT reports for a specific date
    Shows all reports and policies from that day with breakdown by provider
    """
    try:
        start_dt, end_dt = day_bounds(datetime.strptime(report_date, '%Y-%m-%d').date())

        reports = db.query(TLSReport).filter(
            and_(
                TLSReport.policy_domain == domain,
                TLSReport.start_datetime >= start_dt,
                TLSReport.start_datetime < end_dt
            )
        ).all()
        
        if not reports:
            raise HTTPException(status_code=404, detail=i18n.t("No TLS reports found for this date"))
        
        total_success = 0
        total_fail = 0
        providers = []
        
        for report in reports:
            policies = db.query(TLSReportPolicy).filter(
                TLSReportPolicy.tls_report_id == report.id
            ).all()
            
            report_success = sum(p.successful_session_count for p in policies)
            report_fail = sum(p.failed_session_count for p in policies)
            
            total_success += report_success
            total_fail += report_fail
            
            policies_list = []
            for p in policies:
                policies_list.append({
                    'policy_type': p.policy_type,
                    'policy_domain': p.policy_domain,
                    'mx_host': p.mx_host,
                    'successful_sessions': p.successful_session_count,
                    'failed_sessions': p.failed_session_count,
                    'total_sessions': p.successful_session_count + p.failed_session_count,
                    'success_rate': round((p.successful_session_count / (p.successful_session_count + p.failed_session_count) * 100) if (p.successful_session_count + p.failed_session_count) > 0 else 100, 2),
                    'failure_details': p.failure_details
                })
            
            providers.append({
                'report_id': report.report_id,
                'organization_name': report.organization_name,
                'contact_info': report.contact_info,
                'start_datetime': format_datetime_for_api(report.start_datetime),
                'end_datetime': format_datetime_for_api(report.end_datetime),
                'successful_sessions': report_success,
                'failed_sessions': report_fail,
                'total_sessions': report_success + report_fail,
                'success_rate': round((report_success / (report_success + report_fail) * 100) if (report_success + report_fail) > 0 else 100, 2),
                'policies': policies_list
            })
        
        total = total_success + total_fail
        
        return {
            'domain': domain,
            'date': report_date,
            'stats': {
                'total_reports': len(reports),
                'total_providers': len(set(r.organization_name for r in reports)),
                'total_success': total_success,
                'total_fail': total_fail,
                'total_sessions': total,
                'success_rate': round((total_success / total * 100) if total > 0 else 100, 2)
            },
            'providers': providers
        }
        
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(status_code=400, detail=i18n.t("Invalid date format. Use YYYY-MM-DD"))
    except Exception as e:
        logger.error(f"Error fetching TLS report details for {domain}/{report_date}: {e}")
        raise internal_error(e)


@router.get("/dmarc/imap/status", response_model=None, responses=documented(m.ImapStatus, errors={500: None}))
def get_imap_status(request: Request = None, db: Session = Depends(get_db)):
    """
    Get IMAP sync configuration and status. The account (host, port, user,
    folder) and the raw error are Settings: null and a plain sentence for a
    caller who may not read Settings.
    """
    account = settings.dmarc_imap_enabled and caller_may(request, "settings", READ)
    try:
        latest_sync = db.query(DMARCSync).order_by(
            DMARCSync.started_at.desc()
        ).first()
        
        twenty_four_hours_ago = utc_naive(datetime.now(timezone.utc) - timedelta(hours=24))
        
        recent_syncs = db.query(DMARCSync).filter(
            DMARCSync.started_at >= twenty_four_hours_ago
        ).all()
        
        total_reports_24h = sum(s.reports_created for s in recent_syncs)
        total_failed_24h = sum(s.reports_failed for s in recent_syncs)
        
        return {
            'enabled': settings.dmarc_imap_enabled,
            'configuration': {
                'host': settings.dmarc_imap_host if account else None,
                'port': settings.dmarc_imap_port if account else None,
                'user': settings.dmarc_imap_user if account else None,
                'folder': describe_setting(settings.dmarc_imap_folder) if account else None,
                'delete_after': settings.dmarc_imap_delete_after if settings.dmarc_imap_enabled else None,
                'interval_seconds': settings.dmarc_imap_interval if settings.dmarc_imap_enabled else None,
                'interval_minutes': round(settings.dmarc_imap_interval / 60, 1) if settings.dmarc_imap_enabled else None
            },
            'latest_sync': {
                'id': latest_sync.id,
                'sync_type': latest_sync.sync_type,
                'started_at': format_datetime_for_api(latest_sync.started_at),
                'completed_at': format_datetime_for_api(latest_sync.completed_at),
                'status': latest_sync.status,
                'emails_found': latest_sync.emails_found,
                'emails_processed': latest_sync.emails_processed,
                'reports_created': latest_sync.reports_created,
                'reports_duplicate': latest_sync.reports_duplicate,
                'reports_failed': latest_sync.reports_failed,
                'error_message': job_error(request, stored_texts.stored(latest_sync.error_message))
            } if latest_sync else None,
            'stats_24h': {
                'total_syncs': len(recent_syncs),
                'total_reports_created': total_reports_24h,
                'total_reports_failed': total_failed_24h
            }
        }
        
    except Exception as e:
        logger.error(f"Error fetching IMAP status: {e}")
        raise internal_error(e)


@router.post("/dmarc/imap/sync", response_model=None, dependencies=[Depends(leader.require_leader)], responses=documented(m.ImapSyncStarted, description="Queued, or already running", errors={400: None, 503: None}))
def trigger_manual_sync(background_tasks: BackgroundTasks):
    """
    Manually trigger IMAP sync and update global job status for UI visibility
    """
    if not settings.dmarc_imap_enabled:
        raise HTTPException(
            status_code=400,
            detail=i18n.t("The IMAP import of DMARC and TLS reports is not set up.")
        )

    if is_sync_running():
        return {
            'status': 'already_running',
            'message': i18n.t('Reports are already being fetched')
        }

    try:
        update_job_status('dmarc_imap_sync', 'running')
        
        def manual_sync_wrapper():
            try:
                result = sync_dmarc_reports_from_imap(sync_type='manual')
                
                if result.get('status') == 'already_running':
                    return
                if result.get('status') == 'error':
                    update_job_status('dmarc_imap_sync', 'failed', stored_texts.stored(result.get('error_message')))
                else:
                    update_job_status('dmarc_imap_sync', 'success')
            except Exception as e:
                logger.error(f"Manual sync background error: {e}")
                update_job_status('dmarc_imap_sync', 'failed', stored_texts.error_text(e))

        background_tasks.add_task(manual_sync_wrapper)
        
        return {
            'status': 'started',
            'message': i18n.t('IMAP import of DMARC and TLS reports started')
        }
        
    except Exception as e:
        logger.error(f"Error triggering manual sync: {e}")
        update_job_status('dmarc_imap_sync', 'failed', stored_texts.error_text(e))
        raise HTTPException(status_code=500, detail="Internal Server Error")


def _failure_for(request, item, settings_reader: bool):
    if not isinstance(item, dict):
        return item
    item = dict(item)
    if 'error' in item:
        item['error'] = job_error(request, stored_texts.stored(item.get('error')))
    if not settings_reader:
        item.pop('folder', None)
    return item


@router.get("/dmarc/imap/history", response_model=None, responses=documented(m.ImapHistory, errors={422: Invalid, 500: None}))
def get_sync_history(
    limit: int = Query(20, ge=1, le=500),
    page: int = Query(1, ge=1),
    request: Request = None,
    db: Session = Depends(get_db)
):
    """
    Get history of IMAP sync operations. A run's error is a plain sentence for
    a caller who may not read Settings, and its failures do not name a folder.
    """
    settings_reader = caller_may(request, "settings", READ)
    try:
        total = db.query(DMARCSync).count()
        
        offset = (page - 1) * limit
        syncs = db.query(DMARCSync).order_by(
            DMARCSync.started_at.desc()
        ).offset(offset).limit(limit).all()
        
        return {
            'total': total,
            'page': page,
            'limit': limit,
            'pages': (total + limit - 1) // limit if total > 0 else 0,
            'data': [
                {
                    'id': sync.id,
                    'sync_type': sync.sync_type,
                    'status': sync.status,
                    'started_at': format_datetime_for_api(sync.started_at),
                    'completed_at': format_datetime_for_api(sync.completed_at),
                    'emails_found': sync.emails_found,
                    'emails_processed': sync.emails_processed,
                    'reports_created': sync.reports_created,
                    'reports_duplicate': sync.reports_duplicate,
                    'reports_failed': sync.reports_failed,
                    'error_message': job_error(request, stored_texts.stored(sync.error_message)),
                    'failed_emails': [_failure_for(request, item, settings_reader)
                                      for item in sync.failed_emails] if sync.failed_emails else sync.failed_emails
                }
                for sync in syncs
            ]
        }
        
    except Exception as e:
        logger.error(f"Error fetching sync history: {e}")
        raise internal_error(e)


@router.post("/dmarc/upload", response_model=None, responses=documented(Union[m.UploadStored, m.UploadDuplicate], description="Stored, or a duplicate of a stored report", errors={400: None, 403: None, 413: None, 422: Invalid, 500: None}))
async def upload_report(
    file: UploadFile = File(...)
):
    """
    Upload and parse DMARC or TLS-RPT report file
    
    Supported formats:
    - DMARC: .xml, .xml.gz, .zip (XML content)
    - TLS-RPT: .json, .json.gz, .zip (JSON content)
    """
    if not settings.dmarc_manual_upload_enabled:
        raise HTTPException(
            status_code=403,
            detail=i18n.t("Manual report upload is disabled")
        )

    try:
        from ..services.safe_decompress import MAX_COMPRESSED_BYTES
        file_content = await file.read(MAX_COMPRESSED_BYTES + 1)
        if len(file_content) > MAX_COMPRESSED_BYTES:
            raise HTTPException(
                status_code=413,
                detail=i18n.t("File too large (max {0} MB)", MAX_COMPRESSED_BYTES // (1024 * 1024))
            )
        return await asyncio.to_thread(_upload_report_worker, file_content, file.filename)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error uploading report: {e}", exc_info=True)
        raise internal_error(e)


def _is_tls_rpt_upload(file_content: bytes, filename: str) -> bool:
    return report_kind(filename, file_content) == 'tls-rpt'


def _upload_report_worker(file_content: bytes, filename: str):
    with SessionLocal() as db:
        try:
            if _is_tls_rpt_upload(file_content, filename):
                return _upload_tls_rpt_report(file_content, filename, db)
            return _upload_dmarc_report(file_content, filename, db)
        except Exception:
            db.rollback()
            raise


def _upload_report(kind: str, file_content: bytes, filename: str, db: Session):
    label = 'DMARC' if kind == 'dmarc' else 'TLS-RPT'
    try:
        prepared = prepare_report_file(kind, file_content, filename)
        if prepared is not None:
            ReportBudget().add(prepared.items, prepared.size)
    except ReportRejectedError as e:
        raise HTTPException(status_code=400, detail=stored_texts.render(e.text))
    if prepared is None:
        raise HTTPException(status_code=400, detail=i18n.t("Failed to parse {0} report", label))

    status, report = store_report(db, prepared)
    db.commit()
    if status == 'duplicate':
        return {
            'status': 'duplicate',
            'report_type': kind,
            'message': f'{label} report {prepared.report_id} from {report_sender(report)} is already stored'
        }
    clear_dmarc_cache(db)

    domain = report.domain if kind == 'dmarc' else report.policy_domain
    response = {
        'status': 'success',
        'report_type': kind,
        'message': f'Uploaded {label} report for {domain} from {report_sender(report)}',
        'report_id': report.id,
    }
    if status == 'conflict':
        response['message'] += '. Another report has the same report ID and different content'
    response['records_count' if kind == 'dmarc' else 'policies_count'] = len(prepared.children)
    return response


def _upload_dmarc_report(file_content: bytes, filename: str, db: Session):
    return _upload_report('dmarc', file_content, filename, db)


def _upload_tls_rpt_report(file_content: bytes, filename: str, db: Session):
    return _upload_report('tls-rpt', file_content, filename, db)
