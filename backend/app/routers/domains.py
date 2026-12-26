import logging
import re
import asyncio
import ipaddress
from fastapi import APIRouter, HTTPException, Depends
from typing import Dict, Any, List, Optional
import dns.resolver
import dns.rcode
import httpx
import dns.asyncresolver
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import text, func
from app.database import get_db, get_db_context
from sqlalchemy.dialects.postgresql import insert as pg_insert
from app.models import DomainDNSCheck, DMARCReport, DMARCRecord, SystemSetting
from app.services.db_values import strip_nul
from app.services.alias_domains import get_alias_domain_map, aliases_of_domain
from app.app_time import local_wall_time_to_utc_naive
from app.utils import format_datetime_for_api
from app.config import settings
from app.mailcow_api import mailcow_api
from app.services.dmarc_parser import is_valid_domain_name
from .. import i18n, stored_texts
from ..utils import internal_error
from app.api_models import documented
from app.api_models import domains as m

logger = logging.getLogger(__name__)

router = APIRouter()

SPF_MODIFIER_RE = re.compile(r'^[A-Za-z][A-Za-z0-9._-]*=')
SPF_MECHANISM_NAMES = {'a', 'mx', 'ptr', 'ip4', 'ip6', 'include', 'exists'}
SPF_IP4_CIDR = r'(?:3[0-2]|[12][0-9]|[0-9])'
SPF_IP6_CIDR = r'(?:12[0-8]|1[01][0-9]|[1-9][0-9]|[0-9])'
SPF_DOMAIN_SPEC = r'(?:%\{[^}]*\}|%(?!\{)|[^/%])+'
SPF_MECHANISM_RE = re.compile(
    r'[+\-~?]?(?:all'
    r'|(?:include|exists):.+'
    r'|(?:a|mx)(?::' + SPF_DOMAIN_SPEC + r')?(?:/' + SPF_IP4_CIDR + r')?(?://' + SPF_IP6_CIDR + r')?'
    r'|ptr(?::.+)?'
    r'|ip4:[^/:]+(?:/' + SPF_IP4_CIDR + r')?'
    r'|ip6:[^/]*:[^/]*(?:/' + SPF_IP6_CIDR + r')?)', re.IGNORECASE)


def spf_term_valid(term: str) -> bool:
    if not SPF_MECHANISM_RE.fullmatch(term):
        return False
    name, _, value = term.lstrip('+-~?').partition(':')
    if name.lower() in ('ip4', 'ip6'):
        try:
            address = ipaddress.ip_address(value.split('/')[0])
        except ValueError:
            return False
        return address.version == (4 if name.lower() == 'ip4' else 6)
    return True


SPF_A_MX_RE = re.compile(
    r'(a|mx)(?::(' + SPF_DOMAIN_SPEC + r'))?'
    r'((?:/(' + SPF_IP4_CIDR + r'))?(?://(' + SPF_IP6_CIDR + r'))?)', re.IGNORECASE)

_server_ip_cache = None


async def load_server_ip():
    global _server_ip_cache

    if _server_ip_cache is None:
        _server_ip_cache = await mailcow_api.get_status_host_ip(strict=True)
        if _server_ip_cache:
            logger.info(f"Server IP cached successfully: {_server_ip_cache}")
    return _server_ip_cache


async def init_server_ip():
    global _server_ip_cache
    
    if _server_ip_cache is not None:
        return _server_ip_cache
    
    try:
        _server_ip_cache = await mailcow_api.get_status_host_ip()
        if _server_ip_cache:
            logger.info(f"Server IP cached successfully: {_server_ip_cache}")
        else:
            logger.warning("Could not fetch server IP from mailcow - no valid IP in response")
        return _server_ip_cache
        
    except Exception as e:
        logger.error(f"Failed to fetch server IP: {type(e).__name__} - {str(e)}")
        return None


def get_cached_server_ip() -> str:
    global _server_ip_cache
    return _server_ip_cache


async def resolve_dns_with_fallback(query: str, record_type: str = 'TXT', timeout: int = 5):
    from app.services.dns_resolver import resolve
    return await resolve(query, record_type, timeout)


async def _resolve_public_host_ips(host: str) -> List[str]:
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback:
            return []
        return [str(ip_obj)]
    except ValueError:
        pass
    try:
        answers = await resolve_dns_with_fallback(host, 'A', timeout=5)
    except Exception as e:
        logger.warning(f"[SPF] Could not resolve {host}: {e}")
        return []
    ips = []
    for rr in answers:
        try:
            ip_obj = ipaddress.ip_address(str(rr))
        except ValueError:
            continue
        if ip_obj.is_private or ip_obj.is_loopback:
            continue
        ips.append(str(ip_obj))
    return ips


async def get_spf_source_ips() -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    seen = set()

    def add(ip, source):
        if ip and ip not in seen:
            seen.add(ip)
            entries.append({'ip': ip, 'source': source})

    if settings.domain_spf_source_server_ip:
        server_ip = get_cached_server_ip()
        if not server_ip:
            server_ip = await init_server_ip()
        add(server_ip, 'auto-detected')

    if settings.domain_spf_source_transports or settings.domain_spf_source_relayhosts:
        from app.scheduler import parse_nexthop_host
        if settings.domain_spf_source_transports:
            try:
                transports = await mailcow_api.get_transports()
            except Exception as e:
                logger.warning(f"[SPF] Failed to fetch transports: {e}")
                transports = []
            for t in transports:
                if str(t.get('active', '0')) != '1':
                    continue
                host = parse_nexthop_host(t.get('nexthop') or '')
                if not host:
                    continue
                for ip in await _resolve_public_host_ips(host):
                    add(ip, 'transport')
        if settings.domain_spf_source_relayhosts:
            try:
                relayhosts = await mailcow_api.get_relayhosts()
            except Exception as e:
                logger.warning(f"[SPF] Failed to fetch relayhosts: {e}")
                relayhosts = []
            for r in relayhosts:
                if str(r.get('active', '0')) != '1':
                    continue
                host = parse_nexthop_host(r.get('hostname') or '')
                if not host:
                    continue
                for ip in await _resolve_public_host_ips(host):
                    add(ip, 'relayhost')

    for entry in settings.domain_spf_source_manual_hosts_list:
        try:
            ipaddress.ip_address(entry)
            add(entry, 'configured')
            continue
        except ValueError:
            pass
        for ip in await _resolve_public_host_ips(entry):
            add(ip, 'configured')

    return entries


DMARC_HISTORY_DAYS = 30
DMARC_HISTORY_MAX_IPS = 20
DMARC_HISTORY_STALE_DAYS = 7


def get_recent_dmarc_passing_source_ips(domain: str, days: int = DMARC_HISTORY_DAYS,
                                        limit: int = DMARC_HISTORY_MAX_IPS) -> Dict[str, Any]:
    from app.database import get_db_context
    try:
        with get_db_context() as db:
            newest_end_date = db.query(func.max(DMARCReport.end_date)).filter(
                DMARCReport.domain == domain
            ).scalar()
            cutoff = int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp())
            rows = db.query(DMARCRecord.source_ip).join(
                DMARCReport, DMARCRecord.dmarc_report_id == DMARCReport.id
            ).filter(
                DMARCReport.domain == domain,
                DMARCReport.begin_date >= cutoff,
                DMARCRecord.spf_result == 'pass'
            ).distinct().limit(limit).all()
    except Exception as e:
        logger.warning(f"[SPF] Error querying DMARC history for {domain}: {e}")
        return {'ips': [], 'reports_found': False, 'newest_report_age_days': None}

    age_days = None
    if newest_end_date:
        age_days = (datetime.now(timezone.utc).timestamp() - newest_end_date) / 86400
    return {
        'ips': [row[0] for row in rows],
        'reports_found': newest_end_date is not None,
        'newest_report_age_days': age_days
    }


def dmarc_history_notes(dmarc_data: Dict[str, Any]) -> List[dict]:
    notes = []
    if not dmarc_data.get('reports_found'):
        notes.append(stored_texts.text('dmarc_history.none'))
    else:
        age = dmarc_data.get('newest_report_age_days')
        if age is not None and age > DMARC_HISTORY_STALE_DAYS:
            notes.append(stored_texts.text('dmarc_history.stale', int(age)))
    return notes


async def check_spf_record(domain: str, spf_source_ips: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    try:
        answers = await resolve_dns_with_fallback(domain, 'TXT', timeout=5)
        
        spf_records = []
        for rdata in answers:
            txt_data = b''.join(rdata.strings).decode('utf-8')
            if txt_data.lower().startswith('v=spf1'):
                spf_records.append(txt_data)
        
        if len(spf_records) > 1:
            return {
                'status': 'error',
                'message': stored_texts.text('spf.multiple', len(spf_records)),
                'record': '; '.join(spf_records),
                'has_strict_all': False,
                'includes_mx': False,
                'includes': [],
                'warnings': [stored_texts.text('spf.multiple_invalidates')]
            }
        
        if not spf_records:
            return {
                'status': 'error',
                'message': stored_texts.text('spf.not_found'),
                'record': None,
                'absent': True,
                'has_strict_all': False,
                'includes_mx': False,
                'includes': []
            }
        
        spf_record = spf_records[0]
        
        if not spf_record.lower().startswith('v=spf1 ') and spf_record.lower() != 'v=spf1':
            return {
                'status': 'error',
                'message': stored_texts.text('spf.bad_syntax'),
                'record': spf_record,
                'has_strict_all': False,
                'includes_mx': False,
                'includes': []
            }
        
        parts = spf_record.split()
        mechanisms = parts[1:] if len(parts) > 1 else []
        
        invalid_mechanisms = []

        for mechanism in mechanisms:
            if not spf_term_valid(mechanism) and not SPF_MODIFIER_RE.match(mechanism):
                invalid_mechanisms.append(mechanism)
        
        if invalid_mechanisms:
            return {
                'status': 'error',
                'message': stored_texts.text('spf.bad_mechanisms', ", ".join(invalid_mechanisms)),
                'record': spf_record,
                'has_strict_all': False,
                'includes_mx': False,
                'includes': []
            }
        
        all_term = next((t for t in mechanisms if t.lstrip('+-~?').lower() == 'all'), None)
        qualifier = (all_term[0] if all_term[0] in '+-~?' else '+') if all_term else None
        has_strict_all = qualifier == '-'
        has_soft_fail = qualifier == '~'
        has_neutral = qualifier == '?'
        has_pass_all = qualifier == '+'
        
        has_redirect = any(m.lower().startswith('redirect=') for m in mechanisms)
        
        if not (has_strict_all or has_soft_fail or has_neutral or has_pass_all or has_redirect):
            return {
                'status': 'error',
                'message': stored_texts.text('spf.no_all'),
                'record': spf_record,
                'has_strict_all': False,
                'includes_mx': False,
                'includes': [],
                'warnings': [stored_texts.text('spf.end_with_all')]
            }
        
        includes_mx = any(m.lstrip('+-~?').lower() in ['mx'] or m.lstrip('+-~?').lower().startswith(('mx:', 'mx/')) for m in mechanisms)
        
        includes = [m[len('include:'):] for m in mechanisms if m.lower().startswith('include:')]
        
        dns_lookup_count = await count_spf_dns_lookups(domain, spf_record, None)

        if spf_source_ips is None:
            spf_source_ips = await get_spf_source_ips()

        history_notes: List[dict] = []
        if settings.domain_spf_source_dmarc_history:
            dmarc_data = await asyncio.to_thread(get_recent_dmarc_passing_source_ips, domain)
            already = {e['ip'] for e in spf_source_ips}
            extra = [{'ip': ip, 'source': 'dmarc-history'}
                     for ip in dmarc_data['ips'] if ip not in already]
            if extra:
                # Extending in place would add this domain's history IPs to the list batch callers share
                spf_source_ips = spf_source_ips + extra
            history_notes = dmarc_history_notes(dmarc_data)

        server_authorized = False
        authorization_method = None
        unauthorized_ips = []
        checked_ips = []

        if spf_source_ips:
            methods = []
            for source_entry in spf_source_ips:
                check_ip = source_entry['ip']
                ip_authorized, ip_method = await check_ip_in_spf(domain, check_ip, spf_record, None)
                checked_ips.append({
                    'ip': check_ip,
                    'source': source_entry['source'],
                    'authorized': ip_authorized
                })
                if ip_authorized:
                    if ip_method:
                        methods.append(ip_method)
                else:
                    unauthorized_ips.append(check_ip)
            server_authorized = not unauthorized_ips
            if server_authorized and methods:
                authorization_method = ', '.join(dict.fromkeys(methods))

        unauthorized_label = ', '.join(unauthorized_ips)

        warnings = []
        
        if dns_lookup_count > 10:
            status = 'error'
            message = stored_texts.text('spf.too_many_lookups', dns_lookup_count)
            warnings = [stored_texts.text('spf.lookup_limit', dns_lookup_count), stored_texts.text('spf.will_fail')]
        elif has_pass_all:
            status = 'error'
            message = stored_texts.text('spf.pass_all')
            warnings = [stored_texts.text('spf.pass_all_anyone')]
        elif not server_authorized and checked_ips:
            status = 'error'
            message = stored_texts.text('spf.not_authorized', unauthorized_label, count=len(unauthorized_ips))
            warnings = [stored_texts.text('spf.ip_missing')]
        elif has_strict_all:
            status = 'success'
            message = (stored_texts.text('spf.strict_authorized', authorization_method) if server_authorized
                       else stored_texts.text('spf.strict'))
            warnings = []
        elif has_soft_fail:
            status = 'success'
            message = (stored_texts.text('spf.soft_authorized', authorization_method) if server_authorized
                       else stored_texts.text('spf.soft'))
            warnings = []
        elif has_neutral:
            status = 'warning'
            message = stored_texts.text('spf.neutral')
            warnings = [stored_texts.text('spf.neutral_minimal')]
        elif has_redirect:
            redirect_domain = next((m.split('=', 1)[1] for m in mechanisms if m.lower().startswith('redirect=')), 'unknown')
            
            if server_authorized:
                status = 'success'
                message = stored_texts.text('spf.redirect_authorized', redirect_domain, authorization_method)
                warnings = []
            else:
                status = 'warning'
                message = stored_texts.text('spf.redirect', redirect_domain)
                warnings = [stored_texts.text('spf.redirect_not_authorized', unauthorized_label,
                                              count=len(unauthorized_ips))] if unauthorized_ips else []
        else:
            status = 'success'
            message = stored_texts.text('spf.found')
            warnings = []

        if any(m.lstrip('+-~?').lower() == 'ptr' or m.lstrip('+-~?').lower().startswith('ptr:') for m in mechanisms):
            if status == 'success':
                status = 'warning'
            warnings = warnings + [stored_texts.text('spf.ptr')]

        for term in mechanisms:
            name, sep, value = term.partition('=')
            if sep and SPF_MODIFIER_RE.match(term) and name.lower() in SPF_MECHANISM_NAMES:
                if status == 'success':
                    status = 'warning'
                warnings = warnings + [stored_texts.text('spf.modifier_typo', term, name, value)]

        if history_notes:
            warnings = warnings + history_notes

        return {
            'status': status,
            'message': message,
            'record': spf_record,
            'has_strict_all': has_strict_all,
            'includes_mx': includes_mx,
            'includes': includes,
            'warnings': warnings,
            'dns_lookups': dns_lookup_count,
            'checked_ips': checked_ips
        }
        
    except dns.resolver.NXDOMAIN:
        return {
            'status': 'error',
            'message': stored_texts.text('spf.no_domain'),
            'record': None,
            'absent': True,
            'has_strict_all': False,
            'includes_mx': False,
            'includes': []
        }
    except dns.resolver.NoAnswer:
        return {
            'status': 'error',
            'message': stored_texts.text('spf.no_txt'),
            'record': None,
            'absent': True,
            'has_strict_all': False,
            'includes_mx': False,
            'includes': []
        }
    except Exception as e:
        logger.error(f"Error checking SPF for {domain}: {e}")
        return {
            'status': 'error',
            'message': stored_texts.text('spf.failed'),
            'record': None,
            'has_strict_all': False,
            'includes_mx': False,
            'includes': []
        }


async def check_ip_in_spf(domain: str, ip_to_check: str, spf_record: str, resolver=None, visited_domains: set = None, depth: int = 0) -> tuple:
    if depth > 10:
        return False, None

    if visited_domains is None:
        visited_domains = set()

    if domain in visited_domains:
        return False, None

    visited_domains.add(domain)

    try:
        target_ip = ipaddress.ip_address(ip_to_check)
    except ValueError:
        logger.warning(f"check_ip_in_spf: '{ip_to_check}' is not a valid IP address")
        return False, None

    address_record_type = 'AAAA' if target_ip.version == 6 else 'A'

    parts = spf_record.split()

    for part in parts:
        if not spf_term_valid(part) and not SPF_MODIFIER_RE.match(part):
            continue
        clean_part = part.lstrip('+-~?')
        name = clean_part.lower()

        if name.startswith('ip4:') or name.startswith('ip6:'):
            mech_prefix = clean_part[:4]
            ip_spec = clean_part[4:]
            try:
                network = ipaddress.ip_network(ip_spec, strict=False)
                if target_ip.version == network.version and target_ip in network:
                    return True, f'{mech_prefix}{ip_spec}'
            except Exception:
                pass

        elif SPF_A_MX_RE.fullmatch(clean_part):
            mech, host, cidr, ip4_len, ip6_len = SPF_A_MX_RE.fullmatch(clean_part).groups()
            mech = mech.lower()
            if host and '%' in host:
                continue
            check_domain = host or domain
            prefix_len = (ip6_len or '128') if target_ip.version == 6 else (ip4_len or '32')
            method = f'{mech}:{host}{cidr}' if host else f'{mech}{cidr}'
            try:
                if mech == 'a':
                    hosts = [check_domain]
                else:
                    mx_records = await resolve_dns_with_fallback(check_domain, 'MX', timeout=5)
                    hosts = [str(mx.exchange) for mx in mx_records]
                for host_name in hosts:
                    try:
                        address_records = await resolve_dns_with_fallback(host_name, address_record_type, timeout=5)
                    except Exception:
                        continue
                    for rdata in address_records:
                        try:
                            if target_ip in ipaddress.ip_network(f'{rdata}/{prefix_len}', strict=False):
                                return True, method
                        except ValueError:
                            continue
            except Exception:
                pass
        
        elif name.startswith('include:'):
            include_domain = clean_part[len('include:'):]
            if '%' in include_domain:
                continue
            try:
                include_answers = await resolve_dns_with_fallback(include_domain, 'TXT', timeout=5)
                for rdata in include_answers:
                    include_spf = b''.join(rdata.strings).decode('utf-8')
                    if include_spf.lower().startswith('v=spf1'):
                        authorized, method = await check_ip_in_spf(
                            include_domain, 
                            ip_to_check, 
                            include_spf, 
                            resolver, 
                            visited_domains.copy(),
                            depth + 1
                        )
                        if authorized:
                            return True, f'include:{include_domain} ({method})'
            except Exception:
                pass
        
        elif name.startswith('redirect='):
            redirect_domain = clean_part[len('redirect='):]
            if '%' in redirect_domain:
                continue
            try:
                redirect_answers = await resolve_dns_with_fallback(redirect_domain, 'TXT', timeout=5)
                for rdata in redirect_answers:
                    redirect_spf = b''.join(rdata.strings).decode('utf-8')
                    if redirect_spf.lower().startswith('v=spf1'):
                        authorized, method = await check_ip_in_spf(
                            redirect_domain, 
                            ip_to_check, 
                            redirect_spf, 
                            None,
                            visited_domains.copy(),
                            depth + 1
                        )
                        if authorized:
                            return True, f'redirect:{redirect_domain} ({method})'
            except Exception:
                pass
    
    return False, None


async def count_spf_dns_lookups(domain: str, spf_record: str, resolver=None, visited_domains: set = None, depth: int = 0) -> int:
    if depth > 10:
        return 999
    
    if visited_domains is None:
        visited_domains = set()
    
    if domain in visited_domains:
        return 0
    
    visited_domains.add(domain)
    
    parts = spf_record.split()
    lookup_count = 0
    
    for part in parts:
        clean_part = part.lstrip('+-~?')
        name = clean_part.lower()
        
        if name.startswith('include:'):
            lookup_count += 1
            include_domain = clean_part[len('include:'):]
            if '%' in include_domain:
                continue
            try:
                include_answers = await resolve_dns_with_fallback(include_domain, 'TXT', timeout=5)
                for rdata in include_answers:
                    include_spf = b''.join(rdata.strings).decode('utf-8')
                    if include_spf.lower().startswith('v=spf1'):
                        nested_count = await count_spf_dns_lookups(
                            include_domain,
                            include_spf,
                            resolver,
                            visited_domains.copy(),
                            depth + 1
                        )
                        lookup_count += nested_count
                        break
            except Exception:
                pass
        
        elif name in ['a'] or name.startswith(('a:', 'a/')):
            lookup_count += 1
        
        elif name in ['mx'] or name.startswith(('mx:', 'mx/')):
            lookup_count += 1
        
        elif name.startswith('exists:'):
            lookup_count += 1

        elif name == 'ptr' or name.startswith('ptr:'):
            lookup_count += 1

        elif name.startswith('redirect='):
            lookup_count += 1
            redirect_domain = clean_part[len('redirect='):]
            if '%' in redirect_domain:
                continue
            try:
                redirect_answers = await resolve_dns_with_fallback(redirect_domain, 'TXT', timeout=5)
                for rdata in redirect_answers:
                    redirect_spf = b''.join(rdata.strings).decode('utf-8')
                    if redirect_spf.lower().startswith('v=spf1'):
                        lookup_count += await count_spf_dns_lookups(
                            redirect_domain, redirect_spf, resolver, visited_domains.copy(), depth + 1)
                        break
            except Exception:
                pass

    return lookup_count


def parse_dkim_parameters(dkim_record: str) -> Dict[str, Any]:
    issues = []
    info = []
    
    params = normalize_dkim_record(dkim_record)

    if 'p' in params and params['p'] == '':
        issues.append({
            'level': 'error',
            'message': stored_texts.text('dkim.revoked'),
        })
    
    if 't' in params:
        flags = params['t']
        if 'y' in flags:
            issues.append({
                'level': 'critical',
                'message': stored_texts.text('dkim.testing'),
                'description': stored_texts.text('dkim.testing_detail')
            })
        if 's' in flags:
            info.append({
                'level': 'info',
                'message': stored_texts.text('dkim.strict_subdomain'),
            })
    
    if 'h' in params:
        hash_algo = params['h'].lower()
        if hash_algo == 'sha1':
            issues.append({
                'level': 'warning',
                'message': stored_texts.text('dkim.sha1'),
            })
    
    if 'k' in params:
        key_type = params['k'].lower()
        if key_type not in ['rsa', 'ed25519']:
            issues.append({
                'level': 'warning',
                'message': stored_texts.text('dkim.unknown_key_type', key_type),
            })
    
    return {
        'has_issues': len(issues) > 0,
        'issues': issues,
        'info': info,
        'parameters': params
    }


def normalize_dkim_record(record: str) -> Dict[str, str]:
    params = {}
    for part in record.split(';'):
        part = part.strip()
        if not part:
            continue
        if '=' in part:
            key, value = part.split('=', 1)
            params[key.strip()] = value.strip()
    return params


DKIM_SIGNING_HASH = 'sha256'


def compare_dkim_records(expected: str, actual: str) -> Dict[str, List[dict]]:
    expected_params = normalize_dkim_record(expected)
    actual_params = normalize_dkim_record(actual)
    mismatches = []
    differences = []

    expected_key = re.sub(r'\s+', '', expected_params.get('p', ''))
    actual_key = re.sub(r'\s+', '', actual_params.get('p', ''))
    if expected_key != actual_key:
        mismatches.append(stored_texts.text('dkim.key_mismatch'))

    actual_version = actual_params.get('v', 'DKIM1')
    if actual_version != 'DKIM1':
        mismatches.append(stored_texts.text('dkim.bad_version', actual_version))

    expected_type = expected_params.get('k', 'rsa').lower()
    actual_type = actual_params.get('k', 'rsa').lower()
    if expected_type != actual_type:
        mismatches.append(stored_texts.text('dkim.key_type_mismatch', actual_type, expected_type))

    reported_tags = {'v', 'p', 'k'}
    if 'h' in actual_params:
        hashes = [h.strip().lower() for h in actual_params['h'].split(':')]
        if DKIM_SIGNING_HASH not in hashes:
            mismatches.append(stored_texts.text('dkim.hash_not_allowed', actual_params["h"], DKIM_SIGNING_HASH))
            reported_tags.add('h')

    for tag in sorted((expected_params.keys() | actual_params.keys()) - reported_tags):
        expected_value = expected_params.get(tag)
        actual_value = actual_params.get(tag)
        if expected_value == actual_value:
            continue
        if actual_value is None:
            differences.append(stored_texts.text('dkim.tag_missing', tag, expected_value))
        elif expected_value is None:
            differences.append(stored_texts.text('dkim.tag_extra', tag, actual_value))
        else:
            differences.append(stored_texts.text('dkim.tag_differs', tag, actual_value, expected_value))

    return {'mismatches': mismatches, 'differences': differences}


async def check_dkim_record(domain: str) -> Dict[str, Any]:
    try:
        dkim_config = await mailcow_api.get_dkim(domain)
        
        if dkim_config is None:
            logger.warning(f"DKIM not configured in mailcow for {domain}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.not_configured'),
                'selector': None,
                'expected_record': None,
                'actual_record': None,
                'match': False,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
        
        if not isinstance(dkim_config, dict):
            logger.error(f"DKIM config is not a dict for {domain}: {type(dkim_config)}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.bad_config'),
                'selector': None,
                'expected_record': None,
                'actual_record': None,
                'match': False,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
        
        selector = dkim_config.get('dkim_selector', 'dkim')
        expected_value = dkim_config.get('dkim_txt', '')
        
        if not expected_value:
            logger.warning(f"DKIM record is empty in mailcow for {domain}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.empty_config'),
                'selector': selector,
                'expected_record': None,
                'actual_record': None,
                'match': False,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
        
        dkim_domain = f"{selector}._domainkey.{domain}"
        
        try:
            answers = await resolve_dns_with_fallback(dkim_domain, 'TXT', timeout=5)
            
            actual_record = ''
            for rdata in answers:
                actual_record = strip_nul(b''.join(rdata.strings).decode('utf-8'))
                break
            texts = [strip_nul(b''.join(rdata.strings).decode('utf-8', 'replace')) for rdata in answers]
            published = ' | '.join(sorted(text for text in texts if text.strip()))
            
            comparison = compare_dkim_records(expected_value, actual_record)
            match = not comparison['mismatches']

            dkim_params = parse_dkim_parameters(actual_record)

            warnings = [stored_texts.text('dkim.error', m) for m in comparison['mismatches']]
            warnings += list(comparison['differences'])
            info_messages = []
            critical_issues = []

            for issue in dkim_params['issues']:
                if issue['level'] == 'critical':
                    critical_issues.append(stored_texts.text('dkim.issue_detail', issue['message'], issue['description']))
                elif issue['level'] == 'error':
                    warnings.append(stored_texts.text('dkim.error', issue['message']))
                elif issue['level'] == 'warning':
                    warnings.append(issue['message'])
            
            for item in dkim_params['info']:
                info_messages.append(item['message'])
            
            if critical_issues:
                status = 'error'
                message = critical_issues[0]
            elif not match:
                status = 'error'
                message = stored_texts.text('dkim.mismatch')
            elif warnings:
                status = 'warning'
                message = stored_texts.text('dkim.has_warnings')
            else:
                status = 'success'
                message = stored_texts.text('dkim.ok')
            
            if match:
                logger.info(f"DKIM check passed for {domain}")
            else:
                logger.warning(f"DKIM mismatch for {domain}")
            
            return {
                'status': status,
                'message': message,
                'selector': selector,
                'dkim_domain': dkim_domain,
                'expected_record': expected_value,
                'actual_record': actual_record,
                'published': published,
                'absent': not published,
                'match': match,
                'warnings': warnings,
                'info': info_messages,
                'parameters': dkim_params['parameters']
            }
            
        except dns.resolver.NXDOMAIN:
            logger.warning(f"DKIM record not found for {domain} at {dkim_domain}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.not_found', dkim_domain),
                'absent': True,
                'selector': selector,
                'dkim_domain': dkim_domain,
                'expected_record': expected_value,
                'actual_record': None,
                'match': False
            ,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
        except dns.resolver.NoAnswer:
            logger.warning(f"No TXT record at {dkim_domain} for {domain}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.no_txt', dkim_domain),
                'absent': True,
                'selector': selector,
                'dkim_domain': dkim_domain,
                'expected_record': expected_value,
                'actual_record': None,
                'match': False
            ,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
        except dns.exception.Timeout:
            logger.error(f"DNS timeout checking DKIM for {domain}")
            return {
                'status': 'error',
                'message': stored_texts.text('dkim.timeout'),
                'selector': selector,
                'dkim_domain': dkim_domain,
                'expected_record': expected_value,
                'actual_record': None,
                'match': False,
                'warnings': [],
                'info': [],
                'parameters': {}
            }
            
    except Exception as e:
        logger.error(f"Unexpected error checking DKIM for {domain}: {type(e).__name__} - {str(e)}")
        return {
            'status': 'error',
            'message': stored_texts.text('dkim.failed'),
            'selector': None,
            'expected_record': None,
            'actual_record': None,
            'match': False
        ,
            'warnings': [],
            'info': [],
            'parameters': {}
        }


def parse_dmarc_record_tags(record_str: str) -> Dict[str, Any]:
    if not record_str or not record_str.strip().startswith('v=DMARC1'):
        return {}
    settings = {}
    for part in record_str.split(';'):
        part = part.strip()
        if not part or '=' not in part:
            continue
        tag, _, value = part.partition('=')
        tag = tag.strip().lower()
        value = value.strip()
        if not value:
            continue
        if tag == 'p':
            settings['policy'] = value.lower()
        elif tag == 'sp':
            settings['subdomain_policy'] = value.lower()
        elif tag == 'rua':
            settings['aggregate_report_uris'] = [u.strip() for u in value.split(',') if u.strip()]
        elif tag == 'ruf':
            settings['forensic_report_uris'] = [u.strip() for u in value.split(',') if u.strip()]
        elif tag == 'adkim':
            settings['dkim_alignment'] = value.lower()
        elif tag == 'aspf':
            settings['spf_alignment'] = value.lower()
        elif tag == 'pct':
            try:
                settings['percentage'] = int(value)
            except ValueError:
                settings['percentage'] = value
        elif tag == 'fo':
            settings['failure_reporting_options'] = value.lower()
    return settings


async def check_dmarc_record(domain: str) -> Dict[str, Any]:
    try:
        dmarc_domain = f"_dmarc.{domain}"
        
        answers = await resolve_dns_with_fallback(dmarc_domain, 'TXT', timeout=5)
        
        dmarc_record = None
        for rdata in answers:
            txt_data = b''.join(rdata.strings).decode('utf-8')
            if txt_data.startswith('v=DMARC1'):
                dmarc_record = txt_data
                break
        
        if not dmarc_record:
            return {
                'status': 'error',
                'message': stored_texts.text('dmarc.not_found'),
                'record': None,
                'absent': True,
                'policy': None,
                'is_strong': False,
                'warnings': [stored_texts.text('dmarc.add_record')],
                'settings': {}
            }
        
        settings = parse_dmarc_record_tags(dmarc_record)
        policy = settings.get('policy')
        if policy not in ('none', 'quarantine', 'reject'):
            policy = 'unknown'
        
        is_strong = policy in ['quarantine', 'reject']
        
        status = 'success' if is_strong else 'warning'
        message = stored_texts.text('dmarc.configured', policy)
        
        if not is_strong:
            message = stored_texts.text('dmarc.weak', policy)
        
        warnings = []
        if not is_strong:
            warnings.append(stored_texts.text('dmarc.consider_stronger'))
        
        return {
            'status': status,
            'message': message,
            'record': dmarc_record,
            'policy': policy,
            'is_strong': is_strong,
            'warnings': warnings,
            'settings': settings
        }
        
    except dns.resolver.NXDOMAIN:
        return {
            'status': 'error',
            'message': stored_texts.text('dmarc.not_found'),
            'record': None,
            'absent': True,
            'policy': None,
            'is_strong': False,
            'warnings': [stored_texts.text('dmarc.add_record')],
            'settings': {}
        }
    except dns.resolver.NoAnswer:
        return {
            'status': 'error',
            'message': stored_texts.text('dmarc.no_record'),
            'record': None,
            'absent': True,
            'policy': None,
            'is_strong': False,
            'warnings': [stored_texts.text('dmarc.add_record')],
            'settings': {}
        }
    except Exception as e:
        logger.error(f"Error checking DMARC for {domain}: {e}")
        return {
            'status': 'error',
            'message': stored_texts.text('dmarc.failed'),
            'record': None,
            'policy': None,
            'is_strong': False,
            'warnings': [],
            'settings': {}
        }


async def resolve_dnssec_with_fallback(query: str, record_type: str = 'A', timeout: int = 5,
                                       checking_disabled: bool = False):
    from app.services.dns_resolver import resolve_dnssec
    return await resolve_dnssec(query, record_type, timeout, checking_disabled)


async def _fetch_mx_certificate(host: str) -> bytes:
    from app.services import dane
    return await dane.fetch_smtp_certificate(host)


async def check_dnssec_record(domain: str) -> Dict[str, Any]:
    def result(status, message, validated, warnings=None, info=None):
        return {
            'status': status,
            'message': message,
            'record': None,
            'validated': validated,
            'warnings': warnings or [],
            'info': info or [],
        }

    try:
        try:
            answer = await resolve_dnssec_with_fallback(domain, 'SOA', timeout=5)
        except Exception as e:
            logger.error("Could not check DNSSEC for %s: %s", domain, e)
            return result('unknown', stored_texts.text('dnssec.failed'), None)

        if answer.rcode == dns.rcode.SERVFAIL:
            try:
                unchecked = await resolve_dnssec_with_fallback(domain, 'SOA', timeout=5,
                                                               checking_disabled=True)
            except Exception:
                unchecked = None
            if unchecked is not None and unchecked.rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return result(
                    'error',
                    stored_texts.text('dnssec.validation_fails'),
                    False,
                    warnings=[stored_texts.text('dnssec.validation_fails_hint')],
                )
            return result('unknown', stored_texts.text('dnssec.lookup_failed'), None)

        if answer.rcode != dns.rcode.NOERROR:
            return result('unknown', stored_texts.text('dnssec.no_domain'), None)

        if answer.authenticated:
            return result('success', stored_texts.text('dnssec.validated'), True)

        has_keys = False
        try:
            keys = await resolve_dnssec_with_fallback(domain, 'DNSKEY', timeout=5)
            has_keys = bool(keys.records)
        except Exception:
            pass
        if has_keys:
            return result(
                'warning',
                stored_texts.text('dnssec.no_ds'),
                False,
                info=[stored_texts.text('dnssec.publish_ds')],
            )
        return result(
            'warning',
            stored_texts.text('dnssec.not_enabled'),
            False,
            info=[stored_texts.text('dnssec.enable_hint')],
        )

    except Exception as e:
        logger.error(f"Error checking DNSSEC for {domain}: {e}")
        return result('unknown', stored_texts.text('dnssec.failed'), None)


async def _host_address_validated(host: str) -> Optional[bool]:
    for rtype in ('A', 'AAAA'):
        try:
            answer = await resolve_dnssec_with_fallback(host, rtype, timeout=5)
        except Exception:
            return None
        if answer.rcode != dns.rcode.NOERROR:
            return None
        if answer.records:
            return answer.authenticated
    return None


MAX_DANE_MX_HOSTS = 10


async def check_tlsa_record(domain: str) -> Dict[str, Any]:
    from app.services import dane

    try:
        null_mx = False
        mx_validated = False
        mx_lookup_failed = False
        hosts = {}
        try:
            mx_answer = await resolve_dnssec_with_fallback(domain, 'MX', timeout=5)
            if mx_answer.rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                mx_lookup_failed = True
            elif mx_answer.rcode == dns.rcode.NOERROR:
                mx_validated = mx_answer.authenticated
                for r in mx_answer.records:
                    exchange = str(getattr(r, 'exchange', '') or '').rstrip('.').strip()
                    if not exchange:
                        null_mx = True
                        continue
                    preference = getattr(r, 'preference', 0)
                    hosts[exchange] = min(hosts.get(exchange, preference), preference)
        except Exception:
            mx_lookup_failed = True
        mx_hosts = sorted(hosts)
        by_preference = sorted(hosts, key=lambda h: (hosts[h], h))
        checked_hosts = sorted(by_preference[:MAX_DANE_MX_HOSTS])
        not_checked = sorted(by_preference[MAX_DANE_MX_HOSTS:])
        not_checked_warnings = [
            stored_texts.text('tlsa.not_checked', ", ".join(not_checked), MAX_DANE_MX_HOSTS)
        ] if not_checked else []

        if not mx_hosts:
            if null_mx:
                message = stored_texts.text('tlsa.null_mx')
            elif mx_lookup_failed:
                message = stored_texts.text('tlsa.mx_lookup_failed')
            else:
                message = stored_texts.text('tlsa.no_mx')
            return {
                'status': 'unknown',
                'message': message,
                'record': None,
                'records': [],
                'mx_hosts': [],
                'warnings': [],
            }

        async def check_host(host):
            try:
                tlsa_answer = await resolve_dnssec_with_fallback(f"_25._tcp.{host}", 'TLSA', timeout=5)
            except Exception:
                return None
            if tlsa_answer.rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return None

            host_records = []
            for rdata in tlsa_answer.records:
                usage = getattr(rdata, 'usage', None)
                selector = getattr(rdata, 'selector', None)
                mtype = getattr(rdata, 'mtype', None)
                cert = getattr(rdata, 'cert', b'')
                cert_hex = cert.hex() if isinstance(cert, (bytes, bytearray)) else str(cert)
                host_records.append({
                    'host': host,
                    'usage': usage,
                    'selector': selector,
                    'matching_type': mtype,
                    'certificate': cert_hex,
                    'record': f"{usage} {selector} {mtype} {cert_hex}",
                })
            if not host_records:
                return [], None

            host_result = {
                'host': host,
                'tlsa_validated': tlsa_answer.authenticated,
                'address_validated': await _host_address_validated(host),
                'certificate': 'not_verifiable',
            }
            if any(r['usage'] == dane.USAGE_DANE_EE for r in host_records):
                try:
                    certificate = await _fetch_mx_certificate(host)
                except dane.ProbeBusy as e:
                    host_result['certificate'] = 'busy'
                    host_result['certificate_error'] = str(e)
                except Exception as e:
                    host_result['certificate'] = 'unreachable'
                    host_result['certificate_error'] = str(e)
                else:
                    host_result['certificate'] = (
                        'match' if any(dane.matches_certificate(r, certificate) for r in host_records)
                        else 'mismatch'
                    )
            return host_records, host_result

        all_records = []
        hosts_with_tlsa = []
        lookup_failed = []
        host_results = []
        outcomes = await asyncio.gather(*(check_host(host) for host in checked_hosts))
        for host, outcome in zip(checked_hosts, outcomes):
            if outcome is None:
                lookup_failed.append(host)
                continue
            host_records, host_result = outcome
            if host_records:
                hosts_with_tlsa.append(host)
                all_records.extend(host_records)
                host_results.append(host_result)

        if not all_records:
            if lookup_failed:
                return {
                    'status': 'unknown',
                    'message': stored_texts.text('tlsa.lookup_failed', ", ".join(lookup_failed)),
                    'record': None,
                    'records': [],
                    'mx_hosts': mx_hosts,
                    'not_checked': not_checked,
                    'warnings': not_checked_warnings,
                }
            if not_checked:
                message = stored_texts.text('tlsa.none_on_checked', len(checked_hosts))
            else:
                message = stored_texts.text('tlsa.none_published', ", ".join(mx_hosts))
            return {
                'status': 'warning',
                'message': message,
                'record': None,
                'absent': not not_checked,
                'records': [],
                'mx_hosts': mx_hosts,
                'not_checked': not_checked,
                'warnings': not_checked_warnings + [stored_texts.text('tlsa.optional')],
            }

        warnings = list(not_checked_warnings)
        info = []
        missing = [h for h in checked_hosts if h not in hosts_with_tlsa and h not in lookup_failed]
        if missing:
            warnings.append(stored_texts.text('tlsa.missing', ", ".join(missing)))
        if lookup_failed:
            warnings.append(stored_texts.text('tlsa.lookup_failed_some', ", ".join(lookup_failed)))
        if not any(r['usage'] == 3 and r['selector'] == 1 and r['matching_type'] == 1
                   for r in all_records):
            warnings.append(stored_texts.text('tlsa.not_311'))

        not_validated = []
        if not mx_validated:
            not_validated.append(stored_texts.text('tlsa.unvalidated_mx', domain))
        for host_result in host_results:
            if not host_result['tlsa_validated']:
                not_validated.append(stored_texts.text('tlsa.unvalidated_tlsa', host_result["host"]))
            if host_result['address_validated'] is False:
                not_validated.append(stored_texts.text('tlsa.unvalidated_address', host_result["host"]))
        dane_active = not not_validated
        if not dane_active:
            warnings.append(stored_texts.text('tlsa.not_validated', not_validated))

        certificate_lines = {
            'match': 'tlsa.cert_match',
            'mismatch': 'tlsa.cert_mismatch',
            'unreachable': 'tlsa.cert_unreachable',
            'not_verifiable': 'tlsa.cert_not_verifiable',
            'busy': 'tlsa.cert_busy',
        }
        for host_result in host_results:
            info.append(stored_texts.text(certificate_lines[host_result["certificate"]], host_result["host"]))

        mismatched = [r['host'] for r in host_results if r['certificate'] == 'mismatch']
        matched = [r['host'] for r in host_results if r['certificate'] == 'match']

        if mismatched and dane_active:
            status = 'error'
            message = stored_texts.text('tlsa.mismatch_active', ", ".join(mismatched))
        elif mismatched:
            status = 'warning'
            message = stored_texts.text('tlsa.mismatch_inactive', ", ".join(mismatched))
        elif not dane_active:
            status = 'warning'
            message = stored_texts.text('tlsa.unvalidated')
        else:
            status = 'success' if not warnings else 'warning'
            if len(matched) == len(host_results):
                message = stored_texts.text('tlsa.active', len(matched), count=len(matched))
            else:
                message = stored_texts.text('tlsa.active_partial')

        return {
            'status': status,
            'message': message,
            'record': ' | '.join(sorted(r['record'] for r in all_records)),
            'records': all_records,
            'mx_hosts': mx_hosts,
            'hosts': host_results,
            'dane_active': dane_active,
            'certificate_mismatch': mismatched if dane_active else [],
            'not_checked': not_checked,
            'warnings': warnings,
            'info': info,
        }

    except Exception as e:
        logger.error(f"Error checking TLSA for {domain}: {e}")
        return {
            'status': 'error',
            'message': stored_texts.text('tlsa.failed'),
            'record': None,
            'records': [],
            'mx_hosts': [],
            'warnings': [],
        }


MTA_STS_POLICY_TIMEOUT = 10
MTA_STS_POLICY_MAX_BYTES = 64 * 1024


async def _fetch_mta_sts_policy(domain: str) -> str:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        async with asyncio.timeout(MTA_STS_POLICY_TIMEOUT):
            async with httpx.AsyncClient(timeout=MTA_STS_POLICY_TIMEOUT,
                                         follow_redirects=False, verify=True) as client:
                async with client.stream("GET", url,
                                         headers={"Accept-Encoding": "identity"}) as response:
                    response.raise_for_status()
                    encoding = response.headers.get("content-encoding", "identity").strip().lower()
                    if encoding not in ("", "identity"):
                        raise ValueError("policy file is compressed")
                    length = response.headers.get("content-length")
                    if length and length.isdigit() and int(length) > MTA_STS_POLICY_MAX_BYTES:
                        raise ValueError("policy file larger than expected")
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > MTA_STS_POLICY_MAX_BYTES:
                            raise ValueError("policy file larger than expected")
                        body.extend(chunk)
    except TimeoutError:
        raise ValueError("policy host took too long to answer") from None
    return bytes(body).decode("utf-8", errors="replace")


def _parse_mta_sts_policy(text: str) -> Dict[str, Any]:
    policy: Dict[str, Any] = {'mx': []}
    for line in text.replace('\r\n', '\n').split('\n'):
        line = line.strip()
        if not line or ':' not in line:
            continue
        key, _, value = line.partition(':')
        key = key.strip().lower()
        value = value.strip()
        if key == 'mx':
            policy['mx'].append(value)
        elif key in ('version', 'mode', 'max_age'):
            policy[key] = value
    return policy


def _mx_matches_policy(mx_host: str, patterns: List[str]) -> bool:
    host = mx_host.lower().rstrip('.')
    for pattern in patterns:
        pat = pattern.lower().rstrip('.')
        if pat.startswith('*.'):
            suffix = pat[1:]
            if host.endswith(suffix) and '.' not in host[:-len(suffix)]:
                return True
        elif host == pat:
            return True
    return False


async def check_mta_sts_record(domain: str) -> Dict[str, Any]:
    try:
        sts_records = []
        try:
            answers = await resolve_dns_with_fallback(f'_mta-sts.{domain}', 'TXT', timeout=5)
            for rdata in answers:
                txt = ''.join(
                    s.decode() if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, 'strings', [])
                ) or str(rdata).strip('"')
                if txt.lower().startswith('v=stsv1'):
                    sts_records.append(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except Exception as e:
            logger.error("Could not check MTA-STS record for %s: %s", domain, e)
            return {
                'status': 'unknown',
                'message': stored_texts.text('mta_sts.lookup_failed'),
                'record': None,
                'warnings': [],
            }

        if not sts_records:
            return {
                'status': 'warning',
                'message': stored_texts.text('mta_sts.not_published'),
                'record': None,
                'absent': True,
                'warnings': [],
                'info': [stored_texts.text('mta_sts.publish_hint', domain)],
            }

        if len(sts_records) > 1:
            return {
                'status': 'error',
                'message': stored_texts.text('mta_sts.multiple', len(sts_records)),
                'record': '; '.join(sts_records),
                'warnings': [],
            }

        record = sts_records[0]
        id_match = re.search(r'id\s*=\s*([^;\s]+)', record)
        policy_id = id_match.group(1) if id_match else None

        try:
            policy_text = await _fetch_mta_sts_policy(domain)
        except Exception as e:
            logger.error("Could not fetch MTA-STS policy for %s: %s", domain, e)
            return {
                'status': 'error',
                'message': stored_texts.text('mta_sts.policy_unreachable'),
                'record': record,
                'warnings': [stored_texts.text('mta_sts.policy_unreachable_hint')],
            }

        policy = _parse_mta_sts_policy(policy_text)
        warnings = []
        info = []
        mode = (policy.get('mode') or '').lower()

        if (policy.get('version') or '').upper() != 'STSV1':
            return {
                'status': 'error',
                'message': stored_texts.text('mta_sts.no_version'),
                'record': record,
                'warnings': [],
            }
        if mode not in ('enforce', 'testing', 'none'):
            return {
                'status': 'error',
                'message': stored_texts.text('mta_sts.bad_mode', repr(policy.get("mode"))),
                'record': record,
                'warnings': [],
            }

        info.append(stored_texts.text('mta_sts.mode', mode))
        if policy_id:
            info.append(stored_texts.text('mta_sts.policy_id', policy_id))
        if policy.get('max_age'):
            info.append(stored_texts.text('mta_sts.max_age', policy["max_age"]))
        if policy['mx']:
            info.append(stored_texts.text('mta_sts.policy_mx', ', '.join(policy['mx'])))

        unmatched = []
        try:
            mx_answers = await resolve_dns_with_fallback(domain, 'MX', timeout=5)
            mx_hosts = sorted({
                str(getattr(r, 'exchange', '') or '').rstrip('.').strip()
                for r in mx_answers
            } - {''})
            unmatched = [h for h in mx_hosts if not _mx_matches_policy(h, policy['mx'])]
        except Exception:
            mx_hosts = []

        if unmatched:
            missing = ', '.join(unmatched)
            if mode == 'enforce':
                return {
                    'status': 'error',
                    'message': stored_texts.text('mta_sts.mx_not_covered_enforced', missing),
                    'record': record,
                    'warnings': [],
                    'info': info,
                }
            warnings.append(stored_texts.text('mta_sts.mx_not_covered', missing))

        if mode == 'enforce':
            status = 'success' if not warnings else 'warning'
            message = stored_texts.text('mta_sts.enforced')
        elif mode == 'testing':
            status = 'warning'
            message = stored_texts.text('mta_sts.testing')
        else:
            status = 'warning'
            message = stored_texts.text('mta_sts.mode_none')

        return {
            'status': status,
            'message': message,
            'record': record,
            'warnings': warnings,
            'info': info,
        }

    except Exception as e:
        logger.error(f"Error checking MTA-STS for {domain}: {e}")
        return {
            'status': 'unknown',
            'message': stored_texts.text('mta_sts.failed'),
            'record': None,
            'warnings': [],
        }


_TLS_RPT_VERSION = re.compile(r'^v\s*=\s*tlsrptv1\s*(;|$)', re.IGNORECASE)


def parse_tls_rpt_record(record: str) -> Dict[str, Any]:
    rua = None
    for part in record.split(';'):
        key, sep, value = part.partition('=')
        if sep and key.strip().lower() == 'rua':
            rua = value
            break
    uris = [u.strip() for u in (rua or '').split(',') if u.strip()]
    supported = [u for u in uris if re.match(r'^(mailto:\S+@\S+|https://\S+)$', u, re.IGNORECASE)]
    return {
        'report_uris': supported,
        'unsupported_uris': [u for u in uris if u not in supported],
    }


async def check_tls_rpt_record(domain: str) -> Dict[str, Any]:
    try:
        records = []
        try:
            answers = await resolve_dns_with_fallback(f'_smtp._tls.{domain}', 'TXT', timeout=5)
            for rdata in answers:
                txt = ''.join(
                    s.decode() if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, 'strings', [])
                ) or str(rdata).strip('"')
                if _TLS_RPT_VERSION.match(txt.strip()):
                    records.append(txt.strip())
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass

        if not records:
            return {
                'status': 'warning',
                'message': stored_texts.text('tls_rpt.not_published'),
                'record': None,
                'absent': True,
                'report_uris': [],
                'warnings': [],
                'info': [stored_texts.text('tls_rpt.publish_hint', domain)],
            }

        if len(records) > 1:
            return {
                'status': 'error',
                'message': stored_texts.text('tls_rpt.multiple', len(records)),
                'record': '; '.join(records),
                'report_uris': [],
                'warnings': [],
            }

        record = records[0]
        parsed = parse_tls_rpt_record(record)
        warnings = [stored_texts.text('tls_rpt.unsupported_uri', uri)
                    for uri in parsed['unsupported_uris']]

        if not parsed['report_uris']:
            return {
                'status': 'error',
                'message': stored_texts.text('tls_rpt.no_rua'),
                'record': record,
                'report_uris': [],
                'warnings': warnings,
            }

        return {
            'status': 'success',
            'message': stored_texts.text('tls_rpt.configured'),
            'record': record,
            'report_uris': parsed['report_uris'],
            'warnings': warnings,
        }

    except Exception as e:
        logger.error(f"Error checking TLS-RPT for {domain}: {e}")
        return {
            'status': 'unknown',
            'message': stored_texts.text('tls_rpt.failed'),
            'record': None,
            'report_uris': [],
            'warnings': [],
        }


async def check_mx_record(domain: str) -> Dict[str, Any]:
    try:
        answers = await resolve_dns_with_fallback(domain, 'MX', timeout=5)
        servers = sorted({(r.preference, str(r.exchange).rstrip('.').lower()) for r in answers})
        return {'record': ', '.join(f"{preference} {host or '.'}" for preference, host in servers)}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {'record': None, 'absent': True}
    except Exception as e:
        logger.error(f"Error checking MX for {domain}: {e}")
        return {'record': None}


async def check_domain_dns(domain: str, spf_source_ips: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    try:
        (spf_result, dkim_result, dmarc_result, dnssec_result, tlsa_result, mta_sts_result,
         tls_rpt_result, mx_result) = await asyncio.gather(
            check_spf_record(domain, spf_source_ips),
            check_dkim_record(domain),
            check_dmarc_record(domain),
            check_dnssec_record(domain),
            check_tlsa_record(domain),
            check_mta_sts_record(domain),
            check_tls_rpt_record(domain),
            check_mx_record(domain)
        )

        return {
            'domain': domain,
            'spf': spf_result,
            'dkim': dkim_result,
            'dmarc': dmarc_result,
            'dnssec': dnssec_result,
            'tlsa': tlsa_result,
            'mta_sts': mta_sts_result,
            'tls_rpt': tls_rpt_result,
            'mx': mx_result,
            'checked_at': format_datetime_for_api(datetime.now(timezone.utc))
        }
        
    except Exception as e:
        logger.error(f"Error checking DNS for {domain}: {e}")
        return {
            'domain': domain,
            'error': 'Unable to check DNS. Check the application logs.',
            'checked_at': format_datetime_for_api(datetime.now(timezone.utc))
        }


DNS_FULL_CHECK_KEY = 'dns_last_full_check'


def _last_full_dns_check(db: Session) -> Optional[datetime]:
    stored = db.query(SystemSetting.value).filter(SystemSetting.key == DNS_FULL_CHECK_KEY).scalar()
    if stored:
        try:
            return datetime.fromisoformat(stored)
        except ValueError:
            logger.warning(f"Ignoring an unreadable {DNS_FULL_CHECK_KEY}: {stored!r}")
    # Without this, rows from before the time had its own key show no last full check after an upgrade
    last = db.query(DomainDNSCheck.checked_at).filter(
        DomainDNSCheck.is_full_check == True
    ).order_by(DomainDNSCheck.checked_at.desc()).first()
    return last[0] if last else None


def _mailcow_created(value):
    if not value or not isinstance(value, str):
        return value
    try:
        wall = datetime.strptime(value.strip(), '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return value
    return format_datetime_for_api(local_wall_time_to_utc_naive(wall))


def _build_domain_list_worker(domains):
    with get_db_context() as db:
        last_check = _last_full_dns_check(db)
        
        if not domains:
            return {
                'domains': [],
                'total': 0,
                'active': 0,
                'last_dns_check': format_datetime_for_api(last_check) if last_check else None
            }
        
        alias_domain_map = get_alias_domain_map(db)

        result_domains = []
        for domain_data in domains:
            domain_name = domain_data.get('domain_name')
            if not domain_name:
                continue
            
            dns_checks = get_cached_dns_check(db, domain_name)

            alias_entries = [
                {
                    'domain_name': alias_name,
                    'dns_checks': get_cached_dns_check(db, alias_name) or {},
                }
                for alias_name in aliases_of_domain(domain_name, alias_domain_map)
            ]
            
            result_domains.append({
                'domain_name': domain_name,
                'active': domain_data.get('active', 0) == 1,
                'mboxes_in_domain': domain_data.get('mboxes_in_domain', 0),
                'mboxes_left': domain_data.get('mboxes_left', 0),
                'max_num_mboxes_for_domain': domain_data.get('max_num_mboxes_for_domain', 0),
                'aliases_in_domain': domain_data.get('aliases_in_domain', 0),
                'aliases_left': domain_data.get('aliases_left', 0),
                'max_num_aliases_for_domain': domain_data.get('max_num_aliases_for_domain', 0),
                'created': _mailcow_created(domain_data.get('created')),
                'bytes_total': domain_data.get('bytes_total', 0),
                'msgs_total': domain_data.get('msgs_total', 0),
                'quota_used_in_domain': domain_data.get('quota_used_in_domain', '0'),
                'max_quota_for_domain': domain_data.get('max_quota_for_domain', 0),
                'backupmx': domain_data.get('backupmx', 0) == 1,
                'relay_all_recipients': domain_data.get('relay_all_recipients', 0) == 1,
                'relay_unknown_only': domain_data.get('relay_unknown_only', 0) == 1,
                'dns_checks': dns_checks or {},
                'alias_domains': alias_entries
            })
        
        active_count = sum(1 for d in result_domains if d.get('active'))
        
        return {
            'domains': result_domains,
            'total': len(result_domains),
            'active': active_count,
            'last_dns_check': format_datetime_for_api(last_check) if last_check else None
        }


async def load_domains_with_dns():
    try:
        domains = await mailcow_api.get_domains()

        return await asyncio.to_thread(_build_domain_list_worker, domains)

    except Exception as e:
        logger.error(f"Error fetching domains: {e}")
        raise internal_error(e)


def _shown_dns_checks(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {**entry, 'dns_checks': stored_texts.render_checks(entry['dns_checks'])}


@router.get("/domains/all", response_model=None, responses=documented(m.DomainsResponse, errors={500: None, 502: None}))
async def get_all_domains_with_dns():
    """Get all domains with cached DNS checks"""
    response = await load_domains_with_dns()
    return {**response, 'domains': [
        {**_shown_dns_checks(domain), 'alias_domains': [_shown_dns_checks(alias) for alias in domain['alias_domains']]}
        for domain in response['domains']
    ]}


def _require_domain_name(domain: str) -> None:
    if not is_valid_domain_name(domain):
        raise HTTPException(status_code=400, detail=i18n.t("Invalid domain name"))


def _record_value(check: Optional[Dict[str, Any]]) -> Optional[str]:
    if not isinstance(check, dict):
        return None
    value = check.get('record') or check.get('published')
    return value.strip() if isinstance(value, str) and value.strip() else None


def _definitely_absent(check: Optional[Dict[str, Any]]) -> bool:
    return isinstance(check, dict) and check.get('absent') is True


_REMOVED = i18n.mark('(removed)')
_NONE = i18n.mark('(none)')
_VALIDATED = i18n.mark('validated')
_NOT_VALIDATED = i18n.mark('not validated')
_DANE_MATCHED = i18n.mark('TLSA record matched the certificate')
_DANE_MISMATCH = i18n.mark('TLSA record does not match the certificate of {0}')
_CHANGE_WORDS = frozenset({_REMOVED, _NONE, _VALIDATED, _NOT_VALIDATED, _DANE_MATCHED})


def _stored_change_value(value):
    return {"mark": value} if isinstance(value, str) and value in _CHANGE_WORDS else value


def _stored_change(change: Dict[str, str]) -> Dict[str, Any]:
    now = (stored_texts.text('dane.mismatch', change['hosts']) if 'hosts' in change
           else _stored_change_value(change['new']))
    return {'type': change['type'], 'before': _stored_change_value(change['old']), 'now': now}


_COMPARED_RECORDS = {
    'mx': 'MX',
    'spf': 'SPF',
    'dkim': 'DKIM',
    'dmarc': 'DMARC',
    'tlsa': 'TLSA (DANE)',
    'mta_sts': 'MTA-STS',
    'tls_rpt': 'TLS-RPT',
}
_DNSSEC_VALIDATED = {'success': True, 'warning': False, 'error': False}


def _some_hosts_unanswered(tlsa: Optional[Dict[str, Any]]) -> bool:
    warnings = (tlsa.get('warnings') if isinstance(tlsa, dict) else None) or []
    return any(isinstance(w, dict) and w.get('code') == 'tlsa.lookup_failed_some' for w in warnings)


def _definite_records(checks: Dict[str, Any]) -> Dict[str, Any]:
    records = {}
    for key in _COMPARED_RECORDS:
        if key == 'tlsa' and _some_hosts_unanswered(checks.get(key)):
            continue
        value = _record_value(checks.get(key))
        if value or _definitely_absent(checks.get(key)):
            records[key] = value
    dnssec = checks.get('dnssec')
    if isinstance(dnssec, dict) and dnssec.get('status') in _DNSSEC_VALIDATED:
        records['dnssec'] = _DNSSEC_VALIDATED[dnssec['status']]
    return records


def _known_records(stored: Optional[DomainDNSCheck]) -> Dict[str, Any]:
    checks = {key: getattr(stored, f'{key}_check', None) for key in (*_COMPARED_RECORDS, 'dnssec')}
    return {**(getattr(stored, 'last_known_records', None) or {}), **_definite_records(checks)}


def detect_dns_changes(previous: Optional[DomainDNSCheck],
                       dns_data: Dict[str, Any]) -> List[Dict[str, str]]:
    if not previous:
        return []

    known = _known_records(previous)
    found = _definite_records(dns_data)
    changes = []
    for key, label in _COMPARED_RECORDS.items():
        if key in known and key in found and known[key] != found[key]:
            changes.append({'type': label, 'old': known[key] or _NONE, 'new': found[key] or _REMOVED})

    if known.get('dnssec') is True and found.get('dnssec') is False:
        old_dnssec = getattr(previous, 'dnssec_check', None) or {}
        old_message = old_dnssec.get('message') if old_dnssec.get('status') == 'success' else None
        changes.append({'type': 'DNSSEC', 'old': old_message or _VALIDATED,
                        'new': dns_data['dnssec'].get('message') or _NOT_VALIDATED})

    old_tlsa = getattr(previous, 'tlsa_check', None)
    new_tlsa = dns_data.get('tlsa')
    if isinstance(new_tlsa, dict):
        old_mismatch = set(old_tlsa.get('certificate_mismatch') or []) if isinstance(old_tlsa, dict) else set()
        new_mismatch = [h for h in new_tlsa.get('certificate_mismatch') or [] if h not in old_mismatch]
        if new_mismatch:
            hosts = ", ".join(new_mismatch)
            changes.append({'type': 'DANE', 'old': _DANE_MATCHED,
                            'new': _DANE_MISMATCH.format(hosts), 'hosts': hosts})
    return changes


def notify_dns_changes(domain_name: str, changes: List[Dict[str, str]]) -> None:
    if not changes:
        return
    from ..services import stored_alerts
    stored = [_stored_change(change) for change in changes]
    stored_alerts.record_dns_change(domain_name, stored)
    try:
        from ..services.app_address import page_link, with_link
        from ..services.notification_service import notify
        from ..services import email_layout as layout

        types = ', '.join(c['type'] for c in changes)
        link = page_link('domains')
        with i18n.speaking(i18n.system_language()):
            subject = i18n.t("DNS records changed for {0}: {1}", domain_name, types)
            advice = i18n.t(
                "If you did not expect this, check the domain at your DNS provider. "
                "If mailcow generated new values (for example a new DKIM key), update "
                "the records at your registrar so mail keeps authenticating."
            )
            footer = i18n.t("DNS change alerts are on in Settings, Notifications.")
            shown = [(change['type'], stored_texts.render(change['before']), stored_texts.render(change['now']))
                     for change in stored]
            before_label, now_label = i18n.t("before:"), i18n.t("now:")
            width = max(len(before_label), len(now_label))
            lines = [
                i18n.t("The following DNS records changed for {0}:", domain_name),
                "",
            ]
            for kind, old, new in shown:
                lines.append(f"{kind}")
                lines.append(f"  {before_label.ljust(width)} {old}")
                lines.append(f"  {now_label.ljust(width)} {new}")
                lines.append("")
            lines.append(advice)
            lines += ["", footer]
            html = layout.render(
                title=i18n.t("DNS records changed for {0}", domain_name), topic='DNS', tone='warn',
                intro=i18n.tn(len(changes), "{0} record changed: {1}.", "{0} records changed: {1}.",
                              len(changes), types),
                blocks=[layout.panel(kind, layout.table(
                    ['', 'Value'],
                    [[i18n.t('Before'), layout.mono(old, wrap=56)],
                     [i18n.t('Now'), layout.mono(new, wrap=56)]], head=False))
                    for kind, old, new in shown] + [layout.banner('warn', i18n.t('What to do'), advice)],
                link=link, footer=footer)
        notify(subject, with_link("\n".join(lines), link), html_content=html, alert_type="dns_changes")
        logger.info(f"DNS change alert sent for {domain_name}: {types}")
    except Exception as e:
        logger.error(f"Could not send DNS change alert for {domain_name}: {e}")


def store_dns_check_worker(domain_name, dns_data, is_full_check):
    with get_db_context() as db:
        save_dns_check_to_db(db, domain_name, dns_data, is_full_check=is_full_check)


def _load_alias_map_for_dns_checks():
    with get_db_context() as db:
        return get_alias_domain_map(db)


def save_dns_check_to_db(db: Session, domain_name: str, dns_data: Dict[str, Any], is_full_check: bool = False):
    try:
        checked_at = datetime.now(timezone.utc)

        existing = db.query(DomainDNSCheck).filter(
            DomainDNSCheck.domain_name == domain_name
        ).with_for_update().first()

        changes = []
        if settings.dns_change_alerts_enabled:
            try:
                changes = detect_dns_changes(existing, dns_data)
            except Exception as e:
                logger.error(f"Could not compare DNS records for {domain_name}: {e}")
        last_known_records = {**_known_records(existing), **_definite_records(dns_data)}

        if existing:
            existing.spf_check = dns_data.get('spf')
            existing.dkim_check = dns_data.get('dkim')
            existing.dmarc_check = dns_data.get('dmarc')
            existing.dnssec_check = dns_data.get('dnssec')
            existing.tlsa_check = dns_data.get('tlsa')
            existing.mta_sts_check = dns_data.get('mta_sts')
            existing.tls_rpt_check = dns_data.get('tls_rpt')
            existing.last_known_records = last_known_records
            existing.checked_at = checked_at
            existing.updated_at = checked_at
            existing.is_full_check = is_full_check
        else:
            new_check = DomainDNSCheck(
                domain_name=domain_name,
                spf_check=dns_data.get('spf'),
                dkim_check=dns_data.get('dkim'),
                dmarc_check=dns_data.get('dmarc'),
                dnssec_check=dns_data.get('dnssec'),
                tlsa_check=dns_data.get('tlsa'),
                mta_sts_check=dns_data.get('mta_sts'),
                tls_rpt_check=dns_data.get('tls_rpt'),
                last_known_records=last_known_records,
                checked_at=checked_at,
                is_full_check=is_full_check
            )
            db.add(new_check)

        if is_full_check:
            stamp = checked_at.replace(tzinfo=None)
            db.execute(pg_insert(SystemSetting).values(
                key=DNS_FULL_CHECK_KEY, value=stamp.isoformat(), updated_at=stamp,
            ).on_conflict_do_update(index_elements=['key'], set_={'value': stamp.isoformat(), 'updated_at': stamp}))

        db.commit()
        logger.info(f"Saved DNS check for {domain_name}")

        if changes:
            logger.warning(f"[DNS CHANGE] {domain_name}: {', '.join(c['type'] for c in changes)}")
            notify_dns_changes(domain_name, changes)
        
    except Exception as e:
        logger.error(f"Error saving DNS check for {domain_name}: {e}")
        db.rollback()
        raise


def _public_cached_dns_result(result):
    if not isinstance(result, dict):
        return result
    message = result.get('message')
    prefixes = (
        'Failed to check SPF:', 'Failed to check DKIM:',
        'Failed to check DMARC:', 'Failed to check TLSA:',
        'Could not check MTA-STS record:',
        'MTA-STS record exists but the policy file could not be fetched:',
        'MTA-STS check failed:',
    )
    if isinstance(message, str):
        for prefix in prefixes:
            if message.startswith(prefix):
                return {**result, 'message': prefix[:-1] + '. Check the application logs.'}
    return result


def get_cached_dns_check(db: Session, domain_name: str) -> Dict[str, Any]:
    try:
        cached = db.query(DomainDNSCheck).filter(
            DomainDNSCheck.domain_name == domain_name
        ).first()
        
        if cached:
            return {
                'spf': _public_cached_dns_result(cached.spf_check),
                'dkim': _public_cached_dns_result(cached.dkim_check),
                'dmarc': _public_cached_dns_result(cached.dmarc_check),
                'dnssec': _public_cached_dns_result(cached.dnssec_check),
                'tlsa': _public_cached_dns_result(cached.tlsa_check),
                'mta_sts': _public_cached_dns_result(cached.mta_sts_check),
                'tls_rpt': _public_cached_dns_result(cached.tls_rpt_check),
                'checked_at': format_datetime_for_api(cached.checked_at) if cached.checked_at else None
            }
        return None
        
    except Exception as e:
        logger.error(f"Error getting cached DNS for {domain_name}: {e}")
        return None


@router.post("/domains/check-all-dns", response_model=None, responses=documented(m.CheckAllResponse, description="Waits for every check to finish", errors={500: None, 502: None}))
async def check_all_domains_dns_manual():
    """Manually trigger DNS check for all active domains"""
    try:
        domains = await mailcow_api.get_domains()
        
        if not domains:
            return {
                'status': 'success',
                'message': 'No domains to check',
                'domains_checked': 0,
                'errors': []
            }
        
        active_domains = [d for d in domains if d.get('active', 0) == 1]

        checked_count = 0
        errors = []

        spf_source_ips = await get_spf_source_ips()

        names = [d.get('domain_name') for d in active_domains if d.get('domain_name')]
        alias_map = await asyncio.to_thread(_load_alias_map_for_dns_checks)
        names.extend(a for a in sorted(alias_map.keys()) if a not in names)

        for domain_name in names:

            try:
                dns_data = await check_domain_dns(domain_name, spf_source_ips)
                await asyncio.to_thread(store_dns_check_worker, domain_name, dns_data, True)
                checked_count += 1
            except Exception as e:
                logger.error("DNS check failed for %s: %s", domain_name, e)
                errors.append(i18n.t("{0}: DNS check failed. Check the application logs.", domain_name))
        
        status = 'success' if checked_count == len(names) else 'partial'
        
        return {
            'status': status,
            'message': f'Checked {checked_count} domains',
            'domains_checked': checked_count,
            'errors': errors
        }
        
    except Exception as e:
        logger.error(f"Error in manual DNS check: {e}")
        raise internal_error(e)


@router.post("/domains/{domain}/check-dns", response_model=None, responses=documented(m.CheckOneResponse, errors={400: None, 500: None}))
async def check_single_domain_dns_manual(domain: str):
    """Manually trigger DNS check for a single domain"""
    _require_domain_name(domain)
    try:
        dns_data = await check_domain_dns(domain)
        await asyncio.to_thread(store_dns_check_worker, domain, dns_data, False)
        dns_data.pop('mx', None)
        
        return {
            'status': 'success',
            'message': f'DNS checked for {domain}',
            'data': stored_texts.render_checks(dns_data)
        }
        
    except Exception as e:
        logger.error(f"Error checking DNS for {domain}: {e}")
        raise internal_error(e)
