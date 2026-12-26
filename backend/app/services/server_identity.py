import asyncio
import concurrent.futures
import ipaddress
import json
import logging
import math
import socket
import ssl
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse

import dns.resolver
import dns.reversename
from cryptography import x509
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..config import settings
from ..database import get_db_context
from ..mailcow_api import mailcow_api
from ..models import SystemSetting
from ..utils import format_datetime_for_api
from . import dns_resolver
from .dane import _pick_addresses

logger = logging.getLogger(__name__)

SERVER_IDENTITY_KEY = 'server_identity'

SMTPS_PORT = 465
PROBE_TIMEOUT = 5
PROBE_TOTAL_SECONDS = 20
ADDRESSES_TOTAL_SECONDS = 35
REVERSE_DNS_TOTAL_SECONDS = 25
PROBE_GRACE_SECONDS = 5

WARN_BEFORE_END = timedelta(days=15)
WARN_LIFETIME_PART = 6

_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix='certificate-probe')


def _public_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return address if address.is_global and not address.is_multicast else None


async def _server_addresses() -> list:
    try:
        reported = await asyncio.wait_for(mailcow_api.get_status_host_addresses(), ADDRESSES_TOTAL_SECONDS)
    except Exception as e:
        logger.warning(f"[SERVER] Could not read the server's addresses: {str(e) or type(e).__name__}")
        return []
    return [address for address in map(_public_address, reported) if address]


def _step_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('the server took too long to answer')
    return min(PROBE_TIMEOUT, remaining)


def _fetch_certificate_sync(targets: List[str], server_name: str, deadline: float) -> Optional[bytes]:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for target in targets:
        try:
            infos = _pick_addresses(socket.getaddrinfo(target, SMTPS_PORT, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as e:
            logger.info(f"[SERVER] Could not resolve {target}: {e}")
            continue
        for family, socktype, proto, _, address in infos:
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(_step_timeout(deadline))
                    sock.connect(address)
                    sock.settimeout(_step_timeout(deadline))
                    with context.wrap_socket(sock, server_hostname=server_name) as tls:
                        certificate = tls.getpeercert(binary_form=True)
                if certificate:
                    return certificate
            except (OSError, ValueError) as e:
                logger.info(f"[SERVER] No certificate from {address[0]} on port {SMTPS_PORT}: {e}")
    return None


async def _certificate_dates(server_name: Optional[str], addresses: list) -> Dict[str, Optional[str]]:
    unknown = {'valid_from': None, 'expires_at': None}
    if not server_name:
        return unknown
    targets = [server_name] + [str(a) for a in addresses]
    try:
        future = _executor.submit(_fetch_certificate_sync, targets, server_name,
                                  time.monotonic() + PROBE_TOTAL_SECONDS)
        der = await asyncio.wait_for(asyncio.wrap_future(future), PROBE_TOTAL_SECONDS + PROBE_GRACE_SECONDS)
        if der is None:
            return unknown
        certificate = x509.load_der_x509_certificate(der)
        return {'valid_from': format_datetime_for_api(certificate.not_valid_before_utc),
                'expires_at': format_datetime_for_api(certificate.not_valid_after_utc)}
    except Exception as e:
        logger.warning(f"[SERVER] Could not read the server's certificate: {str(e) or type(e).__name__}")
        return unknown


async def _lookup(name: str, rdtype: str) -> Optional[list]:
    try:
        return list(await dns_resolver.resolve(name, rdtype))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as e:
        logger.info(f"[SERVER] Could not look up {rdtype} {name}: {e}")
        return None


async def _reverse_name(address) -> Dict[str, Optional[str]]:
    answer = await _lookup(dns.reversename.from_address(str(address)).to_text(), 'PTR')
    if answer is None:
        return {'status': 'unknown', 'name': None}
    if not answer:
        return {'status': 'missing', 'name': None}
    names = sorted({record.target.to_text(omit_final_dot=True).lower() for record in answer})
    failed = False
    for name in names:
        records = await _lookup(name, 'A' if address.version == 4 else 'AAAA')
        if records is None:
            failed = True
        elif any(ipaddress.ip_address(record.address) == address for record in records):
            return {'status': 'ok', 'name': name}
    return {'status': 'unknown' if failed else 'mismatch', 'name': names[0]}


async def _reverse_dns(address) -> Dict[str, Optional[str]]:
    try:
        found = await asyncio.wait_for(_reverse_name(address), REVERSE_DNS_TOTAL_SECONDS)
    except Exception as e:
        logger.warning(f"[SERVER] Could not check the reverse DNS of {address}: {str(e) or type(e).__name__}")
        found = {'status': 'unknown', 'name': None}
    return {'address': str(address), **found}


def store_server_identity(mailcow_url: str, certificate: Dict, reverse_dns: Optional[List[Dict]]) -> None:
    if not settings.is_feature_enabled('domains'):
        return
    value = json.dumps({'mailcow_url': mailcow_url, 'certificate': certificate, 'reverse_dns': reverse_dns})
    now = datetime.utcnow()
    with get_db_context() as db:
        db.execute(pg_insert(SystemSetting).values(key=SERVER_IDENTITY_KEY, value=value, updated_at=now)
                   .on_conflict_do_update(index_elements=['key'], set_={'value': value, 'updated_at': now}))


async def check_server_identity() -> None:
    mailcow_url = settings.mailcow_url
    addresses = await _server_addresses()
    reverse_dns_on = settings.domain_spf_source_server_ip
    certificate, *reverse_dns = await asyncio.gather(
        _certificate_dates(urlparse(mailcow_url).hostname, addresses),
        *map(_reverse_dns, addresses if reverse_dns_on else []))
    await asyncio.to_thread(store_server_identity, mailcow_url, certificate, reverse_dns if reverse_dns_on else None)


def _certificate_state(certificate: Dict, now: datetime) -> Dict:
    if not certificate['expires_at']:
        return {'status': 'unknown', 'expires_at': None, 'days_left': None}
    start, end = (datetime.fromisoformat(certificate[k].replace('Z', '+00:00')) for k in ('valid_from', 'expires_at'))
    left = end - now
    if left <= timedelta(0):
        status = 'expired'
    elif left < min((end - start) / WARN_LIFETIME_PART, WARN_BEFORE_END):
        status = 'expiring'
    else:
        status = 'ok'
    return {'status': status, 'expires_at': certificate['expires_at'],
            'days_left': max(0, math.ceil(left / timedelta(days=1)))}


def load_server_identity() -> Dict:
    if settings.is_feature_enabled('domains'):
        with get_db_context() as db:
            row = db.get(SystemSetting, SERVER_IDENTITY_KEY)
            stored = json.loads(row.value) if row else None
        if stored and stored['mailcow_url'] == settings.mailcow_url:
            return {'certificate': _certificate_state(stored['certificate'], datetime.now(timezone.utc)),
                    'reverse_dns': stored['reverse_dns'] if settings.domain_spf_source_server_ip else None}
    return {'certificate': None, 'reverse_dns': None}
