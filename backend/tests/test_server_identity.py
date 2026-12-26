import asyncio
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from app.config import settings
from app.services import dns_resolver, server_identity
from app.services.feature_data import FEATURE_KEYS
from test_dane_probe import _certificate

NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
DAY = timedelta(days=1)
IPV4, IPV6 = '8.8.4.4', '2001:4860:4860::8844'
PTR4, PTR6 = '4.4.8.8.in-addr.arpa.', '4.4.8.8' + '.0' * 16 + '.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.'
FAILED = RuntimeError('All DNS resolvers failed')


@pytest.fixture
def stored(monkeypatch):
    rows = []
    monkeypatch.setattr(server_identity, 'store_server_identity', lambda *row: rows.append(row))
    monkeypatch.setattr(settings._inner, 'mailcow_url', 'https://mail.example.com')
    monkeypatch.setattr(settings._inner, 'domain_spf_source_server_ip', True)
    return rows


def _reported(monkeypatch, *addresses):
    monkeypatch.setattr(server_identity.mailcow_api, 'get_status_host_addresses', AsyncMock(return_value=list(addresses)))


def _dns(monkeypatch, records):
    asked = []

    async def resolve(name, rdtype='A', timeout=5):
        asked.append((name, rdtype))
        answer = records.get((name, rdtype), dns.resolver.NXDOMAIN())
        if isinstance(answer, Exception):
            raise answer
        return [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rdtype), text) for text in answer]
    monkeypatch.setattr(dns_resolver, 'resolve', resolve)
    return asked


def _probed(monkeypatch, der=None):
    targets = []

    def fetch(names, server_name, deadline):
        targets.append((names, server_name))
        return der
    monkeypatch.setattr(server_identity, '_fetch_certificate_sync', fetch)
    return targets


@pytest.mark.parametrize('lifetime, left, status, days', [
    (90 * DAY, 15 * DAY, 'ok', 15),
    (90 * DAY, 15 * DAY - timedelta(minutes=1), 'expiring', 15),
    (365 * DAY, 16 * DAY, 'ok', 16),
    (6 * DAY, 2 * DAY, 'ok', 2),
    (6 * DAY, timedelta(hours=23), 'expiring', 1),
    (90 * DAY, timedelta(0), 'expired', 0),
    (90 * DAY, -3 * DAY, 'expired', 0),
])
def test_the_certificate_warns_before_its_end_by_its_lifetime(lifetime, left, status, days):
    end = NOW + left
    state = server_identity._certificate_state(
        {'valid_from': (end - lifetime).isoformat(), 'expires_at': end.isoformat()}, NOW)
    assert (state['status'], state['days_left']) == (status, days)


@pytest.mark.parametrize('records, status, name', [
    ({(PTR4, 'PTR'): ['Mail.example.com.'], ('mail.example.com', 'A'): [IPV4]}, 'ok', 'mail.example.com'),
    ({(PTR4, 'PTR'): ['a.example.com.', 'b.example.com.'], ('a.example.com', 'A'): FAILED,
      ('b.example.com', 'A'): ['192.0.2.1', IPV4]}, 'ok', 'b.example.com'),
    ({}, 'missing', None),
    ({(PTR4, 'PTR'): dns.resolver.NoAnswer()}, 'missing', None),
    ({(PTR4, 'PTR'): FAILED}, 'unknown', None),
    ({(PTR4, 'PTR'): ['a.example.com.'], ('a.example.com', 'A'): ['192.0.2.1']}, 'mismatch', 'a.example.com'),
    ({(PTR4, 'PTR'): ['a.example.com.']}, 'mismatch', 'a.example.com'),
    ({(PTR4, 'PTR'): ['a.example.com.', 'b.example.com.'], ('a.example.com', 'A'): ['192.0.2.1'],
      ('b.example.com', 'A'): FAILED}, 'unknown', 'a.example.com'),
], ids=['ok', 'any-name', 'no-name', 'no-answer', 'ptr-failed', 'other-address', 'name-not-found', 'forward-failed'])
def test_reverse_dns_of_an_address(monkeypatch, stored, records, status, name):
    _reported(monkeypatch, IPV4)
    _dns(monkeypatch, records)
    _probed(monkeypatch)
    asyncio.run(server_identity.check_server_identity())
    [(_, _, reverse_dns)] = stored
    assert reverse_dns == [{'address': IPV4, 'status': status, 'name': name}]


def test_ipv6_is_checked_too_and_addresses_that_are_not_public_are_not(monkeypatch, stored):
    _reported(monkeypatch, '10.0.0.5', '127.0.0.1', 'not an address', IPV6)
    asked = _dns(monkeypatch, {(PTR6, 'PTR'): ['mail.example.com.'], ('mail.example.com', 'AAAA'): [IPV6]})
    targets = _probed(monkeypatch)
    asyncio.run(server_identity.check_server_identity())
    assert stored == [('https://mail.example.com', {'valid_from': None, 'expires_at': None},
                       [{'address': IPV6, 'status': 'ok', 'name': 'mail.example.com'}])]
    assert asked == [(PTR6, 'PTR'), ('mail.example.com', 'AAAA')]
    assert targets == [(['mail.example.com', IPV6], 'mail.example.com')]


def test_reverse_dns_is_not_checked_while_the_server_ip_is_not_an_spf_source(monkeypatch, stored):
    monkeypatch.setattr(settings._inner, 'domain_spf_source_server_ip', False)
    _reported(monkeypatch, IPV4)
    asked = _dns(monkeypatch, {})
    targets = _probed(monkeypatch)
    asyncio.run(server_identity.check_server_identity())
    assert asked == [] and stored[0][2] is None
    assert targets == [(['mail.example.com', IPV4], 'mail.example.com')]


@pytest.mark.parametrize('answer, addresses', [
    ([{'ipv4': IPV4, 'ipv6': IPV6}], [IPV4, IPV6]),
    ({'ipv4': IPV4, 'ipv6': False}, [IPV4]),
    ([{'ipv4': IPV4}], [IPV4]),
    ([], []),
    (None, []),
])
def test_the_addresses_mailcow_reports(monkeypatch, answer, addresses):
    monkeypatch.setattr(server_identity.mailcow_api, '_make_request', AsyncMock(return_value=answer))
    assert asyncio.run(server_identity.mailcow_api.get_status_host_addresses()) == addresses


def test_a_check_that_cannot_reach_anything_is_unknown_in_time(monkeypatch, stored):
    async def hang(*args):
        await asyncio.sleep(60)
    release = threading.Event()
    monkeypatch.setattr(server_identity.mailcow_api, 'get_status_host_addresses', AsyncMock(return_value=[IPV4]))
    monkeypatch.setattr(dns_resolver, 'resolve', hang)
    monkeypatch.setattr(server_identity, '_fetch_certificate_sync', lambda *a: release.wait(30))
    for name in ('PROBE_TOTAL_SECONDS', 'PROBE_GRACE_SECONDS', 'REVERSE_DNS_TOTAL_SECONDS'):
        monkeypatch.setattr(server_identity, name, 0.2)
    started = time.monotonic()
    try:
        asyncio.run(server_identity.check_server_identity())
        assert time.monotonic() - started < 5
    finally:
        release.set()
    assert stored == [('https://mail.example.com', {'valid_from': None, 'expires_at': None},
                       [{'address': IPV4, 'status': 'unknown', 'name': None}])]


def test_the_probe_reads_a_self_signed_certificate_and_sends_the_server_name(monkeypatch, tmp_path):
    context, der = _certificate(tmp_path)
    names = []
    context.sni_callback = lambda sock, name, ctx: names.append(name)
    listener = socket.create_server(('127.0.0.1', 0))
    monkeypatch.setattr(server_identity, 'SMTPS_PORT', listener.getsockname()[1])

    def serve():
        conn, _ = listener.accept()
        with context.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)

    server = threading.Thread(target=serve, daemon=True)
    server.start()
    try:
        found = server_identity._fetch_certificate_sync(
            ['missing.invalid', '127.0.0.1'], 'mail.example.test', time.monotonic() + 10)
    finally:
        server.join(5)
        listener.close()
    assert found == der and names == ['mail.example.test']


def test_a_silent_port_ends_with_the_time_limit(monkeypatch):
    listener = socket.create_server(('127.0.0.1', 0))
    monkeypatch.setattr(server_identity, 'SMTPS_PORT', listener.getsockname()[1])
    started = time.monotonic()
    try:
        assert server_identity._fetch_certificate_sync(['127.0.0.1'] * 5, 'mail.example.test', started + 1) is None
    finally:
        listener.close()
    assert time.monotonic() - started < 2.5


def test_the_stored_row_goes_with_the_domains_feature():
    assert server_identity.SERVER_IDENTITY_KEY in FEATURE_KEYS['domains']
