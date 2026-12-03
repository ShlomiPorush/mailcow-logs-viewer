import asyncio
from types import SimpleNamespace

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.resolver
import dns.rrset

from app.routers import domains
from app.services import dns_resolver

DOMAIN = 'example.test'


def _udp_blocked(monkeypatch):
    async def fail(self, *args, **kwargs):
        raise dns.resolver.NoNameservers()
    monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', fail)


def _doh_answers(monkeypatch, rcode, answer=None):
    async def https(q, url, timeout=None):
        response = dns.message.make_response(q)
        response.set_rcode(rcode)
        if answer:
            response.answer.append(answer)
        return dns.message.from_wire(response.to_wire())
    monkeypatch.setattr(dns.asyncquery, 'https', https)


def test_doh_servfail_is_a_failure_not_a_missing_record(monkeypatch):
    _udp_blocked(monkeypatch)
    _doh_answers(monkeypatch, dns.rcode.SERVFAIL)

    with pytest.raises(Exception) as excinfo:
        asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))

    assert not isinstance(excinfo.value, dns.resolver.NoAnswer)
    assert 'SERVFAIL' in str(excinfo.value)


def test_doh_empty_noerror_is_still_no_answer(monkeypatch):
    _udp_blocked(monkeypatch)
    _doh_answers(monkeypatch, dns.rcode.NOERROR)

    with pytest.raises(dns.resolver.NoAnswer):
        asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))


def test_doh_nxdomain_is_still_nxdomain(monkeypatch):
    _udp_blocked(monkeypatch)
    _doh_answers(monkeypatch, dns.rcode.NXDOMAIN)

    with pytest.raises(dns.resolver.NXDOMAIN):
        asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))


def test_doh_answer_is_returned(monkeypatch):
    _udp_blocked(monkeypatch)
    record = dns.rrset.from_text(dns.name.from_text(DOMAIN), 300, 'IN', 'TXT', '"v=spf1 mx -all"')
    _doh_answers(monkeypatch, dns.rcode.NOERROR, record)

    answer = asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))

    assert [r.to_text() for r in answer] == ['"v=spf1 mx -all"']


def test_spf_card_does_not_claim_missing_records_on_servfail(monkeypatch):
    _udp_blocked(monkeypatch)
    _doh_answers(monkeypatch, dns.rcode.SERVFAIL)

    result = asyncio.run(domains.check_spf_record(DOMAIN, spf_source_ips=[]))

    assert result['status'] == 'error'
    assert result['message'] != 'No TXT records found'


def test_dmarc_card_does_not_claim_missing_record_on_servfail(monkeypatch):
    _udp_blocked(monkeypatch)
    _doh_answers(monkeypatch, dns.rcode.SERVFAIL)

    result = asyncio.run(domains.check_dmarc_record(DOMAIN))

    assert result['message'] != 'No DMARC record configured'



DKIM_RECORD = 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A'


def _udp_outcomes(monkeypatch, *outcomes):
    asked = []

    async def resolve(self, query, rdtype, *args, **kwargs):
        outcome = outcomes[len(asked)]
        asked.append(query)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', resolve)
    return asked


def _doh_calls(monkeypatch):
    asked = []

    async def https(q, url, timeout=None):
        asked.append(url)
        raise dns.exception.Timeout()
    monkeypatch.setattr(dns.asyncquery, 'https', https)
    return asked


def _txt_answer(value):
    return [SimpleNamespace(strings=(value.encode(),))]


def test_a_record_one_resolver_misses_is_taken_from_the_next(monkeypatch):
    found = _txt_answer('v=spf1 mx -all')
    asked = _udp_outcomes(monkeypatch, dns.resolver.NXDOMAIN(), found)

    assert asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT')) is found
    assert len(asked) == 2


def test_a_record_every_resolver_misses_is_missing(monkeypatch):
    udp = _udp_outcomes(monkeypatch, dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer())
    doh = _doh_calls(monkeypatch)

    with pytest.raises(dns.resolver.NXDOMAIN):
        asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))
    assert (len(udp), doh) == (2, [])


def test_a_miss_and_a_timeout_stay_a_miss(monkeypatch):
    udp = _udp_outcomes(monkeypatch, dns.resolver.NoAnswer(), dns.exception.Timeout())
    doh = _doh_calls(monkeypatch)

    with pytest.raises(dns.resolver.NoAnswer):
        asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))
    assert (len(udp), doh) == (2, [])


@pytest.mark.parametrize('first_answer', ['nxdomain', 'cname without the record'])
def test_a_doh_miss_is_checked_against_the_next_doh_server(monkeypatch, first_answer):
    _udp_blocked(monkeypatch)
    name = dns.name.from_text(DOMAIN)
    record = dns.rrset.from_text(name, 300, 'IN', 'TXT', '"v=spf1 mx -all"')

    async def https(q, url, timeout=None):
        response = dns.message.make_response(q)
        if url != dns_resolver.DOH_URLS[0]:
            response.answer.append(record)
        elif first_answer == 'nxdomain':
            response.set_rcode(dns.rcode.NXDOMAIN)
        else:
            response.answer.append(dns.rrset.from_text(name, 300, 'IN', 'CNAME', 'keys.example.net.'))
        return dns.message.from_wire(response.to_wire())
    monkeypatch.setattr(dns.asyncquery, 'https', https)

    answer = asyncio.run(dns_resolver.resolve(DOMAIN, 'TXT'))

    assert [r.to_text() for r in answer] == ['"v=spf1 mx -all"']


def test_one_resolver_missing_the_dkim_record_does_not_alert(monkeypatch):
    async def get_dkim(domain):
        return {'dkim_selector': 'dkim', 'dkim_txt': DKIM_RECORD}
    monkeypatch.setattr(domains.mailcow_api, 'get_dkim', get_dkim)

    _udp_outcomes(monkeypatch, _txt_answer(DKIM_RECORD))
    before = asyncio.run(domains.check_dkim_record(DOMAIN))
    _udp_outcomes(monkeypatch, dns.resolver.NXDOMAIN(), _txt_answer(DKIM_RECORD))
    after = asyncio.run(domains.check_dkim_record(DOMAIN))

    assert after['status'] == 'success'
    assert domains.detect_dns_changes(SimpleNamespace(dkim_check=before), {'dkim': after}) == []
