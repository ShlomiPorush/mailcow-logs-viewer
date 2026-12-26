import asyncio
import importlib.util
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from sqlalchemy import inspect, text

from app.models import DomainDNSCheck
from app.routers import domains
from test_dns_last_full_check import _session

DOMAIN = 'example.test'
MX = 'mx.example.test'
KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A'

PUBLISHED = {
    'spf': 'v=spf1 mx -all',
    'dkim': f'v=DKIM1; k=rsa; p={KEY}',
    'dmarc': 'v=DMARC1; p=reject',
    'mta_sts': 'v=STSv1; id=20261125;',
    'tls_rpt': 'v=TLSRPTv1; rua=mailto:tls@example.test',
}
CHECKS = {
    'spf': domains.check_spf_record,
    'dkim': domains.check_dkim_record,
    'dmarc': domains.check_dmarc_record,
    'mta_sts': domains.check_mta_sts_record,
    'tls_rpt': domains.check_tls_rpt_record,
}
LABELS = {'spf': 'SPF', 'dkim': 'DKIM', 'dmarc': 'DMARC', 'mta_sts': 'MTA-STS', 'tls_rpt': 'TLS-RPT'}


def _txt(*values):
    return [SimpleNamespace(strings=(value.encode(),)) for value in values]


def _stored(**checks):
    columns = {f'{key}_check': None for key in ('spf', 'dkim', 'dmarc', 'dnssec', 'tlsa', 'mta_sts', 'tls_rpt')}
    columns.update({f'{key}_check': check for key, check in checks.items()})
    return SimpleNamespace(**columns)


def _answer(monkeypatch, answer):
    async def resolve(name, record_type='TXT', timeout=5):
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def get_dkim(domain):
        return {'dkim_selector': 'dkim', 'dkim_txt': PUBLISHED['dkim']}

    async def policy(domain):
        raise TimeoutError

    async def no_spf_sources(*args, **kwargs):
        return []

    monkeypatch.setattr(domains, 'resolve_dns_with_fallback', resolve)
    monkeypatch.setattr(domains.mailcow_api, 'get_dkim', get_dkim)
    monkeypatch.setattr(domains, '_fetch_mta_sts_policy', policy)
    monkeypatch.setattr(domains, 'get_spf_source_ips', no_spf_sources)


def _run(monkeypatch, key, answer):
    _answer(monkeypatch, answer)
    return asyncio.run(CHECKS[key](DOMAIN))


@pytest.mark.parametrize('answer', [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()], ids=['nxdomain', 'no-answer'])
@pytest.mark.parametrize('key', sorted(CHECKS))
def test_a_record_dns_says_is_gone_alerts_as_removed(monkeypatch, key, answer):
    before = _run(monkeypatch, key, _txt(PUBLISHED[key]))
    after = _run(monkeypatch, key, answer)
    assert domains.detect_dns_changes(_stored(**{key: before}), {key: after}) == [
        {'type': LABELS[key], 'old': PUBLISHED[key], 'new': '(removed)'}]


@pytest.mark.parametrize('key', ['spf', 'dmarc', 'mta_sts', 'tls_rpt'])
def test_other_txt_values_alone_alert_as_removed(monkeypatch, key):
    before = _run(monkeypatch, key, _txt(PUBLISHED[key]))
    after = _run(monkeypatch, key, _txt('unrelated=value'))
    assert [c['new'] for c in domains.detect_dns_changes(_stored(**{key: before}), {key: after})] == ['(removed)']


@pytest.mark.parametrize('key', sorted(CHECKS))
def test_a_record_that_appears_alerts(monkeypatch, key):
    before = _run(monkeypatch, key, dns.resolver.NoAnswer())
    after = _run(monkeypatch, key, _txt(PUBLISHED[key]))
    assert domains.detect_dns_changes(_stored(**{key: before}), {key: after}) == [
        {'type': LABELS[key], 'old': '(none)', 'new': PUBLISHED[key]}]


@pytest.mark.parametrize('key', sorted(CHECKS))
def test_a_failed_lookup_never_alerts(monkeypatch, key):
    present = _run(monkeypatch, key, _txt(PUBLISHED[key]))
    absent = _run(monkeypatch, key, dns.resolver.NoAnswer())
    failed = _run(monkeypatch, key, Exception('All DNS resolvers failed'))
    for before, after in ((present, failed), (absent, failed), (failed, present), (failed, absent)):
        assert domains.detect_dns_changes(_stored(**{key: before}), {key: after}) == []


def test_a_dkim_key_change_alerts(monkeypatch):
    before = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim']))
    changed = PUBLISHED['dkim'].replace(KEY, KEY[::-1])
    after = _run(monkeypatch, 'dkim', _txt(changed))
    assert domains.detect_dns_changes(_stored(dkim=before), {'dkim': after}) == [
        {'type': 'DKIM', 'old': PUBLISHED['dkim'], 'new': changed}]


def test_the_order_of_two_dkim_values_is_no_change_and_a_change_of_either_is(monkeypatch):
    other = PUBLISHED['dkim'].replace(KEY, KEY[::-1])
    before = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim'], other))
    turned = _run(monkeypatch, 'dkim', _txt(other, PUBLISHED['dkim']))
    assert domains.detect_dns_changes(_stored(dkim=before), {'dkim': turned}) == []
    one_left = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim']))
    assert [c['type'] for c in domains.detect_dns_changes(_stored(dkim=before), {'dkim': one_left})] == ['DKIM']


def test_a_second_dkim_value_that_is_not_text_does_not_fail_the_check(monkeypatch):
    broken = SimpleNamespace(strings=(b'\xff\x00\xfe',))
    check = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim']) + [broken])
    assert check['match'] is True
    assert '\x00' not in check['published']


def test_a_first_dkim_value_with_nul_can_be_stored(monkeypatch):
    check = _run(monkeypatch, 'dkim', _txt('\x00' + PUBLISHED['dkim']))
    assert '\x00' not in str(check) and check['actual_record'] == PUBLISHED['dkim']


def test_an_empty_dkim_value_alerts_as_removed(monkeypatch):
    before = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim']))
    after = _run(monkeypatch, 'dkim', _txt(''))
    assert [c['new'] for c in domains.detect_dns_changes(_stored(dkim=before), {'dkim': after})] == ['(removed)']


def test_dkim_not_set_up_in_mailcow_never_alerts(monkeypatch):
    before = _run(monkeypatch, 'dkim', _txt(PUBLISHED['dkim']))

    async def no_key(domain):
        return None
    monkeypatch.setattr(domains.mailcow_api, 'get_dkim', no_key)
    after = asyncio.run(domains.check_dkim_record(DOMAIN))
    assert domains.detect_dns_changes(_stored(dkim=before), {'dkim': after}) == []


def test_checks_stored_by_2x_give_no_alert_after_the_upgrade(monkeypatch):
    stored = _stored(
        spf={'status': 'success', 'message': 'SPF configured correctly', 'record': PUBLISHED['spf']},
        dkim={'status': 'success', 'message': 'DKIM configured correctly', 'actual_record': PUBLISHED['dkim'],
              'expected_record': PUBLISHED['dkim'], 'match': True},
        dmarc={'status': 'error', 'message': 'No DMARC record configured', 'record': None},
        mta_sts={'status': 'warning', 'message': 'MTA-STS record not published', 'record': None})
    changed_key = PUBLISHED['dkim'].replace(KEY, KEY[::-1])
    now = {key: _run(monkeypatch, key, _txt(value)) for key, value in PUBLISHED.items()}
    now['dkim'] = _run(monkeypatch, 'dkim', _txt(changed_key))
    assert domains.detect_dns_changes(stored, now) == []
    removed = _run(monkeypatch, 'spf', dns.resolver.NoAnswer())
    assert [c['new'] for c in domains.detect_dns_changes(stored, {'spf': removed})] == ['(removed)']


def _tlsa(monkeypatch, records, mx_hosts=(MX,), unanswered=()):
    async def dnssec(name, record_type='A', timeout=5, checking_disabled=False):
        if record_type == 'TLSA' and any(name.endswith(host) for host in unanswered):
            raise dns.exception.Timeout()
        if record_type == 'MX':
            found = [SimpleNamespace(exchange=f'{host}.', preference=10) for host in mx_hosts]
        else:
            found = records if record_type == 'TLSA' else []
        return SimpleNamespace(rcode=dns.rcode.NOERROR, authenticated=True, records=found)

    async def unreachable(host):
        raise OSError

    monkeypatch.setattr(domains, 'resolve_dnssec_with_fallback', dnssec)
    monkeypatch.setattr(domains, '_fetch_mx_certificate', unreachable)
    return asyncio.run(domains.check_tlsa_record(DOMAIN))


def test_tlsa_records_that_are_gone_alert_unless_some_mail_servers_were_not_checked(monkeypatch):
    record = SimpleNamespace(usage=3, selector=1, mtype=1, cert=b'\xaa')
    before = _tlsa(monkeypatch, [record])
    gone = _tlsa(monkeypatch, [])
    assert [c['new'] for c in domains.detect_dns_changes(_stored(tlsa=before), {'tlsa': gone})] == ['(removed)']
    many = [f'mx{i}.example.test' for i in range(domains.MAX_DANE_MX_HOSTS + 1)]
    partly = _tlsa(monkeypatch, [], mx_hosts=many)
    assert domains.detect_dns_changes(_stored(tlsa=before), {'tlsa': partly}) == []


def test_tlsa_never_alerts_when_only_some_mail_servers_answered(monkeypatch):
    record = SimpleNamespace(usage=3, selector=1, mtype=1, cert=b'\xaa')
    hosts = ('mx1.example.test', 'mx2.example.test')
    complete = _tlsa(monkeypatch, [record], mx_hosts=hosts)
    partial = _tlsa(monkeypatch, [record], mx_hosts=hosts, unanswered=hosts[1:])
    assert partial['record'] and partial['record'] != complete['record']
    assert domains.detect_dns_changes(_stored(tlsa=complete), {'tlsa': partial}) == []
    assert domains.detect_dns_changes(_stored(tlsa=partial), {'tlsa': complete}) == []


RECORD_LABELS = {**LABELS, 'tlsa': 'TLSA (DANE)', 'mx': 'MX'}
FAILED = {'status': 'error', 'record': None}
ABSENT = {'status': 'warning', 'record': None, 'absent': True}
VALIDATED = {'status': 'success', 'record': None, 'validated': True}
NOT_VALIDATED = {'status': 'warning', 'record': None, 'validated': False}
DNSSEC_UNKNOWN = {'status': 'unknown', 'message': 'DNS lookup failed', 'record': None, 'validated': None}


def _found(value):
    return {'status': 'success', 'record': value}


@pytest.fixture
def saved(monkeypatch):
    alerts = []
    monkeypatch.setattr(domains.settings._inner, 'dns_change_alerts_enabled', True)
    monkeypatch.setattr(domains, 'notify_dns_changes', lambda domain, changes: alerts.extend(changes))
    with _session() as db:
        def save(*checks):
            for dns_data in checks:
                domains.save_dns_check_to_db(db, DOMAIN, dns_data)
                db.expire_all()
            return alerts
        save.db = db
        yield save


@pytest.mark.parametrize('before, after, old, new', [
    (_found('a'), _found('b'), 'a', 'b'),
    (_found('a'), ABSENT, 'a', '(removed)'),
    (ABSENT, _found('b'), '(none)', 'b'),
], ids=['changed', 'removed', 'appeared'])
@pytest.mark.parametrize('key', sorted(RECORD_LABELS))
def test_a_change_around_failed_checks_alerts_once(saved, key, before, after, old, new):
    failures = [{key: FAILED}, {'domain': DOMAIN, 'error': 'Unable to check DNS.'}, {key: FAILED}]
    assert saved({key: before}, *failures) == []
    assert saved({key: after}, {key: FAILED}, {key: after}) == [{'type': RECORD_LABELS[key], 'old': old, 'new': new}]


@pytest.mark.parametrize('check', [_found('a'), ABSENT], ids=['present', 'absent'])
def test_the_same_result_around_a_failed_check_never_alerts(saved, check):
    assert saved({'spf': check}, {'spf': FAILED}, {'spf': check}) == []


def test_dnssec_lost_around_a_failed_check_alerts_once(saved):
    assert saved({'dnssec': VALIDATED}, {'dnssec': DNSSEC_UNKNOWN}) == []
    assert saved({'dnssec': NOT_VALIDATED}, {'dnssec': DNSSEC_UNKNOWN}, {'dnssec': NOT_VALIDATED}) == [
        {'type': 'DNSSEC', 'old': 'validated', 'new': 'not validated'}]


def test_two_checks_at_once_alert_once_and_keep_both_results(saved):
    from sqlalchemy.orm import Session
    saved({'spf': _found('a'), 'dmarc': _found('a')})
    engine = saved.db.get_bind()

    def second_check():
        with Session(engine) as db:
            domains.save_dns_check_to_db(db, DOMAIN, {'spf': FAILED, 'dmarc': _found('b')})

    with Session(engine) as first, engine.connect() as watch:
        row = first.query(DomainDNSCheck).with_for_update().one()
        row.spf_check, row.dmarc_check = _found('b'), _found('b')
        row.last_known_records = {'spf': 'b', 'dmarc': 'b'}
        first.flush()
        second = threading.Thread(target=second_check)
        second.start()
        waiting = text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                       "AND query LIKE '%domain_dns_checks%' AND datname = current_database()")
        deadline = time.monotonic() + 10
        while not watch.execute(waiting).scalar() and time.monotonic() < deadline:
            watch.rollback()
            time.sleep(0.05)
        first.commit()
        second.join(10)
    assert saved() == []
    saved.db.expire_all()
    assert saved.db.query(DomainDNSCheck).one().last_known_records == {'spf': 'b', 'dmarc': 'b'}


def test_turning_alerts_on_does_not_report_an_older_change(saved, monkeypatch):
    saved({'spf': _found('a')})
    monkeypatch.setattr(domains.settings._inner, 'dns_change_alerts_enabled', False)
    saved({'spf': _found('b')}, {'spf': FAILED})
    monkeypatch.setattr(domains.settings._inner, 'dns_change_alerts_enabled', True)
    assert saved({'spf': _found('b')}) == []
    assert saved({'spf': _found('c')}) == [{'type': 'SPF', 'old': 'b', 'new': 'c'}]


def _stored_before_the_upgrade(db, **checks):
    db.add(DomainDNSCheck(domain_name=DOMAIN, checked_at=datetime.now(timezone.utc),
                          **{f'{key}_check': check for key, check in checks.items()}))
    db.commit()


def test_a_check_stored_before_the_upgrade_is_kept_through_a_failed_first_check(saved):
    _stored_before_the_upgrade(saved.db, spf=_found('a'))
    assert saved({'spf': FAILED}, {'spf': _found('b')}) == [{'type': 'SPF', 'old': 'a', 'new': 'b'}]


def test_a_check_that_had_already_failed_before_the_upgrade_gives_no_alert(saved):
    _stored_before_the_upgrade(saved.db, spf=FAILED)
    assert saved({'spf': _found('b')}) == []


def test_the_last_known_records_are_not_in_the_api_answer(saved):
    saved({'spf': _found('a')})
    assert saved.db.query(DomainDNSCheck).one().last_known_records == {'spf': 'a'}
    assert set(domains.get_cached_dns_check(saved.db, DOMAIN)) == {*domains.stored_texts.CHECK_KEYS, 'checked_at'}


def _migrate(db, step):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    path = next((Path(__file__).resolve().parents[1] / 'alembic' / 'versions').glob('*_last_known_dns_records.py'))
    spec = importlib.util.spec_from_file_location('last_known_dns_records', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with Operations.context(MigrationContext.configure(db.connection())):
        getattr(module, step)()
    db.commit()


def test_the_upgrade_adds_the_column_and_keeps_the_stored_checks(saved):
    _stored_before_the_upgrade(saved.db, spf=_found('a'))
    saved.db.execute(text('ALTER TABLE domain_dns_checks DROP COLUMN last_known_records'))
    _migrate(saved.db, 'upgrade')
    _migrate(saved.db, 'upgrade')
    row = saved.db.query(DomainDNSCheck).one()
    assert (row.spf_check, row.last_known_records) == (_found('a'), None)
    assert saved({'spf': _found('b')}) == [{'type': 'SPF', 'old': 'a', 'new': 'b'}]
    _migrate(saved.db, 'downgrade')
    assert 'last_known_records' not in {c['name'] for c in inspect(saved.db.connection()).get_columns('domain_dns_checks')}


def _mx(monkeypatch, *servers):
    answer = [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, server) for server in servers]
    _answer(monkeypatch, answer or dns.resolver.NoAnswer())
    return asyncio.run(domains.check_mx_record(DOMAIN))


def test_mx_is_one_sorted_value(monkeypatch):
    assert _mx(monkeypatch, '20 B.example.test.', '5 c.example.test.', '10 a.example.test.', '20 b.example.test.') == {
        'record': '5 c.example.test, 10 a.example.test, 20 b.example.test'}
    assert _mx(monkeypatch, '0 .') == {'record': '0 .'}


@pytest.mark.parametrize('answer, absent', [
    (dns.resolver.NXDOMAIN(), True), (dns.resolver.NoAnswer(), True), (Exception('All DNS resolvers failed'), False),
    ([SimpleNamespace(exchange='no-preference.')], False),
], ids=['nxdomain', 'no-answer', 'failed', 'unreadable'])
def test_only_an_answer_without_mx_counts_as_no_mx(monkeypatch, answer, absent):
    _answer(monkeypatch, answer)
    check = asyncio.run(domains.check_mx_record(DOMAIN))
    assert check['record'] is None and domains._definitely_absent(check) is absent


def test_the_order_of_the_mx_answer_is_no_change_and_a_new_preference_is(saved, monkeypatch):
    servers = ['10 a.example.test.', '20 b.example.test.']
    first = {'mx': _mx(monkeypatch, *servers)}
    assert saved(first, {'mx': _mx(monkeypatch, *reversed(servers))}) == []
    assert saved({'mx': _mx(monkeypatch, '30 a.example.test.', servers[1])}) == [
        {'type': 'MX', 'old': '10 a.example.test, 20 b.example.test', 'new': '20 b.example.test, 30 a.example.test'}]


def test_the_first_mx_check_after_the_upgrade_gives_no_alert(saved):
    _stored_before_the_upgrade(saved.db, spf=_found('a'))
    assert saved({'spf': _found('a'), 'mx': _found('10 a.example.test')}) == []


def test_every_dns_check_reads_mx(monkeypatch):
    async def dnssec(name, record_type='A', timeout=5, checking_disabled=False):
        return SimpleNamespace(rcode=dns.rcode.NOERROR, authenticated=False, records=[])

    _answer(monkeypatch, dns.resolver.NoAnswer())
    monkeypatch.setattr(domains, 'resolve_dnssec_with_fallback', dnssec)
    assert asyncio.run(domains.check_domain_dns(DOMAIN))['mx'] == {'record': None, 'absent': True}
