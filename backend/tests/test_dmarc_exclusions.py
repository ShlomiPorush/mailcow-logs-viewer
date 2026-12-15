import uuid
from datetime import datetime, timezone

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database  # noqa: E402
from app.agent_access import scopes  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.models import DMARCRecord, DMARCReport, SystemSetting  # noqa: E402
from app.services import dmarc_cache, dmarc_exclusions  # noqa: E402
from app.services.dmarc_exclusions import ExclusionError, match, parse_range, shown_range  # noqa: E402
from app.services.feature_data import FEATURE_KEYS  # noqa: E402

MARK = uuid.uuid4().hex[:8]
DOMAIN = f'excl-{MARK}.example'
OTHER = f'excl-other-{MARK}.example'
OWN_IP, FORWARDER_IP = '203.0.113.9', '52.212.19.177'
NOW = int(datetime.now(timezone.utc).timestamp())


def _postgres_available() -> bool:
    try:
        with database.engine.connect():
            return True
    except Exception:
        return False


@pytest.mark.parametrize('value, stored', [
    ('192.0.2.1', '192.0.2.1/32'),
    (' 192.0.2.0/24 ', '192.0.2.0/24'),
    ('2001:db8::/32', '2001:db8::/32'),
    ('::ffff:192.0.2.0/120', '192.0.2.0/24'),
    ('::ffff:192.0.2.7', '192.0.2.7/32'),
])
def test_a_range_is_stored_in_one_form(value, stored):
    assert parse_range(value) == stored


@pytest.mark.parametrize('value, says', [
    ('', 'Enter an IP address or a range.'),
    ('mail.example.com', 'like 192.0.2.1'),
    ('fe80::1%eth0', 'like 192.0.2.1'),
    ('192.0.2.1 /24', 'like 192.0.2.1'),
    ('192.0.2.7/24', 'Use 192.0.2.0/24.'),
    ('::ffff:192.0.2.7/120', 'Use 192.0.2.0/24.'),
    ('::ffff:192.0.2.10/24', 'as an IPv4 range'),
    ('::ffff:192.0.2.0/12\u00b2', 'like 192.0.2.1'),
])
def test_a_bad_range_says_what_to_enter(value, says):
    with pytest.raises(ExclusionError, match=says.replace('.', r'\.')):
        parse_range(value)


def test_a_single_address_is_shown_without_its_prefix():
    assert shown_range('192.0.2.1/32') == '192.0.2.1'
    assert shown_range('2001:db8::1/128') == '2001:db8::1'
    assert shown_range('192.0.2.0/24') == '192.0.2.0/24'


def test_matching_reads_mapped_addresses_and_ignores_junk():
    entries = [{'range': '192.0.2.0/24', 'domain': None}]
    assert match('192.0.2.200', entries, 'a.example') == entries[0]
    assert match('::ffff:192.0.2.200', entries, 'a.example') == entries[0]
    assert match('198.51.100.1', entries, 'a.example') is None
    assert match('not an address', entries, 'a.example') is None
    assert match('192.0.2.1', [], 'a.example') is None


def test_a_domain_exclusion_matches_only_its_domain():
    entries = [{'range': '192.0.2.0/24', 'domain': 'a.example'}]
    assert match('192.0.2.1', entries, 'A.example') == entries[0]
    assert match('192.0.2.1', entries, 'a.example.') == entries[0]
    assert match('192.0.2.1', entries, 'b.example') is None


def test_the_list_is_a_dmarc_setting_and_a_dmarc_write():
    assert dmarc_exclusions.EXCLUDED_SENDERS_KEY in FEATURE_KEYS['dmarc']
    assert scopes.POLICY[('GET', '/api/dmarc/exclusions')] == scopes.Rule('dmarc', scopes.READ)
    assert scopes.POLICY[('POST', '/api/dmarc/exclusions')] == scopes.Rule('dmarc', scopes.WRITE)
    assert scopes.POLICY[('DELETE', '/api/dmarc/exclusions')] == scopes.Rule('dmarc', scopes.WRITE)


@pytest.fixture
def client(monkeypatch):
    if not _postgres_available():
        pytest.skip('PostgreSQL not available')
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        monkeypatch.setattr(settings._inner, key, False)
    monkeypatch.setattr(dmarc_cache, '_dmarc_cache', {})
    database.init_db()
    with database.get_db_context() as db:
        row = db.query(SystemSetting).filter(SystemSetting.key == dmarc_exclusions.EXCLUDED_SENDERS_KEY).first()
        before = row.value if row else None
        if row:
            db.delete(row)
        for n, name in enumerate((DOMAIN, OTHER)):
            report = DMARCReport(domain=name, org_name='Enterprise Outlook', report_id=f'{MARK}-{n}', email='r@x.example',
                                 begin_date=NOW - 3600, end_date=NOW, policy_published={'p': 'none'},
                                 content_hash=f'{MARK}-{n}')
            db.add(report)
            db.flush()
            db.add_all([
                DMARCRecord(dmarc_report_id=report.id, source_ip=OWN_IP, count=100, disposition='none',
                            dkim_result='pass', spf_result='pass', header_from=name, envelope_from=name),
                DMARCRecord(dmarc_report_id=report.id, source_ip=FORWARDER_IP, count=212, disposition='none',
                            dkim_result='fail', spf_result='fail', header_from=name, envelope_from=name),
            ])
        db.commit()
    yield TestClient(app, raise_server_exceptions=False)
    with database.get_db_context() as db:
        ids = [r.id for r in db.query(DMARCReport.id).filter(DMARCReport.domain.in_((DOMAIN, OTHER)))]
        db.query(DMARCRecord).filter(DMARCRecord.dmarc_report_id.in_(ids)).delete(synchronize_session=False)
        db.query(DMARCReport).filter(DMARCReport.id.in_(ids)).delete(synchronize_session=False)
        row = db.query(SystemSetting).filter(SystemSetting.key == dmarc_exclusions.EXCLUDED_SENDERS_KEY).first()
        if before is None and row is not None:
            db.delete(row)
        elif before is not None:
            if row is None:
                db.add(SystemSetting(key=dmarc_exclusions.EXCLUDED_SENDERS_KEY, value=before))
            else:
                row.value = before
        db.commit()


def test_adding_listing_and_removing(client):
    assert client.get('/api/dmarc/exclusions').json() == {'exclusions': []}
    added = client.post('/api/dmarc/exclusions', json={'range': '52.212.19.177', 'note': ' Recipient filter '})
    assert added.status_code == 200, added.text
    [entry] = added.json()['exclusions']
    assert entry['range'] == '52.212.19.177/32' and entry['shown'] == '52.212.19.177'
    assert entry['note'] == 'Recipient filter' and entry['added_at'].endswith('Z') and entry['domain'] is None

    again = client.post('/api/dmarc/exclusions', json={'range': '52.212.19.177/32'})
    assert again.status_code == 422 and 'already excluded for every domain' in again.text
    overlap = client.post('/api/dmarc/exclusions', json={'range': '52.212.0.0/16'})
    assert overlap.status_code == 422 and 'overlaps 52.212.19.177' in overlap.text
    long_note = client.post('/api/dmarc/exclusions', json={'range': '192.0.2.0/24', 'note': 'x' * 201})
    assert long_note.status_code == 422
    two_lines = client.post('/api/dmarc/exclusions', json={'range': '192.0.2.0/24', 'note': 'a\nb'})
    assert two_lines.status_code == 422
    assert len(client.get('/api/dmarc/exclusions').json()['exclusions']) == 1

    assert client.delete('/api/dmarc/exclusions', params={'range': '192.0.2.0/24'}).status_code == 404
    assert client.delete('/api/dmarc/exclusions', params={'range': 'nope'}).status_code == 422
    gone = client.delete('/api/dmarc/exclusions', params={'range': '52.212.19.177'})
    assert gone.status_code == 200 and gone.json() == {'exclusions': []}


def test_an_excluded_sender_leaves_the_rates_but_stays_listed(client):
    def row():
        return next(d for d in client.get('/api/dmarc/domains').json()['domains'] if d['domain'] == DOMAIN)

    before = row()
    assert before['stats_30d']['evaluated'] == 312 and before['stats_30d']['dmarc_pass_pct'] == pytest.approx(32.05, abs=0.01)
    assert before['failing_sources'] == 1
    assert client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP}).status_code == 200

    after = row()
    assert after['failing_sources'] == 0
    after = after['stats_30d']
    assert after['total_messages'] == 312 and after['evaluated'] == 100 and after['dmarc_pass_pct'] == 100

    totals = client.get(f'/api/dmarc/domains/{DOMAIN}/overview').json()['totals']
    assert (totals['total_messages'], totals['evaluated'], totals['excluded']) == (312, 100, 212)
    assert (totals['dmarc_pass'], totals['dmarc_fail'], totals['dmarc_pass_pct']) == (100, 0, 100)

    [day] = client.get(f'/api/dmarc/domains/{DOMAIN}/calendar').json()['days']
    assert (day['total'], day['pass'], day['fail'], day['excluded']) == (312, 100, 0, 212)

    [listed] = client.get(f'/api/dmarc/domains/{DOMAIN}/reports').json()['data']
    assert (listed['total_messages'], listed['evaluated'], listed['dmarc_pass_pct']) == (312, 100, 100)
    details = client.get(f"/api/dmarc/domains/{DOMAIN}/reports/{day['date']}/details").json()
    assert (details['totals']['total_messages'], details['totals']['evaluated'], details['totals']['dmarc_pass_pct']) == (312, 100, 100)
    assert {s['source_ip']: s['excluded_range'] for s in details['sources']} == {OWN_IP: None, FORWARDER_IP: f'{FORWARDER_IP}/32'}

    sources = {s['source_ip']: s for s in client.get(f'/api/dmarc/domains/{DOMAIN}/sources').json()['data']}
    assert sources[FORWARDER_IP]['excluded_range'] == f'{FORWARDER_IP}/32'
    assert sources[OWN_IP]['excluded_range'] is None

    details = client.get(f'/api/dmarc/domains/{DOMAIN}/sources/{FORWARDER_IP}/details').json()
    assert details['excluded_range'] == f'{FORWARDER_IP}/32'

    insight = client.get(f'/api/dmarc/insights?domain={DOMAIN}').json()
    assert insight['evaluated'] == 100 and insight['pass_rate'] == 100
    assert FORWARDER_IP not in [s['source_ip'] for s in insight['new_sources']]

    card = client.get('/api/entities/domain', params={'value': DOMAIN}).json()['sources']['dmarc']
    assert (card['messages'], card['evaluated'], card['dmarc_pass']) == (312, 100, 100)


def test_when_every_sender_is_excluded_there_is_no_rate(client):
    assert client.post('/api/dmarc/exclusions', json={'range': '0.0.0.0/0'}).status_code == 200
    totals = client.get(f'/api/dmarc/domains/{DOMAIN}/overview').json()['totals']
    assert (totals['evaluated'], totals['excluded'], totals['dmarc_pass_pct']) == (0, 312, 0)
    insight = client.get(f'/api/dmarc/insights?domain={DOMAIN}').json()
    assert insight['evaluated'] == 0 and insight['pass_rate'] is None and insight['recommendations'] == []


def test_a_domain_exclusion_leaves_other_domains_judged(client):
    def row(name):
        return next(d for d in client.get('/api/dmarc/domains').json()['domains'] if d['domain'] == name)

    unknown = client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP, 'domain': 'nobody.example'})
    assert unknown.status_code == 422 and 'no DMARC reports' in unknown.text
    blank = client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP, 'domain': ' '})
    assert blank.status_code == 422 and 'leave it out' in blank.text
    added = client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP, 'domain': f'{DOMAIN.upper()}.'})
    assert added.status_code == 200, added.text
    assert [e['domain'] for e in added.json()['exclusions']] == [DOMAIN]

    assert row(DOMAIN)['failing_sources'] == 0 and row(DOMAIN)['stats_30d']['evaluated'] == 100
    assert row(OTHER)['failing_sources'] == 1 and row(OTHER)['stats_30d']['evaluated'] == 312
    other = {s['source_ip']: s for s in client.get(f'/api/dmarc/domains/{OTHER}/sources').json()['data']}
    assert other[FORWARDER_IP]['excluded_range'] is None
    assert client.get(f'/api/dmarc/domains/{OTHER}/overview').json()['totals']['excluded'] == 0

    every = client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP})
    assert every.status_code == 422 and f'already excluded for {DOMAIN}' in every.text
    assert client.post('/api/dmarc/exclusions', json={'range': FORWARDER_IP, 'domain': OTHER}).status_code == 200
    assert row(OTHER)['failing_sources'] == 0

    assert client.delete('/api/dmarc/exclusions', params={'range': FORWARDER_IP}).status_code == 404
    assert client.delete('/api/dmarc/exclusions', params={'range': FORWARDER_IP, 'domain': ''}).status_code == 422
    left = client.delete('/api/dmarc/exclusions', params={'range': FORWARDER_IP, 'domain': DOMAIN})
    assert left.status_code == 200 and [e['domain'] for e in left.json()['exclusions']] == [OTHER]
    assert row(DOMAIN)['failing_sources'] == 1
