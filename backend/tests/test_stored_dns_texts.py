import asyncio
import copy
import datetime
import json
import pathlib
import re
import time
import uuid
from contextlib import nullcontext

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database, i18n, stored_texts  # noqa: E402
from app.config import settings  # noqa: E402
from app.mailcow_api import mailcow_api  # noqa: E402
from app.models import DomainDNSCheck  # noqa: E402
from app.main import app  # noqa: E402
from app.routers import dmarc as dmarc_router  # noqa: E402
from app.routers import domains, reporting  # noqa: E402
from app.services import alias_domains, notification_service, stored_alerts  # noqa: E402

text = stored_texts.text

APP_DIR = pathlib.Path(stored_texts.__file__).resolve().parent
EN_JSON = pathlib.Path(__file__).resolve().parents[2] / 'frontend' / 'i18n' / 'en.json'

ZONE = f'{uuid.uuid4().hex[:8]}.stored-texts.example'
OLD_DOMAIN = f'old.{ZONE}'
NEW_DOMAIN = f'new.{ZONE}'
OLD_ALIAS = f'old-alias.{ZONE}'
NEW_ALIAS = f'new-alias.{ZONE}'
LEGACY_DOMAIN = f'legacy.{ZONE}'
LIVE_DOMAIN = f'live.{ZONE}'
MX = 'mx.example.test'
CHECKED_AT = datetime.datetime(2026, 12, 1, 8, 30)
NOW = datetime.datetime(2026, 12, 7, tzinfo=datetime.timezone.utc)

NEW_CHECKS = {
    'spf': {
        'status': 'error',
        'message': text('spf.not_authorized', '203.0.113.1, 203.0.113.2', count=2),
        'record': 'v=spf1 ip4:198.51.100.1 -all', 'has_strict_all': True, 'includes_mx': False, 'includes': [],
        'warnings': [text('spf.ip_missing'), text('dmarc_history.stale', 12)],
        'checked_ips': [{'ip': '203.0.113.1', 'source': 'configured', 'authorized': False}],
    },
    'dkim': {
        'status': 'error',
        'message': text('dkim.mismatch'),
        'selector': 'dkim', 'match': False, 'parameters': {'t': 'y'},
        'expected_record': 'v=DKIM1;k=rsa;t=s;p=A', 'actual_record': 'v=DKIM1;k=rsa;t=y;p=B',
        'warnings': [text('dkim.error', text('dkim.key_mismatch')), text('dkim.tag_differs', 't', 'y', 's')],
        'info': [text('dkim.strict_subdomain')],
    },
    'dmarc': {
        'status': 'error',
        'message': text('dmarc.not_found'),
        'record': None, 'policy': None, 'is_strong': False,
        'warnings': [text('dmarc.add_record')],
    },
    'dnssec': {
        'status': 'warning',
        'message': text('dnssec.not_enabled'),
        'validated': False, 'record': None, 'warnings': [],
        'info': [text('dnssec.enable_hint')],
    },
    'tlsa': {
        'status': 'warning',
        'message': text('tlsa.unvalidated'),
        'record': '3 1 1 aa', 'dane_active': False, 'certificate_mismatch': [], 'mx_hosts': [MX],
        'records': [{'host': MX, 'usage': 3, 'selector': 1, 'matching_type': 1, 'certificate': 'aa',
                     'record': '3 1 1 aa'}],
        'hosts': [{'host': MX, 'tlsa_validated': True, 'address_validated': False, 'certificate': 'match'}],
        'warnings': [text('tlsa.not_validated', [text('tlsa.unvalidated_mx', 'example.test'),
                                                 text('tlsa.unvalidated_address', MX)])],
        'info': [text('tlsa.cert_match', MX)],
    },
    'mta_sts': {
        'status': 'success',
        'message': text('mta_sts.enforced'),
        'record': 'v=STSv1; id=20261201;', 'warnings': [],
        'info': [text('mta_sts.mode', 'enforce'), text('mta_sts.max_age', 604800), text('mta_sts.policy_mx', MX)],
    },
    'tls_rpt': {
        'status': 'success',
        'message': text('tls_rpt.configured'),
        'record': 'v=TLSRPTv1; rua=mailto:tls@example.test,ftp://example.test',
        'report_uris': ['mailto:tls@example.test'],
        'warnings': [text('tls_rpt.unsupported_uri', 'ftp://example.test')],
    },
}

OLD_CHECKS = {
    'spf': {
        **NEW_CHECKS['spf'],
        'message': 'Server IPs 203.0.113.1, 203.0.113.2 are NOT authorized in SPF record',
        'warnings': ['Mail server IP not found in SPF record',
                     'DMARC history source: newest report for this domain is 12 days old '
                     '- data may not reflect current sending activity'],
    },
    'dkim': {
        **NEW_CHECKS['dkim'],
        'message': 'DKIM record mismatch',
        'warnings': ['Error: Public key (p=) does not match the key in mailcow', 't=y differs from mailcow (t=s)'],
        'info': ['DKIM uses strict subdomain mode (t=s)'],
    },
    'dmarc': {
        **NEW_CHECKS['dmarc'],
        'message': 'DMARC record not found',
        'warnings': ['Add a DMARC record with at least "quarantine" policy'],
    },
    'dnssec': {
        **NEW_CHECKS['dnssec'],
        'message': 'DNSSEC not enabled for this domain',
        'info': ['DNSSEC protects your DNS records from spoofing and is required for DANE. '
                 'Enable it at your DNS provider, then publish the DS record at your registrar.'],
    },
    'tlsa': {
        **NEW_CHECKS['tlsa'],
        'message': 'TLSA records are published but not DNSSEC validated - senders ignore them, so DANE is not active',
        'warnings': [f'Not DNSSEC validated: MX records of example.test, address of {MX}'],
        'info': [f'{MX}: certificate matches the TLSA record'],
    },
    'mta_sts': {
        **NEW_CHECKS['mta_sts'],
        'message': 'MTA-STS enforced',
        'info': ['Mode: enforce', 'Max age: 604800 seconds', f'Policy MX: {MX}'],
    },
    'tls_rpt': {
        **NEW_CHECKS['tls_rpt'],
        'message': 'TLS-RPT configured',
        'warnings': ['Senders only deliver to mailto: and https: addresses, not ftp://example.test'],
    },
}

LEGACY_CHECKS = {
    'spf': {'status': 'error', 'message': 'Failed to check SPF: timed out', 'record': None,
            'has_strict_all': False, 'includes_mx': False, 'includes': []},
    'dkim': None, 'dmarc': None, 'dnssec': None, 'tlsa': None, 'mta_sts': None, 'tls_rpt': None,
}

GERMAN = {
    'SPF record not found': 'DE:Kein SPF-Eintrag',
    'Server IP {0} is NOT authorized in SPF record|Server IPs {0} are NOT authorized in SPF record': {
        'one': 'DE:Server-IP {0} nicht erlaubt', 'other': 'DE:Server-IPs {0} nicht erlaubt'},
    'DKIM record mismatch': 'DE:DKIM passt nicht',
    'DNSSEC signed and validated': 'DE:DNSSEC geprueft',
    'DNSSEC validation fails - resolvers that check signatures cannot resolve this domain': 'DE:DNSSEC kaputt',
    **{stored_texts.TEXTS[code]: 'DE:' + stored_texts.TEXTS[code] for code in (
        'spf.ip_missing', 'dmarc_history.stale', 'dkim.error', 'dkim.key_mismatch', 'dkim.tag_differs',
        'dkim.strict_subdomain', 'dmarc.not_found', 'dmarc.add_record', 'dnssec.not_enabled', 'dnssec.enable_hint',
        'tlsa.unvalidated', 'tlsa.not_validated', 'tlsa.unvalidated_mx', 'tlsa.unvalidated_address',
        'tlsa.cert_match', 'mta_sts.enforced', 'mta_sts.mode', 'mta_sts.max_age', 'mta_sts.policy_mx',
        'tls_rpt.configured', 'tls_rpt.unsupported_uri')},
}
GERMAN_SPF = 'DE:Server-IPs 203.0.113.1, 203.0.113.2 nicht erlaubt'
ISSUES = ['SPF: Server IPs 203.0.113.1, 203.0.113.2 are NOT authorized in SPF record',
          'DKIM: DKIM record mismatch', 'DMARC: DMARC record not found']
GERMAN_ISSUES = [f'SPF: {GERMAN_SPF}', 'DKIM: DE:DKIM passt nicht', 'DMARC: DE:DMARC record not found']

GERMAN_CHECKS = {
    'spf': {
        **NEW_CHECKS['spf'],
        'message': GERMAN_SPF,
        'warnings': ['DE:Mail server IP not found in SPF record',
                     'DE:DMARC history source: newest report for this domain is 12 days old '
                     '- data may not reflect current sending activity'],
    },
    'dkim': {
        **NEW_CHECKS['dkim'],
        'message': 'DE:DKIM passt nicht',
        'warnings': ['DE:Error: DE:Public key (p=) does not match the key in mailcow',
                     'DE:t=y differs from mailcow (t=s)'],
        'info': ['DE:DKIM uses strict subdomain mode (t=s)'],
    },
    'dmarc': {
        **NEW_CHECKS['dmarc'],
        'message': 'DE:DMARC record not found',
        'warnings': ['DE:Add a DMARC record with at least "quarantine" policy'],
    },
    'dnssec': {
        **NEW_CHECKS['dnssec'],
        'message': 'DE:DNSSEC not enabled for this domain',
        'info': ['DE:DNSSEC protects your DNS records from spoofing and is required for DANE. '
                 'Enable it at your DNS provider, then publish the DS record at your registrar.'],
    },
    'tlsa': {
        **NEW_CHECKS['tlsa'],
        'message': 'DE:TLSA records are published but not DNSSEC validated - senders ignore them, '
                   'so DANE is not active',
        'warnings': [f'DE:Not DNSSEC validated: DE:MX records of example.test, DE:address of {MX}'],
        'info': [f'DE:{MX}: certificate matches the TLSA record'],
    },
    'mta_sts': {
        **NEW_CHECKS['mta_sts'],
        'message': 'DE:MTA-STS enforced',
        'info': ['DE:Mode: enforce', 'DE:Max age: 604800 seconds', f'DE:Policy MX: {MX}'],
    },
    'tls_rpt': {
        **NEW_CHECKS['tls_rpt'],
        'message': 'DE:TLS-RPT configured',
        'warnings': ['DE:Senders only deliver to mailto: and https: addresses, not ftp://example.test'],
    },
}
GERMAN_HEADER = {i18n.UI_LANGUAGE_HEADER: 'de'}


@pytest.fixture
def german(monkeypatch, tmp_path):
    (tmp_path / 'de.json').write_text(json.dumps(GERMAN), encoding='utf-8')
    loaded = i18n.load_catalogs(tmp_path)
    assert loaded['de'] == GERMAN
    monkeypatch.setattr(i18n, '_catalogs', loaded)
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


@pytest.fixture
def world(monkeypatch, app_schema, german):
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        monkeypatch.setattr(settings._inner, key, False)
    monkeypatch.setattr(settings._inner, 'dns_change_alerts_enabled', False)
    monkeypatch.setattr(settings._inner, 'app_language', 'en')
    monkeypatch.setattr(alias_domains, '_cache', {OLD_ALIAS: OLD_DOMAIN, NEW_ALIAS: NEW_DOMAIN})
    monkeypatch.setattr(alias_domains, '_cache_loaded_at', time.monotonic())
    listed = [{'domain_name': name, 'active': 1} for name in (OLD_DOMAIN, NEW_DOMAIN, LEGACY_DOMAIN)]

    async def get_domains():
        return copy.deepcopy(listed)

    monkeypatch.setattr(mailcow_api, 'get_domains', get_domains)

    def cleanup():
        with database.get_db_context() as db:
            db.query(DomainDNSCheck).filter(DomainDNSCheck.domain_name.like(f'%.{ZONE}')).delete(
                synchronize_session=False)
            db.commit()

    cleanup()
    with database.get_db_context() as db:
        for name, checks in ((OLD_DOMAIN, OLD_CHECKS), (OLD_ALIAS, OLD_CHECKS), (NEW_DOMAIN, NEW_CHECKS),
                             (NEW_ALIAS, NEW_CHECKS), (LEGACY_DOMAIN, LEGACY_CHECKS)):
            db.add(DomainDNSCheck(domain_name=name, checked_at=CHECKED_AT,
                                  **{f'{key}_check': copy.deepcopy(value) for key, value in checks.items()}))
        db.commit()
    yield listed
    cleanup()


@pytest.fixture
def client(world):
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def summary_sources(monkeypatch, world):
    async def mailcow_info():
        return {'mailboxes': {'total': 1, 'active': 1}, 'aliases': {'total': 0, 'active': 0},
                'domains': {'total': 3, 'active': 3}}

    async def storage():
        return {'disk': '/var/vmail', 'used': '1G', 'total': '100G', 'used_percent': '1%'}

    async def nothing():
        return []

    traffic = {'total_sent': 0, 'total_received': 0, 'total_messages': 0, 'sent_failed': 0, 'failure_rate': 0.0,
               'date_range': '7days', 'start_date': '2026-11-30T00:00:00Z', 'end_date': '2026-12-07T00:00:00Z',
               'last_update': None}
    monkeypatch.setattr(reporting, 'get_mailbox_stats_summary', lambda date_range, db: dict(traffic))
    monkeypatch.setattr(reporting, 'get_all_mailbox_stats', lambda **kwargs: {'mailboxes': []})
    monkeypatch.setattr(reporting, 'get_mailcow_info', mailcow_info)
    monkeypatch.setattr(reporting, 'get_storage_status', storage)
    monkeypatch.setattr(reporting, 'get_monitored_hosts', lambda: {'hosts': []})
    monkeypatch.setattr(reporting, 'get_db_context', lambda: nullcontext(None))
    monkeypatch.setattr(mailcow_api, 'get_queue', nothing)
    monkeypatch.setattr(mailcow_api, 'get_quarantine', nothing)


def _live_checks(monkeypatch, module, names):
    for name in names:
        key = name.removeprefix('check_').removesuffix('_record')

        async def check(domain, *args, key=key):
            return copy.deepcopy(NEW_CHECKS[key])

        monkeypatch.setattr(module, name, check)


def _assert_shown(shown, expected, key):
    assert shown == expected, key
    assert isinstance(shown['message'], str) and shown['message'] == expected['message'], key
    for field in ('warnings', 'info'):
        for line, wanted in zip(shown.get(field, []), expected.get(field, []), strict=True):
            assert isinstance(line, str) and line == wanted, (key, field)


def _assert_english(shown, key):
    _assert_shown(shown, OLD_CHECKS[key], key)


def _assert_german(shown, key):
    _assert_shown(shown, GERMAN_CHECKS[key], key)


def _source_files():
    return [path for path in APP_DIR.rglob('*.py') if path.name != 'stored_texts.py']


def test_every_code_written_by_the_app_is_known():
    pattern = re.compile(r"stored_texts\.text\(\s*(['\"])([^'\"]+)\1")
    written = {match.group(2) for path in _source_files()
               for match in pattern.finditer(path.read_text(encoding='utf-8'))}
    assert len(written) > 100
    assert written - set(stored_texts.TEXTS) == set()


def test_every_known_code_is_used_by_the_app():
    sources = '\n'.join(path.read_text(encoding='utf-8') for path in _source_files())
    unused = [code for code in stored_texts.TEXTS if f"'{code}'" not in sources and f'"{code}"' not in sources]
    assert unused == []


def test_every_template_is_in_the_english_catalog():
    catalog = json.loads(EN_JSON.read_text(encoding='utf-8'))
    for code, template in stored_texts.TEXTS.items():
        if isinstance(template, tuple):
            one, many = template
            assert catalog.get(f'{one}|{many}') == {'one': one, 'other': many}, code
        else:
            assert catalog.get(template) == template, code


def test_render_passes_plain_values_through():
    assert stored_texts.render('Legacy English text') == 'Legacy English text'
    assert stored_texts.render(None) is None
    assert stored_texts.render(7) == 7


def test_render_falls_back_on_odd_stored_values():
    assert stored_texts.render({'code': 'no.such_code'}) == 'no.such_code'
    assert stored_texts.render({'code': 'spf.multiple', 'values': '3'}) == 'spf.multiple'
    assert stored_texts.render({'code': 5}) == ''
    assert stored_texts.render({}) == ''
    assert stored_texts.render({'code': 'dkim.tag_differs', 'values': ['t']}) == 't={1} differs from mailcow (t={2})'
    assert stored_texts.render({'code': 'spf.not_found', 'values': ['extra']}) == 'SPF record not found'
    with pytest.raises(KeyError):
        text('no.such_code')


def test_render_picks_the_plural_form_and_survives_a_missing_count():
    many = 'Server IPs 192.0.2.1 are NOT authorized in SPF record'
    assert stored_texts.render(text('spf.not_authorized', '192.0.2.1', count=1)) == \
        'Server IP 192.0.2.1 is NOT authorized in SPF record'
    assert stored_texts.render(text('spf.not_authorized', '192.0.2.1', count=2)) == many
    assert stored_texts.render({'code': 'spf.not_authorized', 'values': ['192.0.2.1']}) == many
    assert stored_texts.render({'code': 'spf.not_authorized', 'values': ['192.0.2.1'], 'count': '1'}) == many
    assert stored_texts.render({'code': 'spf.not_authorized', 'values': ['192.0.2.1'], 'count': True}) == many


def test_render_fills_nested_and_list_values():
    assert stored_texts.render(text('dkim.error', text('dkim.key_mismatch'))) == \
        'Error: Public key (p=) does not match the key in mailcow'
    assert stored_texts.render(text('tlsa.not_validated', [text('tlsa.unvalidated_mx', 'example.test'),
                                                          text('tlsa.unvalidated_address', MX)])) == \
        f'Not DNSSEC validated: MX records of example.test, address of {MX}'
    assert stored_texts.render(text('dkim.issue_detail', text('dkim.testing'), 'plain')) == \
        'DKIM is in TESTING mode (t=y) - plain'


def test_render_check_keeps_the_shape():
    stored = copy.deepcopy(NEW_CHECKS['dkim'])
    assert stored_texts.render_check(stored) == OLD_CHECKS['dkim']
    assert stored == NEW_CHECKS['dkim']
    assert stored_texts.render_check(None) is None
    assert stored_texts.render_check('text') == 'text'
    assert stored_texts.render_check({'status': 'success', 'record': 'v=spf1 -all'}) == \
        {'status': 'success', 'record': 'v=spf1 -all'}
    assert stored_texts.render_check({'status': 'unknown', 'message': None, 'warnings': None, 'info': 'odd'}) == \
        {'status': 'unknown', 'message': None, 'warnings': None, 'info': 'odd'}
    shown = stored_texts.render_check(NEW_CHECKS['tlsa'])
    assert isinstance(shown['warnings'], list) and isinstance(shown['info'], list)
    assert shown['hosts'] == NEW_CHECKS['tlsa']['hosts']


def test_render_checks_leaves_the_rest_alone():
    failure = {'domain': 'example.test', 'error': 'Unable to check DNS. Check the application logs.',
               'checked_at': '2026-12-01T08:30:00Z'}
    assert stored_texts.render_checks(failure) == failure
    assert stored_texts.render_checks(None) is None
    assert stored_texts.render_checks({}) == {}
    shown = stored_texts.render_checks({**NEW_CHECKS, 'tlsa': None, 'domain': 'example.test',
                                        'checked_at': '2026-12-01T08:30:00Z'})
    assert shown == {**OLD_CHECKS, 'tlsa': None, 'domain': 'example.test', 'checked_at': '2026-12-01T08:30:00Z'}


def test_render_follows_the_current_language(german):
    single, plural = text('spf.not_found'), text('spf.not_authorized', '192.0.2.1', count=1)
    several = text('spf.not_authorized', '192.0.2.1, 192.0.2.2', count=2)
    with i18n.speaking('de'):
        assert stored_texts.render(single) == 'DE:Kein SPF-Eintrag'
        assert stored_texts.render(plural) == 'DE:Server-IP 192.0.2.1 nicht erlaubt'
        assert stored_texts.render(several) == 'DE:Server-IPs 192.0.2.1, 192.0.2.2 nicht erlaubt'
        assert stored_texts.render('SPF record not found') == 'SPF record not found'
    assert stored_texts.render(single) == 'SPF record not found'
    assert stored_texts.render(plural) == 'Server IP 192.0.2.1 is NOT authorized in SPF record'
    assert stored_texts.render(several) == 'Server IPs 192.0.2.1, 192.0.2.2 are NOT authorized in SPF record'


def _by_name(body):
    found = {entry['domain_name']: entry for entry in body['domains']}
    for entry in body['domains']:
        found.update({alias['domain_name']: alias for alias in entry['alias_domains']})
    return found


def test_the_domain_list_shows_old_and_new_rows_the_same(client):
    response = client.get('/api/domains/all')
    assert response.status_code == 200, response.text
    shown = _by_name(response.json())
    for old, new in ((OLD_DOMAIN, NEW_DOMAIN), (OLD_ALIAS, NEW_ALIAS)):
        assert shown[new]['dns_checks'] == shown[old]['dns_checks']
        for key in OLD_CHECKS:
            _assert_english(shown[new]['dns_checks'][key], key)
    old_entry, new_entry = shown[OLD_DOMAIN], shown[NEW_DOMAIN]
    assert {k: v for k, v in new_entry.items() if k not in ('domain_name', 'alias_domains')} == \
        {k: v for k, v in old_entry.items() if k not in ('domain_name', 'alias_domains')}
    legacy = shown[LEGACY_DOMAIN]['dns_checks']
    assert legacy['spf']['message'] == 'Failed to check SPF. Check the application logs.'
    assert legacy['tlsa'] is None and legacy['dkim'] is None
    assert legacy['checked_at'] == shown[NEW_DOMAIN]['dns_checks']['checked_at']


def test_the_domain_list_translates_only_new_rows(client):
    response = client.get('/api/domains/all', headers=GERMAN_HEADER)
    assert response.status_code == 200, response.text
    shown = _by_name(response.json())
    for key in GERMAN_CHECKS:
        for name in (NEW_DOMAIN, NEW_ALIAS):
            _assert_german(shown[name]['dns_checks'][key], key)
        for name in (OLD_DOMAIN, OLD_ALIAS):
            _assert_english(shown[name]['dns_checks'][key], key)
    assert shown[LEGACY_DOMAIN]['dns_checks']['spf']['message'] == 'Failed to check SPF. Check the application logs.'


def test_the_cached_domain_overview_is_the_same_for_old_and_new_rows(client, monkeypatch):
    async def no_live_lookup(domain):
        raise AssertionError('a cached record must not be looked up again')

    monkeypatch.setattr(dmarc_router, 'check_dmarc_record', no_live_lookup)
    monkeypatch.setattr(dmarc_router, 'check_tls_rpt_record', no_live_lookup)
    old = client.get(f'/api/dmarc/domains/{OLD_DOMAIN}/overview')
    new = client.get(f'/api/dmarc/domains/{NEW_DOMAIN}/overview')
    assert old.status_code == 200 and new.status_code == 200, (old.text, new.text)
    old_body, new_body = old.json(), new.json()
    assert new_body.pop('domain') == NEW_DOMAIN and old_body.pop('domain') == OLD_DOMAIN
    assert new_body == old_body
    _assert_english(new_body['dmarc_record'], 'dmarc')
    _assert_english(new_body['tls_rpt_record'], 'tls_rpt')

    german = client.get(f'/api/dmarc/domains/{NEW_DOMAIN}/overview', headers=GERMAN_HEADER).json()
    _assert_german(german['dmarc_record'], 'dmarc')
    _assert_german(german['tls_rpt_record'], 'tls_rpt')
    legacy = client.get(f'/api/dmarc/domains/{OLD_DOMAIN}/overview', headers=GERMAN_HEADER).json()
    _assert_english(legacy['dmarc_record'], 'dmarc')
    _assert_english(legacy['tls_rpt_record'], 'tls_rpt')


def test_the_cached_tls_rpt_record_is_the_same_for_old_and_new_rows(client, monkeypatch):
    async def no_live_lookup(domain):
        raise AssertionError('a cached record must not be looked up again')

    monkeypatch.setattr(dmarc_router, 'check_tls_rpt_record', no_live_lookup)
    old = client.get(f'/api/dmarc/domains/{OLD_DOMAIN}/tls-rpt-record').json()
    new = client.get(f'/api/dmarc/domains/{NEW_DOMAIN}/tls-rpt-record').json()
    assert old == {'domain': OLD_DOMAIN, 'tls_rpt_record': OLD_CHECKS['tls_rpt']}
    assert new == {'domain': NEW_DOMAIN, 'tls_rpt_record': OLD_CHECKS['tls_rpt']}
    _assert_english(new['tls_rpt_record'], 'tls_rpt')

    german = client.get(f'/api/dmarc/domains/{NEW_DOMAIN}/tls-rpt-record', headers=GERMAN_HEADER).json()
    legacy = client.get(f'/api/dmarc/domains/{OLD_DOMAIN}/tls-rpt-record', headers=GERMAN_HEADER).json()
    _assert_german(german['tls_rpt_record'], 'tls_rpt')
    _assert_english(legacy['tls_rpt_record'], 'tls_rpt')


def test_live_checks_are_shown_in_the_reader_language(client, monkeypatch):
    _live_checks(monkeypatch, domains, ['check_spf_record', 'check_dkim_record', 'check_dmarc_record',
                                        'check_dnssec_record', 'check_tlsa_record', 'check_mta_sts_record',
                                        'check_tls_rpt_record'])
    _live_checks(monkeypatch, dmarc_router, ['check_dmarc_record', 'check_tls_rpt_record'])

    for headers, assert_shown in (({}, _assert_english), (GERMAN_HEADER, _assert_german)):
        response = client.post(f'/api/domains/{LIVE_DOMAIN}/check-dns', headers=headers)
        assert response.status_code == 200, response.text
        data = response.json()['data']
        assert data['domain'] == LIVE_DOMAIN and isinstance(data['checked_at'], str)
        for key in OLD_CHECKS:
            assert_shown(data[key], key)

    for name in (LIVE_DOMAIN, f'unchecked.{ZONE}'):
        with database.get_db_context() as db:
            db.query(DomainDNSCheck).filter(DomainDNSCheck.domain_name == name).delete(synchronize_session=False)
            db.commit()
        for headers, assert_shown in (({}, _assert_english), (GERMAN_HEADER, _assert_german)):
            overview = client.get(f'/api/dmarc/domains/{name}/overview', headers=headers).json()
            assert_shown(overview['dmarc_record'], 'dmarc')
            assert_shown(overview['tls_rpt_record'], 'tls_rpt')
            record = client.get(f'/api/dmarc/domains/{name}/tls-rpt-record', headers=headers).json()
            assert_shown(record['tls_rpt_record'], 'tls_rpt')


def test_a_cached_row_with_empty_columns_falls_back_to_live_checks(client, monkeypatch):
    _live_checks(monkeypatch, dmarc_router, ['check_dmarc_record', 'check_tls_rpt_record'])
    overview = client.get(f'/api/dmarc/domains/{LEGACY_DOMAIN}/overview').json()
    _assert_english(overview['dmarc_record'], 'dmarc')
    _assert_english(overview['tls_rpt_record'], 'tls_rpt')


def test_the_summary_api_lists_the_same_dns_issues_for_old_and_new_rows(client, summary_sources):
    response = client.get('/api/system/summary')
    assert response.status_code == 200, response.text
    assert response.json()['dns_issues'] == [
        {'domain': OLD_DOMAIN, 'issues': ISSUES},
        {'domain': NEW_DOMAIN, 'issues': ISSUES},
        {'domain': LEGACY_DOMAIN, 'issues': ['SPF: Failed to check SPF. Check the application logs.']},
    ]
    german = client.get('/api/system/summary', headers=GERMAN_HEADER)
    assert german.status_code == 200, german.text
    assert german.json()['dns_issues'] == [
        {'domain': OLD_DOMAIN, 'issues': ISSUES},
        {'domain': NEW_DOMAIN, 'issues': GERMAN_ISSUES},
        {'domain': LEGACY_DOMAIN, 'issues': ['SPF: Failed to check SPF. Check the application logs.']},
    ]


def test_the_weekly_summary_writes_new_rows_in_the_system_language(summary_sources, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'de')
    monkeypatch.setattr(settings._inner, 'tz', 'UTC')
    with i18n.speaking(i18n.DEFAULT_LANGUAGE):
        data = asyncio.run(reporting.get_system_summary_data())
        _, body, html = reporting.build_summary_email(data, now=NOW)
        assert i18n.current_language() == i18n.DEFAULT_LANGUAGE
    lines = body.split('\n')
    assert f'  {NEW_DOMAIN}: ' + '; '.join(GERMAN_ISSUES) in lines
    assert f'  {OLD_DOMAIN}: ' + '; '.join(ISSUES) in lines
    assert GERMAN_SPF in html and 'DE:DKIM passt nicht' in html


def _notify_dns(monkeypatch, changes):
    monkeypatch.setattr(stored_alerts, 'record_dns_change', lambda name, found: True)
    sent = []
    monkeypatch.setattr(notification_service, 'notify',
                        lambda subject, body, **kw: sent.append((subject, body, kw['html_content'])))
    with i18n.speaking(i18n.DEFAULT_LANGUAGE):
        domains.notify_dns_changes('example.test', changes)
    [(_, body, html)] = sent
    return body, html


DNSSEC_CHANGE = [{'type': 'DNSSEC', 'old': text('dnssec.validated'), 'new': text('dnssec.validation_fails')}]


def test_a_dns_change_alert_writes_new_values_in_the_system_language(german, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'de')
    body, html = _notify_dns(monkeypatch, copy.deepcopy(DNSSEC_CHANGE))
    assert '\nDNSSEC\n  before: DE:DNSSEC geprueft\n  now:    DE:DNSSEC kaputt\n' in body
    assert 'DE:DNSSEC geprueft' in html and 'DE:DNSSEC kaputt' in html


def test_a_dns_change_alert_writes_new_values_in_english(german, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'en')
    body, html = _notify_dns(monkeypatch, copy.deepcopy(DNSSEC_CHANGE))
    assert ('\nDNSSEC\n  before: DNSSEC signed and validated\n'
            '  now:    DNSSEC validation fails - resolvers that check signatures cannot resolve this domain\n') in body
    assert 'DNSSEC signed and validated' in html
