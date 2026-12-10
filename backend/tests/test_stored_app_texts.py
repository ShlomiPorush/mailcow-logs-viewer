import asyncio
import datetime
import json
import secrets
import types

import httpx
import pytest
from sqlalchemy import func

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database, i18n, stored_texts  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.models import SystemSetting  # noqa: E402
from app.routers import settings as settings_router  # noqa: E402
from app.services import settings_store  # noqa: E402

text = stored_texts.text
GERMAN_HEADER = {i18n.UI_LANGUAGE_HEADER: 'de'}
EXTRA_GERMAN = {word: 'DE:' + word for word in ('(removed)', 'TLSA record matched the certificate')}


def _german_catalog():
    catalog = {}
    for template in stored_texts.TEXTS.values():
        if isinstance(template, tuple):
            one, many = template
            catalog[f'{one}|{many}'] = {'one': 'DE:' + one, 'other': 'DE:' + many}
        else:
            catalog[template] = 'DE:' + template
    catalog.update(EXTRA_GERMAN)
    return catalog


@pytest.fixture
def german(monkeypatch, tmp_path):
    (tmp_path / 'de.json').write_text(json.dumps(_german_catalog()), encoding='utf-8')
    loaded = i18n.load_catalogs(tmp_path)
    monkeypatch.setattr(i18n, '_catalogs', loaded)
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


def _set(monkeypatch, key, value):
    if key in vars(settings):
        monkeypatch.delattr(settings, key)
    monkeypatch.setattr(settings._inner, key, value)


@pytest.fixture
def open_app(monkeypatch, app_schema, german):
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        _set(monkeypatch, key, False)
    _set(monkeypatch, 'app_language', 'en')
    return TestClient(app, raise_server_exceptions=False)


def test_stored_reads_only_encoded_texts():
    entry = text('maxmind.status', 500)
    assert stored_texts.stored(stored_texts.encode(entry)) == entry
    assert stored_texts.stored(stored_texts.encode(stored_texts.outside('{"code": 1}'))) == {
        'parts': ['{"code": 1}']}
    for value in (None, 7, '', 'Invalid', '{"code"', '{"other": 1}', '{"code": 1', '[{"code": "x"}]',
                  ' {"code": "x"}', '{"a":' + '[' * 100000 + ']' * 100000 + '}'):
        assert stored_texts.stored(value) is value


def test_render_joins_parts_and_applies_the_limit():
    assert stored_texts.render(stored_texts.joined(text('maxmind.invalid'), '; ', 'outside')) == 'Invalid; outside'
    assert stored_texts.render({'parts': ['a' * 20], 'limit': 5}) == 'aaaaa'
    assert stored_texts.render({**text('maxmind.status', 500), 'limit': 8}) == 'Status 5'
    for junk in ({'parts': 'x'}, {'parts': None}):
        assert stored_texts.render(junk) == ''
    assert stored_texts.render({'parts': ['a'], 'limit': 'x'}) == 'a'
    assert stored_texts.render({'parts': ['a'], 'limit': True}) == 'a'
    assert stored_texts.render('{"code": "maxmind.invalid"}') == '{"code": "maxmind.invalid"}'


def test_encode_keeps_a_title_within_its_column():
    name = '\\"' * 128
    entry = text('maxmind.status', name)
    raw = stored_texts.encode(entry, size=255)
    assert len(raw) <= 255
    shortened = stored_texts.stored(raw)
    assert shortened['code'] == 'maxmind.status'
    assert name.startswith(shortened['values'][0]) and shortened['values'][0]
    assert stored_texts.encode(entry) == json.dumps(entry, ensure_ascii=False, separators=(',', ':'))
    assert stored_texts.encode(text('maxmind.invalid'), size=10) == '{"code":"maxmind.invalid"}'
    nested = stored_texts.joined(text('maxmind.status', 'x' * 300), ' ', 'y' * 10)
    assert len(stored_texts.encode(nested, size=255)) <= 255


def test_english_and_errors_ignore_the_current_language(german):
    entry = text('maxmind.connection_error')
    with i18n.speaking('de'):
        assert stored_texts.render(entry) == 'DE:Connection error'
        assert stored_texts.english(entry) == 'Connection error'
        error = stored_texts.TextError(entry)
        assert str(error) == 'Connection error'
        assert stored_texts.render(stored_texts.error_text(error)) == 'DE:Connection error'
        assert stored_texts.error_text(ValueError('boom')) == {'parts': ['boom']}
        assert i18n.current_language() == 'de'


@pytest.fixture
def maxmind_rows(app_schema):
    with database.get_db_context() as db:
        before = {row.key: row.value for row in db.query(SystemSetting).filter(SystemSetting.key.like('maxmind.%'))}
    yield
    with database.get_db_context() as db:
        db.query(SystemSetting).filter(SystemSetting.key.like('maxmind.%')).delete(synchronize_session=False)
        db.add_all(SystemSetting(key=key, value=value) for key, value in before.items())
        db.commit()


def _maxmind_error(saved_error, language='en'):
    with database.get_db_context() as db:
        settings_store.save_maxmind_validation_status(db, {'configured': True, 'valid': False, 'error': saved_error})
        with i18n.speaking(language):
            return settings_store.get_maxmind_validation_status(db)['error']


@pytest.mark.parametrize('old,new', [('Invalid', text('maxmind.invalid')),
                                     ('Status 500', text('maxmind.status', 500)),
                                     ('Connection error', text('maxmind.connection_error'))])
def test_maxmind_status_is_the_same_for_old_and_new_rows(german, maxmind_rows, old, new):
    assert _maxmind_error(old) == _maxmind_error(new) == old
    assert _maxmind_error(old, 'de') == old
    assert _maxmind_error(new, 'de') == 'DE:' + old
    with database.get_db_context() as db:
        raw = db.query(SystemSetting).filter(SystemSetting.key == 'maxmind.license_error').one().value
    assert json.loads(raw) == new
    assert _maxmind_error(None) is None


class _MaxMind:
    status = 401

    def __init__(self, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def post(self, url, **kwargs):
        return httpx.Response(self.status, request=httpx.Request('POST', url))


def test_maxmind_check_answers_in_the_reader_language(open_app, maxmind_rows, monkeypatch):
    _set(monkeypatch, 'maxmind_license_key', secrets.token_hex(16))
    monkeypatch.setattr(settings_router, 'httpx', types.SimpleNamespace(AsyncClient=_MaxMind, Timeout=httpx.Timeout))
    assert open_app.post('/api/settings/maxmind/validate').json()['error'] == 'Invalid'
    assert open_app.post('/api/settings/maxmind/validate', headers=GERMAN_HEADER).json()['error'] == 'DE:Invalid'
    monkeypatch.setattr(_MaxMind, 'status', 204)
    assert open_app.post('/api/settings/maxmind/validate', headers=GERMAN_HEADER).json()['error'] is None


BLOCKLIST = {'name': 'Example RBL', 'zone': 'rbl.example.test', 'info_url': ''}


@pytest.mark.parametrize('answer,english', [
    ('127.255.255.252', 'Query rejected (typing error in the zone name) - status unknown'),
    ('127.255.255.254', 'Query rejected: sent via a public/open DNS resolver. Set BLACKLIST_DNS_SERVERS to your own '
                        'recursive resolver (mailcow: 172.22.1.254) - status unknown'),
    ('127.255.255.255', 'Query rejected: too many queries from this resolver - status unknown'),
    ('127.255.255.1', 'Query rejected (127.255.255.1) - status unknown'),
    ('127.0.0.1', 'Invalid answer (127.0.0.1): the DNS resolver appears to block or rewrite this RBL domain - '
                  'status unknown'),
    ('203.0.113.9', 'Invalid DNSBL answer (203.0.113.9) - the DNS resolver appears to rewrite NXDOMAIN responses - '
                    'status unknown'),
    (RuntimeError('timed out'), 'All DNS resolvers failed - timed out'),
])
def test_blocklist_answers_are_stored_as_codes(german, monkeypatch, answer, english):
    from app.services import blacklist_service, dns_resolver

    async def resolve(query, record_type, timeout):
        if isinstance(answer, Exception):
            raise answer
        return [answer]

    monkeypatch.setattr(dns_resolver, 'resolve_for_blacklist', resolve)
    result = asyncio.run(blacklist_service.check_ip_in_blacklist('192.0.2.1', BLOCKLIST, 0))
    assert result['status'] == 'error'
    assert stored_texts.stored(result['response'])['code'].startswith('blocklist.')
    shown = blacklist_service.shown_results([result])[0]
    assert shown == {**result, 'response': english}
    with i18n.speaking('de'):
        assert blacklist_service.shown_results([result])[0]['response'] == 'DE:' + english


def test_spamhaus_and_crashed_checks_are_stored_as_codes(german, monkeypatch):
    from app.services import blacklist_service, dns_resolver

    async def resolve(query, record_type, timeout):
        return ['127.0.1.2']

    monkeypatch.setattr(dns_resolver, 'resolve_for_blacklist', resolve)
    spamhaus = {'name': 'Spamhaus ZEN', 'zone': 'zen.spamhaus.org', 'info_url': ''}
    result = asyncio.run(blacklist_service.check_ip_in_blacklist('192.0.2.1', spamhaus, 0))
    assert blacklist_service.shown_results([result])[0]['response'] == (
        'Unexpected Spamhaus answer (127.0.1.2) - not a documented listing code - status unknown')
    listed = {**BLOCKLIST, 'status': 'listed', 'listed': True, 'response': '127.0.0.2'}
    assert blacklist_service.shown_results([listed, 'odd']) == [listed, 'odd']


BLOCKLIST_HOST = '198.51.100.77'
OLD_RESULTS = [{**BLOCKLIST, 'status': 'error', 'listed': False,
                'response': 'Query rejected (127.255.255.1) - status unknown'},
               {**BLOCKLIST, 'zone': 'two.example.test', 'status': 'listed', 'listed': True,
                'response': '127.0.0.2'}]
NEW_RESULTS = [{**OLD_RESULTS[0], 'response': stored_texts.encode(text('blocklist.rejected', '127.255.255.1'))},
               OLD_RESULTS[1]]


@pytest.fixture
def blocklist_rows(open_app, monkeypatch):
    from app.models import BlacklistCheck, MonitoredHost
    from app.services import blacklist_service

    monkeypatch.setattr(blacklist_service, 'reconcile_monitored_hosts', lambda db: None)

    def cleanup():
        with database.get_db_context() as db:
            db.query(BlacklistCheck).filter(BlacklistCheck.server_ip == BLOCKLIST_HOST).delete()
            db.query(MonitoredHost).filter(MonitoredHost.hostname == BLOCKLIST_HOST).delete()
            db.commit()

    def write(results):
        cleanup()
        with database.get_db_context() as db:
            db.add(MonitoredHost(hostname=BLOCKLIST_HOST, source='test', active=True))
            db.add(BlacklistCheck(server_ip=BLOCKLIST_HOST, total_blacklists=2, listed_count=1, error_count=1,
                                  status='listed', results=results, checked_at=datetime.datetime.utcnow()))
            db.commit()

    yield write
    cleanup()


def _monitored(client, headers=None):
    hosts = client.get('/api/blacklist/monitored', headers=headers or {}).json()['hosts']
    return next(host for host in hosts if host['hostname'] == BLOCKLIST_HOST)['results']


def test_blocklist_results_are_the_same_for_old_and_new_rows(open_app, blocklist_rows):
    blocklist_rows(OLD_RESULTS)
    old, old_german = _monitored(open_app), _monitored(open_app, GERMAN_HEADER)
    blocklist_rows(NEW_RESULTS)
    new, new_german = _monitored(open_app), _monitored(open_app, GERMAN_HEADER)
    assert old == new == old_german
    assert new_german[0]['response'] == 'DE:Query rejected (127.255.255.1) - status unknown'
    assert new_german[1] == new[1]


def test_blocklist_progress_is_shown_in_the_reader_language(open_app, monkeypatch):
    from app.services import blacklist_service

    monkeypatch.setitem(blacklist_service._check_progress, 'current_blacklist',
                        text('blocklist.cooldown', 'mx.example.test'))
    assert open_app.get('/api/blacklist/progress').json()['current_blacklist'] == (
        'Cooldown 10s before checking mx.example.test...')
    assert open_app.get('/api/blacklist/progress', headers=GERMAN_HEADER).json()['current_blacklist'] == (
        'DE:Cooldown 10s before checking mx.example.test...')
    monkeypatch.setitem(blacklist_service._check_progress, 'current_blacklist', 'Spamhaus ZEN')
    assert open_app.get('/api/blacklist/progress', headers=GERMAN_HEADER).json()['current_blacklist'] == 'Spamhaus ZEN'


EXTRA_GERMAN['Failed: {0}'] = 'DE:Failed: {0}'
EXTRA_GERMAN['Webhook URL'] = 'DE:Webhook URL'
HOOK = 'https://hooks.example.test/services/T0/B0/hook'


@pytest.fixture
def channel(open_app):
    from app.models import NotificationChannel

    with database.get_db_context() as db:
        row = NotificationChannel(name='stored texts', channel_type='discord', config={'webhook_url': HOOK},
                                  enabled=False)
        db.add(row)
        db.commit()
        channel_id = row.id

    def write(last_error):
        with database.get_db_context() as db:
            db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).update(
                {'last_status': 'failed', 'last_error': last_error})
            db.commit()

    def read(headers=None):
        channels = open_app.get('/api/notifications/channels', headers=headers or {}).json()['channels']
        return next(c for c in channels if c['id'] == channel_id)['last_error']

    yield types.SimpleNamespace(id=channel_id, write=write, read=read)
    with database.get_db_context() as db:
        db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).delete()
        db.commit()


def _answering(monkeypatch, status=None, body='', error=None):
    from app.services import notification_channels as nc

    async def post(url, kwargs):
        if error:
            raise error
        return status, body

    monkeypatch.setattr(nc, '_post', post)


def test_channel_errors_are_the_same_for_old_and_new_rows(channel):
    channel.write('HTTP 500: boom')
    old, old_german = channel.read(), channel.read(GERMAN_HEADER)
    channel.write(stored_texts.encode({**text('channels.http_error', 500, 'boom'), 'limit': 500}))
    assert old == old_german == channel.read() == 'HTTP 500: boom'
    assert channel.read(GERMAN_HEADER) == 'DE:HTTP 500: boom'


def test_a_channel_test_answers_and_stores_in_the_reader_language(open_app, channel, monkeypatch):
    _answering(monkeypatch, 500, 'x' * 300)
    answer = open_app.post(f'/api/notifications/channels/{channel.id}/test').json()
    assert answer['logs'][-1] == 'Failed: HTTP 500: ' + 'x' * 200
    assert channel.read() == 'HTTP 500: ' + 'x' * 200
    answer = open_app.post(f'/api/notifications/channels/{channel.id}/test', headers=GERMAN_HEADER).json()
    assert answer['logs'][-1] == 'DE:Failed: DE:HTTP 500: ' + 'x' * 200
    assert channel.read(GERMAN_HEADER) == 'DE:HTTP 500: ' + 'x' * 200
    unsaved = open_app.post('/api/notifications/test', headers=GERMAN_HEADER,
                            json={'channel_type': 'discord', 'config': {'webhook_url': HOOK}}).json()
    assert unsaved['logs'][-1] == 'DE:Failed: DE:HTTP 500: ' + 'x' * 200


def test_only_the_stored_channel_error_is_cut(open_app, channel, monkeypatch):
    _answering(monkeypatch, error=RuntimeError('y' * 600))
    answer = open_app.post(f'/api/notifications/channels/{channel.id}/test').json()
    assert answer['logs'][-1] == 'Failed: ' + 'y' * 600
    assert channel.read() == 'y' * 500


def test_a_missing_field_names_the_field_in_the_reader_language(open_app):
    answer = open_app.post('/api/notifications/test', headers=GERMAN_HEADER,
                           json={'channel_type': 'discord', 'config': {}}).json()
    assert answer['logs'][-1] == 'DE:Failed: DE:Enter DE:Webhook URL.'
    answer = open_app.post('/api/notifications/test', json={'channel_type': 'discord', 'config': {}}).json()
    assert answer['logs'][-1] == 'Failed: Enter Webhook URL.'


def test_an_unreadable_destination_keeps_its_fixed_text(german, monkeypatch):
    from app.services import notification_channels as nc

    _answering(monkeypatch, 502, 'body')
    monkeypatch.setattr(nc, '_sanitize_error', lambda channel_type, config, error_text: None)
    ok, error = nc.send_to_config('discord', {'webhook_url': HOOK}, 'S', 'M')
    assert stored_texts.english(error) == (
        'HTTP 502: Could not send the notification. Check the destination URL and credentials.')
    with i18n.speaking('de'):
        assert stored_texts.render(error) == (
            'DE:HTTP 502: DE:Could not send the notification. Check the destination URL and credentials.')


EXTRA_GERMAN['The last run failed.'] = 'DE:The last run failed.'
EXTRA_GERMAN['Rspamd password'] = 'DE:Rspamd password'


def _credentials_message(monkeypatch, results):
    from app import scheduler
    from app.services.job_status import job_status

    checks = {name: {'configured': lambda: True} for name in results}

    async def validate(name):
        if isinstance(results[name], Exception):
            raise results[name]
        return results[name]

    monkeypatch.setattr(settings_router, '_CREDENTIAL_CHECKS', checks)
    monkeypatch.setattr(settings_router, '_validate_credential', validate)
    monkeypatch.setitem(job_status, 'check_credentials', dict(job_status['check_credentials']))
    asyncio.run(scheduler.check_credentials_job())
    return job_status['check_credentials']['error']


def test_the_credential_check_says_the_same_in_english(german, monkeypatch):
    one = _credentials_message(monkeypatch, {'rspamd_password': {'configured': True, 'valid': False,
                                                                 'error': 'connection'}})
    assert stored_texts.english(one) == 'The Rspamd password could not be reached. See Settings > Mailcow.'
    both = _credentials_message(monkeypatch, {
        'mailcow_rw_key': RuntimeError('boom'),
        'rspamd_password': {'configured': True, 'valid': False, 'error': 'odd'}})
    assert stored_texts.english(both) == ('The Read-Write API key could not be checked; the Rspamd password was not '
                                          'accepted. See Settings > Mailcow.')
    with i18n.speaking('de'):
        assert stored_texts.render(one) == (
            'DE:{0}. See Settings > Mailcow.'.format('DE:The {0} could not be reached'.format('DE:Rspamd password')))


def test_job_errors_are_shown_in_the_reader_language(open_app, monkeypatch):
    from app import scheduler

    for job, error in (('dns_check', text('jobs.alias_domains_unread', text('mailcow.unreachable'))),
                       ('update_geoip', text('geoip.download_failed_both'))):
        monkeypatch.setitem(scheduler.job_status, job, {'status': 'failed', 'last_run': None, 'error': error})
    jobs = open_app.get('/api/settings/info').json()['background_jobs']
    assert jobs['dns_check']['error'] == (
        'Alias domains could not be read: mailcow cannot be reached. It is tried again within 30 seconds.')
    jobs = open_app.get('/api/settings/info', headers=GERMAN_HEADER).json()['background_jobs']
    assert jobs['dns_check']['error'] == (
        'DE:Alias domains could not be read: DE:mailcow cannot be reached. It is tried again within 30 seconds.')
    geoip = open_app.get('/api/settings/geoip/status', headers=GERMAN_HEADER).json()
    assert geoip['job_error'] == 'DE:' + stored_texts.english(text('geoip.download_failed_both'))
    monkeypatch.setitem(scheduler.job_status, 'dns_check', {'status': 'failed', 'last_run': None, 'error': 'raw'})
    assert open_app.get('/api/settings/info', headers=GERMAN_HEADER).json()['background_jobs']['dns_check'][
        'error'] == 'raw'


def test_a_reader_without_settings_sees_only_that_the_run_failed(german, monkeypatch):
    from app import user_access

    monkeypatch.setattr(user_access, 'caller_may', lambda request, area, level: False)
    with i18n.speaking('de'):
        assert user_access.job_error(None, text('jobs.no_domains')) == 'DE:The last run failed.'
        assert user_access.job_error(None, None) is None
    assert user_access.job_error(None, text('jobs.no_domains')) == 'The last run failed.'


def test_an_app_error_keeps_its_text_through_the_exits(german):
    from app.mailcow_api import MailcowAPIError, MailcowRwKeyError, MailcowUnreachableError
    from app.utils import internal_error

    error = MailcowUnreachableError()
    assert str(error) == 'mailcow cannot be reached. It is tried again within 30 seconds.'
    assert error.transient is True and isinstance(error, MailcowAPIError)
    assert MailcowRwKeyError('rejected').transient is False
    with i18n.speaking('de'):
        assert internal_error(error).detail == 'DE:mailcow cannot be reached. It is tried again within 30 seconds.'
        assert stored_texts.render(stored_texts.error_text(error)) == (
            'DE:mailcow cannot be reached. It is tried again within 30 seconds.')


def _sync_row(error_message, failure_error):
    from app.models import DMARCSync

    with database.get_db_context() as db:
        row = DMARCSync(sync_type='auto', status='error', started_at=datetime.datetime(2099, 1, 1),
                        error_message=error_message,
                        failed_emails=[{'email_id': '1', 'folder': 'INBOX', 'message_id': '<r@example.test>',
                                        'subject': 'Report', 'error': failure_error}])
        db.add(row)
        db.commit()
        return row.id


@pytest.fixture
def dmarc_syncs(open_app, monkeypatch):
    from app.models import DMARCSync

    _set(monkeypatch, 'dmarc_imap_enabled', True)
    made = []

    def write(error_message, failure_error):
        made.append(_sync_row(error_message, failure_error))

    def read(headers=None):
        rows = open_app.get('/api/dmarc/imap/history', headers=headers or {}).json()['data']
        row = next(row for row in rows if row['id'] == made[-1])
        latest = open_app.get('/api/dmarc/imap/status', headers=headers or {}).json()['latest_sync']
        assert latest['id'] == made[-1]
        assert latest['error_message'] == row['error_message']
        return row['error_message'], row['failed_emails'][0]['error']

    yield types.SimpleNamespace(write=write, read=read)
    with database.get_db_context() as db:
        db.query(DMARCSync).filter(DMARCSync.id.in_(made)).delete(synchronize_session=False)
        db.commit()


DMARC_MESSAGE = "Failed to select folder Gone; 1 emails failed to process"
DMARC_FAILURE = "reports.zip: The ZIP file holds more than one report. Send each report in its own file."


def _new_dmarc_texts():
    from app.services import dmarc_imap_service as imap

    message = imap._stored_failure(imap._one_line([text('dmarc.folder_not_selected', 'Gone'),
                                                   text('dmarc.emails_failed', 1)]))
    failure = imap._stored_failure(imap._one_line([
        stored_texts.joined('reports.zip', ': ', text('reports.zip_with_several'))]))
    return message, failure


def test_dmarc_import_errors_are_the_same_for_old_and_new_rows(dmarc_syncs):
    dmarc_syncs.write(DMARC_MESSAGE, DMARC_FAILURE)
    old, old_german = dmarc_syncs.read(), dmarc_syncs.read(GERMAN_HEADER)
    dmarc_syncs.write(*_new_dmarc_texts())
    assert old == old_german == dmarc_syncs.read() == (DMARC_MESSAGE, DMARC_FAILURE)
    assert dmarc_syncs.read(GERMAN_HEADER) == (
        'DE:Failed to select folder Gone; DE:1 emails failed to process',
        'reports.zip: DE:The ZIP file holds more than one report. Send each report in its own file.')


def test_the_dmarc_error_keeps_its_limit_everywhere(dmarc_syncs, monkeypatch):
    from app import scheduler
    from app.services import dmarc_imap_service as imap

    long_name = 'f' * 990
    error = imap._stored_failure(imap._one_line([text('dmarc.folder_not_selected', long_name),
                                                 text('dmarc.emails_failed', 3)]))
    english = f'Failed to select folder {long_name}; 3 emails failed to process'[:1000]
    dmarc_syncs.write(error, error)
    assert dmarc_syncs.read() == (english, english)
    assert len(dmarc_syncs.read(GERMAN_HEADER)[0]) == 1000

    def failed_sync(trigger):
        return {'status': 'error', 'error_message': error}

    monkeypatch.setattr(scheduler, 'sync_dmarc_reports_from_imap', failed_sync)
    monkeypatch.setattr(scheduler.settings._inner, 'dmarc_imap_enabled', True)
    monkeypatch.setitem(scheduler.job_status, 'dmarc_imap_sync', dict(scheduler.job_status['dmarc_imap_sync']))
    asyncio.run(scheduler.dmarc_imap_sync_job())
    assert stored_texts.english(scheduler.job_status['dmarc_imap_sync']['error']) == english


def test_a_rejected_upload_answers_in_the_reader_language(open_app):
    import io
    import zipfile

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as zipped:
        zipped.writestr('a.xml', '<feedback/>')
        zipped.writestr('b.xml', '<feedback/>')
    files = {'file': ('reports.zip', archive.getvalue(), 'application/zip')}
    english = 'The ZIP file holds more than one report. Send each report in its own file.'
    answer = open_app.post('/api/dmarc/upload', files=files)
    assert (answer.status_code, answer.json()['detail']) == (400, english)
    answer = open_app.post('/api/dmarc/upload', files=files, headers=GERMAN_HEADER)
    assert (answer.status_code, answer.json()['detail']) == (400, 'DE:' + english)


def test_the_dmarc_error_email_is_written_in_the_system_language(german):
    from app.services import dmarc_notifications

    failures = [{'email_id': '1', 'message_id': '<r@example.test>', 'subject': 'Report',
                 'error': _new_dmarc_texts()[1]},
                {'email_id': '2', 'message_id': '<s@example.test>', 'subject': 'Report', 'error': DMARC_FAILURE}]
    with i18n.speaking('de'):
        body = dmarc_notifications._create_text_content(failures, 7)
        html = dmarc_notifications._create_html_content(failures, 7)
    assert 'reports.zip: DE:The ZIP file holds more than one report.' in body
    assert DMARC_FAILURE in body
    assert 'reports.zip: DE:The ZIP file holds more than one report.' in html
    english = dmarc_notifications._create_text_content(failures, 7)
    assert english.count(DMARC_FAILURE) == 2


HIT_IP = '203.0.113.77'
OLD_REASON = 'Banned by Fail2ban 4 times in 7 days'
OLD_ERROR = 'Not banned yet: mailcow did not confirm the Fail2ban change'
NEW_REASON = stored_texts.encode(text('protection.repeat_offender', 4, 7))
NEW_ERROR = stored_texts.encode(text('protection.not_banned_yet', text('protection.change_not_confirmed')))
GERMAN_REASON = 'DE:Banned by Fail2ban 4 times in 7 days'
GERMAN_ERROR = 'DE:Not banned yet: DE:mailcow did not confirm the Fail2ban change'


@pytest.fixture
def protection_hit(open_app, monkeypatch):
    from unittest.mock import AsyncMock

    from app.mailcow_api import mailcow_api
    from app.models import ProtectionHit
    from app.services import security_addresses

    monkeypatch.setattr(mailcow_api, 'get_fail2ban', AsyncMock(return_value=None))
    security_addresses.forget()

    def cleanup():
        with database.get_db_context() as db:
            db.query(ProtectionHit).filter(ProtectionHit.ip == HIT_IP).delete()
            db.commit()
        security_addresses.forget()

    def write(reason, error):
        cleanup()
        now = datetime.datetime.utcnow()
        with database.get_db_context() as db:
            db.add(ProtectionHit(ip=HIT_IP, rule='repeat_offender', mode='enforce', status='pending', reason=reason,
                                 error=error, usernames=[], log_ids=[], attempts=4, first_seen=now, last_seen=now))
            db.commit()

    def read(headers=None):
        headers = headers or {}
        hits = open_app.get('/api/protection/hits', headers=headers).json()['hits']
        listed = next(h for h in hits if h['ip'] == HIT_IP)
        items = open_app.get('/api/security/addresses', params={'list': 'review'}, headers=headers).json()['items']
        address = next(item for item in items if item['ip'] == HIT_IP)['hits'][0]
        card = open_app.get('/api/entities/ip', params={'value': HIT_IP}, headers=headers).json()
        carded = card['sources']['protection']['items'][0]
        return [(hit['reason'], hit['error']) for hit in (listed, address, carded)]

    yield types.SimpleNamespace(write=write, read=read)
    cleanup()


def test_protection_catches_are_the_same_for_old_and_new_rows(protection_hit):
    protection_hit.write(OLD_REASON, OLD_ERROR)
    old, old_german = protection_hit.read(), protection_hit.read(GERMAN_HEADER)
    protection_hit.write(NEW_REASON, NEW_ERROR)
    assert old == old_german == protection_hit.read() == [(OLD_REASON, OLD_ERROR)] * 3


def test_the_cached_security_list_answers_each_reader_in_their_language(protection_hit):
    from app.services import security_addresses

    protection_hit.write(NEW_REASON, NEW_ERROR)
    assert protection_hit.read(GERMAN_HEADER) == [(GERMAN_REASON, GERMAN_ERROR)] * 3
    assert protection_hit.read() == [(OLD_REASON, OLD_ERROR)] * 3
    assert protection_hit.read(GERMAN_HEADER) == [(GERMAN_REASON, GERMAN_ERROR)] * 3
    cached = [hit for addresses, _ in [security_addresses.cached(24)] for a in addresses for hit in a['hits']
              if a['ip'] == HIT_IP]
    assert [(hit['reason'], hit['error']) for hit in cached] == [(NEW_REASON, NEW_ERROR)]


def test_trap_names_survive_the_upgrade():
    from app.services import protection_rules

    old = 'Tried the trap accounts a@example.test, b@example.test'
    assert protection_rules._traps_in(old) == {'a@example.test', 'b@example.test'}
    merged = protection_rules._trap_reason({'c@example.test'} | protection_rules._traps_in(old))
    assert protection_rules._traps_in(merged) == {'a@example.test', 'b@example.test', 'c@example.test'}
    assert stored_texts.english(stored_texts.stored(merged)) == (
        'Tried the trap accounts a@example.test, b@example.test, c@example.test')
    one = protection_rules._trap_reason({'a@example.test'})
    assert stored_texts.english(stored_texts.stored(one)) == 'Tried the trap account a@example.test'
    for odd in (None, '', 'Something else', NEW_REASON, '{"code": "protection.trap", "values": "x"}'):
        assert protection_rules._traps_in(odd) == set()


def test_a_mailcow_refusal_is_shown_as_received(german):
    from app.services import protection_rules

    refusal = protection_rules._refused_write([{'type': 'danger', 'msg': '{"code": "x"}'}])
    assert refusal == {'parts': ['{"code": "x"}']}
    stored = stored_texts.encode(text('protection.not_banned_yet', refusal))
    with i18n.speaking('de'):
        assert stored_texts.render_stored(stored) == 'DE:Not banned yet: {"code": "x"}'
        error = protection_rules.Fail2banError(refusal)
        assert stored_texts.render(stored_texts.error_text(error)) == '{"code": "x"}'
    assert str(error) == '{"code": "x"}' and isinstance(error, RuntimeError)


def test_protection_notifications_are_written_in_the_system_language(german, monkeypatch):
    from app import scheduler
    from app.services import notification_service

    sent = []
    monkeypatch.setattr(notification_service, 'notify', lambda subject, body, **kwargs: sent.append((body, kwargs)))
    _set(monkeypatch, 'app_language', 'de')
    scheduler._notify_protection([(HIT_IP, 'repeat_offender', NEW_REASON, True)],
                                 [('198.51.100.9', 'repeat_offender', OLD_REASON, True)],
                                 [('192.0.2.1', 'breach', stored_texts.encode(
                                     text('protection.breach_new_country', 'a@example.test', 'US')))])
    body, kwargs = sent[0]
    assert f'{HIT_IP}: {GERMAN_REASON}' in body and f'198.51.100.9: {OLD_REASON}' in body
    assert 'DE:a@example.test logged in from US, a country it did not use in 30 days (192.0.2.1)' in body
    assert GERMAN_REASON in kwargs['html_content']


SPIKE_OLD = ('Mailbox {0} sent 30 messages in the last 15 minutes (120/hour), about 120.0x its baseline of '
             '1.0/hour over the past 7 days.\n\nThis can indicate a compromised mailbox sending spam. Review the '
             "mailbox's recent activity and consider resetting its password.")
BURST_OLD = ("12 authentication failures for '{0}' from 1 source IP(s) in the last 15 minutes.\n\n"
             'This can indicate a brute-force or credential-stuffing attack. '
             'Verify the account is secured and consider blocking the source IPs.')
BLOCK_OLD = ('SMTP sending was disabled for {0} after 500 outbound messages in 60 minutes (limit: 100).\n\n'
             'Its app passwords were revoked, so mail apps that signed in with one stop working. '
             'App passwords revoked: 2.\nReview the mailbox, reset its password, then re-enable SMTP from '
             'Security → Settings → Outgoing spam.')


def _spike_texts(sender):
    return (text('alerts.volume_spike_title', sender),
            stored_texts.joined(text('alerts.volume_spike', sender, 30, 15, 120, 120.0, 1.0, 7), '\n\n',
                                text('alerts.volume_spike_advice')))


def _burst_texts(name):
    return (text('alerts.auth_burst_title', name),
            stored_texts.joined(text('alerts.auth_burst', 12, name, 1, 15, count=1), '\n\n',
                                text('alerts.auth_burst_advice')))


@pytest.fixture
def alert_rows(open_app, monkeypatch):
    from app.models import SecurityAlert

    _set(monkeypatch, 'smtp_abuse_window_minutes', 60)
    _set(monkeypatch, 'smtp_abuse_threshold', 100)
    with database.get_db_context() as db:
        start = db.query(func.max(SecurityAlert.id)).scalar() or 0

    def add(alert_type, title, detail, subject=None, at=None):
        with database.get_db_context() as db:
            row = SecurityAlert(alert_type=alert_type, severity='warning', subject=subject, title=title,
                                detail=detail, metric_value=30.0, baseline_value=1.0,
                                created_at=at or datetime.datetime.utcnow())
            db.add(row)
            db.commit()
            return row.id

    def newest(since):
        with database.get_db_context() as db:
            return [row.id for row in db.query(SecurityAlert.id).filter(SecurityAlert.id > since).order_by(
                SecurityAlert.id)]

    def listed(headers=None):
        alerts = open_app.get('/api/security-alerts', params={'limit': 500}, headers=headers or {}).json()['alerts']
        return {a['id']: a for a in alerts}

    yield types.SimpleNamespace(add=add, newest=newest, listed=listed, start=start)
    with database.get_db_context() as db:
        db.query(SecurityAlert).filter(SecurityAlert.id > start).delete(synchronize_session=False)
        db.commit()


def _shown(alert):
    return (alert['title'], alert['detail'], alert['window_minutes'], alert['app_passwords_revoked'])


def test_alerts_are_the_same_for_old_and_new_rows(alert_rows):
    from app.services import smtp_abuse_service, stored_alerts

    sender, name, domain = 'spike@alerts.test', 'burst@alerts.test', 'alerts.test'
    old = [
        alert_rows.add('volume_spike', f'Outbound volume spike: {sender}', SPIKE_OLD.format(sender), sender),
        alert_rows.add('auth_failure_burst', f'Authentication failure burst: {name}', BURST_OLD.format(name), name),
        alert_rows.add('smtp_abuse_block', f'SMTP disabled (abuse protection): {sender}', BLOCK_OLD.format(sender),
                       sender),
        alert_rows.add('dns_change', f'DNS changes detected for {domain}', 'SPF and DKIM changed.', domain),
        alert_rows.add('dmarc_import_failed', 'DMARC & TLS report import errors',
                       'Could not fully import 3 report emails.'),
        alert_rows.add('protection_breach', f'Possible stolen password: {name}',
                       'An unusual sign-in may mean someone else has access.', name),
        alert_rows.add('protection_ban_failed', 'Protection rules could not ban addresses',
                       'Could not ban 1 address or network.'),
    ]
    last_old = old[-1]
    alert_rows.add('volume_spike', *map(stored_texts.encode, _spike_texts(sender)), sender)
    alert_rows.add('auth_failure_burst', *map(stored_texts.encode, _burst_texts(name)), name)
    smtp_abuse_service.record_security_alert(sender, 500, 2, True)
    stored_alerts.record_dns_change(domain, [{'type': 'SPF', 'before': 'a', 'now': 'b'},
                                             {'type': 'DKIM', 'before': 'c', 'now': 'd'}])
    stored_alerts.record_dmarc_import_failed([{}, {}, {}])
    stored_alerts.record_protection_breach('192.0.2.1', [name])
    stored_alerts.record_protection_ban_failed(['192.0.2.1'])
    new = alert_rows.newest(last_old)
    assert len(new) == len(old)

    english, german = alert_rows.listed(), alert_rows.listed(GERMAN_HEADER)
    for old_id, new_id in zip(old, new):
        assert _shown(english[old_id]) == _shown(german[old_id]) == _shown(english[new_id])
        assert german[new_id]['title'].startswith('DE:') and german[new_id]['detail'].startswith('DE:')
    assert [_shown(english[i])[2:] for i in old[:3]] == [(15, None), (15, None), (60, 2)]
    assert german[new[2]]['detail'].startswith('DE:SMTP sending was disabled for spike@alerts.test after 500 ')
    assert '\n\nDE:Its app passwords were revoked' in german[new[2]]['detail']
    assert german[new[3]]['detail'] == 'DE:SPF and DKIM changed.'


def test_a_dns_change_lists_each_record_before_and_now_in_the_reader_language(alert_rows, monkeypatch):
    from app.routers import domains
    from app.services import notification_service

    monkeypatch.setattr(notification_service, 'notify', lambda subject, text, **kw: None)
    domain = 'alerts.test'
    old = alert_rows.add('dns_change', f'DNS changes detected for {domain}', 'SPF changed.', domain)
    domains.notify_dns_changes(domain, [
        {'type': 'SPF', 'old': 'v=spf1 -all', 'new': 'v=spf1 include:<b>x</b> ~all'},
        {'type': 'DKIM', 'old': 'k=rsa; p=OLD', 'new': domains._REMOVED},
        {'type': 'DANE', 'old': domains._DANE_MATCHED, 'new': 'ignored', 'hosts': 'mx.alerts.test'},
    ])
    [new] = alert_rows.newest(old)

    english, german = alert_rows.listed(), alert_rows.listed(GERMAN_HEADER)
    assert english[new]['detail'] == 'SPF, DKIM and 1 more changed.'
    assert english[new]['changes'] == [
        {'type': 'SPF', 'before': 'v=spf1 -all', 'now': 'v=spf1 include:<b>x</b> ~all'},
        {'type': 'DKIM', 'before': 'k=rsa; p=OLD', 'now': '(removed)'},
        {'type': 'DANE', 'before': 'TLSA record matched the certificate',
         'now': 'TLSA record does not match the certificate of mx.alerts.test'},
    ]
    assert german[new]['changes'] == [
        {'type': 'SPF', 'before': 'v=spf1 -all', 'now': 'v=spf1 include:<b>x</b> ~all'},
        {'type': 'DKIM', 'before': 'k=rsa; p=OLD', 'now': 'DE:(removed)'},
        {'type': 'DANE', 'before': 'DE:TLSA record matched the certificate',
         'now': 'DE:TLSA record does not match the certificate of mx.alerts.test'},
    ]
    assert english[old]['changes'] is None and english[old]['detail'] == 'SPF changed.'


def test_the_activity_window_is_the_same_for_old_and_new_rows(alert_rows):
    sender, name = 'spike@alerts.test', 'burst@alerts.test'
    at = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
    pairs = [
        (alert_rows.add('volume_spike', 't', SPIKE_OLD.format(sender), sender, at),
         alert_rows.add('volume_spike', *map(stored_texts.encode, _spike_texts(sender)), sender, at)),
        (alert_rows.add('auth_failure_burst', 't', BURST_OLD.format(name), name, at),
         alert_rows.add('auth_failure_burst', *map(stored_texts.encode, _burst_texts(name)), name, at)),
    ]
    client = TestClient(app, raise_server_exceptions=False)
    for old_id, new_id in pairs:
        old, new = (client.get(f'/api/security-alerts/{i}/activity').json() for i in (old_id, new_id))
        assert (old['window_minutes'], old['baseline_days']) == (new['window_minutes'], new['baseline_days']) == (15, 7)
        assert old['around']['from'] == new['around']['from'] and old['buckets'][0] == new['buckets'][0]


def test_an_odd_user_name_still_stores_the_alert_within_its_column(alert_rows):
    from app.services import anomaly_service

    name = '\\"' * 127 + 'x'
    pending = []
    with database.get_db_context() as db:
        title, detail = _burst_texts(name)
        anomaly_service._record_and_notify(db, pending, 'auth_failure_burst', 'warning', name, title, detail,
                                           ('t', 'what', 'advice'))
    [new_id] = alert_rows.newest(alert_rows.start)
    assert pending
    alert = alert_rows.listed()[new_id]
    assert alert['title'].startswith('Authentication failure burst: \\"\\"') and len(alert['title']) <= 255
    assert alert['detail'] == BURST_OLD.format(name)


def test_an_unreachable_mailcow_keeps_its_text_in_the_domain_sync_status(open_app, monkeypatch):
    from unittest.mock import AsyncMock

    from app import scheduler
    from app.mailcow_api import MailcowUnreachableError

    monkeypatch.setattr(scheduler.mailcow_api, 'get_domains', AsyncMock(side_effect=MailcowUnreachableError()))
    monkeypatch.setitem(scheduler.job_status, 'sync_local_domains', {'status': 'idle', 'last_run': None, 'error': None})
    asyncio.run(scheduler.sync_local_domains())
    jobs = open_app.get('/api/settings/info', headers=GERMAN_HEADER).json()['background_jobs']
    assert jobs['sync_local_domains']['error'] == 'DE:' + MailcowUnreachableError.MESSAGE


def test_a_mailcow_smtp_refusal_reads_as_before_whatever_its_shape(german):
    from app.mailcow_api import MailcowShownError
    from app.services import smtp_abuse_service

    for msg, shown in ((['access_denied', 'x'], "['access_denied', 'x']"),
                       ({'code': 'maxmind.invalid'}, "{'code': 'maxmind.invalid'}"),
                       ('access_denied', 'access_denied')):
        with pytest.raises(MailcowShownError) as raised:
            smtp_abuse_service._ensure_mailcow_success('a@example.test', [{'type': 'danger', 'msg': msg}],
                                                       'disable SMTP')
        assert str(raised.value) == f'mailcow did not disable SMTP for a@example.test: {shown}'
        with i18n.speaking('de'):
            assert stored_texts.render(raised.value.text) == (
                f'DE:mailcow did not disable SMTP for a@example.test: {shown}')


def test_a_stored_dmarc_failure_stays_small_however_many_files_failed():
    from app.services import dmarc_imap_service

    texts = [stored_texts.outside('f' * 1000) for _ in range(10)]
    stored = dmarc_imap_service._stored_failure(dmarc_imap_service._one_line(texts))
    assert len(stored) <= 2000
    assert len(stored_texts.render_stored(stored)) == 1000
    folders = [text('dmarc.folder_not_selected', f'Archive/{i:02}') for i in range(45)]
    stored = dmarc_imap_service._stored_failure(dmarc_imap_service._one_line(folders))
    assert len(stored) <= 2000
    shown = stored_texts.render_stored(stored)
    old = '; '.join(stored_texts.english(folder) for folder in folders)[:1000]
    assert shown == old[:len(shown)] and 'Archive/00' in shown and len(shown) > 900
    short = [text('dmarc.folder_not_selected', chr(65 + i % 26)) for i in range(38)]
    stored = dmarc_imap_service._stored_failure(dmarc_imap_service._one_line(short))
    assert len(stored) <= 2000
    assert stored_texts.render_stored(stored).startswith('Failed to select folder A; Failed to select folder B; ')


def test_a_refused_folder_list_is_shown_in_the_reader_language(german):
    from unittest.mock import Mock

    from app.services import imap_folders

    connection = Mock(list=Mock(return_value=('NO', [b'refused'])))
    with pytest.raises(RuntimeError) as raised:
        imap_folders.list_folders(connection)
    assert str(raised.value) == 'The server did not list its folders'
    with i18n.speaking('de'):
        assert stored_texts.render(stored_texts.error_text(raised.value)) == 'DE:The server did not list its folders'


def test_the_folder_picker_shows_a_refused_folder_list_in_the_reader_language(german, monkeypatch):
    from unittest.mock import Mock

    from app.services import connection_test

    for key, value in (('dmarc_imap_host', 'imap.example.test'), ('dmarc_imap_user', 'reports'),
                       ('dmarc_imap_password', secrets.token_urlsafe(24))):
        _set(monkeypatch, key, value)
    monkeypatch.setattr(connection_test, '_open_imap', lambda current: Mock(list=Mock(return_value=('NO', []))))
    monkeypatch.setattr(connection_test, '_close', lambda connection: None)
    with i18n.speaking('de'):
        answer = connection_test.list_imap_folders()
    assert (answer['error'], answer['message']) == ('failed', 'DE:The server did not list its folders')
