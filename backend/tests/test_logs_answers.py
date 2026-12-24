import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import get_db  # noqa: E402
from app.mailcow_api import MailcowAPIError, mailcow_api  # noqa: E402
from app.main import app  # noqa: E402
from app.services import geoip_service, security_addresses  # noqa: E402

DB_GETS = ['/api/logs/postfix', '/api/logs/rspamd', '/api/logs/netfilter', '/api/logs/netfilter/overview',
           '/api/logs/netfilter/stats/by-country', '/api/logs/netfilter/stats/by-network',
           '/api/logs/postfix/by-queue/Q1', '/api/message/x', '/api/stats/trends?names=storage_used']
STATS = ['/api/stats/dashboard', '/api/stats/timeline', '/api/stats/top-spam-triggers',
         '/api/stats/top-blocked-ips', '/api/stats/recent-activity']
BAD_PARAMS = ['/api/logs/postfix?page=0', '/api/logs/rspamd?limit=0', '/api/logs/netfilter?limit=0',
              '/api/logs/netfilter/overview?hours=0', '/api/logs/netfilter/stats/by-country?days=0',
              '/api/logs/netfilter/stats/by-network?days=0', '/api/security/addresses?limit=0',
              '/api/stats/timeline?hours=x', '/api/stats/top-spam-triggers?limit=0',
              '/api/stats/top-blocked-ips?limit=0', '/api/stats/recent-activity?limit=0',
              '/api/stats/trends?names=nope', '/api/stats/flow', '/api/stats/flow?period=1y']
ITEM_ACTIONS = {'/api/queue/action': 'x', '/api/queue/delete': 'x', '/api/quarantine/release': 'item_released',
                '/api/quarantine/delete': 'item_deleted', '/api/quarantine/learnham': 'learned_ham',
                '/api/quarantine/learnspam': 'qlearn_spam'}
LIST_CHANGES = [('/api/fail2ban/ban', {'ip': '203.0.113.5'}), ('/api/fail2ban/allow', {'ip': '198.51.100.9'}),
                ('/api/fail2ban/remove', {'ip': '198.51.100.9', 'list': 'blacklist'}),
                ('/api/fail2ban/repair', {'entry': '2001:db8::9/32', 'list': 'whitelist'}),
                ('/api/fail2ban/unban', {'ip': '198.51.100.9'}),
                ('/api/fail2ban/policy', {'ban_time': 600, 'max_ban_time': 3600, 'max_attempts': 5,
                                          'retry_window': 600, 'netban_ipv4': 32, 'netban_ipv6': 128}),
                ('/api/fail2ban', {'ban_time': '600'})]
F2B = {'ban_time': 600, 'max_ban_time': 3600, 'max_attempts': 5, 'retry_window': 600, 'netban_ipv4': 32,
       'netban_ipv6': 128, 'ban_time_increment': 1, 'manage_external': 0, 'perm_bans': [],
       'active_bans': [{'network': '198.51.100.9/32', 'ip': '198.51.100.9', 'queued_for_unban': 0}],
       'blacklist': '198.51.100.9', 'whitelist': '2001:db8::9/32'}


@pytest.fixture
def client(monkeypatch):
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        monkeypatch.setattr(settings._inner, key, False)
    security_addresses.forget()
    yield TestClient(app, raise_server_exceptions=False)
    app.dependency_overrides.pop(get_db, None)
    security_addresses.forget()


@pytest.fixture
def mailcow(monkeypatch):
    state = {'answer': [{'type': 'success', 'msg': ['object_modified', 'x']}], 'f2b': dict(F2B)}

    def give(value):
        if isinstance(value, Exception):
            raise value
        return value

    async def rw(*args, **kwargs):
        return give(state['answer'])

    async def fail2ban():
        return give(state['f2b'])

    async def queue():
        return give([{'queue_id': 'ABC', 'queue_name': 'deferred', 'arrival_time': 1700000000,
                      'message_size': 1234, 'sender': 'a@example.com', 'recipients': ['b@example.org (x)']}])

    async def quarantine():
        return give([{'id': 7, 'qid': 'Q7', 'subject': 's', 'score': 12.5, 'sender': 'a@example.com',
                      'rcpt': 'b@example.org', 'created': 1700000000, 'notified': 0, 'virus_flag': 0},
                     {'id': 8, 'created': '2023-11-14T22:13:20'}])

    async def details(item_id):
        return give({'subject': 's', 'score': 12.5, 'symbols': [], 'recipients': ['b@example.org']})

    monkeypatch.setattr(mailcow_api, '_make_rw_request', rw)
    monkeypatch.setattr(mailcow_api, 'get_fail2ban', fail2ban)
    monkeypatch.setattr(mailcow_api, 'get_queue', queue)
    monkeypatch.setattr(mailcow_api, 'get_quarantine', quarantine)
    monkeypatch.setattr(mailcow_api, 'get_quarantine_details', details)
    return state


def _broken_database():
    class Broken:
        def __getattr__(self, name):
            raise RuntimeError('database gone')
    yield Broken()


def _postgres_available() -> bool:
    try:
        from app.database import engine
        with engine.connect():
            return True
    except Exception:
        return False


@pytest.mark.parametrize('path', STATS + ['/api/stats/flow?period=24h', '/api/stats/trends?names=storage_used',
                                          '/api/logs/netfilter/countries', '/api/logs/netfilter/overview',
                                          '/api/logs/netfilter/stats/by-country',
                                          '/api/logs/netfilter/stats/by-network', '/api/logs/netfilter'])
def test_reads_with_the_database(client, path):
    if not _postgres_available():
        pytest.skip('PostgreSQL not available')
    response = client.get(path)
    assert response.status_code == 200
    assert not isinstance(response.json(), dict) or 'error' not in response.json()


def test_flow_when_the_database_fails(client):
    app.dependency_overrides[get_db] = _broken_database
    response = client.get('/api/stats/flow?period=24h')
    assert response.status_code == 500 and set(response.json()) == {'error', 'detail'}


@pytest.mark.parametrize('path', STATS)
def test_statistics_that_cannot_be_read_still_answer(client, path):
    app.dependency_overrides[get_db] = _broken_database
    response = client.get(path)
    assert response.status_code == 200 and 'error' in response.json()


def test_the_country_list_is_empty_when_it_cannot_be_read(client):
    app.dependency_overrides[get_db] = _broken_database
    assert client.get('/api/logs/netfilter/countries').json() == []


@pytest.mark.parametrize('path', DB_GETS)
def test_a_database_that_fails(client, path):
    app.dependency_overrides[get_db] = _broken_database
    assert client.get(path).status_code == 500


@pytest.mark.parametrize('path', BAD_PARAMS)
def test_bad_parameters(client, path):
    assert client.get(path).status_code == 422


def test_security_addresses_when_mailcow_fails(client, mailcow):
    if not _postgres_available():
        pytest.skip('PostgreSQL not available')
    mailcow['f2b'] = None
    response = client.get('/api/security/addresses')
    assert response.status_code == 200 and response.json()['fail2ban_known'] is False
    security_addresses.forget()
    app.dependency_overrides[get_db] = _broken_database
    mailcow['f2b'] = dict(F2B)
    assert client.get('/api/security/addresses').status_code == 500


def test_simple_reads(client, mailcow, monkeypatch):
    assert client.get('/api/rw-status').json().keys() == {'rw_configured'}
    monkeypatch.setattr(geoip_service, 'is_geoip_available', lambda: False)
    assert client.get('/api/geoip/192.0.2.1').json() == {'available': False}
    monkeypatch.setattr(geoip_service, 'is_geoip_available', lambda: True)
    monkeypatch.setattr(geoip_service, 'lookup_ip', lambda ip: {'country_code': 'DE', 'country_name': 'Germany',
                                                                'city': None, 'asn': 'AS3320', 'asn_org': 'DTAG'})
    assert client.get('/api/geoip/192.0.2.1').json()['country_code'] == 'DE'
    assert client.get('/api/fail2ban').json()['legacy_entries'][0]['address'] == '2001:db8::9'
    assert client.get('/api/queue').json()['total'] == 1
    assert client.get('/api/quarantine').json()['data'][0]['created'].endswith('Z')
    assert client.get('/api/quarantine/7/details').json()['score'] == 12.5


def test_fail2ban_settings_when_mailcow_fails(client, monkeypatch):
    async def failing(*args, **kwargs):
        raise MailcowAPIError('down')
    monkeypatch.setattr(mailcow_api, '_make_request', failing)
    assert client.get('/api/fail2ban').status_code == 503

    async def broken(*args, **kwargs):
        raise RuntimeError('broken')
    monkeypatch.setattr(mailcow_api, '_make_request', broken)
    assert client.get('/api/fail2ban').status_code == 500


@pytest.mark.parametrize('path', ['/api/queue', '/api/quarantine'])
def test_mailcow_lists_mailcow_does_not_give(client, monkeypatch, path):
    async def failing(*args, **kwargs):
        raise MailcowAPIError('down')
    monkeypatch.setattr(mailcow_api, '_make_request', failing)
    assert client.get(path).status_code == 502


def test_a_queue_with_odd_entries_still_loads(client, monkeypatch):
    async def odd(*args, **kwargs):
        return [{'queue_id': 'A', 'arrival_time': 'soon'}, {'queue_id': 'B', 'arrival_time': 5},
                {'queue_id': 'C', 'arrival_time': '1700000000'}, {'queue_id': 'D', 'arrival_time': float('nan')},
                {'queue_id': 'E', 'arrival_time': 10 ** 400},
                'not an item']
    monkeypatch.setattr(mailcow_api, '_make_request', odd)
    r = client.get('/api/queue')
    assert r.status_code == 200
    assert [(item['queue_id'], item['arrival_time']) for item in r.json()['data']] == \
        [('C', '1700000000'), ('B', 5), ('A', 'soon'), ('D', None), ('E', 10 ** 400)]
    assert r.json()['total'] == 5


def test_a_quarantine_entry_that_is_not_an_object_is_left_out(client, monkeypatch):
    async def odd(*args, **kwargs):
        return [{'id': 1, 'created': 5}, 'not an item', None]
    monkeypatch.setattr(mailcow_api, '_make_request', odd)
    r = client.get('/api/quarantine')
    assert r.status_code == 200
    assert [item['id'] for item in r.json()['data']] == [1]


@pytest.mark.parametrize('created', [10 ** 20, -10 ** 20, 1e20, float('nan'), float('inf'), float('-inf')])
def test_a_quarantine_time_mailcow_cannot_mean_leaves_the_list_readable(client, monkeypatch, created):
    async def quarantine(*args, **kwargs):
        return [{'id': 1, 'created': created}, {'id': 2, 'created': -86400}, {'id': 3, 'created': 1730000000}]
    monkeypatch.setattr(mailcow_api, '_make_request', quarantine)
    r = client.get('/api/quarantine')
    assert r.status_code == 200
    assert [(item['id'], item['created'] is None) for item in r.json()['data']] == [(3, False), (2, False), (1, True)]


class _QuarantineView:
    def __init__(self, answer):
        self.answer = answer

    async def get(self, url, **kwargs):
        import httpx
        import json
        if isinstance(self.answer, Exception):
            raise self.answer
        return httpx.Response(200, content=json.dumps(self.answer).encode(), request=httpx.Request('GET', url))


@pytest.mark.parametrize('answer', [[{'subject': 's', 'score': 3.5}], {'subject': 's'}, [], None])
def test_quarantine_details_as_mailcow_gives_them(client, monkeypatch, answer):
    monkeypatch.setattr(mailcow_api, '_get_client', lambda: _QuarantineView(answer))
    assert client.get('/api/quarantine/7/details').status_code == 200


def test_quarantine_details_mailcow_does_not_give(client, monkeypatch):
    monkeypatch.setattr(mailcow_api, '_get_client', lambda: _QuarantineView(RuntimeError('no route')))
    assert client.get('/api/quarantine/7/details').status_code == 502


@pytest.mark.parametrize('path', ITEM_ACTIONS)
def test_item_actions(client, mailcow, path):
    body = {'items': ['ABC'], 'action': 'hold'}
    mailcow['answer'] = [{'type': 'success', 'msg': [ITEM_ACTIONS[path], 'ABC']}]
    assert client.post(path, json=body).json()['status'] == 'success'
    mailcow['answer'] = [{'type': 'danger', 'msg': ['access_denied']}]
    assert client.post(path, json=body).json()['status'] == 'error'
    mailcow['answer'] = {'unexpected': True}
    answer = client.post(path, json=body)
    assert answer.status_code == 502 if 'quarantine' in path else 'raw' in answer.json()
    assert client.post(path, json={}).status_code == 400
    mailcow['answer'] = MailcowAPIError('down')
    assert client.post(path, json=body).status_code == 502
    mailcow['answer'] = RuntimeError('broken')
    assert client.post(path, json=body).status_code == 500


def OK(code, item):
    return {'type': 'success', 'msg': [code, item]}


REFUSED = {'type': 'danger', 'msg': 'access_denied'}
NOT_HAM = {'type': 'danger', 'msg': ['ham_learn_error', 'Curl: Timeout was reached']}
NOT_SPAM = {'type': 'danger', 'msg': ['spam_learn_error', 'unknown']}
HOST = {'type': 'warning', 'msg': ['release_send_failed', 'Cannot determine Postfix host']}
FUZZY = {'type': 'warning', 'msg': ['fuzzy_learn_error', 'x']}


@pytest.mark.parametrize('action, items, answer, status, msg', [
    ('release', 2, [OK('item_released', '1'), OK('item_released', '2')], 'success', ['item_released', '1']),
    ('release', 3, [OK('item_released', '1'), REFUSED, OK('item_released', '3')], 'error',
     'mailcow handled 2 of 3 messages. The first problem: access_denied.'),
    ('release', 2, [REFUSED, OK('item_released', '2')], 'error',
     'mailcow handled 1 of 2 messages. The first problem: access_denied.'),
    ('release', 3, [OK('item_released', '1')], 'error', 'mailcow handled 1 of 3 messages.'),
    ('release', 2, [REFUSED, REFUSED], 'error', 'access_denied'),
    ('delete', 2, [OK('item_deleted', '1'), REFUSED], 'error',
     'mailcow handled 1 of 2 messages. The first problem: access_denied.'),
    ('release', 1, [HOST], 'error', 'Cannot determine Postfix host'),
    ('release', 2, [OK('item_released', '1'), {'type': 'danger', 'msg': ['redis_error', {}]}], 'error',
     'mailcow handled 1 of 2 messages. The first problem: redis_error.'),
    ('delete', 1, {'type': 'error', 'msg': 'Cannot delete item'}, 'error', 'Cannot delete item'),
    ('learnham', 1, [OK('item_released', '1'), OK('learned_ham', '1')], 'success', ['learned_ham', '1']),
    ('learnham', 1, [OK('item_released', '1'), FUZZY, OK('learned_ham', '1')], 'success', ['learned_ham', '1']),
    ('learnham', 1, [OK('item_released', '1'), NOT_HAM], 'error',
     '1 message was released, but Rspamd did not learn from it: Curl: Timeout was reached.'),
    ('learnham', 3, [OK('item_released', '1'), OK('learned_ham', '1'), OK('item_released', '2'), NOT_HAM, REFUSED], 'error',
     '1 message was released, but Rspamd did not learn from it: Curl: Timeout was reached. '
     'mailcow handled 2 of 3 messages. The first problem: access_denied.'),
    ('learnham', 2, [OK('item_released', '1'), FUZZY, OK('learned_ham', '1'), REFUSED], 'error',
     'mailcow handled 1 of 2 messages. The first problem: access_denied.'),
    ('learnspam', 1, [OK('qlearn_spam', '1')], 'success', ['qlearn_spam', '1']),
    ('learnspam', 2, [NOT_SPAM, NOT_SPAM], 'error',
     '2 messages were deleted, but Rspamd did not learn from them: unknown.'),
])
def test_quarantine_actions_answer_for_every_message(client, mailcow, action, items, answer, status, msg):
    mailcow['answer'] = answer
    reply = client.post(f'/api/quarantine/{action}', json={'items': list(range(1, items + 1))}).json()
    assert (reply['status'], reply['msg']) == (status, msg)


@pytest.mark.parametrize('answer', [None, [], '', {'type': 'success', 'msg': 'Task completed'}, [OK('item_deleted', '88')]])
def test_a_quarantine_answer_that_names_no_result_is_an_unknown_outcome(client, mailcow, answer):
    mailcow['answer'] = answer
    reply = client.post('/api/quarantine/delete', json={'items': ['1', '2']})
    assert reply.status_code == 502 and 'Check the result' in reply.json()['detail']


@pytest.mark.parametrize('path, body', LIST_CHANGES)
def test_fail2ban_changes(client, mailcow, path, body):
    assert client.post(path, json=body).status_code == 200
    assert client.post(path, json=['x'] if path == '/api/fail2ban' else {'list': 'nope'}).status_code == 400
    mailcow['answer'] = MailcowAPIError('down')
    assert client.post(path, json=body).status_code == 502
    mailcow['answer'] = [{'type': 'success', 'msg': 'ok'}]
    mailcow['f2b'] = None
    assert client.post(path, json=body).status_code == 503
    mailcow['f2b'] = RuntimeError('broken')
    assert client.post(path, json=body).status_code == (502 if path.endswith('unban') else 500)


def test_fail2ban_settings_with_other_lists(client, mailcow):
    response = client.post('/api/fail2ban', json={'blacklist': '203.0.113.1'})
    assert response.status_code == 409 and response.json()['detail']['code'] == 'lists_changed'


def test_fail2ban_settings_mailcow_does_not_give(client, mailcow):
    mailcow['f2b'] = None
    assert client.get('/api/fail2ban').status_code == 503
