import uuid
from datetime import datetime, timedelta

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

MARKER = f'facets-{uuid.uuid4().hex[:8]}.invalid'


def _postgres_available() -> bool:
    try:
        from app.database import engine
        with engine.connect():
            return True
    except Exception:
        return False


def _cleanup():
    from app.database import get_db_context
    from app.models import MessageCorrelation, RspamdLog
    with get_db_context() as db:
        db.query(MessageCorrelation).filter(
            MessageCorrelation.sender.like(f'%{MARKER}')).delete(synchronize_session=False)
        db.query(RspamdLog).filter(RspamdLog.sender_smtp.like(f'%{MARKER}')).delete(synchronize_session=False)
        db.commit()


@pytest.fixture()
def client():
    if not _postgres_available():
        pytest.skip('PostgreSQL not available')
    from fastapi.testclient import TestClient
    from app.database import init_db
    from app.main import app
    init_db()
    _cleanup()
    yield TestClient(app)
    _cleanup()


def _add(status, direction, message_id=None, minutes_ago=5, scan=None):
    from app.database import get_db_context
    from app.models import MessageCorrelation, RspamdLog
    when = datetime.utcnow() - timedelta(minutes=minutes_ago)
    key = uuid.uuid4().hex
    with get_db_context() as db:
        scan_id = None
        if scan is not None:
            row = RspamdLog(time=when, sender_smtp=f'sender@{MARKER}', direction=direction, **scan)
            db.add(row)
            db.flush()
            scan_id = row.id
        db.add(MessageCorrelation(
            correlation_key=key, message_id=message_id or f'<{key}@{MARKER}>',
            sender=f'sender@{MARKER}', recipient='rcpt@example.com', subject='facet test',
            direction=direction, final_status=status, is_complete=True,
            first_seen=when, last_seen=when, rspamd_log_id=scan_id))
        db.commit()


def test_facet_counts_match_the_list(client):
    _add('delivered', 'inbound')
    _add('delivered', 'outbound')
    _add('deferred', 'outbound')
    _add('rejected', 'inbound')
    shared = f'<shared@{MARKER}>'
    _add('delivered', 'internal', message_id=shared, minutes_ago=6)
    _add('delivered', 'internal', message_id=shared, minutes_ago=4)

    params = {'sender': MARKER}
    facets = client.get('/api/messages/facets', params=params).json()
    assert facets['status']['all'] == 5
    assert facets['status']['delivered'] == 3
    assert facets['status']['deferred'] == 1
    assert facets['status']['rejected'] == 1
    assert facets['direction'] == {'all': 5, 'inbound': 2, 'outbound': 2, 'internal': 1}

    for status, count in facets['status'].items():
        extra = {} if status == 'all' else {'status': status}
        total = client.get('/api/messages', params={**params, **extra, 'limit': 1}).json()['total']
        assert total == count, status
    for direction, count in facets['direction'].items():
        extra = {} if direction == 'all' else {'direction': direction}
        total = client.get('/api/messages', params={**params, **extra, 'limit': 1}).json()['total']
        assert total == count, direction


def test_each_facet_ignores_its_own_filter(client):
    _add('delivered', 'inbound')
    _add('deferred', 'outbound')
    facets = client.get('/api/messages/facets', params={'sender': MARKER, 'status': 'deferred', 'direction': 'inbound'}).json()
    assert facets['status']['all'] == 1 and facets['status']['delivered'] == 1
    assert facets['direction']['all'] == 1 and facets['direction']['outbound'] == 1


def test_time_ranges_are_counted(client):
    _add('delivered', 'inbound', minutes_ago=5)
    _add('delivered', 'inbound', minutes_ago=60 * 24 * 3)
    _add('delivered', 'outbound', minutes_ago=60 * 24 * 40)
    now = datetime.utcnow()
    since = [f"day:{(now - timedelta(days=1)).isoformat()}Z", f"week:{(now - timedelta(days=7)).isoformat()}Z", 'bad key:x', 'x:not-a-date']
    facets = client.get('/api/messages/facets', params={'sender': MARKER, 'since': since}).json()
    assert facets['time'] == {'all': 3, 'day': 1, 'week': 2}
    dated = client.get('/api/messages/facets', params={'sender': MARKER, 'since': since,
                                                       'start_date': (now - timedelta(days=1)).isoformat()}).json()
    assert dated['time']['all'] == 3


def test_spam_counts_scanned_spam_and_the_spam_status(client):
    login = f'login@{MARKER}'
    _add('delivered', 'inbound', scan={'is_spam': True, 'user': login})
    _add('spam', 'inbound')
    _add('delivered', 'inbound', scan={'is_spam': False, 'user': login})

    everyone = client.get('/api/messages/facets', params={'sender': MARKER}).json()
    assert everyone['status']['all'] == 3 and everyone['status']['spam'] == 2 and everyone['status']['delivered'] == 2
    signed_in = client.get('/api/messages/facets', params={'sender': MARKER, 'user': login}).json()
    assert signed_in['status']['all'] == 2 and signed_in['status']['spam'] == 1

    def listed(**params):
        return client.get('/api/messages', params={'sender': MARKER, 'status': 'spam', **params}).json()['total']
    assert listed() == 2
    assert listed(user=login) == 1


def test_several_outcomes_show_messages_with_any_of_them(client):
    _add('delivered', 'inbound')
    _add('deferred', 'outbound')
    _add('bounced', 'outbound')
    _add('rejected', 'inbound')
    _add('delivered', 'inbound', scan={'is_spam': True})
    chosen = {'sender': MARKER, 'status': 'bounced,deferred'}

    def listed(status):
        return client.get('/api/messages', params={'sender': MARKER, 'status': status}).json()['total']
    assert listed('bounced,deferred') == 2
    assert listed(' bounced, deferred,,bounced') == 2
    assert listed('rejected,spam') == 2
    assert listed('bounced') == 1
    assert listed(',') == 5

    facets = client.get('/api/messages/facets', params=chosen).json()
    assert facets['direction']['all'] == 2 and facets['direction']['outbound'] == 2
    assert facets['status']['all'] == 5 and facets['status']['delivered'] == 2

    assert client.get('/api/messages/new', params={**chosen, 'after_id': 0}).json()['count'] == 2
    rows = client.get('/api/export/messages/csv', params=chosen).text.strip().splitlines()
    assert len(rows) == 3


def test_facets_read_the_messages_once(client):
    from sqlalchemy import event
    from app.database import engine
    _add('delivered', 'inbound')
    statements = []

    def note(conn, cursor, statement, *args):
        statements.append(statement)

    event.listen(engine, 'before_cursor_execute', note)
    try:
        now = datetime.utcnow()
        client.get('/api/messages/facets', params={
            'sender': MARKER, 'status': 'spam', 'direction': 'inbound',
            'since': [f"day:{(now - timedelta(days=1)).isoformat()}Z", f"week:{(now - timedelta(days=7)).isoformat()}Z"],
        })
    finally:
        event.remove(engine, 'before_cursor_execute', note)
    assert len([s for s in statements if 'message_correlations' in s]) == 1
