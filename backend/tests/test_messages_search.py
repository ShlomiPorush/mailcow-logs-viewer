import uuid
from datetime import datetime, timedelta

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

MARK = uuid.uuid4().hex[:10]


def _postgres_available() -> bool:
    try:
        from app.database import engine
        with engine.connect():
            return True
    except Exception:
        return False


def _wipe():
    from app.database import get_db_context
    from app.models import MessageCorrelation, RspamdLog
    with get_db_context() as db:
        db.query(MessageCorrelation).filter(
            MessageCorrelation.correlation_key.like(f'%{MARK}')).delete(synchronize_session=False)
        db.query(RspamdLog).filter(RspamdLog.subject == f'scan {MARK}').delete(synchronize_session=False)


def _seed():
    from app.database import get_db_context
    from app.models import MessageCorrelation, RspamdLog
    when = datetime.utcnow() - timedelta(minutes=5)
    with get_db_context() as db:
        scan = RspamdLog(time=when, message_id=f'scan-{MARK}', subject=f'scan {MARK}', ip=f'198.51.{MARK}',
                         user=f'Auth.User-{MARK}@Example.test', action='no action', score=0.0,
                         required_score=15.0, symbols={})
        db.add(scan)
        db.flush()
        rows = {
            'sender': dict(sender=f'Sender-{MARK}@Example.test'),
            'recipient': dict(recipient=f'Rcpt-{MARK}@Example.test'),
            'subject': dict(subject=f'חשבונית Invoice-{MARK} לחודש'),
            'message_id': dict(message_id=f'<Mid-{MARK}@Example.test>'),
            'queue_id': dict(queue_id=f'QUEUE{MARK.upper()}'),
            'written': dict(recipient=f'plain-{MARK}@example.test',
                            written_recipients={f'plain-{MARK}@example.test': f'Shown.Name-{MARK}@Example.test'}),
            'scanned': dict(rspamd_log_id=scan.id),
            'other': dict(),
        }
        for name, fields in rows.items():
            values = dict(sender='someone@example.test', recipient='nobody@example.test', subject='nothing here',
                          message_id=f'<{name}-{uuid.uuid4().hex}@example.test>', direction='inbound',
                          final_status='delivered', is_complete=True, first_seen=when, last_seen=when)
            values.update(fields)
            db.add(MessageCorrelation(correlation_key=f'{name}-{MARK}', **values))


@pytest.fixture()
def client():
    if not _postgres_available():
        pytest.skip('PostgreSQL not available')
    from fastapi.testclient import TestClient
    from app.database import init_db
    from app.main import app
    init_db()
    _wipe()
    _seed()
    yield TestClient(app)
    _wipe()


def _found(client, search):
    response = client.get('/api/messages', params={'search': search, 'limit': 50})
    assert response.status_code == 200, response.text
    return {row['correlation_key'].rsplit('-', 1)[0] for row in response.json()['data']}


@pytest.mark.parametrize('search, expected', [
    (f'SENDER-{MARK}', {'sender'}),
    (f'rcpt-{MARK}@example', {'recipient'}),
    (f'INVOICE-{MARK} לחודש', {'subject'}),
    (f'mid-{MARK}', {'message_id'}),
    (f'queue{MARK}', {'queue_id'}),
    (f'shown.name-{MARK}', {'written'}),
    (f'198.51.{MARK}', {'scanned'}),
    (f'auth.user-{MARK}', {'scanned'}),
])
def test_a_search_finds_a_message_by_each_field_in_any_case(client, search, expected):
    assert _found(client, search) == expected


def test_a_search_keeps_like_wildcards_inside_one_field(client):
    assert _found(client, f'sender-{MARK}@example_test') == {'sender'}
    assert _found(client, f'sender-{MARK}%example.test') == {'sender'}
    assert _found(client, f'sender-{MARK}%nothing here') == set()


def test_an_empty_first_page_counts_nothing_more(client):
    from sqlalchemy import event
    from app.database import engine
    statements = []

    def note(conn, cursor, statement, *args):
        statements.append(' '.join(statement.split()))

    event.listen(engine, 'before_cursor_execute', note)
    try:
        response = client.get('/api/messages', params={'search': f'missing-{MARK}'}).json()
    finally:
        event.remove(engine, 'before_cursor_execute', note)
    assert response['total'] == 0 and response['data'] == []
    assert len([s for s in statements if 'row_number()' in s or 'GROUP BY' in s]) == 1
