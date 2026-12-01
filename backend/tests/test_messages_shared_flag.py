import importlib.util
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

MARKER = f'shared-{uuid.uuid4().hex[:8]}.invalid'


def _postgres_available() -> bool:
    try:
        from app.database import engine
        with engine.connect():
            return True
    except Exception:
        return False


def _cleanup():
    from app.database import get_db_context
    from app.models import MessageCorrelation
    with get_db_context() as db:
        db.query(MessageCorrelation).filter(
            MessageCorrelation.sender.like(f'%{MARKER}')).delete(synchronize_session=False)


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


def _message_id():
    return f'<{uuid.uuid4().hex}@{MARKER}>'


def _leg(message_id, minutes_ago=5, status='delivered'):
    from app.database import get_db_context
    from app.models import MessageCorrelation
    when = datetime.utcnow() - timedelta(minutes=minutes_ago)
    key = uuid.uuid4().hex
    with get_db_context() as db:
        db.add(MessageCorrelation(
            correlation_key=key, message_id=message_id, sender=f'sender@{MARKER}', recipient='rcpt@example.com',
            subject='shared flag test', direction='inbound', final_status=status, is_complete=True,
            first_seen=when, last_seen=when))
    return key


def _column(name, *keys, db=None):
    from app.database import get_db_context
    from app.models import MessageCorrelation

    def read(session):
        return dict(session.query(MessageCorrelation.correlation_key, getattr(MessageCorrelation, name))
                    .filter(MessageCorrelation.correlation_key.in_(keys)).all())
    if db is not None:
        rows = read(db)
    else:
        with get_db_context() as session:
            rows = read(session)
    return [rows[key] for key in keys]


def _flags(*keys, db=None):
    return _column('shares_message_id', *keys, db=db)


def _listed(client, **params):
    return client.get('/api/messages', params={'sender': MARKER, 'limit': 50, **params}).json()


def test_a_second_delivery_marks_both(client):
    shared = _message_id()
    first = _leg(shared)
    alone = _leg(_message_id())
    assert _flags(first, alone) == [False, False]
    stored_at = _column('updated_at', first)
    second = _leg(shared)
    assert _flags(first, second, alone) == [True, True, False]
    assert _column('updated_at', first) == stored_at


def test_a_message_id_filled_in_later_marks_both(client):
    from app.database import get_db_context
    from app.models import MessageCorrelation
    shared = _message_id()
    first = _leg(shared)
    later = _leg(None)
    assert _flags(first, later) == [False, False]
    with get_db_context() as db:
        db.query(MessageCorrelation).filter(MessageCorrelation.correlation_key == later).one().message_id = shared
    assert _flags(first, later) == [True, True]


def test_an_empty_message_id_never_marks(client):
    keys = [_leg(''), _leg(''), _leg(None), _leg(None)]
    assert _flags(*keys) == [False] * 4


def test_a_rolled_back_delivery_marks_nothing(client):
    from app.database import SessionLocal
    from app.models import MessageCorrelation
    shared = _message_id()
    first = _leg(shared)
    db = SessionLocal()
    try:
        db.add(MessageCorrelation(correlation_key=uuid.uuid4().hex, message_id=shared, sender=f'sender@{MARKER}',
                                  first_seen=datetime.utcnow(), is_complete=True))
        db.flush()
        assert _flags(first, db=db) == [True]
        db.rollback()
    finally:
        db.close()
    assert _flags(first) == [False]


def test_a_message_is_listed_and_counted_once_when_only_a_later_delivery_matches(client):
    shared = _message_id()
    first = _leg(shared, minutes_ago=6, status='delivered')
    later = _leg(shared, minutes_ago=4, status='deferred')
    _leg(_message_id(), minutes_ago=5, status='delivered')

    everything = _listed(client)
    assert everything['total'] == 2
    assert [row['correlation_key'] for row in everything['data']].count(first) == 1
    assert later not in [row['correlation_key'] for row in everything['data']]

    deferred = _listed(client, status='deferred')
    assert deferred['total'] == 1 and [row['correlation_key'] for row in deferred['data']] == [later]

    facets = client.get('/api/messages/facets', params={'sender': MARKER}).json()
    assert facets['status']['all'] == 2 and facets['status']['delivered'] == 2 and facets['status']['deferred'] == 1


@pytest.mark.parametrize('order', ['desc', 'asc'])
def test_paging_shows_each_message_once_in_both_orders(client, order):
    messages = [_message_id() for _ in range(5)]
    for i, message_id in enumerate(messages):
        _leg(message_id, minutes_ago=50 - i * 5)
        if i % 2:
            _leg(message_id, minutes_ago=48 - i * 5)
    expected = messages if order == 'asc' else messages[::-1]

    seen, cursor = [], None
    while True:
        page = _listed(client, order=order, limit=2, **({'cursor': cursor} if cursor else {}))
        assert page['total'] == 5
        seen += [row['message_id'] for row in page['data']]
        cursor = page['next_cursor']
        if not cursor:
            break
    assert seen == expected

    by_number = [row['message_id'] for number in (1, 2, 3)
                 for row in _listed(client, order=order, limit=2, page=number)['data']]
    assert by_number == expected


def test_a_watermark_between_deliveries_keeps_the_earlier_one(client):
    shared = _message_id()
    first = _leg(shared, minutes_ago=6)
    watermark = _listed(client)['watermark']
    _leg(shared, minutes_ago=8)
    held = _listed(client, upto_id=watermark)
    assert held['total'] == 1 and [row['correlation_key'] for row in held['data']] == [first]


def test_a_search_without_a_match_counts_zero(client):
    _leg(_message_id())
    facets = client.get('/api/messages/facets', params={'sender': MARKER, 'search': 'no-such-text-anywhere'}).json()
    assert set(facets['status'].values()) == {0} and set(facets['direction'].values()) == {0}
    assert _listed(client, search='no-such-text-anywhere')['total'] == 0


def test_only_marked_deliveries_are_grouped(client):
    from sqlalchemy import event
    from app.database import engine
    _leg(_message_id())
    statements = []

    def note(conn, cursor, statement, *args):
        statements.append(' '.join(statement.split()))

    event.listen(engine, 'before_cursor_execute', note)
    try:
        client.get('/api/messages/facets', params={'sender': MARKER})
        _listed(client)
    finally:
        event.remove(engine, 'before_cursor_execute', note)
    grouping = [s for s in statements if 'message_correlations' in s and ('GROUP BY' in s or 'row_number()' in s)]
    assert grouping
    for statement in grouping:
        assert 'BY CASE WHEN message_correlations.shares_message_id THEN' in statement, statement


def test_a_page_runs_one_grouping_statement_and_a_page_past_the_end_keeps_the_total(client):
    from sqlalchemy import event
    from app.database import engine
    shared = _message_id()
    _leg(shared, minutes_ago=6)
    _leg(shared, minutes_ago=4)
    _leg(_message_id())
    statements = []

    def note(conn, cursor, statement, *args):
        statements.append(' '.join(statement.split()))

    event.listen(engine, 'before_cursor_execute', note)
    try:
        first = _listed(client, limit=1)
    finally:
        event.remove(engine, 'before_cursor_execute', note)
    assert first['total'] == 2 and len(first['data']) == 1
    assert len([s for s in statements if 'row_number()' in s or 'GROUP BY' in s]) == 1

    past_the_end = _listed(client, limit=1, page=5)
    assert past_the_end['total'] == 2 and past_the_end['pages'] == 2 and past_the_end['data'] == []
    after_the_last = _listed(client, limit=1, upto_id=first['watermark'], cursor='2000-01-01T00:00:00|0')
    assert after_the_last['total'] == 2 and after_the_last['data'] == []


def _migration():
    path = next((Path(__file__).resolve().parents[1] / 'alembic' / 'versions').glob('0034_*.py'))
    spec = importlib.util.spec_from_file_location('shares_message_id_revision', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_upgrade_marks_stored_deliveries_with_and_without_the_column(client):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import engine
    revision = _migration()
    shared = _message_id()
    keys = [_leg(shared), _leg(shared), _leg(_message_id()), _leg('')]

    def flags(conn):
        rows = dict(conn.execute(text("SELECT correlation_key, shares_message_id FROM message_correlations "
                                      "WHERE correlation_key = ANY(:keys)"), {'keys': keys}).all())
        return [rows[key] for key in keys]

    with engine.connect() as conn:
        transaction = conn.begin()
        try:
            conn.execute(text("UPDATE message_correlations SET shares_message_id = false "
                              "WHERE correlation_key = ANY(:keys)"), {'keys': keys})
            with Operations.context(MigrationContext.configure(conn)):
                revision.upgrade()
                assert flags(conn) == [True, True, False, False]
                revision.downgrade()
                revision.upgrade()
                assert flags(conn) == [True, True, False, False]
        finally:
            transaction.rollback()
