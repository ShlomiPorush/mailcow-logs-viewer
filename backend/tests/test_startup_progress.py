import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text

from app import startup


@pytest.fixture
def published(monkeypatch):
    shown = []
    monkeypatch.setattr(startup, "publish", shown.append)
    return shown


@pytest.fixture
def empty_database(app_schema):
    from app.database import engine

    name = "progress_" + uuid.uuid4().hex[:8]
    admin = create_engine(engine.url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield engine.url.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        admin.dispose()


def _schema_at(url: str, revision: str) -> None:
    from alembic import command
    from app.migrations import alembic_config
    from app.models import Base

    engine = create_engine(url)
    Base.metadata.create_all(engine)
    engine.dispose()
    command.stamp(alembic_config(url), revision)


def _revision(number: str, doc: str):
    return SimpleNamespace(revision=number, doc=doc)


def _step(number: str):
    return {"ctx": None, "step": SimpleNamespace(up_revision_id=number), "heads": set(), "run_args": {}}


def test_the_upgrade_shows_each_revision_in_the_order_it_runs(empty_database, published):
    from alembic import command
    from alembic.script import ScriptDirectory
    from app.migrations import alembic_config

    _schema_at(empty_database, "0029")
    command.upgrade(alembic_config(empty_database), "0030")
    assert published == []

    cfg = alembic_config(empty_database)
    cfg.attributes["progress"] = startup.MigrationProgress()
    command.upgrade(cfg, "head")

    scripts = ScriptDirectory.from_config(cfg)
    run_order = list(reversed(list(scripts.iterate_revisions("head", "0030"))))
    total = len(run_order)
    assert total >= 3 and run_order[0].revision == "0031"
    assert published == [startup.Snapshot(startup.STARTING, startup.revision_title(script), number, total)
                         for number, script in enumerate(run_order, start=1)]
    assert published[0].title == "Keep mailcow's \"login disabled\" state of a mailbox."
    assert published[-1].step == published[-1].total


def test_a_step_out_of_order_turns_the_numbers_off(published):
    progress = startup.MigrationProgress()
    progress.begin([_revision("0031", "First step."), _revision("0032", "Second step.")])
    progress.applied(**_step("0032"))
    progress.applied(**_step("0031"))
    assert published == [startup.Snapshot(startup.STARTING, "First step.", 1, 2), startup.UPDATING]


def test_each_finished_step_shows_the_next_one(published):
    progress = startup.MigrationProgress()
    progress.begin([_revision("0031", "A first step that wraps\nonto a second line."), _revision("0032", "")])
    progress.applied(**_step("0031"))
    progress.applied(**_step("0032"))
    assert published == [startup.Snapshot(startup.STARTING, "A first step that wraps onto a second line.", 1, 2),
                         startup.Snapshot(startup.STARTING, "0032", 2, 2)]


def test_a_step_beyond_the_list_turns_the_numbers_off(published):
    progress = startup.MigrationProgress()
    progress.begin([_revision("0031", "Only step.")])
    progress.applied(**_step("0031"))
    progress.applied(**_step("0032"))
    assert published[-1] == startup.UPDATING


def test_the_ready_answer_holds_only_the_state():
    assert startup.STARTED.as_json() == {"state": "ready"}
    assert startup.Snapshot(startup.STARTING, "Step title", 2, 5).as_json() == {
        "state": "starting", "title": "Step title", "step": 2, "total": 5}
