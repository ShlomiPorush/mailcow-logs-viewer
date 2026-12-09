import asyncio
import os
import subprocess
import sys
import time
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import pytest
import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from app import main, startup  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]
INSTANCE = Path(__file__).resolve().parent / "instance_process.py"


@pytest.fixture
def services(monkeypatch):
    events = []
    monkeypatch.setattr(startup, "current", startup.PREPARING)
    monkeypatch.setattr(main, "prepare_app", lambda: events.append("prepared"))
    monkeypatch.setattr(main, "run_netfilter_geoip_backfill", lambda: events.append("backfill"))
    monkeypatch.setattr(main, "start_schedulers", lambda: events.append("schedulers"))

    @asynccontextmanager
    async def maintenance():
        events.append("maintenance on")
        yield
        events.append("maintenance off")
    monkeypatch.setattr(main, "auth_store_maintenance", maintenance)
    exits = []
    monkeypatch.setattr(main.os, "_exit", exits.append)
    return events, exits


def test_the_app_is_ready_only_after_every_service_started(services):
    events, exits = services

    async def scenario():
        async with AsyncExitStack() as started:
            await main.start_app(asyncio.Event(), started)
            events.append(f"ready: {startup.is_ready()}")
    asyncio.run(scenario())
    assert events == ["prepared", "backfill", "schedulers", "maintenance on", "ready: True", "maintenance off"]
    assert exits == []


def test_a_stop_during_the_database_update_waits_for_it_and_starts_nothing(services, monkeypatch):
    events, exits = services

    def slow_update():
        time.sleep(0.3)
        events.append("prepared")
    monkeypatch.setattr(main, "prepare_app", slow_update)

    async def scenario():
        async with main.lifespan(main.app):
            pass
    asyncio.run(scenario())
    assert events == ["prepared"]
    assert not startup.is_ready()
    assert exits == []


def test_a_failed_start_stops_the_process(services, monkeypatch):
    events, exits = services

    def broken():
        raise RuntimeError("database refused")
    monkeypatch.setattr(main, "prepare_app", broken)

    async def scenario():
        async with AsyncExitStack() as started:
            await main.run_startup(asyncio.Event(), started)
    asyncio.run(scenario())
    assert exits == [1]
    assert not startup.is_ready()


def test_a_start_that_fails_while_the_app_stops_only_logs(services, monkeypatch):
    events, exits = services

    async def scenario():
        stopping = asyncio.Event()
        loop = asyncio.get_running_loop()

        async def stop():
            stopping.set()

        def broken():
            asyncio.run_coroutine_threadsafe(stop(), loop).result()
            raise RuntimeError("database closed")
        monkeypatch.setattr(main, "prepare_app", broken)
        async with AsyncExitStack() as started:
            await main.run_startup(stopping, started)
    asyncio.run(scenario())
    assert exits == []


def test_a_sign_in_problem_ends_the_process_with_an_error(app_schema, tmp_path):
    env = {**os.environ, "SETTINGS_EDIT_VIA_UI_ENABLED": "false", "AUTH_ENABLED": "true",
           "BASIC_AUTH_ENABLED": "true", "AUTH_PASSWORD": "", "OAUTH2_ENABLED": "false"}
    finished = subprocess.run([sys.executable, str(INSTANCE), str(tmp_path / "leader.lock")], cwd=BACKEND,
                              env=env, input="", capture_output=True, text=True, timeout=180)
    assert finished.returncode == 1, finished.stderr[-3000:]
    assert "@@" not in finished.stdout
    assert "AUTH_PASSWORD is not set" in finished.stderr


def test_a_container_running_alone_holds_the_background_jobs_before_the_database_update(services, monkeypatch):
    from app import leader

    events, _ = services
    leader._lock_file.close()
    leader._lock_file = None
    monkeypatch.setattr(main, "prepare_app", lambda: events.append(f"prepared, leader: {leader.is_leader()}"))

    async def scenario():
        async with AsyncExitStack() as started:
            await main.start_app(asyncio.Event(), started)
    asyncio.run(scenario())
    assert events[0] == "prepared, leader: True"
