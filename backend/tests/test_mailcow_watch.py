import asyncio
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import httpx
import pytest
from sqlalchemy import text

from app import scheduler
from app.config import settings
from app.database import get_db_context
from app.mailcow_api import MailcowAPI, MailcowAPIError
from app.services import mailcow_watch as watch
from app.services.ignore_lists import IGNORED_CONTAINERS_KEY

URL = "https://mail.example.com"
START = datetime(2026, 12, 20, 19, 0, tzinfo=timezone.utc)
RUNNING, STOPPED = "running", "exited"
DOWN = MailcowAPIError("no answer", transient=True)
REFUSED_KEY = MailcowAPIError("API returned status 401")


def _containers(**states):
    return [{f"{name}-mailcow": {"type": "info", "container": f"{name}-mailcow", "state": state}
             for name, state in states.items()}]


class World:
    def __init__(self):
        self.answer = _containers(postfix=RUNNING, dovecot=RUNNING)
        self.minute = 0
        self.sent = []
        self.reaches = True

    def at(self, minute, answer=None):
        self.minute = minute
        if answer is not None:
            self.answer = answer
        self.sent.clear()
        asyncio.run(watch.watch_mailcow())
        return [subject for subject, _, _ in self.sent]


@pytest.fixture
def world(app_schema, monkeypatch):
    state = World()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return START + timedelta(minutes=state.minute)

    async def containers():
        if isinstance(state.answer, Exception):
            raise state.answer
        return state.answer

    def notify(subject, body, html_content=None, alert_type=None):
        assert alert_type == "mailcow_status"
        state.sent.append((subject, body, html_content))
        return {"email": state.reaches, "channels_sent": 0}

    def clean():
        with get_db_context() as db:
            db.execute(text("DELETE FROM system_settings WHERE key IN (:a, :b)"),
                       {"a": watch.WATCH_KEY, "b": IGNORED_CONTAINERS_KEY})
        watch._first_failures.of(None)

    monkeypatch.setattr(watch, "datetime", Clock)
    monkeypatch.setattr(watch.mailcow_api, "get_status_containers", containers)
    monkeypatch.setattr(watch, "notify", notify)
    monkeypatch.setattr(settings._inner, "mailcow_down_alerts_enabled", True)
    monkeypatch.setattr(settings._inner, "mailcow_url", URL)
    monkeypatch.setattr(settings._inner, "app_url", "https://logs.example.com")
    monkeypatch.setattr(settings._inner, "tz", "UTC")
    monkeypatch.setattr(settings._inner, "time_format", "24h")
    monkeypatch.setattr(settings._inner, "app_language", "en")
    clean()
    yield state
    clean()


def _row():
    with get_db_context() as db:
        return db.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": watch.WATCH_KEY}).scalar()


def _ignore(name):
    with get_db_context() as db:
        db.execute(text("INSERT INTO system_settings (key, value) VALUES (:k, :v)"),
                   {"k": IGNORED_CONTAINERS_KEY, "v": json.dumps([name])})


def _restart():
    watch._first_failures.of(None)


def test_an_outage_sends_one_alert_after_five_minutes_and_one_message_when_it_is_over(world):
    assert world.at(0) == []
    assert [world.at(m, DOWN) for m in range(1, 6)] == [[]] * 5
    assert world.at(6) == ["mailcow does not answer"]
    assert world.sent[0][1].split("\n") == [
        "The app has not reached mailcow since 19:01. Mail may not be coming in or going out.",
        "https://logs.example.com/status", "", "mailcow alerts are on in Settings, Notifications."]
    assert 'href="https://logs.example.com/status"' in world.sent[0][2] and "Open Status" in world.sent[0][2]
    assert world.at(7) == [] and world.at(60) == []
    assert world.at(61, _containers(postfix=RUNNING)) == ["mailcow answers again"]
    assert world.sent[0][1].startswith("It stopped answering at 19:01.\n")
    assert world.at(62) == [] and _row() is None


def test_slow_checks_still_measure_time_and_a_short_outage_is_silent(world):
    assert world.at(0, DOWN) == [] and world.at(4) == []
    assert world.at(5) == ["mailcow does not answer"]
    world.at(6, _containers(postfix=RUNNING))
    assert world.at(7, DOWN) == [] and world.at(8, _containers(postfix=RUNNING)) == []
    assert world.at(9, DOWN) == [] and world.at(13) == []


def test_an_outage_from_another_day_shows_the_date(world):
    world.at(0, DOWN)
    world.at(5)
    world.at(60 * 24, _containers(postfix=RUNNING))
    assert world.sent[0][1].startswith("It stopped answering at 20/12/2026 19:00.")


def test_containers_that_stop_together_share_a_message(world):
    both = _containers(postfix=STOPPED, dovecot="restarting", nginx=RUNNING)
    world.at(0, both)
    assert world.at(5) == ["2 mailcow containers are stopped"]
    body = world.sent[0][1]
    assert body.startswith("mailcow reports that they are not running.\nhttps://logs.example.com/status\n")
    assert "dovecot, since 19:00" in body and "postfix, since 19:00" in body and "nginx" not in body
    assert world.at(6, _containers(postfix=RUNNING, dovecot=STOPPED)) == ["A mailcow container is running again"]
    assert "postfix, stopped since 19:00" in world.sent[0][1]
    assert world.at(7, _containers(postfix=RUNNING, dovecot=RUNNING)) == ["A mailcow container is running again"]


def test_containers_are_not_judged_while_mailcow_does_not_answer(world):
    stopped = _containers(postfix=STOPPED)
    world.at(0, stopped)
    world.at(5)
    assert world.at(6, DOWN) == []
    assert world.at(11) == ["mailcow does not answer"]
    assert world.at(12, stopped) == ["mailcow answers again"]
    assert world.at(13, _containers(postfix=RUNNING)) == ["A mailcow container is running again"]


@pytest.mark.parametrize("unknown", [[], [{}], REFUSED_KEY, [{"type": "error", "msg": "access denied"}]],
                         ids=["empty", "empty object", "401", "error object"])
def test_an_answer_without_a_list_says_nothing_about_containers(world, unknown):
    stopped = _containers(postfix=STOPPED)
    world.at(0, stopped)
    assert world.at(4, unknown) == []
    assert world.at(5, stopped) == [] and world.at(10) == ["A mailcow container is stopped"]
    assert world.at(11, unknown) == [] and world.at(40) == []
    assert world.at(41, _containers(postfix=RUNNING)) == ["A mailcow container is running again"]


def test_a_missing_container_is_not_a_stopped_one(world):
    world.at(0)
    assert world.at(1, _containers(dovecot=RUNNING)) == [] and world.at(30) == []


@pytest.mark.parametrize("gone", ["ignored", "missing"])
def test_an_ignored_or_removed_container_ends_without_a_message(world, gone):
    world.at(0, _containers(postfix=STOPPED, dovecot=RUNNING))
    assert world.at(5) == ["A mailcow container is stopped"]
    if gone == "ignored":
        _ignore("postfix-mailcow")
        assert world.at(6) == [] and world.at(30) == []
    else:
        assert world.at(6, _containers(dovecot=RUNNING)) == []
    assert _row() is None


def test_an_app_restart_neither_repeats_an_alert_nor_loses_the_end(world):
    world.at(0, DOWN)
    world.at(5)
    _restart()
    assert world.at(6) == [] and world.at(20) == []
    _restart()
    assert world.at(21, _containers(postfix=RUNNING)) == ["mailcow answers again"]


def test_another_mailcow_starts_clean(world, monkeypatch):
    world.at(0, DOWN)
    world.at(5)
    monkeypatch.setattr(settings._inner, "mailcow_url", "https://other.example.com")
    assert world.at(6) == [] and world.at(10) == []
    assert world.at(11) == ["mailcow does not answer"]


def test_turned_off_it_forgets_and_does_not_ask_mailcow(world, monkeypatch):
    world.at(0, DOWN)
    world.at(5)
    monkeypatch.setattr(settings._inner, "mailcow_down_alerts_enabled", False)
    asked = Mock(side_effect=AssertionError)
    with monkeypatch.context() as m:
        m.setattr(watch.mailcow_api, "get_status_containers", asked)
        assert world.at(6) == []
    asked.assert_not_called()
    assert _row() is None
    monkeypatch.setattr(settings._inner, "mailcow_down_alerts_enabled", True)
    assert world.at(7) == [] and world.at(12) == ["mailcow does not answer"]


def test_an_alert_that_reached_nobody_is_tried_again_for_an_hour(world):
    world.reaches = False
    world.at(0, DOWN)
    assert world.at(5) == ["mailcow does not answer"] and world.at(6) == ["mailcow does not answer"]
    assert world.at(64) == ["mailcow does not answer"] and world.at(65) == []
    world.reaches = True
    assert world.at(67) == []
    assert world.at(68, _containers(postfix=RUNNING)) == ["mailcow answers again"]


def test_the_end_replaces_an_alert_that_reached_nobody(world):
    world.reaches = False
    world.at(0, DOWN)
    world.at(5)
    assert world.at(6, _containers(postfix=RUNNING)) == ["mailcow answers again"]
    world.reaches = True
    assert world.at(7) == ["mailcow answers again"] and world.at(8) == []


def test_a_problem_that_returns_while_its_end_waits_is_a_new_problem(world):
    world.at(0, DOWN)
    world.at(5)
    world.reaches = False
    world.at(6, _containers(postfix=RUNNING))
    world.reaches = True
    assert world.at(7, DOWN) == []
    assert world.at(12) == ["mailcow does not answer"]
    assert "since 19:07" in world.sent[0][1]


def test_an_end_that_waits_is_sent_once_the_problem_does_not_return(world):
    world.at(0, DOWN)
    world.at(5)
    world.reaches = False
    world.at(6, _containers(postfix=RUNNING))
    world.reaches = True
    assert world.at(7, DOWN) == []
    assert world.at(8, _containers(postfix=RUNNING)) == ["mailcow answers again"] and _row() is None


def test_a_container_that_stopped_again_is_not_called_running_while_mailcow_is_away(world):
    stopped, running = _containers(postfix=STOPPED), _containers(postfix=RUNNING)
    world.at(0, stopped)
    world.at(5)
    world.reaches = False
    world.at(6, running)
    world.reaches = True
    assert world.at(7, stopped) == [] and world.at(8, DOWN) == []
    assert world.at(9, running) == ["A mailcow container is running again"]


@pytest.mark.parametrize("key, value", [("mailcow_down_alerts_enabled", False),
                                        ("mailcow_url", "https://other.example.com")])
def test_a_check_in_progress_is_dropped_when_the_setting_changes(world, monkeypatch, key, value):
    world.at(0, DOWN)

    async def slow():
        monkeypatch.setattr(settings._inner, key, value)
        raise DOWN
    monkeypatch.setattr(watch.mailcow_api, "get_status_containers", slow)
    assert world.at(5) == [] and _row() is None


def test_a_message_from_before_a_long_stop_of_the_app_is_dropped(world):
    world.at(0, DOWN)
    world.at(5)
    world.reaches = False
    world.at(6, _containers(postfix=RUNNING))
    world.reaches = True
    _restart()
    assert world.at(60 * 24) == [] and _row() is None


def test_ignoring_a_container_stops_its_waiting_alert_while_containers_are_unknown(world):
    world.reaches = False
    world.at(0, _containers(postfix=STOPPED))
    world.at(5)
    _ignore("postfix-mailcow")
    world.reaches = True
    assert world.at(6, []) == [] and _row() is None


def test_a_failure_while_sending_counts_as_not_delivered(world, monkeypatch):
    world.at(0, DOWN)
    real = watch.notify
    monkeypatch.setattr(watch, "notify", Mock(side_effect=RuntimeError("broken")))
    world.at(5)
    monkeypatch.setattr(watch, "notify", real)
    assert world.at(6) == ["mailcow does not answer"]


def test_a_stored_state_that_cannot_be_read_starts_clean(world):
    with get_db_context() as db:
        db.execute(text("INSERT INTO system_settings (key, value) VALUES (:k, '{\"url\": 1')"), {"k": watch.WATCH_KEY})
    assert world.at(0, DOWN) == [] and world.at(5) == ["mailcow does not answer"]


@pytest.mark.parametrize("reply, answers", [
    (httpx.ConnectError("refused"), False), (httpx.ReadTimeout("slow"), False),
    (httpx.Response(500, text="<html>redis</html>"), False), (httpx.Response(401, json={"type": "error"}), True),
    (httpx.Response(200, json=[{"postfix-mailcow": {"state": "running"}}]), True),
])
def test_what_counts_as_no_answer(monkeypatch, reply, answers):
    def handler(request):
        if isinstance(reply, Exception):
            raise reply
        return reply

    client = MailcowAPI()
    monkeypatch.setattr(client, "_get_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(client._make_request.__func__.retry, "sleep", _no_sleep, raising=False)
    monkeypatch.setattr(watch, "mailcow_api", client)
    assert asyncio.run(watch._look())[0] is answers


async def _no_sleep(seconds):
    return None


def test_the_check_runs_every_minute_and_is_not_a_job_on_status(monkeypatch):
    job, = [j for j in scheduler._scheduled_jobs() if j.id == "watch_mailcow"]
    assert job.func is watch.watch_mailcow and job.enabled() and job.trigger().interval == timedelta(minutes=1)
    assert "watch_mailcow" not in scheduler.job_status
