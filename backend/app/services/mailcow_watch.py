import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Collection, Dict, FrozenSet, NamedTuple, Optional

from .. import app_time, i18n
from ..config import settings
from ..database import get_db_context
from ..mailcow_api import MailcowAPIError, mailcow_api
from ..models import SystemSetting
from . import email_layout as e
from .app_address import page_link, with_link
from .ignore_lists import IGNORED_CONTAINERS_KEY, load_ignored
from .notification_service import notify

logger = logging.getLogger(__name__)

WATCH_KEY = "mailcow_watch"
MAILCOW = "mailcow"
ALERT_AFTER = timedelta(minutes=5)
RETRY_FOR = timedelta(hours=1)


class Seen(NamedTuple):
    failing: FrozenSet[str]
    fine: FrozenSet[str]
    containers_known: bool


@dataclass
class Problem:
    since: datetime
    over: bool = False
    send_until: Optional[datetime] = None


Problems = Dict[str, Problem]


class _FirstFailures:
    def __init__(self):
        self.url: Optional[str] = None
        self.times: Dict[str, datetime] = {}

    def of(self, url: Optional[str]) -> Dict[str, datetime]:
        if url != self.url:
            self.url, self.times = url, {}
        return self.times


_first_failures = _FirstFailures()


def _container_key(name: str) -> str:
    return f"container:{name}"


def _container_name(key: str) -> str:
    return key.partition(":")[2].replace("-mailcow", "")


def _seen(containers: Optional[Dict], ignored: Collection[str]) -> Seen:
    states = {name: str(info["state"]).strip().lower() for name, info in (containers or {}).items()
              if isinstance(info, dict) and info.get("state")}
    judged = {_container_key(name): state == "running" for name, state in states.items()
              if _container_key(name) not in ignored}
    return Seen(failing=frozenset(key for key, running in judged.items() if not running),
                fine=frozenset({MAILCOW, *(key for key, running in judged.items() if running)}),
                containers_known=bool(states))


NO_ANSWER = Seen(failing=frozenset({MAILCOW}), fine=frozenset(), containers_known=False)


def update_problems(first: Dict[str, datetime], problems: Problems, seen: Seen, now: datetime) -> None:
    for key in set(first) - seen.failing:
        del first[key]
    for key in seen.failing:
        if key in problems and not problems[key].over:
            continue
        since = first.setdefault(key, now)
        if now - since >= ALERT_AFTER:
            problems[key] = Problem(since, send_until=now + RETRY_FOR)
            del first[key]
    for key, problem in list(problems.items()):
        if key in seen.fine and not problem.over:
            problem.over, problem.send_until = True, now + RETRY_FOR
        elif seen.containers_known and key not in seen.fine | seen.failing:
            del problems[key]


def _settle(problems: Problems, key: str) -> None:
    if problems[key].over:
        del problems[key]
    else:
        problems[key].send_until = None


def send_waiting(problems: Problems, fine: Collection[str], now: datetime) -> None:
    for key, problem in list(problems.items()):
        if problem.send_until is not None and now >= problem.send_until:
            _settle(problems, key)
    waiting = {key: problem for key, problem in problems.items()
               if problem.send_until is not None and (not problem.over or key in fine)}
    for over in (False, True):
        for containers in (False, True):
            group = {key: problem for key, problem in waiting.items()
                     if problem.over == over and (key != MAILCOW) == containers}
            if not group:
                continue
            if _delivered(group, over, containers, now):
                for key in group:
                    _settle(problems, key)


def _clock(when: datetime, now: datetime) -> str:
    if app_time.to_local(when).date() == app_time.to_local(now).date():
        return e.format_time(when, zone=False)
    return e.format_date(when, time=True, zone=False)


def _containers_text(count: int, over: bool):
    if over:
        title = (i18n.t("A mailcow container is running again") if count == 1 else
                 i18n.tn(count, "{0} mailcow container is running again",
                         "{0} mailcow containers are running again", count))
        return (title, i18n.tn(count, "mailcow reports that it is running.", "mailcow reports that they are running."),
                i18n.t("Running again"), i18n.t("Stopped since"))
    title = (i18n.t("A mailcow container is stopped") if count == 1 else
             i18n.tn(count, "{0} mailcow container is stopped", "{0} mailcow containers are stopped", count))
    return (title, i18n.tn(count, "mailcow reports that it is not running.", "mailcow reports that they are not running."),
            i18n.t("Stopped"), i18n.t("Since"))


def _send(group: Problems, over: bool, containers: bool, now: datetime) -> bool:
    link = page_link("status")
    with i18n.speaking(i18n.system_language()):
        footer = i18n.t("mailcow alerts are on in Settings, Notifications.")
        lines, blocks = [], []
        if containers:
            title, intro, heading, since = _containers_text(len(group), over)
            rows = sorted((_container_name(key), _clock(problem.since, now)) for key, problem in group.items())
            lines = ["", *(i18n.t("{0}, stopped since {1}", name, clock) if over else
                           i18n.t("{0}, since {1}", name, clock) for name, clock in rows)]
            blocks = [e.panel(heading, e.table([i18n.t("Container"), since], rows), count=len(rows))]
        elif over:
            title = i18n.t("mailcow answers again")
            intro = i18n.t("It stopped answering at {0}.", _clock(group[MAILCOW].since, now))
        else:
            title = i18n.t("mailcow does not answer")
            intro = i18n.t("The app has not reached mailcow since {0}. Mail may not be coming in or going out.",
                           _clock(group[MAILCOW].since, now))
        html = e.render(title=title, topic="mailcow", tone="ok" if over else "fail", intro=intro, blocks=blocks,
                        link=link, footer=footer)
        text = with_link("\n".join([intro, *lines, "", footer]), link)
    sent = notify(title, text, html_content=html, alert_type="mailcow_status")
    return bool(sent["email"] or sent["channels_sent"])


def _delivered(group: Problems, over: bool, containers: bool, now: datetime) -> bool:
    try:
        return _send(group, over, containers, now)
    except Exception as error:
        logger.error("Could not send the mailcow alert: %s", error)
        return False


def _load(db, url: str) -> Problems:
    row = db.query(SystemSetting).filter(SystemSetting.key == WATCH_KEY).first()
    try:
        stored = json.loads(row.value) if row else {}
        if stored.get("url") != url:
            return {}
        return {key: Problem(datetime.fromisoformat(p["since"]), p["over"],
                             datetime.fromisoformat(p["send_until"]) if p["send_until"] else None)
                for key, p in stored["problems"].items()}
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        logger.warning("Ignoring the stored mailcow alert state: %s", error)
        return {}


def _save(db, url: str, problems: Problems) -> None:
    if not problems:
        _forget(db)
        return
    db.merge(SystemSetting(key=WATCH_KEY, value=json.dumps({"url": url, "problems": {
        key: {"since": p.since.isoformat(), "over": p.over,
              "send_until": p.send_until.isoformat() if p.send_until else None}
        for key, p in problems.items()}})))


def _forget(db) -> None:
    db.query(SystemSetting).filter(SystemSetting.key == WATCH_KEY).delete(synchronize_session=False)


def _forget_all() -> None:
    _first_failures.of(None)
    with get_db_context() as db:
        _forget(db)


def _judge(url: str, answers: bool, containers: Optional[Dict], now: datetime) -> None:
    with get_db_context() as db:
        ignored = {_container_key(name) for name in load_ignored(db, IGNORED_CONTAINERS_KEY)}
        problems = {key: problem for key, problem in _load(db, url).items() if key not in ignored}
    seen = _seen(containers, ignored) if answers else NO_ANSWER
    update_problems(_first_failures.of(url), problems, seen, now)
    send_waiting(problems, seen.fine, now)
    with get_db_context() as db:
        _save(db, url, problems)


async def _look():
    try:
        found = await mailcow_api.get_status_containers()
    except MailcowAPIError as error:
        return not error.transient, None
    return True, found[0] if found else None


async def watch_mailcow() -> None:
    if not settings.mailcow_down_alerts_enabled:
        await asyncio.to_thread(_forget_all)
        return
    url, now = settings.mailcow_url, datetime.now(timezone.utc)
    answers, containers = await _look()
    if not settings.mailcow_down_alerts_enabled or settings.mailcow_url != url:
        return
    await asyncio.to_thread(_judge, url, answers, containers, now)
