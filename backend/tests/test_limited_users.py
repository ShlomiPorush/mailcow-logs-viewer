import builtins
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, "check_dir": False})

from fastapi import FastAPI
from sqlalchemy import literal, select, text
from sqlalchemy import func
from starlette.websockets import WebSocketDisconnect

from app import main as main_module
from app import session as session_module
from app import user_access
from app.config import settings
from app.correlation import _PF_DELIVERY_RE
from app.mailcow_api import mailcow_api
from app.main import app
from app.routers import limited, raw_logs
from app.services import mail_scope
from conftest import registered_routes
from test_users_migration import isolated
from test_users import (APP, PASSWORD, _add, _admin, _callback, _change, _client, _ended,
                        _oauth2_client, _set_default, _sign_in, _store_default, oauth2, people, provider)

ANN = "ann@alpha.example"
BEN = "ben@alpha.example"
ZED = "zed@other.example"
TEAM = "team@other.example"
BOSS = "boss@beta.example"
REMOTE = "news@remote.example"
SESSION_ROUTES = {("POST", "/api/auth/logout"), ("GET", "/api/auth/logout"), ("POST", "/api/auth/activity")}
LIMITED_USER_ROUTES = {
    ("GET", "/api/messages"), ("GET", "/api/messages/facets"), ("GET", "/api/message/{correlation_key}/details"),
    ("GET", "/api/quarantine"), ("GET", "/api/quarantine/{item_id}/details"), ("POST", "/api/quarantine/release"),
    ("POST", "/api/quarantine/delete"), ("GET", "/api/rw-status"), ("GET", "/api/mailbox-stats/all"),
    ("GET", "/api/mailbox-stats/summary"), ("GET", "/api/mailbox-stats/domains"), ("GET", "/api/devices"),
    ("GET", "/api/auth/status"), ("GET", "/api/auth/verify"), ("PUT", "/api/auth/language"),
}


def _limited(admin, entries=(ANN,), name="alice", kind="local"):
    who = {"username": name, "password": PASSWORD} if kind == "local" else {"email": name}
    body = {"kind": kind, "access": "limited", "limit_to": list(entries), **who}
    r = admin.post("/api/users", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _viewer(entries=(ANN,)):
    _limited(_admin(), entries)
    return _sign_in()


class Mail:
    def __init__(self):
        self.made = []
        self.clock = datetime.utcnow().replace(microsecond=0) - timedelta(hours=2)

    def _add(self, row):
        from app.database import get_db_context
        with get_db_context() as db:
            db.add(row)
            db.flush()
            self.made.append((type(row), row.id))
            return row.id

    def tick(self):
        self.clock += timedelta(seconds=7)
        return self.clock

    def message(self, rcpts, subject, sender=REMOTE, user=None, action="no action", lines=(), msgid=None,
                has_auth=None, scan=True, score=1.5, real=False, symbols=None, login=None):
        from app.models import MessageCorrelation, PostfixLog, RspamdLog
        when = self.tick()
        msgid = msgid or f"{uuid.uuid4().hex}@limited.test"
        queue = uuid.uuid4().hex[:10].upper()
        scan_id = None
        if scan:
            scan_id = self._add(RspamdLog(
                time=when, message_id=msgid, queue_id=queue, subject=subject, sender_smtp=sender,
                recipients_smtp=list(rcpts), score=score, action=action, user=user, symbols=symbols,
                has_auth=bool(user) if has_auth is None else has_auth, direction="inbound"))
        line_ids = [self._add(PostfixLog(
            time=when, program="postfix/qmgr", priority="info", queue_id=queue, sender=sender,
            message=f"{queue}: from=<{sender}>, size=100, nrcpt={len(lines) or 1} (queue active)"))] if real else []
        if real and (login or user):
            line_ids.append(self._add(PostfixLog(
                time=when, program="postfix/smtpd", priority="info", queue_id=queue,
                message=f"{queue}: client=mail[192.0.2.1], sasl_method=PLAIN, sasl_username={login or user}")))
        for i, (to, status, orig_to) in enumerate(lines):
            orig = f"orig_to=<{orig_to}>, " if orig_to else ""
            dsn = {"sent": "2.0.0", "deferred": "4.4.1", "bounced": "5.1.1"}.get(status, "2.0.0")
            line_ids.append(self._add(PostfixLog(
                time=when + timedelta(seconds=1 + i), program="postfix/lmtp", priority="info", queue_id=queue,
                message=f"{queue}: to=<{to}>, {orig}relay=dovecot, delay=0.1, delays=0/0/0/0.1, dsn={dsn}, "
                        f"status={status} (to=<{ZED}> ok)",
                message_id=msgid, sender=sender if real else None, recipient=to if real else ANN, status=status,
                dsn=dsn)))
        self._add(MessageCorrelation(
            correlation_key=uuid.uuid4().hex, message_id=msgid, queue_id=queue, postfix_log_ids=line_ids,
            rspamd_log_id=scan_id, sender=sender if real else ANN, subject="copied subject", recipient=ANN,
            final_status="delivered", direction="inbound", first_seen=when, last_seen=when))
        return {"time": when, "msgid": msgid, "queue": queue, "scan_id": scan_id}

    def dovecot(self, sent, recipient, rest):
        from app.models import RawServiceLog
        message = f"lmtp({recipient})<1234><{uuid.uuid4().hex[:12]}>: sieve: msgid=<{sent['msgid']}>: {rest}"
        return self._add(RawServiceLog(service="dovecot", time=sent["time"] + timedelta(seconds=5),
                                       message_hash=uuid.uuid4().hex, raw_data={"message": message, "priority": "info"}))

    def add(self, row):
        return self._add(row)

    def remove(self):
        from app.database import get_db_context
        with get_db_context() as db:
            for model, row_id in reversed(self.made):
                db.query(model).filter(model.id == row_id).delete(synchronize_session=False)


@pytest.fixture
def mail(people):
    made = Mail()
    yield made
    made.remove()


def _rows(client, **params):
    r = client.get("/api/messages", params=params)
    assert r.status_code == 200, r.text
    return r.json()["data"]


def _by_subject(rows):
    return {(row["subject"], row["role"], row["address"]): row for row in rows}


def _fill(path):
    out = path
    while "{" in out:
        start = out.index("{")
        out = out[:start] + "1" + out[out.index("}", start) + 1:]
    return out


def test_the_limited_allowlist_is_exactly_the_reviewed_routes():
    assert set(user_access.LIMITED_ROUTES) == LIMITED_USER_ROUTES


def test_every_other_route_answers_403_to_a_limited_user(people, monkeypatch):
    from app.agent_access import live
    monkeypatch.setattr(live, "is_live", lambda: True)
    client = _viewer()
    checked = 0
    for route in registered_routes(app):
        for method in sorted(getattr(route, "methods", None) or ()):
            need = user_access.need_for(method, route.path)
            if need is None or need.kind in (user_access.PUBLIC, user_access.PAGE, user_access.TOKEN):
                continue
            if (method, route.path) in LIMITED_USER_ROUTES or (method, route.path) in SESSION_ROUTES:
                continue
            kwargs = {"json": {}} if method in ("POST", "PUT", "PATCH", "DELETE") else {}
            r = client.request(method, _fill(route.path), follow_redirects=False, **kwargs)
            assert r.status_code == 403, (method, route.path, r.status_code, r.text[:200])
            if route.path.startswith("/api/") and method != "HEAD":
                assert r.text == '{"detail":"' + user_access.NOT_PERMITTED + '"}', (method, route.path, r.text)
            checked += 1
    assert checked > 100


def test_a_limited_user_keeps_the_public_and_page_routes(people, monkeypatch):
    frontend = Path(__file__).resolve().parents[2] / "frontend"

    def frontend_open(path, *args, **kwargs):
        if str(path).startswith("/app/frontend/"):
            path = frontend / str(path)[len("/app/frontend/"):]
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(main_module, "open", frontend_open, raising=False)
    monkeypatch.setattr(main_module, "stamp_asset_versions", lambda html, _: html)
    client = _viewer()
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/auth/provider-info").status_code == 200
    page = client.get("/", follow_redirects=False)
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]


def test_a_limited_user_keeps_the_session_routes(people):
    client = _viewer()
    status = client.get("/api/auth/status").json()
    assert status["limited"] is True and status["is_admin"] is False
    assert status["limit_key"] == mail_scope.list_key([ANN])
    assert set(status["scopes"]) == set(user_access.LIMITED_SCOPES)
    assert client.get("/api/auth/verify").status_code == 200
    assert client.put("/api/auth/language", json={"language": None}).status_code == 200
    assert client.post("/api/auth/activity").status_code == 200
    assert client.post("/api/auth/logout", follow_redirects=False).status_code == 302
    assert client.get("/api/messages").status_code == 401


def test_other_people_see_no_limit_in_their_status(people):
    status = _admin().get("/api/auth/status").json()
    assert status["limited"] is False and status["limit_key"] is None


def test_the_list_key_changes_with_the_list(people):
    admin = _admin()
    row = _limited(admin)
    client = _sign_in()
    before = client.get("/api/auth/status").json()["limit_key"]
    from app.database import get_db_context
    with get_db_context() as db:
        db.execute(text("UPDATE users SET limit_to = :v WHERE id = :id"), {"v": f"{ANN} {BEN}", "id": row["id"]})
    after = client.get("/api/auth/status").json()["limit_key"]
    assert before != after and after == mail_scope.list_key([ANN, BEN])


def test_info_gives_a_limited_user_only_display_fields(people, monkeypatch):
    monkeypatch.setattr(settings._inner, "auth_enabled", True)
    public = set(_client().get("/api/info").json())
    info = _viewer().get("/api/info").json()
    assert set(info) == public | {"timezone", "timezone_valid", "timezone_configured", "date_format", "time_format",
                                  "disabled_features"}
    admin_info = _admin().get("/api/info").json()
    assert {"version", "mailcow_url", "local_domains", "disabled_features"} <= set(admin_info)


def test_a_handler_on_several_routes_is_open_only_when_every_route_is():
    probe = FastAPI()

    def endpoint():
        return {}

    probe.add_api_route("/api/messages", endpoint, methods=["GET"])
    probe.add_api_route("/api/messages-copy", endpoint, methods=["GET"])

    def other():
        return {}

    probe.add_api_route("/api/messages/facets", other, methods=["GET"])
    assert not user_access.limited_may_call(probe, endpoint, "GET")
    assert user_access.limited_may_call(probe, other, "GET")
    assert user_access.limited_may_call(probe, other, "HEAD")
    assert not user_access.limited_may_call(probe, other, "POST")


def test_the_app_has_no_shared_handler_across_the_limit():
    from app.agent_access.dispatch import _route_index
    for (endpoint, method), paths in _route_index(app).items():
        inside = {(method, path) in user_access.LIMITED_ROUTES for path in paths}
        assert len(inside) == 1, (method, paths)


def test_a_limited_user_gets_no_live_log_token(people):
    assert _viewer().get("/api/raw-logs/ws-token").status_code == 403


def test_a_token_issued_before_the_user_was_limited_opens_no_stream(people):
    admin = _admin()
    row = _add(admin, access="custom", views=("logs", "messages"))
    client = _sign_in()
    token = client.get("/api/raw-logs/ws-token").json()["token"]
    from app.database import get_db_context
    with get_db_context() as db:
        db.execute(text("UPDATE users SET access = 'limited', scopes = '', limit_to = :v WHERE id = :id"),
                   {"v": ANN, "id": row["id"]})
    with client.websocket_connect(f"/ws/raw-logs?token={token}", headers={"Origin": APP}) as ws:
        assert ws.receive_json()["type"] == "error"
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
    assert closed.value.code == raw_logs.WS_NOT_PERMITTED


@pytest.mark.parametrize("message", [
    f"ABC123: to=<{ANN}>, relay=dovecot, delay=0.1, delays=0/0/0/0.1, dsn=2.0.0, status=sent (ok)",
    f"ABC123: to=<{ANN}>, orig_to=<{TEAM}>, relay=dovecot, delay=0.1, dsn=2.0.0, status=sent (ok)",
    "ABC123: to=<\"a>b\"@alpha.example>, relay=x, delay=1, dsn=5.1.1, status=bounced (no)",
    f"ABC123: to=<{ZED}>, relay=x, delay=1, dsn=5.1.1, status=bounced (said: to=<{ANN}>, dsn=2.0.0, status=sent)",
    "ABC123: to=<nati@alpha.example>, orig_to=<nati>, relay=local, delay=0, dsn=5.4.6, status=bounced (loop)",
    f"ABC123: from=<{ANN}>, size=100, nrcpt=1 (queue active)",
    f"ABC123: to=<{ANN}>, relay=none, delay=1, status=deferred (no dsn)",
    f"abc123: to=<{ANN}>, relay=dovecot, delay=0.1, dsn=2.0.0, status=sent (ok)",
    f"ABC123: to=<{ANN}>, relay=dovecot, delay=0.1, dsn=2.0.0, status=sent",
])
def test_the_sql_reads_a_delivery_line_as_the_ingester_does(app_schema, message):
    from app.database import get_db_context
    from app.models import PostfixLog
    expected = _PF_DELIVERY_RE.match(message)
    with get_db_context() as db:
        to, orig_to = db.execute(select(func.substring(literal(message), mail_scope.TO_PATTERN),
                                        func.substring(literal(message), mail_scope.ORIG_TO_PATTERN))).one()
    assert to == (expected.group("to") if expected else None)
    assert orig_to == (expected.group("orig_to") if expected else None)
    assert str(mail_scope.delivery_to(PostfixLog).compile()).startswith("substring(")


def test_an_empty_list_owns_nothing(app_schema):
    from app.database import get_db_context
    scope = mail_scope.scope_of([])
    assert scope == mail_scope.Scope((), ())
    with get_db_context() as db:
        assert db.execute(select(func.count()).select_from(mail_scope.owned_rows(scope))).scalar() == 0
        assert mail_scope.owned_indexes(db, scope, [ANN, "alpha.example"]) == set()


def test_mail_with_one_message_id_to_two_domains_shows_only_its_own_scan(mail):
    msgid = f"{uuid.uuid4().hex}@limited.test"
    mail.message([ANN], "for ann", msgid=msgid, lines=[(ANN, "sent", None)])
    mail.message([BOSS], "for boss", msgid=msgid, lines=[(BOSS, "bounced", None)])
    rows = _rows(_viewer())
    assert [(r["subject"], r["address"], r["status"], r["role"]) for r in rows] == [
        ("for ann", ANN, "delivered", "recipient")]


def test_a_second_envelope_recipient_and_a_plus_tag_are_the_users(mail):
    mail.message([ZED, ANN], "second", lines=[(ZED, "sent", None), ("ann+news@alpha.example", "deferred", None)])
    rows = _rows(_viewer())
    assert [(r["subject"], r["address"], r["status"]) for r in rows] == [("second", ANN, "deferred")]


def test_a_domain_entry_covers_each_address_of_the_domain(mail):
    mail.message([ANN, BEN, ZED], "to both", lines=[(ANN, "sent", None), (BEN, "bounced", None)])
    rows = _rows(_viewer(("alpha.example",)))
    assert sorted((r["address"], r["status"]) for r in rows) == [(ANN, "delivered"), (BEN, "bounced")]


def test_alias_delivery_shows_the_scan_only_when_it_lists_the_alias(mail):
    mail.message([TEAM], "to the team", lines=[(ANN, "sent", TEAM)])
    mail.message(["someone@else.example"], "secret subject", lines=[(ANN, "sent", TEAM)])
    client = _viewer()
    rows = _rows(client)
    assert sorted(((r["subject"], r["sender"], r["role"], r["address"], r["status"]) for r in rows),
                  key=str) == sorted([("to the team", REMOTE, "alias", ANN, "delivered"),
                                      (None, None, "alias", ANN, "delivered")], key=str)
    assert _rows(client, search="secret") == []
    assert len(_rows(client, search="team")) == 1


def test_a_tagged_alias_line_that_went_to_another_mailbox_is_not_the_users(mail):
    mail.message([ZED], "for zed through a tagged alias", lines=[(ZED, "sent", "ann+promo@alpha.example")])
    assert _rows(_viewer()) == []


def test_an_alias_delivery_counts_for_the_mailbox_even_when_the_scan_lists_the_alias(mail):
    sales = "sales@alpha.example"
    mail.message([sales], "to sales", lines=[(ANN, "sent", sales)])
    rows = _rows(_viewer(("alpha.example",)))
    assert sorted((r["role"], r["address"]) for r in rows) == [("alias", ANN), ("recipient", sales)]


def test_an_exact_tagged_alias_on_the_list_keeps_its_row(mail):
    tagged = "ann+shop@alpha.example"
    mail.message([ANN], "to the shop address", lines=[(ANN, "sent", tagged)])
    rows = _rows(_viewer((tagged,)))
    assert [(r["role"], r["address"], r["subject"], r["status"]) for r in rows] == [
        ("alias", tagged, "to the shop address", "delivered")]


def test_a_tagged_alias_to_another_mailbox_does_not_set_the_users_status(mail):
    mail.message([ANN], "mine", lines=[(ANN, "sent", None), (ZED, "bounced", "ann+promo@alpha.example")])
    rows = _rows(_viewer())
    assert [(r["address"], r["status"]) for r in rows] == [(ANN, "delivered")]


def test_a_scan_without_a_message_id_is_not_shown(mail):
    from app.models import RspamdLog
    for user in (None, ANN):
        mail.add(RspamdLog(time=mail.tick(), message_id=None, subject="no id", sender_smtp=REMOTE,
                           recipients_smtp=[ANN], score=1.0, action="no action", user=user, has_auth=bool(user),
                           direction="inbound"))
    assert _rows(_viewer()) == []


def test_a_delivery_line_without_orig_to_adds_no_row(mail):
    mail.message(["someone@else.example"], "expanded elsewhere", lines=[(ANN, "sent", None)])
    mail.message([], "", scan=False, lines=[(ANN, "sent", None)])
    assert _rows(_viewer()) == []


def test_the_alias_step_reads_only_the_indexed_alias_lines(app_schema):
    from app.database import engine
    statement = select(func.count()).select_from(mail_scope.owned_rows(mail_scope.scope_of([ANN])))
    compiled = statement.compile(dialect=engine.dialect)
    with engine.begin() as conn:
        conn.exec_driver_sql("SET LOCAL enable_seqscan = off")
        plan = "\n".join(row[0] for row in conn.exec_driver_sql("EXPLAIN " + str(compiled), compiled.params))
    assert "idx_postfix_alias_time" in plan


def test_limited_reads_run_without_jit(mail):
    from app.database import SessionLocal
    principal = user_access.Principal("local", False, user_access.LIMITED_SCOPES, limit_to=(ANN,))
    db = SessionLocal()
    try:
        db.execute(text("SET jit = on"))
        db.commit()
        limited.messages(db, principal, 1, 10, None, None, None, None, None, "desc")
        assert db.execute(text("SHOW jit")).scalar() == "off"
        db.rollback()
        assert db.execute(text("SHOW jit")).scalar() == "on"
    finally:
        db.execute(text("RESET jit"))
        db.commit()
        db.close()


def test_a_recipient_line_is_not_shown_twice_as_an_alias(mail):
    mail.message([ANN], "plain", lines=[(ANN, "sent", None)])
    rows = _rows(_viewer())
    assert [(r["role"], r["subject"]) for r in rows] == [("recipient", "plain")]


def test_a_forged_sender_and_a_scan_without_login_are_not_the_users(mail):
    mail.message([ZED], "forged", sender=ANN)
    mail.message([ZED], "no login", sender=ANN, has_auth=True)
    mail.message([ZED], "unknown login", sender=ANN, user="unknown", has_auth=False)
    assert _rows(_viewer()) == []


def test_send_as_belongs_to_the_login_not_to_the_sender_address(mail):
    mail.message([ZED], "sent as boss", sender=BOSS, user=ANN, lines=[(ZED, "sent", None)])
    rows = _rows(_viewer())
    assert [(r["role"], r["address"], r["sender"], r["status"], r["recipient_count"]) for r in rows] == [
        ("sender", ANN, BOSS, None, 1)]
    admin = _admin()
    _limited(admin, (BOSS,), name="boss")
    assert _rows(_sign_in("boss")) == []


def test_a_status_comes_only_from_the_users_own_line(mail):
    mail.message([ANN, ZED], "mixed", lines=[(ZED, "bounced", None), (ANN, "sent", None), (ZED, "bounced", None)])
    mail.message([ANN, ZED], "rejected", action="reject")
    mail.message([ANN], "queued")
    rows = _by_subject(_rows(_viewer()))
    assert rows[("mixed", "recipient", ANN)]["status"] == "delivered"
    assert rows[("rejected", "recipient", ANN)]["status"] == "rejected"
    assert rows[("queued", "recipient", ANN)]["status"] is None


def test_a_hidden_scan_hides_the_alias_lines_of_its_message(mail, monkeypatch):
    mail.message([TEAM], "alias from a listed sender", sender="bcc@remote.example", lines=[(ANN, "sent", TEAM)])
    client = _viewer()
    assert len(_rows(client)) == 1
    monkeypatch.setattr(settings._inner, "blacklist_emails", "bcc@remote.example")
    assert _rows(client) == []


def test_the_recipient_column_of_a_line_is_never_the_users(mail):
    mail.message([ZED], "for zed", lines=[(ZED, "sent", None)])
    mail.message([ANN, ZED], "zed bounced", lines=[(ZED, "bounced", None)])
    rows = _rows(_viewer())
    assert [(r["subject"], r["status"]) for r in rows] == [("zed bounced", None)]


def test_copied_correlation_fields_never_reach_a_limited_user(mail):
    mail.message([ZED], "not hers")
    mail.message([], "no recipients", scan=True)
    mail.message([], "", scan=False, lines=[(ZED, "sent", None)])
    assert _rows(_viewer()) == []


@pytest.mark.parametrize("param", [
    {"sender": REMOTE}, {"recipient": ZED}, {"direction": "inbound"}, {"user": ANN}, {"ip": "192.0.2.1"},
    {"domain": "other.example"}, {"cursor": "x"}, {"upto_id": 1}, {"exact": "true"}, {"exact_ip": "true"},
])
def test_filters_beyond_the_list_answer_422(people, param):
    client = _viewer()
    r = client.get("/api/messages", params=param)
    assert r.status_code == 422 and r.json()["detail"] == "This filter is not available for your account."
    if "cursor" not in param and "upto_id" not in param:
        assert client.get("/api/messages/facets", params=param).status_code == 422


def test_search_status_address_and_order_apply_to_the_users_rows(mail):
    mail.message([ANN], "first invoice", lines=[(ANN, "sent", None)])
    mail.message([BEN], "second invoice", lines=[(BEN, "bounced", None)])
    mail.message([ANN], "weekly report", lines=[(ANN, "bounced", None)])
    client = _viewer(("alpha.example",))
    assert [r["subject"] for r in _rows(client, search="INVOICE")] == ["second invoice", "first invoice"]
    assert [r["subject"] for r in _rows(client, search="invoice", order="asc")] == ["first invoice", "second invoice"]
    assert [r["subject"] for r in _rows(client, status="bounced", address=ANN)] == ["weekly report"]
    assert [r["subject"] for r in _rows(client, search=REMOTE, limit=1)] == ["weekly report"]
    paged = client.get("/api/messages", params={"limit": 2, "page": 2}).json()
    assert paged["total"] == 3 and paged["pages"] == 2 and len(paged["data"]) == 1
    assert _rows(client, address=ZED) == []


def test_facets_count_the_users_rows(mail):
    mail.message([ANN], "a", lines=[(ANN, "sent", None)])
    mail.message([ANN], "b", lines=[(ANN, "bounced", None)])
    mail.message([ANN, ZED], "c", action="reject")
    mail.message([ZED], "d", lines=[(ZED, "sent", None)])
    client = _viewer()
    facets = client.get("/api/messages/facets").json()
    assert facets["status"] == {"all": 3, "delivered": 1, "deferred": 0, "bounced": 1, "rejected": 1, "spam": 0,
                                "discarded": 0}
    since = (mail.clock - timedelta(seconds=10)).isoformat() + "Z"
    facets = client.get("/api/messages/facets", params={"since": f"recent:{since}", "status": "bounced"}).json()
    assert facets["time"] == {"all": 1, "recent": 0}
    later = (mail.clock + timedelta(seconds=1)).isoformat() + "Z"
    facets = client.get("/api/messages/facets", params={"since": f"recent:{since}", "start_date": later}).json()
    assert facets["status"]["all"] == 0 and facets["time"] == {"all": 3, "recent": 1}


def test_an_address_excluded_after_storage_hides_its_mail(mail, monkeypatch):
    mail.message([ANN], "from a listed sender", sender="bcc@remote.example", lines=[(ANN, "sent", None)], real=True)
    mail.message([TEAM], "alias from a listed sender", sender="bcc@remote.example", lines=[(ANN, "sent", TEAM)],
                 real=True)
    client = _viewer()
    assert len(_rows(client)) == 2
    monkeypatch.setattr(settings._inner, "blacklist_emails", "bcc@remote.example")
    assert _rows(client) == []
    monkeypatch.setattr(settings._inner, "blacklist_emails", ANN)
    assert _rows(client) == []


SYMBOLS = {"FORGED_RECIPIENTS": {"name": "FORGED_RECIPIENTS", "score": 2.0, "options": [BEN]}}


def _details(client, subject, role=None):
    row = next(r for r in _rows(client) if r["subject"] == subject and role in (None, r["role"]))
    r = client.get(f"/api/message/{row['key']}/details")
    assert r.status_code == 200, r.text
    return r


def _first_words(details):
    return [line["message"].split(",")[0] for line in details["postfix"]]


def test_received_mail_shows_the_users_own_deliveries_and_hides_the_other_recipients(mail):
    sent = mail.message([ANN, BEN], "hello", lines=[(ANN, "sent", None), (BEN, "bounced", None)], real=True,
                        symbols=SYMBOLS)
    mail.dovecot(sent, ANN, "stored mail into mailbox 'INBOX'")
    mail.dovecot(sent, BEN, "stored mail into mailbox 'Secret'")
    mail.dovecot(sent, ANN, "sent vacation response to <news@remote.example>")
    r = _details(_viewer(), "hello")
    details = r.json()
    assert BEN not in r.text and sent["queue"] not in r.text and "Secret" not in r.text
    assert details["recipients"] == [ANN] and details["recipient_count"] == 1 and details["queue_id"] is None
    assert _first_words(details) == [f"from=<{REMOTE}>", f"to=<{ANN}>"]
    assert set(details["postfix_by_recipient"]) == {"_system", ANN}
    assert details["final_status"] == "delivered" and details["subject"] == "hello"
    assert (details["dovecot"]["status"], details["dovecot"]["mailbox"]) == ("stored", "INBOX")
    assert [(log["verdict"], log["recipient"]) for log in details["dovecot"]["logs"]] == [("stored", ANN), (None, ANN)]
    assert details["rspamd"]["symbols"] == {"FORGED_RECIPIENTS": {"name": "FORGED_RECIPIENTS", "score": 2.0}}
    assert details["related_deliveries"] == [] and details["netfilter"] == []


def test_sent_mail_shows_every_recipient_line_and_symbol_option(mail):
    mail.message([ZED, BOSS], "outgoing", sender=ANN, user=ANN, lines=[(ZED, "sent", None), (BOSS, "deferred", None)],
                 real=True, symbols=SYMBOLS)
    details = _details(_viewer(), "outgoing").json()
    assert details["recipients"] == [ZED, BOSS] and details["recipient_count"] == 2
    assert [line["recipient"] for line in details["postfix"]] == [None, None, ZED, BOSS]
    assert details["rspamd"]["symbols"] == SYMBOLS


def test_mail_sent_to_an_alias_lists_the_alias_once(mail):
    mail.message([TEAM], "to the team", sender=ANN, user=ANN, lines=[(ZED, "sent", TEAM), (BOSS, "sent", TEAM)],
                 real=True)
    details = _details(_viewer(), "to the team").json()
    assert details["recipients"] == [TEAM] and len(details["postfix"]) == 4


def test_a_spam_flag_set_from_another_recipients_line_does_not_mark_the_users_mail(mail):
    from app.database import get_db_context
    from app.models import RspamdLog
    sent = mail.message([ANN, BEN], "clean", lines=[(BEN, "spam", None)], real=True)
    with get_db_context() as db:
        db.query(RspamdLog).filter(RspamdLog.id == sent["scan_id"]).update({"is_spam": True})
    details = _details(_viewer(), "clean").json()
    assert details["final_status"] is None and details["rspamd"]["is_spam"] is False


def test_mail_the_user_sent_and_also_received_opens_in_full_from_the_recipient_row(mail):
    mail.message([ANN, ZED], "note", sender=ANN, user=ANN, lines=[(ANN, "sent", None), (ZED, "sent", None)],
                 real=True)
    details = _details(_viewer(), "note", role="recipient").json()
    assert details["recipients"] == [ANN, ZED] and len(details["postfix"]) == 4


def test_a_queue_that_is_not_tied_to_the_message_shows_no_postfix_lines(mail):
    from app.models import PostfixLog
    mail.message([ANN, ZED], "no delivery to her", lines=[(ZED, "sent", None)], real=True)
    shared = mail.message([ANN], "shared queue", lines=[(ANN, "sent", None)], real=True)
    mail.add(PostfixLog(time=shared["time"], program="postfix/cleanup", priority="info", queue_id=shared["queue"],
                        message=f"{shared['queue']}: message-id=<other@limited.test>",
                        message_id="other@limited.test"))
    mail.message([ZED], "no queue sender", sender=ANN, user=ANN, lines=[(ZED, "sent", None)])
    other = mail.message([ZED], "another login", sender=ANN, user=ANN, lines=[(ZED, "sent", None)], real=True,
                         login=BEN)
    mail.add(PostfixLog(time=other["time"], program="postfix/smtp", priority="info", queue_id=other["queue"],
                        message=f"{other['queue']}: client=x[192.0.2.9], sasl_method=PLAIN, sasl_username={ANN}"))
    client = _viewer()
    for subject in ("no delivery to her", "shared queue", "no queue sender", "another login"):
        details = _details(client, subject).json()
        assert details["postfix"] == [] and details["postfix_by_recipient"] == {}, subject


def test_an_alias_member_sees_their_own_line_and_the_alias_owner_sees_every_member(mail):
    mail.message([TEAM], "team news", lines=[(ANN, "sent", TEAM), (BEN, "sent", TEAM)], real=True)
    r = _details(_viewer(), "team news")
    member = r.json()
    assert BEN not in r.text and member["recipients"] == [ANN]
    assert _first_words(member) == [f"from=<{REMOTE}>", f"to=<{ANN}>"]
    assert f"orig_to=<{TEAM}>" in member["postfix"][1]["message"]
    _limited(_admin(), (TEAM,), name="tara")
    owner = _details(_sign_in("tara"), "team news").json()
    assert _first_words(owner) == [f"from=<{REMOTE}>", f"to=<{ANN}>", f"to=<{BEN}>"]


def test_two_alias_deliveries_in_one_second_have_their_own_keys(mail):
    mail.message([TEAM], "first", lines=[(ANN, "sent", TEAM)], msgid="same@limited.test", scan=False)
    mail.clock -= timedelta(seconds=7)
    mail.message([TEAM], "second", lines=[(ANN, "sent", TEAM)], msgid="same@limited.test", scan=False)
    rows = _rows(_viewer())
    assert len(rows) == 2 and rows[0]["key"] != rows[1]["key"]


def test_details_of_a_key_that_is_not_the_users_answer_404(mail):
    mail.message([ZED], "not hers", lines=[(ZED, "sent", None)])
    mail.message([ANN], "hers", lines=[(ANN, "sent", None)])
    client = _viewer()
    key = _rows(client)[0]["key"]
    epoch = key.split("-")[0]
    for other in (f"{epoch}-{'0' * 32}", f"{int(epoch) - 7}-{key.split('-')[1]}", "not-a-key", "noid-" + "0" * 32,
                  "1-2", "x" * 70):
        assert client.get(f"/api/message/{other}/details").status_code == 404
    assert _admin().get(f"/api/message/{key}/details").status_code == 404


def _quarantine(monkeypatch, details=None):
    items = [
        {"id": 11, "qid": "A1", "subject": "spam for ann", "sender": REMOTE, "rcpt": "Ann@Alpha.Example",
         "score": 15.2, "action": "reject", "virus_flag": 0, "created": 1765200000, "notified": 0},
        {"id": 12, "qid": "A2", "subject": "spam for zed", "sender": REMOTE, "rcpt": ZED, "score": 9.0,
         "action": "add header", "virus_flag": 0, "created": 1765200100, "notified": 0},
    ]
    calls = []

    async def get_quarantine():
        return [dict(item) for item in items]

    async def get_details(item_id):
        if details is not None:
            return details
        item = next(i for i in items if str(i["id"]) == str(item_id))
        return {"subject": item["subject"], "env_from": REMOTE, "header_from": "News <news@remote.example>",
                "score": item["score"], "action": item["action"], "fuzzy_hashes": [],
                "recipients": [{"address": item["rcpt"].lower(), "type": "smtp"}, {"address": ZED, "type": "to"},
                               {"address": BEN, "type": "bcc"}],
                "text_plain": "body", "text_html": "<p>body</p>",
                "symbols": [{"name": "FORGED_RECIPIENTS", "score": 2.0, "options": [BEN]}]}

    async def act(ids):
        calls.append(ids)
        return [{"type": "success", "msg": "ok"}]

    monkeypatch.setattr(mailcow_api, "get_quarantine", get_quarantine)
    monkeypatch.setattr(mailcow_api, "get_quarantine_details", get_details)
    monkeypatch.setattr(mailcow_api, "release_quarantine", act)
    monkeypatch.setattr(mailcow_api, "delete_quarantine", act)
    return calls


def test_quarantine_lists_only_the_users_messages(people, monkeypatch):
    _quarantine(monkeypatch)
    body = _viewer().get("/api/quarantine").json()
    assert body["total"] == 1
    assert body["data"] == [{"id": "11", "subject": "spam for ann", "sender": REMOTE, "rcpt": "Ann@Alpha.Example",
                             "score": 15.2, "action": "reject", "virus_flag": 0,
                             "created": "2025-12-08T13:20:00Z"}]
    assert _admin().get("/api/quarantine").json()["total"] == 2


def test_quarantine_details_need_the_users_own_recipient(people, monkeypatch):
    _quarantine(monkeypatch)
    client = _viewer()
    details = client.get("/api/quarantine/11/details")
    assert details.status_code == 200, details.text
    assert BEN not in details.text
    assert details.json() == {
        "subject": "spam for ann", "env_from": REMOTE, "header_from": "News <news@remote.example>",
        "rcpt": "Ann@Alpha.Example", "created": "2025-12-08T13:20:00Z",
        "recipients": [{"type": "smtp", "address": ANN}, {"type": "to", "address": ZED}],
        "score": 15.2, "action": "reject", "symbols": [{"name": "FORGED_RECIPIENTS", "score": 2.0}],
        "fuzzy_hashes": [], "text_plain": "body", "text_html": "<p>body</p>"}
    assert client.get("/api/quarantine/12/details").status_code == 404
    assert client.get("/api/quarantine/99/details").status_code == 404


@pytest.mark.parametrize("details", [
    {"type": "danger", "msg": "access denied"},
    {"subject": "x", "recipients": [{"address": ZED, "type": "smtp"}]},
    {"subject": "x", "recipients": [{"address": ANN, "type": "smtp"}, {"address": ZED, "type": "smtp"}]},
    {"subject": "x", "recipients": [{"address": ANN, "type": "mime"}]},
    ["not", "an", "object"],
])
def test_quarantine_details_that_do_not_name_only_the_user_are_withheld(people, monkeypatch, details):
    _quarantine(monkeypatch, details)
    r = _viewer().get("/api/quarantine/11/details")
    assert r.status_code == 502 and r.json()["detail"] == "The details of this message are not available."


@pytest.mark.parametrize("action", ["release", "delete"])
def test_release_and_delete_only_the_users_own_items(people, monkeypatch, action):
    calls = _quarantine(monkeypatch)
    client = _viewer()
    r = client.post(f"/api/quarantine/{action}", json={"items": [11, 12]})
    assert r.status_code == 403 and r.json() == {"detail": user_access.NOT_PERMITTED}
    assert client.post(f"/api/quarantine/{action}", json={"items": [99]}).status_code == 403
    assert calls == []
    assert client.post(f"/api/quarantine/{action}", json={"items": [11]}).status_code == 200
    assert calls == [["11"]]


def test_learning_is_closed_to_a_limited_user(people, monkeypatch):
    calls = _quarantine(monkeypatch)
    client = _viewer()
    for action in ("learnham", "learnspam"):
        assert client.post(f"/api/quarantine/{action}", json={"items": [11]}).status_code == 403
    assert calls == []


def _mailboxes(mail):
    from app.models import AliasStatistics, EasDevice, MailboxStatistics
    now = datetime.utcnow()
    for username in (ANN, ZED):
        mail.add(MailboxStatistics(username=username, domain=username.split("@")[1], name=username.split("@")[0],
                                   quota=1000, quota_used=10, messages=3, active=True))
    mail.add(AliasStatistics(alias_address=TEAM, goto=ANN, domain="other.example", active=True))
    mail.add(AliasStatistics(alias_address="sales@alpha.example", goto=ZED, domain="alpha.example", active=True))
    for username, device in ((ANN, "phone-a"), (ZED, "phone-z")):
        mail.add(EasDevice(username=username, device_id=device, device_type="iPhone" if username == ANN else "Android",
                           first_seen=now - timedelta(days=1), last_seen=now))


def test_mailbox_stats_show_only_the_users_mailboxes_and_aliases(mail):
    _mailboxes(mail)
    mail.message([ANN], "in", lines=[(ANN, "sent", None)])
    mail.message([ZED], "out", sender=ANN, user=ANN)
    mail.message([TEAM], "via alias", lines=[(ANN, "sent", TEAM)])
    client = _viewer(("alpha.example",))
    page = client.get("/api/mailbox-stats/all", params={"date_range": "7days"})
    assert page.status_code == 200, page.text
    shown = {m["address"]: m for m in page.json()["mailboxes"]}
    assert set(shown) == {ANN, "sales@alpha.example"}
    assert (shown[ANN]["sent"], shown[ANN]["received"], shown[ANN]["kind"]) == (1, 2, "mailbox")
    assert (shown["sales@alpha.example"]["total"], shown["sales@alpha.example"]["kind"]) == (0, "alias")
    summary = client.get("/api/mailbox-stats/summary", params={"date_range": "7days"}).json()
    assert (summary["total_sent"], summary["total_received"]) == (1, 2)
    assert client.get("/api/mailbox-stats/domains").json() == {"domains": [{"domain": "alpha.example",
                                                                            "mailbox_count": 1}]}


@pytest.mark.parametrize("stored, scanned", [
    ("dana@xn--bcher-kva.example", "dana@bücher.example"),
    ("dana@bücher.example", "dana@xn--bcher-kva.example"),
])
def test_one_address_in_two_spellings_counts_once_for_its_mailbox(mail, stored, scanned):
    from app.models import MailboxStatistics
    mail.add(MailboxStatistics(username=stored, domain=stored.split("@")[1], name="dana", quota=1000,
                               quota_used=10, messages=3, active=True))
    mail.message([scanned], "idn")
    client = _viewer(("bücher.example",))
    shown = client.get("/api/mailbox-stats/all", params={"date_range": "7days"}).json()["mailboxes"]
    assert [(m["address"], m["received"], sum(m["activity"]["received"])) for m in shown] == [(stored, 1, 1)]
    assert [r["subject"] for r in _rows(client, address=stored)] == ["idn"]


def test_devices_show_only_the_users_mailboxes(mail):
    _mailboxes(mail)
    body = _viewer().get("/api/devices").json()
    assert [d["username"] for d in body["items"]] == [ANN]
    assert body["summary"]["devices"] == 1 and body["device_types"] == ["iPhone"]


@pytest.mark.parametrize("entry, stored", [
    ("dana@bücher.example", "dana@xn--bcher-kva.example"),
    ("dana@xn--bcher-kva.example", "dana@bücher.example"),
    ("Bücher.example", "dana@xn--bcher-kva.example"),
    ("xn--bcher-kva.example", "Dana@Bücher.Example"),
])
def test_an_idn_entry_matches_both_forms(mail, entry, stored):
    mail.message([stored], "idn")
    assert [r["subject"] for r in _rows(_viewer((entry,)))] == ["idn"]


@pytest.fixture
def own(oauth2):
    admin = _admin()
    _set_default(admin, "own")
    return admin


def test_own_mail_only_limits_a_person_to_the_address_they_signed_in_with(own, mail):
    mail.message([ANN], "hers")
    mail.message([BEN], "not hers")
    client = _oauth2_client(" Ann@Alpha.Example ")
    status = client.get("/api/auth/status").json()
    assert status["limited"] is True and status["limit_key"] == mail_scope.list_key(["Ann@Alpha.Example"])
    assert [r["subject"] for r in _rows(client)] == ["hers"]
    assert client.get("/api/users").status_code == 403


def test_own_mail_only_with_a_unicode_domain_claim(own, mail):
    mail.message(["dana@xn--bcher-kva.example"], "idn")
    assert [r["subject"] for r in _rows(_oauth2_client("dana@bücher.example"))] == ["idn"]


@pytest.mark.parametrize("email", ["", "not-an-address", "@alpha.example", "a@b@alpha.example", "ann@alpha.example bob@beta.example"])
def test_own_mail_only_refuses_a_claim_that_is_not_one_address(own, email):
    _ended(_oauth2_client(email).get("/api/messages"))


def test_own_mail_only_refuses_an_unverified_address_even_when_the_list_trusts_it(own, monkeypatch):
    _ended(_oauth2_client(ANN, verified=False).get("/api/messages"))
    monkeypatch.setattr(settings._inner, "oauth2_trust_unverified_email", True)
    _ended(_oauth2_client(ANN, verified=False).get("/api/messages"))
    assert _oauth2_client(ANN).get("/api/messages").status_code == 200


def test_a_session_from_before_own_mail_only_signs_in_again(own):
    user_info = {"email": ANN}
    client = _client()
    client.cookies.set(session_module.SESSION_COOKIE_NAME, session_module.create_session(
        user_info, generation=session_module.auth_generation(),
        principal={"kind": "oauth2", "email": ANN, "unverified": False}))
    _ended(client.get("/api/messages"))


def test_an_entry_overrides_own_mail_only(own):
    _limited(own, (BEN,), name=ANN, kind="oauth2")
    status = _oauth2_client(ANN).get("/api/auth/status").json()
    assert status["limit_key"] == mail_scope.list_key([BEN])


def test_an_oauth2_callback_stores_the_own_address(provider):
    _store_default("own")
    provider.update(email="Dana@Bücher.Example")
    client = _client()
    assert _callback(client).headers["location"] == "/"
    record = next(r for r in session_module._session_store.values() if r["principal"].get("kind") == "oauth2")
    assert record["principal"]["own"] == "Dana@Bücher.Example"
    provider.update(email="nobody")
    assert _callback(_client()).headers["location"] == "/login?error=no_access"


def test_an_empty_stored_list_ends_the_session(people):
    admin = _admin()
    row = _limited(admin)
    client = _sign_in()
    assert client.get("/api/messages").status_code == 200
    from app.database import get_db_context
    with get_db_context() as db:
        db.execute(text("UPDATE users SET limit_to = '  ' WHERE id = :id"), {"id": row["id"]})
    _ended(client.get("/api/messages"))


@pytest.mark.parametrize("entries, detail", [
    ([], "Enter at least one address or domain whose mail this user may see."),
    (["  "], "Enter at least one address or domain whose mail this user may see."),
    (["ann@"], "ann@ is not an email address or a domain. Enter one such as alice@example.com or example.com."),
    (["alpha"], "alpha is not an email address or a domain. Enter one such as alice@example.com or example.com."),
    (["a@b@alpha.example"], "a@b@alpha.example is not an email address or a domain. Enter one such as "
                            "alice@example.com or example.com."),
])
def test_a_limited_user_needs_a_valid_list(people, entries, detail):
    body = {"kind": "local", "username": "alice", "password": PASSWORD, "access": "limited", "limit_to": entries}
    r = _admin().post("/api/users", json=body)
    assert r.status_code == 422 and r.json()["detail"] == detail


def test_a_list_has_at_most_100_entries(people):
    body = {"kind": "local", "username": "alice", "password": PASSWORD, "access": "limited",
            "limit_to": [f"u{i}@alpha.example" for i in range(101)]}
    assert _admin().post("/api/users", json=body).status_code == 422


def test_the_list_is_saved_with_the_access_and_cleared_without_it(people):
    admin = _admin()
    row = _limited(admin, (" ann@alpha.example ", "ANN@alpha.example", "beta.example"))
    assert row["access"] == "limited" and row["limit_to"] == ["ann@alpha.example", "beta.example"]
    assert set(row["areas"]) == {"messages", "quarantine", "mailboxes"}
    changed = _change(admin, row, limit_to=[BEN])
    assert changed.status_code == 200 and changed.json()["limit_to"] == [BEN]
    viewer = _change(admin, changed.json(), access="viewer", limit_to=[BEN])
    assert viewer.status_code == 200 and viewer.json()["limit_to"] == []
    from app.database import get_db_context
    with get_db_context() as db:
        assert db.execute(text("SELECT limit_to FROM users WHERE id = :id"), {"id": row["id"]}).scalar() is None
    refused = _change(admin, viewer.json(), access="limited", limit_to=[])
    assert refused.status_code == 422


def test_the_users_overview_offers_limited_and_own(people):
    body = _admin().get("/api/users").json()
    preset = next(p for p in body["presets"] if p["id"] == "limited")
    assert preset["label"] == "Limited" and set(preset["areas"]) == {"messages", "quarantine", "mailboxes"}


def _migration(number):
    import importlib.util
    import pathlib
    path = next((pathlib.Path(__file__).resolve().parent.parent / "alembic" / "versions").glob(f"{number}_*.py"))
    spec = importlib.util.spec_from_file_location(f"revision_{number}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(engine, number, step="upgrade"):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    with engine.begin() as conn:
        with Operations.context(MigrationContext.configure(conn)):
            getattr(_migration(number), step)()


LIMITED_ROW = ("INSERT INTO users (kind, username, username_norm, password_hash, access, scopes, limit_to, "
               "created_at, updated_at) VALUES ('local', 'ann', 'ann', 'h', 'limited', '', 'alpha.example', now(), now())")


def _alias_index(engine):
    with engine.begin() as conn:
        return conn.execute(text("SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_postfix_alias_time' "
                                 "AND schemaname = current_schema()")).scalar()


def _postfix_table_without_the_alias_index(engine):
    from app.models import PostfixLog
    PostfixLog.__table__.create(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP INDEX idx_postfix_alias_time"))


def test_the_migration_lets_an_existing_table_hold_limited_users_and_disables_them_on_the_way_back(isolated):
    _run(isolated, "0028")
    _postfix_table_without_the_alias_index(isolated)
    with pytest.raises(Exception):
        with isolated.begin() as conn:
            conn.execute(text(LIMITED_ROW))
    _run(isolated, "0037")
    _run(isolated, "0037")
    assert _alias_index(isolated).endswith("WHERE (message ~~ '%>, orig_to=<%'::text)")
    with isolated.begin() as conn:
        conn.execute(text(LIMITED_ROW))
    _run(isolated, "0037", "downgrade")
    with isolated.begin() as conn:
        assert conn.execute(text("SELECT access, disabled, auth_version FROM users")).all() == [("viewer", True, 2)]
    assert _alias_index(isolated) is None
    _run(isolated, "0037")


def test_a_fresh_install_holds_limited_users(isolated):
    from app.models import PostfixLog, User
    User.__table__.create(isolated)
    PostfixLog.__table__.create(isolated)
    fresh = _alias_index(isolated)
    with isolated.begin() as conn:
        conn.execute(text(LIMITED_ROW))
    _run(isolated, "0037")
    assert fresh is not None and _alias_index(isolated) == fresh
    with isolated.begin() as conn:
        assert conn.execute(text("SELECT limit_to FROM users")).scalar() == "alpha.example"
