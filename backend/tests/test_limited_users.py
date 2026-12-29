import builtins
import csv
import io
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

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
from app.correlation import _PF_DELIVERY_RE, derive_final_status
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
    ("GET", "/api/messages"), ("GET", "/api/messages/facets"), ("GET", "/api/messages/new"),
    ("GET", "/api/export/messages/csv"), ("GET", "/api/message/{correlation_key}/details"),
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
                has_auth=None, scan=True, score=1.5, real=False, symbols=None, login=None, direction="inbound",
                shared=False, written=None, leg_recipient=None, leg_sender=None, line_recipient=None):
        from app.models import MessageCorrelation, PostfixLog, RspamdLog
        when = self.tick()
        msgid = msgid or f"{uuid.uuid4().hex}@limited.test"
        queue = uuid.uuid4().hex[:10].upper()
        key = uuid.uuid4().hex
        scan_id = None
        if scan:
            scan_id = self._add(RspamdLog(
                time=when, message_id=msgid, queue_id=queue, subject=subject, sender_smtp=sender,
                recipients_smtp=list(rcpts), score=score, action=action, user=user, symbols=symbols,
                has_auth=bool(user) if has_auth is None else has_auth, direction=direction))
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
                message_id=msgid, sender=sender, recipient=line_recipient or to, status=status, dsn=dsn)))
        final_status = derive_final_status([SimpleNamespace(status=status) for _, status, _ in lines],
                                           SimpleNamespace(action=action, is_spam=False) if scan else None, None, None)
        self._add(MessageCorrelation(
            correlation_key=key, message_id=msgid, queue_id=queue, postfix_log_ids=line_ids, rspamd_log_id=scan_id,
            sender=leg_sender or sender, subject=subject,
            recipient=leg_recipient or (lines[0][0] if lines else next(iter(rcpts), None)),
            written_recipients=written, final_status=final_status, direction=direction, shares_message_id=shared,
            first_seen=when, last_seen=when))
        return {"time": when, "msgid": msgid, "queue": queue, "scan_id": scan_id, "key": key}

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


def _subjects(client, **params):
    return sorted(row["subject"] for row in _rows(client, **params))


def _csv(client, **params):
    r = client.get("/api/export/messages/csv", params=params)
    assert r.status_code == 200, r.text
    return list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))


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
            if ("GET" if method == "HEAD" else method, route.path) in LIMITED_USER_ROUTES \
                    or (method, route.path) in SESSION_ROUTES:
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


def test_a_received_row_does_not_merge_another_recipients_leg_of_the_message(mail):
    msgid = f"{uuid.uuid4().hex}@limited.test"
    mail.message([ANN], "for ann", msgid=msgid, lines=[(ANN, "sent", None)], shared=True)
    mail.message([BOSS], "for boss", msgid=msgid, lines=[(BOSS, "bounced", None)], shared=True)
    r = _viewer().get("/api/messages")
    assert [(row["subject"], row["recipient"], row["recipient_count"], row["deliveries"], row["final_status"])
            for row in r.json()["data"]] == [("for ann", ANN, 1, 1, "delivered")]
    assert BOSS not in r.text and "for boss" not in r.text
    shown = [row for row in _rows(_admin()) if row["message_id"] == msgid]
    assert [(row["deliveries"], row["recipient_count"]) for row in shown] == [(2, 2)]


def test_a_received_row_names_only_the_users_address(mail):
    mail.message([ZED, ANN], "second", lines=[(ZED, "sent", None), ("ann+news@alpha.example", "deferred", None)])
    r = _viewer().get("/api/messages")
    [row] = r.json()["data"]
    assert (row["subject"], row["recipient"], row["queue_id"], row["dovecot_mailbox"]) == ("second", ANN, None, None)
    assert ZED not in r.text


def test_a_domain_entry_covers_each_address_of_the_domain(mail):
    mail.message([ANN, BEN, ZED], "to both", lines=[(ANN, "sent", None), (BEN, "bounced", None)])
    r = _viewer(("alpha.example",)).get("/api/messages")
    assert [(row["recipient"], row["recipient_count"]) for row in r.json()["data"]] == [(ANN, 2)]
    assert ZED not in r.text


def test_an_alias_delivery_shows_the_member_their_own_address(mail):
    mail.message([TEAM], "to the team", lines=[(ANN, "sent", TEAM)])
    mail.message(["someone@else.example"], "redirected", lines=[(ANN, "sent", TEAM)])
    r = _viewer().get("/api/messages")
    assert sorted((row["subject"], row["recipient"], row["recipient_count"]) for row in r.json()["data"]) == [
        ("redirected", ANN, 1), ("to the team", ANN, 1)]
    assert "someone@else.example" not in r.text and TEAM not in r.text


def test_a_tagged_alias_line_that_went_to_another_mailbox_is_not_the_users(mail):
    mail.message([ZED], "for zed through a tagged alias", lines=[(ZED, "sent", "ann+promo@alpha.example")])
    assert _rows(_viewer()) == []


def test_an_alias_delivery_names_the_alias_when_the_user_owns_it(mail):
    sales = "sales@alpha.example"
    mail.message([sales], "to sales", lines=[(ANN, "sent", sales)])
    rows = _rows(_viewer(("alpha.example",)))
    assert [(r["subject"], r["recipient"], r["recipient_count"]) for r in rows] == [("to sales", sales, 1)]


def test_an_exact_tagged_alias_on_the_list_keeps_its_row(mail):
    tagged = "ann+shop@alpha.example"
    mail.message([ANN], "to the shop address", lines=[(ANN, "sent", tagged)])
    rows = _rows(_viewer((tagged,)))
    assert [(r["subject"], r["recipient"], r["recipient_count"]) for r in rows] == [("to the shop address", tagged, 1)]


def test_a_tagged_alias_to_another_mailbox_is_not_counted_as_the_users(mail):
    mail.message([ANN], "mine", lines=[(ANN, "sent", None), (ZED, "bounced", "ann+promo@alpha.example")])
    rows = _rows(_viewer())
    assert [(r["recipient"], r["recipient_count"]) for r in rows] == [(ANN, 1)]


def test_a_scan_without_a_message_id_is_not_shown(mail):
    from app.models import RspamdLog
    for user in (None, ANN):
        mail.add(RspamdLog(time=mail.tick(), message_id=None, subject="no id", sender_smtp=REMOTE,
                           recipients_smtp=[ANN], score=1.0, action="no action", user=user, has_auth=bool(user),
                           direction="inbound"))
    assert _rows(_viewer()) == []


def test_a_delivery_to_the_user_shows_only_the_users_address(mail):
    mail.message(["someone@else.example"], "expanded elsewhere", lines=[(ANN, "sent", None)])
    mail.message([], "without a scan", scan=False, lines=[(ANN, "sent", None)])
    r = _viewer().get("/api/messages")
    assert sorted((row["subject"], row["recipient"], row["recipient_count"]) for row in r.json()["data"]) == [
        ("expanded elsewhere", ANN, 1), ("without a scan", ANN, 1)]
    assert "someone@else.example" not in r.text


def test_the_alias_step_reads_only_the_indexed_alias_lines(app_schema):
    from app.database import engine
    statement = select(func.count()).select_from(mail_scope.owned_rows(mail_scope.scope_of([ANN])))
    compiled = statement.compile(dialect=engine.dialect)
    with engine.begin() as conn:
        conn.exec_driver_sql("SET LOCAL enable_seqscan = off")
        plan = "\n".join(row[0] for row in conn.exec_driver_sql("EXPLAIN " + str(compiled), compiled.params))
    assert "idx_postfix_alias_time" in plan


@pytest.mark.parametrize("entry,index,expression", [
    (ANN, "idx_postfix_recipient_plus_free", "regexp_replace"),
    ("alpha.example", "idx_postfix_recipient_domain", "substring"),
])
def test_the_recipient_step_looks_up_the_indexed_recipients(app_schema, entry, index, expression):
    from app.database import engine
    from app.models import PostfixLog
    statement = select(PostfixLog.id).where(PostfixLog.recipient.isnot(None), mail_scope._indexed_recipient_key(
        mail_scope.scope_of([entry]), PostfixLog.recipient))
    compiled = statement.compile(dialect=engine.dialect, compile_kwargs={"render_postcompile": True})
    with engine.connect() as conn:
        with conn.begin() as lines_kept_out:
            conn.exec_driver_sql(
                "INSERT INTO postfix_logs (time, program, queue_id, message, recipient) "
                "SELECT now(), 'postfix/lmtp', 'Q' || n, 'line ' || n, 'user' || n || '@d' || mod(n, 50) || '.example' "
                "FROM generate_series(1, 2000) AS n")
            conn.exec_driver_sql("ANALYZE postfix_logs")
            plan = [row[0] for row in conn.exec_driver_sql("EXPLAIN " + str(compiled), compiled.params)]
            lines_kept_out.rollback()
    lookup = next((plan[i + 1] for i, line in enumerate(plan) if f" {index} " in line), "")
    assert "Index Cond" in lookup and expression in lookup, "\n".join(plan)


@pytest.mark.parametrize("entries,seen", [
    ((ANN,), {"tagged in capitals"}),
    (("alpha.example",), {"tagged in capitals", "ben tagged"}),
    ((ANN, "other.example"), {"tagged in capitals", "to zed"}),
])
def test_delivery_lines_alone_find_the_users_mail_in_any_case_and_tag(mail, entries, seen):
    mail.message([], "tagged in capitals", scan=False, lines=[("Ann+News@Alpha.Example", "sent", None)])
    mail.message([], "ben tagged", scan=False, lines=[("ben+x@ALPHA.example", "sent", None)])
    mail.message([], "to zed", scan=False, lines=[(ZED, "sent", None)])
    mail.message([], "longer domain", scan=False, lines=[("ann@alpha.example.org", "sent", None)])
    assert {r["subject"] for r in _rows(_viewer(entries))} == seen


@pytest.mark.parametrize("read", ["mailbox summary", "messages", "message details"])
def test_limited_reads_run_without_jit(mail, read):
    from app.database import SessionLocal
    principal = user_access.Principal("local", False, user_access.LIMITED_SCOPES, limit_to=(ANN,))
    key = mail.message([ANN], "plain")["key"]
    reads = {
        "mailbox summary": lambda db: limited.mailbox_summary(db, principal, "7days", mail.clock - timedelta(days=7),
                                                              mail.clock),
        "messages": lambda db: limited.viewer_scope(SimpleNamespace(state=SimpleNamespace(principal=principal)), db),
        "message details": lambda db: limited.opened_message(db, principal, key),
    }
    db = SessionLocal()
    try:
        db.execute(text("SET jit = on"))
        db.commit()
        reads[read](db)
        assert db.execute(text("SHOW jit")).scalar() == "off"
        db.rollback()
        assert db.execute(text("SHOW jit")).scalar() == "on"
    finally:
        db.execute(text("RESET jit"))
        db.commit()
        db.close()


def test_a_recipient_line_is_one_row(mail):
    mail.message([ANN], "plain", lines=[(ANN, "sent", None)])
    rows = _rows(_viewer())
    assert [(r["subject"], r["recipient"], r["recipient_count"]) for r in rows] == [("plain", ANN, 1)]


def test_a_forged_sender_and_a_scan_without_login_are_not_the_users(mail):
    mail.message([ZED], "forged", sender=ANN)
    mail.message([ZED], "no login", sender=ANN, has_auth=True)
    mail.message([ZED], "unknown login", sender=ANN, user="unknown", has_auth=False)
    assert _rows(_viewer()) == []


def test_send_as_belongs_to_the_login_not_to_the_sender_address(mail):
    mail.message([ZED], "sent as boss", sender=BOSS, user=ANN, lines=[(ZED, "sent", None)], direction="outbound")
    rows = _rows(_viewer())
    assert [(r["sender"], r["recipient"], r["recipient_count"], r["user"], r["queue_id"]) for r in rows] == [
        (BOSS, ZED, 1, ANN, None)]
    _limited(_admin(), (BOSS,), name="boss")
    assert _rows(_sign_in("boss")) == []


def test_a_hidden_scan_hides_the_alias_lines_of_its_message(mail, monkeypatch):
    mail.message([TEAM], "alias from a listed sender", sender="bcc@remote.example", lines=[(ANN, "sent", TEAM)])
    client = _viewer()
    assert len(_rows(client)) == 1
    monkeypatch.setattr(settings._inner, "blacklist_emails", "bcc@remote.example")
    assert _rows(client) == []


def test_the_recipient_column_of_a_line_is_never_the_users(mail):
    mail.message([ZED], "for zed", lines=[(ZED, "sent", None)], line_recipient=ANN)
    assert _rows(_viewer()) == []


def test_copied_correlation_fields_never_reach_a_limited_user(mail):
    mail.message([ZED], "not hers", lines=[(ZED, "sent", None)], leg_recipient=ANN, leg_sender=ANN)
    mail.message([], "no recipients", leg_recipient=ANN)
    mail.message([], "", scan=False, lines=[(ZED, "sent", None)], leg_recipient=ANN)
    client = _viewer()
    assert _rows(client) == [] and _rows(client, search=ANN) == [] and _rows(client, address=ANN) == []


def test_a_received_message_is_found_only_by_the_users_own_address(mail):
    both = mail.message([ZED, ANN], "to both", lines=[(ZED, "sent", None), (ANN, "sent", None)],
                        written={ZED: "z.alias@other.example"})
    hers = mail.message([ANN], "to her", lines=[(ANN, "sent", None)])
    mail.message([ZED], "sent by her", sender=ANN, user=ANN, lines=[(ZED, "sent", None)], direction="outbound")
    client, admin = _viewer(), _admin()
    by_others = [({"search": "zed@other"}, ["sent by her"]), ({"search": "z.alias"}, []),
                 ({"recipient": ZED}, ["sent by her"]), ({"address": ZED}, ["sent by her"]),
                 ({"domain": "other.example"}, ["sent by her"])]
    for params, found in by_others:
        assert _subjects(client, **params) == found, params
        if found or "search" in params:
            assert "to both" in _subjects(admin, **params), params
    by_her = [({"search": ANN}, ["sent by her", "to her"]), ({"recipient": ANN}, ["to her"]),
              ({"address": ANN}, ["sent by her", "to her"]), ({"domain": "alpha.example"}, ["sent by her", "to her"])]
    for params, found in by_her:
        assert _subjects(client, **params) == found, params
    assert _subjects(client, recipient=BOSS) == []
    for queue in (both["queue"], hers["queue"]):
        assert _subjects(client, search=queue) == [] and _subjects(admin, search=queue) != []


def test_new_messages_count_only_the_users_legs(mail):
    shared = f"{uuid.uuid4().hex}@limited.test"
    mail.message([ZED], "zed first", msgid=shared, lines=[(ZED, "sent", None)])
    mail.message([ANN], "old", lines=[(ANN, "sent", None)])
    client, admin = _viewer(), _admin()
    watermark = client.get("/api/messages").json()["watermark"]
    mail.message([ANN], "then her", msgid=shared, lines=[(ANN, "sent", None)])
    mail.message([ANN], "new for her", lines=[(ANN, "sent", None)])
    mail.message([ZED], "new for zed", lines=[(ZED, "sent", None)])
    for who, expected in ((client, 2), (admin, 2)):
        r = who.get("/api/messages/new", params={"after_id": watermark})
        assert r.status_code == 200 and r.json()["count"] == expected, r.text
    assert client.get("/api/messages/new", params={"after_id": watermark, "search": "zed"}).json()["count"] == 0


def test_a_limited_user_exports_only_their_own_rows_masked(mail):
    both = mail.message([ZED, ANN], "to both", lines=[(ZED, "sent", None), (ANN, "sent", None)], action="add header")
    sent = mail.message([ZED], "sent by her", sender=ANN, user=ANN, lines=[(ZED, "sent", None)],
                        direction="outbound")
    mail.message([BOSS], "not hers", lines=[(BOSS, "sent", None)])
    client = _viewer()
    r = client.get("/api/export/messages/csv")
    assert r.status_code == 200, r.text
    assert both["queue"] not in r.text and sent["queue"] not in r.text and BOSS not in r.text
    rows = {row["Subject"]: row for row in _csv(client)}
    assert set(rows) == {"to both", "sent by her"}
    assert (rows["to both"]["Recipient"], rows["to both"]["Queue ID"], rows["to both"]["Is Spam"]) == (ANN, "", "True")
    assert (rows["sent by her"]["Recipient"], rows["sent by her"]["Queue ID"]) == (ZED, "")
    assert [row["Subject"] for row in _csv(client, direction="outbound")] == ["sent by her"]
    assert client.head("/api/export/messages/csv").status_code == 200
    assert {row["Queue ID"] for row in _csv(_admin())} >= {both["queue"], sent["queue"]}


def test_every_batch_of_a_limited_export_is_masked(mail, monkeypatch):
    from app.routers import export
    monkeypatch.setattr(export, "CSV_QUERY_BATCH_SIZE", 1)
    queues = [mail.message([ZED, ANN], f"to both {i}", lines=[(ZED, "sent", None), (ANN, "sent", None)])["queue"]
              for i in range(3)]
    mail.message([BOSS], "not hers", lines=[(BOSS, "sent", None)])
    rows = _csv(_viewer())
    assert sorted((row["Subject"], row["Recipient"], row["Queue ID"]) for row in rows) == [
        (f"to both {i}", ANN, "") for i in range(3)]
    assert not any(queue in str(rows) for queue in queues)


def test_direction_filter_and_facets_apply_to_the_users_rows(mail):
    mail.message([ANN], "in", lines=[(ANN, "sent", None)])
    mail.message([ZED], "out", sender=ANN, user=ANN, lines=[(ZED, "sent", None)], direction="outbound")
    mail.message([ZED], "not hers", lines=[(ZED, "bounced", None)], direction="outbound")
    client = _viewer()
    assert _subjects(client, direction="outbound") == ["out"]
    facets = client.get("/api/messages/facets").json()
    assert facets["direction"] == {"all": 2, "inbound": 1, "outbound": 1, "internal": 0}
    assert (facets["status"]["all"], facets["status"]["delivered"], facets["status"]["bounced"]) == (2, 2, 0)
    assert client.get("/api/messages/facets", params={"direction": "inbound"}).json()["status"]["all"] == 1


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
    first = client.get("/api/messages", params={"limit": 2}).json()
    after = client.get("/api/messages", params={"limit": 2, "cursor": first["next_cursor"],
                                                "upto_id": first["watermark"]}).json()
    assert [r["subject"] for r in first["data"] + after["data"]] == ["weekly report", "second invoice", "first invoice"]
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


def _details(client, subject):
    row = next(r for r in _rows(client) if r["subject"] == subject)
    r = client.get(f"/api/message/{row['correlation_key']}/details")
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
    client = _viewer()
    listed = client.get("/api/messages")
    assert BEN not in listed.text and sent["queue"] not in listed.text
    r = _details(client, "hello")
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


def test_a_dropped_copy_of_mail_stored_in_the_users_mailbox_shows_as_delivered(mail):
    sent = mail.message([ANN], "twice", lines=[(ANN, "sent", None)], real=True)
    mail.dovecot(sent, ANN, "stored mail into mailbox 'INBOX'")
    mail.dovecot(sent, ANN, "discard action: Marked message to be discarded if not explicitly delivered (discard action)")
    dropped = mail.message([ANN], "dropped", lines=[(ANN, "sent", None)], real=True)
    mail.dovecot(dropped, ANN, "discard action: Marked message to be discarded if not explicitly delivered (discard action)")
    client = _viewer()
    details = _details(client, "twice").json()
    assert details["final_status"] == "delivered"
    assert (details["dovecot"]["status"], details["dovecot"]["mailbox"]) == ("discarded_copy", "INBOX")
    details = _details(client, "dropped").json()
    assert (details["final_status"], details["dovecot"]["status"]) == ("discarded", "discarded")


def test_each_copy_of_mail_delivered_twice_to_the_user_shows_its_own_outcome(mail):
    from app.database import get_db_context
    from app.models import PostfixLog, RawServiceLog
    msgid = f"{uuid.uuid4().hex}@limited.test"
    stored = mail.message([ANN], "first copy", lines=[(ANN, "sent", None)], real=True, msgid=msgid)
    dropped = mail.message([ANN], "second copy", lines=[(ANN, "sent", None)], real=True, msgid=msgid)
    with get_db_context() as db:
        for copy, session in ((stored, "SessFirst"), (dropped, "SessSecond")):
            db.query(PostfixLog).filter(PostfixLog.queue_id == copy["queue"], PostfixLog.status == "sent").update(
                {"message": f"{copy['queue']}: to=<{ANN}>, relay=dovecot, delay=0.1, dsn=2.0.0, "
                            f"status=sent (250 2.0.0 <{ANN}> {session} Saved)"}, synchronize_session=False)
    for copy, session, action in ((stored, "SessFirst", "stored mail into mailbox 'INBOX'"),
                                  (dropped, "SessSecond", "discarded message")):
        mail.add(RawServiceLog(service="dovecot", time=copy["time"] + timedelta(seconds=2), message_hash=uuid.uuid4().hex,
                               raw_data={"message": f"lmtp({ANN})<1234><{session}>: sieve: msgid=<{msgid}>: {action}",
                                         "priority": "info"}))
    client = _viewer()
    first = client.get(f"/api/message/{stored['key']}/details").json()
    assert (first["final_status"], first["dovecot"]["status"], first["dovecot"]["mailbox"]) == ("delivered", "stored", "INBOX")
    second = client.get(f"/api/message/{dropped['key']}/details").json()
    assert (second["final_status"], second["dovecot"]["status"], second["dovecot"]["mailbox"]) == (
        "delivered", "discarded_copy", "INBOX")


def test_sent_mail_shows_every_recipient_line_and_symbol_option(mail):
    mail.message([ZED, BOSS], "outgoing", sender=ANN, user=ANN, lines=[(ZED, "sent", None), (BOSS, "deferred", None)],
                 real=True, symbols=SYMBOLS, direction="outbound")
    details = _details(_viewer(), "outgoing").json()
    assert details["recipients"] == [ZED, BOSS] and details["recipient_count"] == 2
    assert [line["recipient"] for line in details["postfix"]] == [None, None, ZED, BOSS]
    assert details["rspamd"]["symbols"] == SYMBOLS


def test_mail_sent_to_an_alias_lists_the_alias_once(mail):
    mail.message([TEAM], "to the team", sender=ANN, user=ANN, lines=[(ZED, "sent", TEAM), (BOSS, "sent", TEAM)],
                 real=True, direction="outbound")
    details = _details(_viewer(), "to the team").json()
    assert details["recipients"] == [TEAM] and len(details["postfix"]) == 4


def test_a_spam_flag_set_from_another_recipients_line_does_not_mark_the_users_mail(mail):
    from app.database import get_db_context
    from app.models import RspamdLog
    sent = mail.message([ANN, BEN], "clean", lines=[(BEN, "spam", None)], real=True)
    with get_db_context() as db:
        db.query(RspamdLog).filter(RspamdLog.id == sent["scan_id"]).update({"is_spam": True})
    client = _viewer()
    assert [row["is_spam"] for row in _rows(client)] == [False]
    details = _details(client, "clean").json()
    assert details["final_status"] is None and details["rspamd"]["is_spam"] is False


def test_mail_the_user_sent_and_also_received_opens_in_full(mail):
    mail.message([ANN, ZED], "note", sender=ANN, user=ANN, lines=[(ANN, "sent", None), (ZED, "sent", None)],
                 real=True)
    client = _viewer()
    assert [(row["recipient"], row["recipient_count"]) for row in _rows(client)] == [(ANN, 2)]
    details = _details(client, "note").json()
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
    _limited(_admin(), (BEN,), name="bert")
    bert = _sign_in("bert")
    listed = bert.get("/api/messages")
    assert [(row["recipient"], row["recipient_count"]) for row in listed.json()["data"]] == [(BEN, 1)]
    assert ANN not in listed.text
    r = _details(bert, "team news")
    member = r.json()
    assert ANN not in r.text and member["recipients"] == [BEN] and member["recipient"] == BEN
    assert _first_words(member) == [f"from=<{REMOTE}>", f"to=<{BEN}>"]
    assert f"orig_to=<{TEAM}>" in member["postfix"][1]["message"]
    _limited(_admin(), (TEAM,), name="tara")
    tara = _sign_in("tara")
    assert [(row["recipient"], row["recipient_count"]) for row in _rows(tara)] == [(TEAM, 1)]
    owner = _details(tara, "team news").json()
    assert _first_words(owner) == [f"from=<{REMOTE}>", f"to=<{ANN}>", f"to=<{BEN}>"]


def test_details_open_by_the_rows_key_and_other_keys_answer_404(mail):
    zed = mail.message([ZED], "not hers", lines=[(ZED, "sent", None)])
    hers = mail.message([ANN], "hers", lines=[(ANN, "sent", None)])
    client = _viewer()
    assert [row["correlation_key"] for row in _rows(client)] == [hers["key"]]
    details = client.get(f"/api/message/{hers['key']}/details")
    assert details.status_code == 200 and details.json()["queue_id"] is None and hers["queue"] not in details.text
    for other in (zed["key"], "not-a-key", "noid-1", "x" * 70):
        assert client.get(f"/api/message/{other}/details").status_code == 404
    assert _admin().get(f"/api/message/{zed['key']}/details").status_code == 200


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
                "attachments": [["offer.pdf", "application/pdf", 2048, "https://www.virustotal.com/file/abc/analysis/"]],
                "symbols": [{"name": "FORGED_RECIPIENTS", "score": 2.0, "options": [BEN]}]}

    async def act(ids):
        calls.append(ids)
        return [{"type": "success", "msg": [code, item]} for item in ids for code in ("item_released", "item_deleted")]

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
        "fuzzy_hashes": [], "text_plain": "body", "text_html": "<p>body</p>",
        "attachments": [["offer.pdf", "application/pdf", 2048, "https://www.virustotal.com/file/abc/analysis/"]]}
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


def test_almost_full_filters_the_users_own_mailboxes(mail):
    from app.database import get_db_context
    from app.models import MailboxStatistics
    _mailboxes(mail)
    client = _viewer(("alpha.example",))
    ask = {"almost_full": True, "date_range": "7days"}
    assert client.get("/api/mailbox-stats/all", params=ask).json()["mailboxes"] == []
    with get_db_context() as db:
        db.query(MailboxStatistics).filter(MailboxStatistics.username.in_((ANN, ZED))).update({"percent_in_use": 85})
    assert [m["address"] for m in client.get("/api/mailbox-stats/all", params=ask).json()["mailboxes"]] == [ANN]
    assert client.get("/api/mailbox-stats/almost-full").status_code == 403
    assert client.get("/api/mailbox-stats/forwarding").status_code == 403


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


def _recipient_indexes(engine):
    with engine.begin() as conn:
        return dict(conn.execute(text(
            "SELECT indexname, indexdef FROM pg_indexes WHERE indexname LIKE 'idx_postfix_recipient_%' "
            "AND schemaname = current_schema()")).all())


def test_the_recipient_indexes_match_a_fresh_install_and_go_away_on_the_way_back(isolated):
    from app.models import PostfixLog
    PostfixLog.__table__.create(isolated)
    fresh = _recipient_indexes(isolated)
    _run(isolated, "0038")
    assert len(fresh) == 2 and _recipient_indexes(isolated) == fresh
    _run(isolated, "0038", "downgrade")
    assert _recipient_indexes(isolated) == {}
    _run(isolated, "0038")
    assert _recipient_indexes(isolated) == fresh
