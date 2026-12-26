from datetime import datetime, timedelta
from unittest.mock import Mock

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.mailcow_api import mailcow_api  # noqa: E402
from app.models import RawServiceLog  # noqa: E402
from app.services.dovecot_parser import parse_dovecot_forward, parse_dovecot_message  # noqa: E402

FORWARDS = [
    ("lmtp(only@example.com)<15><unJZFWO4LWsPAAAAYGZR/w>: sieve: msgid=<0.id@sender.test>: redirect action: forwarded to <out@remote.test>",
     ("only@example.com", "out@remote.test")),
    ("lmtp(sogo@example.com)<15><qLgdGGO4LWsPAAAAYGZR/w>: sieve: msgid=<2.id@sender.test>: redirect action: forwarded to <out@remote.test>",
     ("sogo@example.com", "out@remote.test")),
    ("lmtp(sogo@example.com)<15><qLgdGGO4LWsPAAAAYGZR/w>: sieve: msgid=<2.id@sender.test>: redirect action: forwarded to <Second.User@other.test>",
     ("sogo@example.com", "Second.User@other.test")),
    ("lmtp(plus@example.com)<15><iC6AHmO4LWsPAAAAYGZR/w>: sieve: msgid=<5.id@sender.test>: redirect action: forwarded to <out+tag@remote.test>",
     ("plus@example.com", "out+tag@remote.test")),
    ("lmtp(only@example.com)<15><IP9hH2O4LWsPAAAAYGZR/w>: sieve: msgid=unspecified: redirect action: forwarded to <out@remote.test>",
     ("only@example.com", "out@remote.test")),
    ("lmtp(keep@example.com)<15><wPfNH2O4LWsPAAAAYGZR/w:R2>: sieve: msgid=<two.rcpt@sender.test>: redirect action: forwarded to <out@remote.test>",
     ("keep@example.com", "out@remote.test")),
]
NOT_FORWARDS = [
    "lmtp(sogo@example.com)<15><qLgdGGO4LWsPAAAAYGZR/w>: sieve: msgid=<2.id@sender.test>: stored mail into mailbox 'INBOX'",
    "lmtp(fail@example.com)<15><GDFqGmO4LWsPAAAAYGZR/w>: sieve: msgid=<3.id@sender.test>: redirect action: failed to redirect message to <refused@remote.test>: smtp(127.0.0.1:588): RCPT TO failed: 550 no such user (permanent failure)",
    "lmtp(fail@example.com)<15><GDFqGmO4LWsPAAAAYGZR/w>: sieve: Execution of script /var/vmail/sieve/fail@example.com.sieve failed, but implicit keep was successful (user logfile /var/vmail/sieve/fail@example.com.sieve.log may reveal additional details)",
    "lmtp(only@example.com)<15><cNC5HmO4LWsPAAAAYGZR/w>: sieve: msgid=<0.id@sender.test>: redirect action: discarded duplicate forward to <out@remote.test>",
    "lmtp(plain@example.com)<26><VKpTIWO4LWsaAAAAYGZR/w>: sieve: msgid=<x:forwardedto<evil@remote.test>: stored mail into mailbox 'INBOX'",
    "lmtp(plain@example.com)<26><mDWXImO4LWsaAAAAYGZR/w>: sieve: msgid=<a.forwardedtob@sender.test>: stored mail into mailbox 'INBOX'",
]
QUOTED_ID = 'lmtp(fail@example.com)<15><S>: sieve: msgid=<"a>: redirect action: forwarded to <evil@remote.test>: b"@sender.test>: '


@pytest.mark.parametrize("line, forward", FORWARDS)
def test_a_forward_line_gives_the_mailbox_and_the_address(line, forward):
    assert parse_dovecot_forward(line) == forward


@pytest.mark.parametrize("line", NOT_FORWARDS + [None, "", "imap-login: Login: user=<a@example.com>"])
def test_other_lines_are_not_forwards(line):
    assert parse_dovecot_forward(line) is None


@pytest.mark.parametrize("action", [
    "stored mail into mailbox 'INBOX'",
    "redirect action: failed to redirect message to <refused@remote.test>: smtp(127.0.0.1:588): RCPT TO failed",
    "redirect action: discarded duplicate forward to <out@remote.test>",
])
def test_a_message_id_cannot_pose_as_a_forward(action):
    assert parse_dovecot_forward(QUOTED_ID + action) is None
    parsed = parse_dovecot_message(QUOTED_ID + action)
    assert parsed is None or parsed["verdict"] == "stored"


def test_a_forward_without_a_message_id_is_still_left_out_of_the_message_correlation():
    line, _ = FORWARDS[4]
    assert "msgid=unspecified" in line
    assert parse_dovecot_message(line) is None
    assert parse_dovecot_message(FORWARDS[0][0])["verdict"] == "forwarded"


def _alias(address, goto, active=1):
    return {"id": 1, "address": address, "goto": goto, "active": active, "is_catch_all": int(address.startswith("@"))}


@pytest.fixture
def server(monkeypatch):
    for key in ("auth_enabled", "basic_auth_enabled", "oauth2_enabled"):
        monkeypatch.setattr(settings._inner, key, False)
    monkeypatch.setattr(settings._inner, "blacklist_emails", "")
    monkeypatch.setattr(settings._inner, "disabled_features", "")
    answers = {
        "alias": {},
        "domain": [{"domain_name": "example.com", "active": 1}, {"domain_name": "old.example.com", "active": 0},
                   {"domain_name": "xn--bcher-kva.example", "active": 1}],
        "alias-domain": [{"alias_domain": "mirror.test", "target_domain": "example.com", "active": 1},
                         {"alias_domain": "resting.test", "target_domain": "example.com", "active": 0}],
    }

    async def answer(endpoint, *args, **kwargs):
        reply = answers[endpoint.split("/")[4]]
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(mailcow_api, "_make_request", answer)
    try:
        database.init_db()
    except Exception:
        pytest.skip("PostgreSQL not available")

    def clear():
        with database.get_db_context() as db:
            db.query(RawServiceLog).delete()
            db.commit()

    clear()
    yield answers
    clear()


def _log(message, when=None, service="dovecot"):
    with database.get_db_context() as db:
        db.add(RawServiceLog(service=service, time=when or datetime.utcnow(), message_hash=str(datetime.utcnow().timestamp()),
                             raw_data={"message": message, "program": "dovecot", "priority": "info"}))
        db.commit()


def _forwards():
    response = TestClient(app, raise_server_exceptions=False).get("/api/mailbox-stats/forwarding")
    assert response.status_code == 200, response.text
    return response.json()["forwards"]


def test_an_alias_is_listed_with_its_outside_addresses_only(server):
    server["alias"] = [
        _alias("sales@example.com", "ann@example.com, out@remote.test,Second@other.test"),
        _alias("inside@example.com", "ann@example.com,old@old.example.com,a@mirror.test,b@resting.test,c@bücher.example"),
        _alias("asleep@example.com", "out@remote.test", active=0),
        _alias("nowhere@example.com", "null@localhost"),
        _alias("learn@example.com", "spam@localhost,ham@localhost"),
        _alias("@example.com", "all@remote.test"),
    ]
    assert _forwards() == [
        {"source": "@example.com", "type": "alias", "targets": ["all@remote.test"], "last_forwarded": None},
        {"source": "sales@example.com", "type": "alias", "targets": ["Second@other.test", "out@remote.test"],
         "last_forwarded": None},
    ]


def test_a_mailbox_rule_is_listed_once_with_its_latest_outside_forward(server):
    older, latest = datetime(2026, 1, 1, 8), datetime(2026, 1, 1, 9)
    shift = datetime.utcnow().replace(microsecond=0) - timedelta(hours=1) - latest
    older, latest = older + shift, latest + shift
    for line in (FORWARDS[1][0], FORWARDS[2][0]):
        _log(line, older)
    _log(FORWARDS[1][0].replace("<out@", "<OUT@"), latest)
    _log(FORWARDS[1][0].replace("out@remote.test", "ann@example.com"), latest + timedelta(minutes=30))
    _log(FORWARDS[5][0].replace("out@remote.test", "ann@mirror.test"), latest)
    for line in NOT_FORWARDS:
        _log(line)
    assert _forwards() == [{"source": "sogo@example.com", "type": "rule",
                            "targets": ["OUT@remote.test", "Second.User@other.test"],
                            "last_forwarded": latest.isoformat() + "Z"}]


def test_only_dovecot_lines_within_the_kept_logs_count(server):
    _log(FORWARDS[0][0], datetime.utcnow() - timedelta(days=settings.raw_logs_retention_days, hours=1))
    _log(FORWARDS[0][0], service="postfix")
    assert _forwards() == []
    _log(FORWARDS[4][0])
    assert [forward["source"] for forward in _forwards()] == ["only@example.com"]


@pytest.mark.parametrize("excluded, left", [
    ("ONLY@example.com", ["b@example.com", "c@bücher.example", "@bücher.example"]),
    ("out@remote.test", ["c@bücher.example", "@bücher.example"]),
    ("b@example.com,c@xn--bcher-kva.example", ["@bücher.example", "only@example.com"]),
    ("i@xn--rksmrgs-5wao1o.test,@xn--bcher-kva.example", ["b@example.com", "only@example.com"]),
])
def test_an_excluded_address_is_left_out_as_source_and_as_target(server, monkeypatch, excluded, left):
    server["alias"] = [_alias("b@example.com", "out@remote.test"), _alias("c@bücher.example", "i@räksmörgås.test"),
                       _alias("@bücher.example", "all@remote.test")]
    _log(FORWARDS[0][0])
    monkeypatch.setattr(settings._inner, "blacklist_emails", excluded)
    assert sorted(forward["source"] for forward in _forwards()) == sorted(left)


@pytest.mark.parametrize("kind", ["alias", "domain", "alias-domain"])
@pytest.mark.parametrize("bad", [None, {"type": "error"}, [{"active": 1}], ["text"]], ids=["null", "error", "incomplete", "string"])
def test_a_mailcow_answer_that_cannot_be_read_is_a_failure(server, kind, bad):
    server[kind] = bad
    response = TestClient(app, raise_server_exceptions=False).get("/api/mailbox-stats/forwarding")
    assert response.status_code == 502


def test_a_database_that_cannot_be_read_is_an_error(server, monkeypatch):
    from app.routers import mailbox_stats
    monkeypatch.setattr(mailbox_stats, "SessionLocal", Mock(side_effect=RuntimeError("gone")))
    response = TestClient(app, raise_server_exceptions=False).get("/api/mailbox-stats/forwarding")
    assert response.status_code == 500


def test_it_is_refused_while_mailbox_stats_is_off(server, monkeypatch):
    monkeypatch.setattr(settings._inner, "disabled_features", "mailbox-stats")
    response = TestClient(app).get("/api/mailbox-stats/forwarding")
    assert response.status_code == 403
    assert response.json() == {"detail": "Mailbox Stats is off in Settings > Features."}
