import asyncio
import secrets
import smtplib
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from html import escape

import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database, i18n, stored_texts  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services import notification_channels as nc  # noqa: E402

TEST_MESSAGE = ("This is a test notification from mailcow Logs Viewer. "
                "If you can read this, the channel is working.")


class Marked(dict):
    def __init__(self, mark):
        super().__init__()
        self.mark = mark

    def get(self, key, default=None):
        if "|" in key:
            one, many = key.split("|")
            return {"one": self.mark + one, "other": self.mark + many}
        return self.mark + key


@pytest.fixture
def german(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"de": Marked("DE:"), "fr": Marked("FR:")})
    monkeypatch.setattr(settings._inner, "app_language", "de")
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


@pytest.fixture
def english(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"de": Marked("DE:"), "fr": Marked("FR:")})
    monkeypatch.setattr(settings._inner, "app_language", "en")
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


@pytest.fixture
def abuse_limits(monkeypatch):
    monkeypatch.setattr(settings._inner, "smtp_abuse_window_minutes", 60)
    monkeypatch.setattr(settings._inner, "smtp_abuse_threshold", 100)


def _run_in(language, sender):
    async def run():
        i18n.use_language(language)
        await sender()
        return i18n.current_language()
    return asyncio.run(run())


def _admin_message(monkeypatch, revoked):
    from app.services import notification_service, smtp_abuse_service
    sent = []
    monkeypatch.setattr(notification_service, "notify", lambda subject, text, html, recipient, alert_type: sent.append(
        {"subject": subject, "text": text, "html": html, "language": i18n.current_language()}))
    after = _run_in("fr", lambda: smtp_abuse_service._notify_operator_blocked("user@example.com", 500, revoked))
    assert after == "fr" and len(sent) == 1 and sent[0]["language"] == "fr"
    return sent[0]


@pytest.mark.parametrize("revoked", [0, 2])
def test_the_admin_message_about_a_blocked_mailbox_is_in_the_system_language(german, abuse_limits, monkeypatch, revoked):
    sent = _admin_message(monkeypatch, revoked)
    assert sent["subject"] == "DE:[Security] DE:SMTP disabled (abuse protection): user@example.com"
    status = ("DE:The mailbox still receives mail; mail apps that signed in with a revoked app password stop working."
              if revoked else "DE:The mailbox still receives mail, and IMAP access is unchanged.")
    assert sent["text"] == (
        "DE:user@example.com sent 500 outbound messages in 60 minutes (limit: 100).\n\n"
        f"DE:SMTP has been disabled for this mailbox. App passwords revoked: {revoked}.\n"
        f"{status} DE:Re-enable from Security → Settings → Outgoing spam after securing the account.")
    advice = ("DE:Its app passwords were revoked, so mail apps that used one need a new one." if revoked
              else "DE:Receiving mail (IMAP) still works.")
    for fragment in ("DE:Sending is off for", "DE:Security", "DE:The mailbox sent 500 messages in 60 minutes",
                     "DE:Sent", "DE:in 60 minutes", "DE:Limit", "DE:App passwords revoked", "DE:What to do",
                     "DE:Secure the account, then turn sending back on from Security, Settings, Outgoing spam. "
                     + advice, "DE:Outgoing spam protection is on in Settings, Outgoing spam."):
        assert escape(fragment) in sent["html"], fragment


@pytest.mark.parametrize("revoked", [0, 2])
def test_the_admin_message_about_a_blocked_mailbox_keeps_its_english(english, abuse_limits, monkeypatch, revoked):
    sent = _admin_message(monkeypatch, revoked)
    assert sent["subject"] == "[Security] SMTP disabled (abuse protection): user@example.com"
    assert sent["text"] == (
        "user@example.com sent 500 outbound messages in 60 minutes (limit: 100).\n\n"
        f"SMTP has been disabled for this mailbox. App passwords revoked: {revoked}.\n"
        + ("The mailbox still receives mail; mail apps that signed in with a revoked app password stop working. "
           if revoked else "The mailbox still receives mail, and IMAP access is unchanged. ")
        + "Re-enable from Security → Settings → Outgoing spam after securing the account.")
    assert "Abuse protection turned SMTP off." in sent["html"] and "DE:" not in sent["html"]
    assert escape("Secure the account, then turn sending back on from Security, Settings, Outgoing spam. "
                  + ("Its app passwords were revoked, so mail apps that used one need a new one." if revoked
                     else "Receiving mail (IMAP) still works.")) in sent["html"]


def _user_email(monkeypatch, revoked, help_address):
    from app.services import smtp_abuse_service, smtp_service
    sent = []
    monkeypatch.setattr(type(settings._inner), "notification_smtp_configured", property(lambda self: True))
    monkeypatch.setattr(settings._inner, "smtp_abuse_help_address", help_address)
    monkeypatch.setattr(settings._inner, "admin_email", "")
    monkeypatch.setattr(smtp_service, "send_notification_email", lambda to, subject, text, html: sent.append(
        {"to": to, "subject": subject, "text": text, "html": html, "language": i18n.current_language()}))
    after = _run_in("fr", lambda: smtp_abuse_service._notify_user_blocked("user@example.com", 500, revoked))
    assert after == "fr" and len(sent) == 1 and sent[0]["language"] == "fr"
    return sent[0]


@pytest.mark.parametrize("revoked", [0, 2])
def test_the_blocked_mailbox_user_gets_the_email_in_the_system_language(german, abuse_limits, monkeypatch, revoked):
    sent = _user_email(monkeypatch, revoked, "")
    assert sent["to"] == "user@example.com"
    assert sent["subject"] == "DE:Security alert: outgoing mail has been paused for your account"
    receiving = ("DE:You can still receive mail. Your app passwords were removed, so a mail app that used one "
                 "needs a new one." if revoked else "DE:You can still receive and read mail.")
    assert sent["text"] == (
        "DE:Sending has been temporarily disabled for user@example.com.\n\n"
        "DE:We detected 500 outgoing messages in the last 60 minutes, above the limit of 100. "
        "This usually means the account is compromised.\n\n"
        f"{receiving}\n\n"
        "DE:Please change your password and revoke any app passwords you no longer use, "
        "then contact DE:your administrator to restore sending.")
    for fragment in ("DE:Sending is paused for your account", "DE:Security", "DE:Your account",
                     "DE:You can still receive and read mail", "DE:What to do", "DE:1. Change your password.<br>"
                     "DE:2. Remove any app passwords you no longer use.<br>"
                     "DE:3. Contact DE:your administrator to turn sending back on.",
                     "DE:This message was sent to you automatically by your mail server."):
        assert fragment in sent["html"], fragment
    assert ("DE:Only sending is paused. Your app passwords were removed" in sent["html"]) is bool(revoked)


@pytest.mark.parametrize("revoked", [0, 2])
def test_the_blocked_mailbox_user_email_keeps_its_english(english, abuse_limits, monkeypatch, revoked):
    sent = _user_email(monkeypatch, revoked, "help@example.com")
    assert sent["subject"] == "Security alert: outgoing mail has been paused for your account"
    assert sent["text"] == (
        "Sending has been temporarily disabled for user@example.com.\n\n"
        "We detected 500 outgoing messages in the last 60 minutes, above the limit of "
        "100. This usually means the account is compromised.\n\n"
        + ("You can still receive mail. Your app passwords were removed, so a mail app "
           "that used one needs a new one.\n\n" if revoked else "You can still receive and read mail.\n\n")
        + "Please change your password and revoke any app passwords you no longer use, then contact "
          "help@example.com to restore sending.")
    assert "1. Change your password.<br>2. Remove any app passwords you no longer use.<br>3. Contact " in sent["html"]
    assert "DE:" not in sent["html"]


def test_the_stored_abuse_alert_reads_the_same_in_english(german, abuse_limits, monkeypatch):
    from app.services import smtp_abuse_service
    added = []

    class FakeDb:
        def add(self, row):
            added.append(row)

        def commit(self):
            pass

    @contextmanager
    def fake_context():
        yield FakeDb()

    monkeypatch.setattr(smtp_abuse_service, "get_db_context", fake_context)
    i18n.use_language(i18n.system_language())
    smtp_abuse_service.record_security_alert("user@example.com", 500, 0, True)
    assert _english(added[0].title) == "SMTP disabled (abuse protection): user@example.com"
    assert _english(added[0].detail).startswith("SMTP sending was disabled for user@example.com after 500 outbound messages")


def _english(value):
    return stored_texts.english(stored_texts.stored(value))


class FakeSMTP:
    sent = []

    def __init__(self, host, port, timeout=None):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append((msg, i18n.current_language()))

    def quit(self):
        pass


def _smtp_test_email(monkeypatch):
    from app.services import connection_test
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    for key, value in {"smtp_host": "smtp.example.com", "smtp_port": 25, "smtp_use_ssl": False,
                       "smtp_use_tls": False, "smtp_relay_mode": True, "smtp_from": "logs@example.com",
                       "admin_email": "admin@example.com"}.items():
        monkeypatch.setattr(settings._inner, key, value)
    i18n.use_language("fr")
    result = connection_test.test_smtp_connection()
    assert i18n.current_language() == "fr"
    assert result["success"] is True, result["logs"]
    assert "SMTP server accepted the test email" in result["logs"]
    msg, language = FakeSMTP.sent[0]
    assert language == "fr"
    parts = {part.get_content_type(): part.get_payload(decode=True).decode() for part in msg.walk()
             if part.get_content_type() in ("text/plain", "text/html")}
    return msg["Subject"], parts["text/plain"], parts["text/html"]


def test_the_smtp_test_email_is_in_the_system_language(german, monkeypatch):
    subject, text, html = _smtp_test_email(monkeypatch)
    assert subject == "DE:SMTP Test - mailcow Logs Viewer"
    assert text == "DE:This is a test email from mailcow Logs Viewer.\n\nDE:If you received this, SMTP is working correctly."
    for fragment in ("DE:SMTP works", "DE:Test", "DE:This is a test email. Alerts and the weekly summary can reach you.",
                     "DE:Sent through", "DE:Server", "DE:From", "DE:To", "DE:The Test SMTP button sent this email."):
        assert fragment in html, fragment


def test_the_smtp_test_email_keeps_its_english(english, monkeypatch):
    subject, text, html = _smtp_test_email(monkeypatch)
    assert subject == "SMTP Test - mailcow Logs Viewer"
    assert text == "This is a test email from mailcow Logs Viewer.\n\nIf you received this, SMTP is working correctly."
    assert "This is a test email. Alerts and the weekly summary can reach you." in html and "DE:" not in html


@pytest.fixture
def client(monkeypatch):
    for key in ("auth_enabled", "basic_auth_enabled", "oauth2_enabled"):
        monkeypatch.setattr(settings._inner, key, False)
    posted = []

    async def post(url, kwargs):
        posted.append(kwargs["json"]["text"])
        return 200, ""

    monkeypatch.setattr(nc, "_post", post)
    return TestClient(app), posted


def _telegram():
    return {"bot_token": f"123:{secrets.token_hex(16)}", "chat_id": "456"}


def test_the_unsaved_channel_test_is_sent_in_the_system_language_and_answers_in_the_ui_language(german, client):
    c, posted = client
    answer = c.post("/api/notifications/test", json={"channel_type": "telegram", "config": _telegram()},
                    headers={"X-UI-Language": "fr"}).json()
    assert posted == [f"DE:Test notification\n\nDE:{TEST_MESSAGE}"]
    assert answer["logs"] == ["FR:Service: telegram", "FR:Sending test notification...",
                              "FR:The service accepted the test notification"]


def test_the_unsaved_channel_test_keeps_its_english(english, client):
    c, posted = client
    answer = c.post("/api/notifications/test", json={"channel_type": "telegram", "config": _telegram()}).json()
    assert posted == [f"Test notification\n\n{TEST_MESSAGE}"]
    assert answer["logs"][0] == "Service: telegram"


def _postgres_available() -> bool:
    try:
        with database.engine.connect():
            return True
    except Exception:
        return False


@pytest.fixture
def db_ready():
    if not _postgres_available():
        pytest.skip("PostgreSQL not available")
    database.init_db()


@pytest.mark.parametrize("ui_language, system, mark", [("fr", "de", "DE:"), ("en", "en", "")])
def test_the_saved_channel_test_is_sent_in_the_system_language(german, client, db_ready, monkeypatch,
                                                                ui_language, system, mark):
    from app.models import NotificationChannel
    monkeypatch.setattr(settings._inner, "app_language", system)
    c, posted = client
    name = f"i18n-{uuid.uuid4().hex[:8]}"
    created = c.post("/api/notifications/channels", json={"name": name, "channel_type": "telegram",
                                                          "config": _telegram()}).json()
    try:
        answer = c.post(f"/api/notifications/channels/{created['id']}/test",
                        headers={"X-UI-Language": ui_language}).json()
        assert posted == [f"{mark}Test notification\n\n{mark}{TEST_MESSAGE}"]
        shown = "FR:" if ui_language == "fr" else ""
        assert answer["logs"] == [f"{shown}Destination: {name} (telegram)", f"{shown}Sending test notification...",
                                  f"{shown}The service accepted the test notification"]
    finally:
        with database.get_db_context() as db:
            db.query(NotificationChannel).filter(NotificationChannel.name == name).delete(synchronize_session=False)
            db.commit()


@pytest.fixture
def anomaly_env(monkeypatch, db_ready):
    from app.models import MailboxStatistics, MessageCorrelation, NetfilterLog, RspamdLog, SecurityAlert
    from app.services import anomaly_service
    marker = uuid.uuid4().hex[:8]
    sender = f"spike-{marker}@i18n.example"
    long_name = (f"{marker}-" + "x" * 300)[:255]
    control_name = f"{marker}\r\nX-Notice: text"
    for key, value in {"anomaly_detection_enabled": True, "anomaly_check_interval": 15,
                       "anomaly_volume_multiplier": 10.0, "anomaly_volume_min_messages": 20,
                       "anomaly_baseline_days": 7, "anomaly_auth_failure_threshold": 10,
                       "anomaly_alert_cooldown_hours": 24}.items():
        monkeypatch.setattr(settings._inner, key, value)
    monkeypatch.setattr(anomaly_service, "_is_recurring_daily_pattern", lambda *a, **k: False)
    now = datetime.utcnow()
    with database.get_db_context() as db:
        db.add(MailboxStatistics(username=sender, domain="i18n.example"))
        scan = RspamdLog(time=now - timedelta(minutes=5), sender_smtp=sender, has_auth=True, user=sender,
                         direction="outbound")
        db.add(scan)
        db.flush()
        for i in range(30):
            at = now - timedelta(minutes=5) + timedelta(seconds=i)
            db.add(MessageCorrelation(correlation_key=uuid.uuid4().hex, message_id=f"<{uuid.uuid4().hex}@i18n.example>",
                                      sender=sender, direction="outbound", rspamd_log_id=scan.id,
                                      first_seen=at, last_seen=at, created_at=at))
        for name in (long_name, control_name):
            for i in range(12):
                db.add(NetfilterLog(time=now - timedelta(minutes=5, seconds=i), priority=marker, ip="192.0.2.1",
                                    username=name, message="failed"))
        db.commit()
    yield {"marker": marker, "sender": sender, "long": long_name, "control": control_name}
    with database.get_db_context() as db:
        db.query(MessageCorrelation).filter(MessageCorrelation.sender == sender).delete(synchronize_session=False)
        db.query(RspamdLog).filter(RspamdLog.sender_smtp == sender).delete(synchronize_session=False)
        db.query(NetfilterLog).filter(NetfilterLog.priority == marker).delete(synchronize_session=False)
        db.query(SecurityAlert).filter(SecurityAlert.subject.in_([sender, long_name, control_name])).delete(
            synchronize_session=False)
        db.query(MailboxStatistics).filter(MailboxStatistics.username == sender).delete(synchronize_session=False)
        db.commit()


def _anomaly_run(monkeypatch, env):
    from app.models import SecurityAlert
    from app.services import anomaly_service, notification_service
    sent = []
    monkeypatch.setattr(notification_service, "notify",
                        lambda **kw: sent.append({**kw, "language": i18n.current_language()}))
    i18n.use_language("fr")
    anomaly_service.run_anomaly_detection()
    assert i18n.current_language() == "fr"
    ours = [s for s in sent if env["marker"] in s["subject"]]
    assert len(ours) == 3 and all(s["language"] == "fr" for s in ours)
    with database.get_db_context() as db:
        rows = {row.subject: (row.title, row.detail) for row in db.query(SecurityAlert).filter(
            SecurityAlert.subject.in_([env["sender"], env["long"], env["control"]]))}
    assert all(len(title) <= 255 for title, _ in rows.values())
    stored = {subject: (_english(title), _english(detail)) for subject, (title, detail) in rows.items()}
    assert set(stored) == {env["sender"], env["long"], env["control"]}
    return ours, stored


def _stored_burst(name):
    shown = name.replace("\r", " ").replace("\n", " ")
    return (f"Authentication failure burst: {shown}"[:255],
            f"12 authentication failures for '{name}' from 1 source IP(s) in the last 15 minutes.\n\n"
            "This can indicate a brute-force or credential-stuffing attack. "
            "Verify the account is secured and consider blocking the source IPs.")


def test_anomaly_alerts_read_the_same_in_english_and_are_sent_in_the_system_language(german, anomaly_env,
                                                                                      monkeypatch):
    env = anomaly_env
    sent, stored = _anomaly_run(monkeypatch, env)
    assert stored[env["control"]] == _stored_burst(env["control"])
    long_title, long_detail = stored[env["long"]]
    assert long_detail == _stored_burst(env["long"])[1]
    assert _stored_burst(env["long"])[0].startswith(long_title) and len(long_title) > 200
    assert stored[env["sender"]][0] == f"Outbound volume spike: {env['sender']}"
    assert stored[env["sender"]][1].startswith(f"Mailbox {env['sender']} sent 30 messages in the last 15 minutes")

    spike = next(s for s in sent if env["sender"] in s["subject"])
    assert spike["subject"] == f"DE:[Security] DE:Outbound volume spike: {env['sender']}"
    what, advice = spike["text_content"].split("\n\n")
    assert what.startswith(f"DE:Mailbox {env['sender']} sent 30 messages in the last 15 minutes")
    assert advice == ("DE:This can indicate a compromised mailbox sending spam. Review the "
                      "mailbox's recent activity and consider resetting its password.")
    for fragment in ("DE:Unusual sending from", "DE:Details", "DE:Mailbox", "DE:Severity", "DE:Security",
                     "DE:Messages sent per hour. DE:DE:30 in the last hour, usually DE:none.",
                     "DE:Last 24 hours", "DE:What to do", escape(advice), "DE:The alert is also on the Dashboard.",
                     "DE:Anomaly detection is on in Settings, Anomaly Detection."):
        assert fragment in spike["html_content"], fragment

    long_alert = next(s for s in sent if s["subject"].endswith("x" * 50))
    title = f"DE:Authentication failure burst: {env['long']}"[:255]
    assert long_alert["subject"] == f"DE:[Security] {title}"
    control = next(s for s in sent if "X-Notice" in s["subject"])
    assert control["subject"] == f"DE:[Security] DE:Authentication failure burst: {env['marker']}  X-Notice: text"
    assert control["text_content"] == (
        f"DE:12 authentication failures for '{env['control']}' from 1 source IP(s) in the last 15 minutes.\n\n"
        "DE:This can indicate a brute-force or credential-stuffing attack. "
        "Verify the account is secured and consider blocking the source IPs.")
    for fragment in ("DE:Many failed sign-ins for", "DE:Username", "DE:Failed sign-ins per hour",
                     "DE:12 in the last hour."):
        assert fragment in control["html_content"], fragment


def test_anomaly_alerts_keep_their_english(english, anomaly_env, monkeypatch):
    env = anomaly_env
    sent, stored = _anomaly_run(monkeypatch, env)
    for subject, (title, detail) in stored.items():
        alert = next(s for s in sent if s["text_content"] == detail)
        assert alert["subject"].startswith(f"[Security] {title}")
        what, _, advice = detail.partition("\n\n")
        assert escape(advice) in alert["html_content"] and "DE:" not in alert["html_content"]
    assert len(next(s for s in sent if env["long"][:40] in s["subject"])["subject"]) == len("[Security] ") + 255
    spike = next(s for s in sent if env["sender"] in s["subject"])
    assert "Messages sent per hour. 30 in the last hour, usually none." in spike["html_content"]
    assert "Unusual sending from" in spike["html_content"]
