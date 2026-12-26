import asyncio
import base64
import secrets

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import session as session_module
from app.config import Settings, settings
from app.database import get_db_context
from app.services import app_address
from app.services import email_layout as e
from app.services.settings_store import has_config_overrides_in_db
from test_i18n_notify_security import _smtp_test_email, english  # noqa: F401
from test_users import PASSWORD as LOCAL_PASSWORD
from test_users import _add, _admin, _callback, _client, _store_default, oauth2, people, provider  # noqa: F401

HOST = "https://logs.example.com"
PASSWORD = secrets.token_hex(16)


@pytest.fixture
def no_address(app_schema, monkeypatch):
    def clear():
        with get_db_context() as db:
            db.execute(text("DELETE FROM system_settings WHERE key = :key"), {"key": app_address.LEARNED_ADDRESS_KEY})
    monkeypatch.setattr(settings._inner, "app_url", "")
    clear()
    yield
    clear()


@pytest.fixture
def basic(no_address, monkeypatch):
    for key, value in {"basic_auth_enabled": True, "auth_enabled": False, "oauth2_enabled": False,
                       "auth_username": "admin", "auth_password": PASSWORD}.items():
        monkeypatch.setattr(settings._inner, key, value)
    yield
    session_module._session_store.clear()


def _learned():
    with get_db_context() as db:
        return app_address.learned(db)


def _sign_in(origin, password=PASSWORD):
    from app.main import app
    token = base64.b64encode(f"admin:{password}".encode()).decode()
    host = origin.split("://", 1)[1]
    return TestClient(app).post("/api/auth/session",
                                headers={"Authorization": f"Basic {token}", "Origin": origin, "Host": host})


def test_the_first_admin_sign_in_sets_the_address_once(basic):
    assert _sign_in(HOST).status_code == 200
    assert _learned() == HOST
    assert _sign_in("https://other.example.com").status_code == 200
    assert _learned() == HOST


def test_a_sign_in_from_another_allowed_site_sets_nothing(basic, monkeypatch):
    monkeypatch.setattr(settings._inner, "cors_allowed_origins", "https://dashboard.example.com")
    token = base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    r = _client().post("/api/auth/session", headers={"Authorization": f"Basic {token}", "Host": "logs.example.com",
                                                     "Origin": "https://dashboard.example.com"})
    assert r.status_code == 200 and _learned() == ""


def test_the_destination_test_links_to_the_dashboard(no_address, monkeypatch):
    from app.routers import notifications
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    assert notifications._test_message()[1].split("\n")[1] == HOST + "/"


def test_a_failed_sign_in_sets_nothing(basic):
    assert _sign_in(HOST, password="wrong").status_code == 401
    assert _learned() == ""


@pytest.mark.parametrize("origin", ["http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080",
                                    "http://localhost.:8080", "http://[0:0:0:0:0:0:0:1]:8080"])
def test_a_loopback_address_is_not_kept_and_the_next_one_is(basic, origin):
    assert _sign_in(origin).status_code == 200
    assert _learned() == ""
    _sign_in(HOST)
    assert _learned() == HOST


@pytest.mark.parametrize("access, kept", [("viewer", ""), ("admin", "https://viewer.example.com:8443")])
def test_only_an_oauth2_admin_sets_the_address_of_the_callback(no_address, provider, monkeypatch, access, kept):
    monkeypatch.setattr(settings._inner, "oauth2_redirect_uri", "https://viewer.example.com:8443/api/auth/callback")
    _store_default(access)
    assert _callback(_client()).headers["location"] == "/"
    assert _learned() == kept


@pytest.mark.parametrize("access, kept", [("viewer", ""), ("admin", HOST)])
def test_only_a_local_admin_sets_the_address(no_address, people, access, kept):
    _add(_admin(), access=access)
    basic = "Basic " + base64.b64encode(f"alice:{LOCAL_PASSWORD}".encode()).decode()
    r = _client().post("/api/auth/session",
                       headers={"Authorization": basic, "Origin": HOST, "Host": "logs.example.com"})
    assert r.status_code == 200 and _learned() == kept


def test_a_host_name_that_starts_like_a_loopback_address_is_kept(no_address):
    app_address.learn("https://127.logs.example.com")
    assert _learned() == "https://127.logs.example.com"


def test_an_address_that_cannot_be_kept_does_not_stop_the_sign_in(basic, monkeypatch):
    def broken(url):
        raise RuntimeError("database is away")
    monkeypatch.setattr(app_address, "learn", broken)
    assert _sign_in(HOST).status_code == 200


def test_a_kept_address_does_not_count_as_moved_settings(no_address):
    with get_db_context() as db:
        before = has_config_overrides_in_db(db)
    app_address.learn(HOST)
    with get_db_context() as db:
        assert has_config_overrides_in_db(db) == before


def test_the_setting_wins_over_the_kept_address(no_address, monkeypatch):
    app_address.learn(HOST)
    assert app_address.page_link("domains").url == HOST + "/domains"
    monkeypatch.setattr(settings._inner, "app_url", "https://mail-logs.example.com")
    assert app_address.page_link("domains").url == "https://mail-logs.example.com/domains"


def test_no_address_means_no_link(no_address):
    assert app_address.page_link("security") is None
    assert app_address.with_link("One\nTwo", None) == "One\nTwo"


@pytest.mark.parametrize("raw, kept", [
    ("", ""), ("https://logs.example.com/", HOST), (" HTTPS://Logs.Example.com ", HOST),
    ("https://logs.example.com/app", ""), ("logs.example.com", ""), ("ftp://logs.example.com", ""),
    ("https://logs example.com", ""), ("https://logs.example.com\\app", ""), ("https://b\u00fccher.example", "https://b\u00fccher.example"),
])
def test_app_url_from_the_environment(raw, kept):
    assert Settings.model_validate({**settings.model_dump(), "app_url": raw}).app_url == kept


def test_saving_the_app_url():
    from app.routers.settings import _normalize_app_url
    body = {"app_url": "https://Logs.example.com/"}
    _normalize_app_url(body)
    assert body == {"app_url": HOST}
    body = {"app_url": None}
    _normalize_app_url(body)
    assert body == {"app_url": ""}
    for bad in ("logs.example.com", "https://logs.example.com/app", "javascript:alert(1)", "https://logs example.com"):
        with pytest.raises(HTTPException) as refused:
            _normalize_app_url({"app_url": bad})
        assert refused.value.status_code == 400


def test_the_link_is_the_second_line():
    link = app_address.PageLink("Open Domains", HOST + "/domains")
    assert app_address.with_link("One", link) == f"One\n{HOST}/domains"
    assert app_address.with_link("One\n\nTwo", link) == f"One\n{HOST}/domains\n\nTwo"


def test_the_button_is_in_the_email_only_with_a_link():
    link = app_address.PageLink("Open Domains", HOST + "/domains?a=\"b\"")
    html = e.render(title="T", topic="DNS", link=link)
    assert 'href="https://logs.example.com/domains?a=&quot;b&quot;"' in html and "Open Domains" in html
    button = html[html.index('<a href="https://logs.example.com/domains'):html.index("Open Domains</a>")]
    assert f"font-family:{e.FONT}" in button
    assert "Open Domains" not in e.render(title="T", topic="DNS")
    assert "<a " not in e.render(title="T", topic="DNS").split("</style>")[-1]


def _anomaly():
    from app.services import anomaly_service
    chart = None
    original = anomaly_service.detect_volume_spikes, anomaly_service.detect_auth_failure_bursts

    def spike(db, pending):
        pending.append(("Spike", "Sent a lot.\n\nReview it.", "warning", "volume_spike", "a@example.com", chart))
        return 1
    anomaly_service.detect_volume_spikes = spike
    anomaly_service.detect_auth_failure_bursts = lambda db, pending: 0
    try:
        anomaly_service.run_anomaly_detection()
    finally:
        anomaly_service.detect_volume_spikes, anomaly_service.detect_auth_failure_bursts = original


def _protection():
    from app import scheduler
    scheduler._notify_protection([("192.0.2.1", "r", "Too many failures", True)], [], [])


def _abuse():
    from app.services import smtp_abuse_service
    asyncio.run(smtp_abuse_service._notify_operator_blocked("a@example.com", 200, 0))


def _dns():
    from app.routers import domains
    domains.notify_dns_changes("example.com", [{"type": "SPF", "old": "v=spf1 -all", "new": "v=spf1 ~all"}])


def _dmarc():
    from app.services import dmarc_notifications
    dmarc_notifications.send_dmarc_error_notification([{"email_id": 1, "error": "broken"}], 7)


@pytest.fixture
def sent(monkeypatch):
    from app.services import dmarc_notifications, notification_service, stored_alerts
    messages = []

    def notify(subject, text_content, html_content=None, email_recipient=None, alert_type=None):
        messages.append((text_content, html_content))
        return {"email": True, "channels_sent": 0, "channels_failed": 0, "channels_skipped": 0}
    monkeypatch.setattr(notification_service, "notify", notify)
    monkeypatch.setattr(dmarc_notifications, "notify", notify)
    monkeypatch.setattr(dmarc_notifications, "any_channel_configured", lambda: True)
    monkeypatch.setattr(stored_alerts, "record_dns_change", lambda *a: True)
    monkeypatch.setattr(stored_alerts, "record_dmarc_import_failed", lambda *a: True)
    monkeypatch.setattr(settings._inner, "anomaly_detection_enabled", True)
    monkeypatch.setattr(settings._inner, "disabled_features", "")
    return messages


SENDERS = [(_anomaly, "/"), (_protection, "/security"), (_abuse, "/security/settings"), (_dns, "/domains"),
           (_dmarc, "/dmarc")]


@pytest.mark.parametrize("send, path", SENDERS)
def test_every_alert_links_to_its_page(no_address, sent, monkeypatch, send, path):
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    send()
    (body, html), = sent
    assert body.split("\n")[1] == HOST + path
    assert f'href="{HOST}{path}"' in html


@pytest.mark.parametrize("send, path", SENDERS)
def test_without_an_address_alerts_have_no_link(no_address, sent, send, path):
    send()
    (body, html), = sent
    assert "http" not in body and 'href="http' not in html


def test_a_blocked_mailbox_links_to_the_dashboard_when_security_is_off(no_address, sent, monkeypatch):
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    monkeypatch.setattr(settings._inner, "disabled_features", "netfilter")
    _abuse()
    assert sent[0][0].split("\n")[1] == HOST + "/"


def test_the_mailbox_owner_gets_no_link(no_address, monkeypatch):
    from app.config import Settings as S
    from app.services import smtp_abuse_service, smtp_service
    got = []
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    monkeypatch.setattr(S, "notification_smtp_configured", property(lambda self: True))
    monkeypatch.setattr(smtp_service, "send_notification_email", lambda *a: got.append(a))
    asyncio.run(smtp_abuse_service._notify_user_blocked("a@example.com", 200))
    assert got and HOST not in got[0][2] and HOST not in got[0][3]


def test_the_weekly_summary_links_to_the_dashboard(no_address, monkeypatch):
    from unittest.mock import AsyncMock
    from app.routers import reporting
    from test_email_layout import _summary_data
    got = []
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    monkeypatch.setattr(settings._inner, "admin_email", "admin@example.com")
    monkeypatch.setattr(reporting, "get_system_summary_data", AsyncMock(return_value=_summary_data()))
    monkeypatch.setattr(reporting, "send_notification_email", lambda *a: got.append(a) or True)
    asyncio.run(reporting.generate_and_send_email())
    assert got[0][2].split("\n")[1] == HOST + "/" and f'href="{HOST}/"' in got[0][3]


@pytest.mark.parametrize("listed_before, listed_now", [(0, 1), (2, 1), (1, 0)])
def test_the_blocklist_messages_link_to_the_blocklists(no_address, sent, monkeypatch, listed_before, listed_now):
    from app import scheduler
    from app.services import blacklist_service
    hosts = ["203.0.113.25", "203.0.113.26"]
    rows = [{"name": "Spamhaus ZEN", "zone": "zen.spamhaus.org", "listed": True}]
    monkeypatch.setattr(scheduler, "_load_blacklist_hosts_worker",
                        lambda: [{"hostname": ip, "source": "config"} for ip in hosts])
    monkeypatch.setattr(blacklist_service, "get_cached_blacklist_check", lambda ip: {
        "listed_count": 1, "total_blacklists": 50, "results": rows if hosts.index(ip) < listed_now else []})
    for name in ("start_batch_scan", "end_batch_scan", "update_batch_status", "mark_host_as_processed_batch"):
        monkeypatch.setattr(blacklist_service, name, lambda *a, **kw: None)
    monkeypatch.setattr(settings._inner, "admin_email", "admin@example.com")
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    monkeypatch.setattr(scheduler, "_blacklist_last_listed_actionable_count", listed_before)
    saved = dict(scheduler.job_status["blacklist_check"])
    try:
        asyncio.run(scheduler._run_check_monitored_hosts(False, True))
    finally:
        scheduler.job_status["blacklist_check"] = saved
    assert sent
    for body, html in sent:
        assert body.split("\n")[1] == HOST + "/status/blocklists"
        assert f'href="{HOST}/status/blocklists"' in html


def test_the_smtp_test_links_to_the_dashboard(no_address, english, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings._inner, "app_url", HOST)
    _, body, html = _smtp_test_email(monkeypatch)
    assert body.split("\n")[1].strip() == HOST + "/" and f'href="{HOST}/"' in html
