import asyncio
import json
from contextlib import nullcontext
from datetime import datetime, timezone

import pytest

from app import i18n
from app.config import settings
from app.routers import reporting
from app.services import email_layout as e

KEYS = [
    "{0} to {1}", "a failure rate of {0}%", "{0}. Needs a look: {1}.", "{0}. Nothing needs your attention.",
    "The weekly summary is on in Settings, Notifications.", "No hosts are monitored", "Sent", "Received",
    "Failed", "Failure rate", "Above 5%", "Under 5%", "Queue", "Quarantine", "System", "Mailboxes", "Aliases",
    "Domains", "Storage used", "Blacklists", "Host", "Status", "Listed on", "Listed", "Clean", "Error", "Unknown",
    "DNS issues", "Domain", "Issue", "Mailboxes with the most failures", "Mailbox", "Rate", "Your server this week",
    "Weekly summary", "Sent: {0}", "Received: {0}", "Failed: {0}", "Failure rate: {0}%", "Queue: {0}",
    "Quarantine: {0}", "Mailboxes: {0}", "Aliases: {0}", "Domains: {0}", "Storage used: {0}", "Blacklists:",
    "listed", "clean", "error", "unknown", "DNS issues:", "Mailboxes with the most failures:",
    "{0}: {1} failed ({2}%)", "Weekly summary: {0}", "{0}: Invalid", "Sent by {0}.", "Nothing to show",
]


@pytest.fixture
def german(monkeypatch, tmp_path):
    catalog = {key: "DE:" + key for key in KEYS}
    catalog["{0} host on a blacklist|{0} hosts on a blacklist"] = {"one": "DE:{0} Host", "other": "DE:{0} Hosts"}
    catalog["DNS issues on {0} domain|DNS issues on {0} domains"] = {"one": "DE:DNS {0}", "other": "DE:DNS {0}s"}
    catalog["Your server this week"] = "<b>Woche</b>"
    (tmp_path / "de.json").write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr(i18n, "_catalogs", i18n.load_catalogs(tmp_path))
    monkeypatch.setattr(settings._inner, "app_language", "de")
    monkeypatch.setattr(settings._inner, "tz", "UTC")
    monkeypatch.setattr(settings._inner, "app_title", "Mail Watch")
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


@pytest.fixture
def english(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {})
    monkeypatch.setattr(settings._inner, "app_language", "en")
    monkeypatch.setattr(settings._inner, "tz", "UTC")
    monkeypatch.setattr(settings._inner, "app_title", "Mail Watch")
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


def summary_data():
    return {
        "system": {"mailboxes": {"active": 3}, "aliases": {"active": 1}, "domains": {"active": 2}},
        "traffic": {"total_sent": 12480, "total_received": 20, "sent_failed": 1, "failure_rate": 7.5},
        "storage": {"used_percent": "40%"},
        "blacklist": {"hosts": [
            {"hostname": "mx1.example.com", "status": "listed", "results": [{"name": "Spamhaus ZEN", "listed": True}]},
            {"hostname": "mx2.example.com", "status": "clean", "results": []},
            {"hostname": "mx3.example.com", "status": "error", "results": []},
            {"hostname": "mx4.example.com", "results": []},
        ]},
        "top_failures": [{"username": "user@example.com", "combined_failed": 4, "combined_failure_rate": 12,
                          "combined_received": 1, "combined_sent": 30}],
        "dns_issues": [{"domain": "example.com", "issues": [("SPF", "No SPF record"), ("DKIM", None), ("DMARC", "")]}],
        "queue": {"count": None},
        "quarantine": {"count": 2},
    }


NOW = datetime(2026, 10, 11, tzinfo=timezone.utc)


def test_the_weekly_summary_is_written_in_the_system_language(german):
    subject, text, html = reporting.build_summary_email(summary_data(), now=NOW)

    assert subject == "DE:Weekly summary: DE:04/10/2026 00:00 to 11/10/2026 00:00 UTC"
    lines = text.split("\n")
    assert lines[0] == "<b>Woche</b>"
    assert lines[1] == ("DE:DE:04/10/2026 00:00 to 11/10/2026 00:00 UTC. Needs a look: "
                        "DE:1 Host, DE:DNS 1, DE:a failure rate of 7.5%.")
    for line in ("DE:Sent: 12,480", "DE:Queue: DE:Unknown", "DE:Failure rate: 7.5%", "DE:Storage used: 40%",
                 "DE:Blacklists:", "  mx1.example.com: DE:listed (Spamhaus ZEN)", "  mx2.example.com: DE:clean",
                 "  mx3.example.com: DE:error", "  mx4.example.com: DE:unknown", "DE:DNS issues:",
                 "  example.com: SPF: No SPF record; DE:DKIM: Invalid; DE:DMARC: Invalid",
                 "DE:Mailboxes with the most failures:", "  DE:user@example.com: 4 failed (12%)",
                 "DE:The weekly summary is on in Settings, Notifications."):
        assert line in lines, line

    assert '<html lang="de" dir="ltr"' in html
    assert "&lt;b&gt;Woche&lt;/b&gt;" in html and "<b>Woche" not in html
    for fragment in ("DE:Weekly summary", "DE:Failure rate", "DE:Above 5%", "DE:System", "DE:Storage used",
                     "DE:Blacklists", "DE:Listed on", "DE:Listed", "DE:Clean", "DE:Error", "DE:Unknown",
                     "DE:DNS issues", "DE:DKIM: Invalid", "DE:Mailboxes with the most failures", "DE:Rate",
                     "DE:Sent by Mail Watch.", "DE:The weekly summary is on in Settings, Notifications."):
        assert fragment in html, fragment
    assert "SPF: No SPF record" in html


def test_the_layout_texts_follow_the_language(german):
    with i18n.speaking("de"):
        empty = e.table(["Host"], [])
        named = e.table(["Host"], [], empty="Own text")
    assert "DE:Nothing to show" in empty
    assert "Own text" in named and "Nothing to show" not in named
    assert "Nothing to show" in e.table(["Host"], [])
    html = e.render(title="T", topic="X", app_title="ops@example.com")
    assert '<html lang="en" dir="ltr"' in html
    assert 'Sent by <a href="mailto:ops@example.com" class="m-muted"' in html


def test_the_weekly_summary_in_english_is_unchanged(english):
    data = summary_data()
    data["blacklist"]["hosts"] = []
    data["top_failures"] = []
    data["traffic"]["failure_rate"] = 1
    subject, text, html = reporting.build_summary_email(data, now=NOW)

    assert subject == "Weekly summary: 04/10/2026 00:00 to 11/10/2026 00:00 UTC"
    assert text.startswith("Your server this week\n04/10/2026 00:00 to 11/10/2026 00:00 UTC. "
                           "Needs a look: DNS issues on 1 domain.\n\nSent: 12,480\n")
    assert "\nQueue: Unknown\n" in text and "\nBlacklists:\n  No hosts are monitored\n" in text
    assert "\nDNS issues:\n  example.com: SPF: No SPF record; DKIM: Invalid; DMARC: Invalid\n" in text
    assert text.endswith("\n\nThe weekly summary is on in Settings, Notifications.")
    assert '<html lang="en" dir="ltr"' in html
    assert "SPF: No SPF record<br>DKIM: Invalid<br>DMARC: Invalid" in html
    assert "Sent by Mail Watch. The weekly summary is on in Settings, Notifications." in html
    assert "No hosts are monitored" in html and "Under 5%" in html

    data = summary_data()
    data["dns_issues"] = []
    _, text, html = reporting.build_summary_email(data, now=NOW)
    assert "Needs a look: 1 host on a blacklist, a failure rate of 7.5%." in text
    assert "  mx1.example.com: listed (Spamhaus ZEN)\n  mx2.example.com: clean\n" in text
    assert "  mx3.example.com: error\n  mx4.example.com: unknown\n" in text
    assert "  user@example.com: 4 failed (12%)" in text
    for word in (">Listed<", ">Clean<", ">Error<", ">Unknown<"):
        assert word in html, word


@pytest.mark.parametrize("earlier", ["ru", None])
def test_the_language_before_the_build_is_restored(german, earlier):
    if earlier:
        i18n.use_language(earlier)
        reporting.build_summary_email(summary_data(), now=NOW)
        assert i18n.current_language() == earlier
    else:
        with i18n.speaking("ru"):
            reporting.build_summary_email(summary_data(), now=NOW)
            assert i18n.current_language() == "ru"
        assert i18n.current_language() == i18n.DEFAULT_LANGUAGE


def test_the_sent_summary_is_translated_and_the_sender_keeps_the_language(german, monkeypatch):
    sent = []

    async def data():
        return summary_data()

    monkeypatch.setattr(reporting, "get_system_summary_data", data)
    monkeypatch.setattr(settings._inner, "admin_email", "admin@example.com")
    monkeypatch.setattr(reporting, "send_notification_email",
                        lambda *args: sent.append(args) or True)
    i18n.use_language("ru")
    asyncio.run(reporting.generate_and_send_email())
    assert i18n.current_language() == "ru"
    assert len(sent) == 1
    recipient, subject, text, html = sent[0]
    assert recipient == "admin@example.com"
    assert subject.startswith("DE:Weekly summary: ")
    assert "DE:DKIM: Invalid" in text and '<html lang="de"' in html


@pytest.fixture
def summary_sources(monkeypatch):
    async def mailcow_info():
        return {"mailboxes": {"active": 1}, "aliases": {"active": 0}, "domains": {"active": 1}}

    async def storage():
        return {"used_percent": "1%"}

    async def domains():
        return {"domains": [
            {"domain_name": "a.example", "active": 1, "dns_checks": {
                "spf": {"status": "error"}, "dkim": {"match": False}, "dmarc": {"status": "error", "message": ""}}},
            {"domain_name": "b.example", "active": 1, "dns_checks": {
                "spf": {"valid": False, "error": "lookup failed"}, "dkim": {"status": "error", "message": "No key"}}},
            {"domain_name": "c.example", "active": 0, "dns_checks": {"spf": {"status": "error"}}},
        ]}

    async def nothing():
        return []

    from app.mailcow_api import mailcow_api
    monkeypatch.setattr(reporting, "get_mailbox_stats_summary", lambda date_range, db: {"total_sent": 0})
    monkeypatch.setattr(reporting, "get_all_mailbox_stats", lambda **kwargs: {"mailboxes": []})
    monkeypatch.setattr(reporting, "get_mailcow_info", mailcow_info)
    monkeypatch.setattr(reporting, "get_storage_status", storage)
    monkeypatch.setattr(reporting, "get_monitored_hosts", lambda: {"hosts": []})
    monkeypatch.setattr(reporting, "get_all_domains_with_dns", domains)
    monkeypatch.setattr(reporting, "get_db_context", lambda: nullcontext(None))
    monkeypatch.setattr(mailcow_api, "get_queue", nothing)
    monkeypatch.setattr(mailcow_api, "get_quarantine", nothing)


EXPECTED_API_ISSUES = [
    {"domain": "a.example", "issues": ["SPF: Invalid", "DKIM: Invalid", "DMARC: Invalid"]},
    {"domain": "b.example", "issues": ["SPF: lookup failed", "DKIM: No key"]},
]


def test_the_summary_api_keeps_its_english_dns_lines_and_the_email_translates_them(german, summary_sources):
    with i18n.speaking("de"):
        answer = asyncio.run(reporting.get_summary_report())
    assert answer["dns_issues"] == EXPECTED_API_ISSUES
    assert list(answer) == ["timestamp", "traffic", "system", "storage", "blacklist", "top_failures",
                            "dns_issues", "queue", "quarantine"]

    data = asyncio.run(reporting.get_system_summary_data())
    _, text, html = reporting.build_summary_email(data, now=NOW)
    assert "  a.example: DE:SPF: Invalid; DE:DKIM: Invalid; DE:DMARC: Invalid" in text
    assert "  b.example: SPF: lookup failed; DKIM: No key" in text
    assert "DE:SPF: Invalid<br>DE:DKIM: Invalid<br>DE:DMARC: Invalid" in html


def test_the_summary_api_in_english(english, summary_sources):
    assert asyncio.run(reporting.get_summary_report())["dns_issues"] == EXPECTED_API_ISSUES
