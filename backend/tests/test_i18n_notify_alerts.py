import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from types import SimpleNamespace

import pytest

from app import i18n, scheduler
from app.config import settings
from app.routers import domains
from app.services import blacklist_service, dmarc_notifications, email_layout, notification_service, stored_alerts

DOMAIN = 'example.test'
MX = 'mx.example.test'
HOST = '203.0.113.25'
CLEAN_HOST = '203.0.113.26'
LISTED = {'name': 'Spamhaus ZEN', 'zone': 'zen.spamhaus.org', 'listed': True}
MARKUP = '<b>Tun</b>'
ESCAPED_MARKUP = '&lt;b&gt;Tun&lt;/b&gt;'
FOOTER = 'Blacklist alerts go to the address set in Settings, Notifications.'
TODO = ('Find out why the host was listed and fix the cause, then ask each blacklist to remove it. '
        'You get another email when fewer hosts are listed.')
DNS_ADVICE = ('If you did not expect this, check the domain at your DNS provider. If mailcow generated new values '
              '(for example a new DKIM key), update the records at your registrar so mail keeps authenticating.')


class Marked(dict):
    def __init__(self, prefix, fixed=()):
        super().__init__(fixed)
        self.prefix = prefix

    def get(self, key, default=None):
        if key in self:
            return self[key]
        if '|' in key:
            one, many = key.split('|', 1)
            return {'one': self.prefix + one, 'other': self.prefix + many}
        return self.prefix + key


@pytest.fixture
def catalog(monkeypatch):
    monkeypatch.setattr(i18n, '_catalogs', {'de': Marked('DE:', {'What to do': MARKUP}), 'ru': Marked('RU:')})
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


@pytest.fixture
def german(catalog, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'de')


@pytest.fixture
def english(catalog, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'en')


class InlineExecutor(ThreadPoolExecutor):
    def submit(self, fn, /, *args, **kwargs):
        future = Future()
        future.set_result(fn(*args, **kwargs))
        return future


def _run_blacklist(monkeypatch, hosts, listed, previous):
    monkeypatch.setattr(scheduler, '_thread_pool_executor', InlineExecutor())
    monkeypatch.setattr(scheduler, '_load_blacklist_hosts_worker',
                        lambda: [{'hostname': ip, 'source': 'config'} for ip in hosts])
    monkeypatch.setattr(blacklist_service, 'get_cached_blacklist_check',
                        lambda ip: {'listed_count': 1, 'total_blacklists': 50, 'results': [LISTED]} if ip in listed
                        else {'listed_count': 0, 'total_blacklists': 50, 'results': []})
    for name in ('start_batch_scan', 'end_batch_scan', 'update_batch_status', 'mark_host_as_processed_batch'):
        monkeypatch.setattr(blacklist_service, name, lambda *a, **kw: None)
    monkeypatch.setattr(settings._inner, 'admin_email', 'admin@example.com')
    monkeypatch.setattr(scheduler, '_blacklist_last_listed_actionable_count', previous)
    sent = []

    def notify(subject, text, html, recipient, alert_type):
        sent.append((subject, text, html, i18n.current_language()))
        return {'email': True, 'channels_sent': 0}

    monkeypatch.setattr(notification_service, 'notify', notify)

    async def run():
        i18n.use_language('ru')
        await scheduler._run_check_monitored_hosts(False, True)
        return i18n.current_language()

    saved = dict(scheduler.job_status['blacklist_check'])
    try:
        assert asyncio.run(run()) == 'ru'
    finally:
        scheduler.job_status['blacklist_check'] = saved
    assert {language for *_, language in sent} == {'ru'}
    return sent


def test_blacklist_listed_alert_is_unchanged_in_english(english, monkeypatch):
    [(subject, text, html, _)] = _run_blacklist(monkeypatch, [HOST], {HOST}, 0)
    assert subject == 'Blacklist: 1 host is on a blacklist'
    assert text == (
        '1 host is on a blacklist. Servers that use these blacklists may reject or junk mail from this host.\n\n'
        f'Host: {HOST} (config)\nListed on: 1/50 blacklists\nBlacklists:\n  - Spamhaus ZEN (zen.spamhaus.org)\n\n'
        f'What to do:\n{TODO}\n\n{FOOTER}')
    for fragment in ('>Blacklist<', '>Listed on<', '1 blacklist', '>Zone<', 'Look up', '>What to do<', TODO, FOOTER):
        assert fragment in html


def test_blacklist_listed_alert_is_built_in_the_system_language(german, monkeypatch):
    [(subject, text, html, _)] = _run_blacklist(monkeypatch, [HOST], {HOST}, 0)
    assert subject == 'DE:Blacklist: DE:1 host is on a blacklist'
    assert text.startswith('DE:1 host is on a blacklist. DE:Servers that use these blacklists may reject or junk '
                           'mail from this host.\n\n')
    for fragment in (f'DE:Host: {HOST} (config)\n', 'DE:Listed on: 1/50 blacklists\n', 'DE:Blacklists:\n',
                     '  - Spamhaus ZEN (zen.spamhaus.org)', f'DE:What to do:\nDE:{TODO}\n\nDE:{FOOTER}'):
        assert fragment in text
    for fragment in ('DE:Blacklist', 'DE:Listed on', 'DE:1 blacklist', 'DE:Zone', 'DE:Look up', ESCAPED_MARKUP):
        assert fragment in html
    assert MARKUP not in html


def test_blacklist_fewer_listed_alert_in_english_and_in_the_system_language(catalog, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'en')
    sent = _run_blacklist(monkeypatch, [HOST, CLEAN_HOST], {HOST}, 2)
    assert [subject for subject, *_ in sent] == ['Blacklist: 1 host is on a blacklist',
                                                  'Blacklist: 1 host still listed (was 2)']
    _, text, html, _ = sent[1]
    assert text == f'1 host is still listed, down from 2.\n\nStill listed: {HOST}\n\n{FOOTER}'
    for fragment in ('Fewer hosts are on a blacklist', '>Before<', '>Now<', '>Still listed<', '>Listed<'):
        assert fragment in html

    monkeypatch.setattr(settings._inner, 'app_language', 'de')
    sent = _run_blacklist(monkeypatch, [HOST, CLEAN_HOST], {HOST}, 2)
    subject, text, html, _ = sent[1]
    assert subject == 'DE:Blacklist: 1 host still listed (was 2)'
    assert text == f'DE:1 host is still listed, down from 2.\n\nDE:Still listed: {HOST}\n\nDE:{FOOTER}'
    for fragment in ('DE:Fewer hosts are on a blacklist', 'DE:Before', 'DE:Now', 'DE:Still listed', 'DE:Listed',
                     'DE:Host', 'DE:Status'):
        assert fragment in html


def test_blacklist_all_clear_alert_in_english_and_in_the_system_language(catalog, monkeypatch):
    monkeypatch.setattr(settings._inner, 'app_language', 'en')
    [(subject, text, html, _)] = _run_blacklist(monkeypatch, [HOST, CLEAN_HOST], set(), 1)
    assert subject == 'Blacklist: all hosts are clear'
    assert text == (f'No monitored host is on a blacklist any more.\n\nMonitored hosts: {HOST}, {CLEAN_HOST}'
                    f'\n\n{FOOTER}')
    for fragment in ('All hosts are off the blacklists', '>Monitored hosts<', '>Clean<', '>Host<', '>Status<'):
        assert fragment in html

    monkeypatch.setattr(settings._inner, 'app_language', 'de')
    [(subject, text, html, _)] = _run_blacklist(monkeypatch, [HOST, CLEAN_HOST], set(), 1)
    assert subject == 'DE:Blacklist: all hosts are clear'
    assert text == (f'DE:No monitored host is on a blacklist any more.\n\nDE:Monitored hosts: {HOST}, {CLEAN_HOST}'
                    f'\n\nDE:{FOOTER}')
    for fragment in ('DE:All hosts are off the blacklists', 'DE:Monitored hosts', 'DE:Clean', 'DE:Blacklist'):
        assert fragment in html


BREACH = ('198.51.100.7', 'breach', f'info@{DOMAIN} logged in after 3 failed tries from the same address')
BANNED = ('203.0.113.9', 'trap', 'Tried the trap account admin', True)
FAILED = [('203.0.113.10', 'trap', 'Tried the trap account admin', True),
          ('203.0.113.11', 'trap', 'Tried the trap account root', True)]


def _notify_protection(monkeypatch, **kwargs):
    sent = []
    monkeypatch.setattr(notification_service, 'notify',
                        lambda subject, text, **kw: sent.append((subject, text, kw, i18n.current_language())))
    with i18n.speaking('ru'):
        scheduler._notify_protection(**kwargs)
        assert i18n.current_language() == 'ru'
    [(subject, text, kw, language)] = sent
    assert language == 'ru' and kw['alert_type'] == 'security'
    return subject, text, kw['html_content']


def test_protection_notification_is_unchanged_in_english(english, monkeypatch):
    subject, text, html = _notify_protection(monkeypatch, banned=[BANNED], failed=FAILED, alerts=[BREACH])
    assert subject == 'Possible stolen password'
    assert text == (
        f'Possible stolen password:\n  {BREACH[2]} (198.51.100.7)\n'
        'Banned 1 address:\n  203.0.113.9: Tried the trap account admin\n'
        'Could not ban 2 addresses; the next run tries again:\n'
        '  203.0.113.10: Tried the trap account admin\n  203.0.113.11: Tried the trap account root\n\n'
        'Review them on the Security page, Overview tab.')
    for fragment in ('A mailbox may be used by someone else. The protection rules banned 1 address and could not '
                     'ban 2 addresses.', 'Address: 198.51.100.7', '>Banned<', '>Could not ban<', '>Address<',
                     '>Reason<', 'The next run tries again.', '>Security<',
                     'The protection rules are set on the Security page, Settings tab.'):
        assert fragment in html

    subject, text, html = _notify_protection(monkeypatch, banned=[], failed=FAILED, alerts=[])
    assert subject == 'Protection rules could not ban'
    assert 'The protection rules could not ban 2 addresses.' in html
    subject, text, html = _notify_protection(monkeypatch, banned=[BANNED], failed=[], alerts=[])
    assert subject == 'Protection rules banned addresses'
    assert 'The protection rules banned 1 address.' in html


def test_protection_notification_is_built_in_the_system_language(german, monkeypatch):
    subject, text, html = _notify_protection(monkeypatch, banned=[BANNED], failed=FAILED, alerts=[BREACH])
    assert subject == 'DE:Possible stolen password'
    assert text == (
        f'DE:Possible stolen password:\n  {BREACH[2]} (198.51.100.7)\n'
        'DE:Banned DE:1 address:\n  203.0.113.9: Tried the trap account admin\n'
        'DE:Could not ban DE:2 addresses; the next run tries again:\n'
        '  203.0.113.10: Tried the trap account admin\n  203.0.113.11: Tried the trap account root\n\n'
        'DE:Review them on the Security page, Overview tab.')
    for fragment in ('DE:A mailbox may be used by someone else. DE:The protection rules banned DE:1 address and '
                     'could not ban DE:2 addresses.', 'DE:Address: 198.51.100.7', 'DE:Banned', 'DE:Could not ban',
                     'DE:Reason', 'DE:The next run tries again.', 'DE:Security', 'logged in after 3 failed tries from the same address',
                     'DE:The protection rules are set on the Security page, Settings tab.'):
        assert fragment in html


def _dns_changes():
    previous = SimpleNamespace(
        spf_check={'record': 'v=spf1 -all'}, dkim_check={'record': 'p=A'}, dmarc_check=None,
        dnssec_check={'status': 'success', 'message': None},
        tlsa_check={'status': 'success', 'record': '3 1 1 aa', 'certificate_mismatch': []},
        mta_sts_check=None, tls_rpt_check=None)
    return domains.detect_dns_changes(previous, {
        'spf': {'record': 'v=spf1 ~all'}, 'dkim': {'absent': True},
        'dnssec': {'status': 'error', 'message': None},
        'tlsa': {'status': 'error', 'record': '3 1 1 aa', 'certificate_mismatch': [MX]},
    })


def _notify_dns(monkeypatch, changes):
    recorded = []
    monkeypatch.setattr(stored_alerts, 'record_dns_change', lambda name, found: recorded.append((name, found)))
    sent = []
    monkeypatch.setattr(notification_service, 'notify',
                        lambda subject, text, **kw: sent.append((subject, text, kw, i18n.current_language())))
    with i18n.speaking('ru'):
        domains.notify_dns_changes(DOMAIN, changes)
        assert i18n.current_language() == 'ru'
    [(subject, text, kw, language)] = sent
    assert language == 'ru' and kw['alert_type'] == 'dns_changes'
    assert recorded == [(DOMAIN, [domains._stored_change(change) for change in changes])]
    return subject, text, kw['html_content']


def test_dns_change_wording_stays_english_where_it_is_compared(german):
    with i18n.speaking('de'):
        changes = _dns_changes()
    assert [(c['type'], c['old'], c['new']) for c in changes] == [
        ('SPF', 'v=spf1 -all', 'v=spf1 ~all'),
        ('DKIM', 'p=A', '(removed)'),
        ('DNSSEC', 'validated', 'not validated'),
        ('DANE', 'TLSA record matched the certificate', f'TLSA record does not match the certificate of {MX}'),
    ]


def test_dns_change_alert_is_unchanged_in_english(english, monkeypatch):
    subject, text, html = _notify_dns(monkeypatch, _dns_changes())
    assert subject == f'DNS records changed for {DOMAIN}: SPF, DKIM, DNSSEC, DANE'
    assert text == (
        f'The following DNS records changed for {DOMAIN}:\n\n'
        'SPF\n  before: v=spf1 -all\n  now:    v=spf1 ~all\n\n'
        'DKIM\n  before: p=A\n  now:    (removed)\n\n'
        'DNSSEC\n  before: validated\n  now:    not validated\n\n'
        f'DANE\n  before: TLSA record matched the certificate\n'
        f'  now:    TLSA record does not match the certificate of {MX}\n\n'
        f'{DNS_ADVICE}\n\nDNS change alerts are on in Settings, Notifications.')
    for fragment in (f'DNS records changed for {DOMAIN}', '4 records changed: SPF, DKIM, DNSSEC, DANE.',
                     '>Before<', '>Now<', '>What to do<', '(removed)', 'not validated'):
        assert fragment in html


def test_dns_change_alert_is_built_in_the_system_language(german, monkeypatch):
    subject, text, html = _notify_dns(monkeypatch, _dns_changes())
    assert subject == f'DE:DNS records changed for {DOMAIN}: SPF, DKIM, DNSSEC, DANE'
    assert text == (
        f'DE:The following DNS records changed for {DOMAIN}:\n\n'
        'SPF\n  DE:before: v=spf1 -all\n  DE:now:    v=spf1 ~all\n\n'
        'DKIM\n  DE:before: p=A\n  DE:now:    DE:(removed)\n\n'
        'DNSSEC\n  DE:before: DE:validated\n  DE:now:    DE:not validated\n\n'
        'DANE\n  DE:before: DE:TLSA record matched the certificate\n'
        f'  DE:now:    DE:TLSA record does not match the certificate of {MX}\n\n'
        f'DE:{DNS_ADVICE}\n\nDE:DNS change alerts are on in Settings, Notifications.')
    for fragment in (f'DE:DNS records changed for {DOMAIN}', 'DE:4 records changed: SPF, DKIM, DNSSEC, DANE.',
                     'DE:Before', 'DE:Now', 'DE:(removed)', ESCAPED_MARKUP):
        assert fragment in html
    assert MARKUP not in html


def test_stored_dnssec_messages_stay_english_in_the_alert(german, monkeypatch):
    changes = [{'type': 'DNSSEC', 'old': 'DNSSEC signed and validated', 'new': 'DNSSEC validation fails'}]
    _, text, _ = _notify_dns(monkeypatch, changes)
    assert '  DE:before: DNSSEC signed and validated\n  DE:now:    DNSSEC validation fails\n' in text


FAILED_EMAILS = [
    {'email_id': '7', 'folder': 'INBOX/DMARC', 'message_id': '<m@example.com>', 'subject': 'Report',
     'error': 'Not a valid DMARC or TLS-RPT report email'},
    {},
]
NOW = datetime(2026, 12, 6, 9, 30)


def _send_dmarc(monkeypatch, manual_upload):
    monkeypatch.setattr(stored_alerts, 'record_dmarc_import_failed', lambda failed: True)
    monkeypatch.setattr(email_layout, 'local_now', lambda: NOW)
    monkeypatch.setattr(settings._inner, 'admin_email', 'admin@example.com')
    monkeypatch.setattr(settings._inner, 'dmarc_manual_upload_enabled', manual_upload)
    sent = []

    def notify(subject, text, html, email_recipient=None, alert_type=None):
        sent.append((subject, text, html, i18n.current_language()))
        return {'email': True, 'channels_sent': 0}

    monkeypatch.setattr(dmarc_notifications, 'notify', notify)
    with i18n.speaking('ru'):
        assert dmarc_notifications.send_dmarc_error_notification(FAILED_EMAILS, 5) is True
        assert i18n.current_language() == 'ru'
    [(subject, text, html, language)] = sent
    assert language == 'ru'
    return subject, text, html


def test_dmarc_import_error_email_is_unchanged_in_english(english, monkeypatch):
    subject, text, html = _send_dmarc(monkeypatch, manual_upload=True)
    assert subject == 'DMARC & TLS: 2 report emails could not be imported'
    assert text == (
        '2 report emails could not be imported\n'
        'The import from the DMARC mailbox (sync #5) skipped these emails. The reports in them are not in the app.\n'
        f'Date: {email_layout.format_date(NOW, time=True)}\n\n'
        '1. Email ID: 7\n   Folder: INBOX/DMARC\n   Message-ID: <m@example.com>\n   Subject: Report\n'
        '   Error: Not a valid DMARC or TLS-RPT report email\n\n'
        '2. Email ID: unknown\n   Message-ID: unknown\n   Subject: unknown\n   Error: unknown\n\n'
        'Import errors go to the address set in Settings, Notifications.')
    for fragment in ('(no subject)', '>Error<', '>Email ID<', '>Folder<', 'Message-ID',
                     'Open the emails in the DMARC mailbox to check them. If one is a valid report, you can upload '
                     'it by hand on the DMARC &amp; TLS page.'):
        assert fragment in html

    _, _, html = _send_dmarc(monkeypatch, manual_upload=False)
    assert 'Open the emails in the DMARC mailbox to check them.</p>' in html


def test_dmarc_import_error_email_is_built_in_the_system_language(german, monkeypatch):
    subject, text, html = _send_dmarc(monkeypatch, manual_upload=True)
    assert subject == 'DE:DMARC & TLS: DE:2 report emails could not be imported'
    assert text == (
        'DE:2 report emails could not be imported\n'
        'DE:The import from the DMARC mailbox (sync #5) skipped these emails. The reports in them are not in the app.\n'
        f'DE:Date: {email_layout.format_date(NOW, time=True)}\n\n'
        'DE:1. Email ID: 7\n   DE:Folder: INBOX/DMARC\n   DE:Message-ID: <m@example.com>\n   DE:Subject: Report\n'
        '   DE:Error: Not a valid DMARC or TLS-RPT report email\n\n'
        'DE:2. Email ID: DE:unknown\n   DE:Message-ID: DE:unknown\n   DE:Subject: DE:unknown\n'
        '   DE:Error: DE:unknown\n\n'
        'DE:Import errors go to the address set in Settings, Notifications.')
    for fragment in ('DE:(no subject)', 'DE:Error', 'DE:Email ID', 'DE:Folder',
                     'DE:Open the emails in the DMARC mailbox to check them. DE:If one is a valid report',
                     'Not a valid DMARC or TLS-RPT report email'):
        assert fragment in html
