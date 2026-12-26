const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const frontend = path.join(__dirname, '../../frontend');

function stub() {
    const fn = function () { return proxy; };
    const proxy = new Proxy(fn, {
        get: (_, key) => (key === Symbol.toPrimitive ? () => '' : key === 'length' ? 0 : proxy),
        apply: () => proxy,
        construct: () => proxy,
    });
    return proxy;
}

function load() {
    const context = vm.createContext({
        document: stub(), window: { matchMedia: () => ({ matches: false }), addEventListener() {} }, localStorage: stub(),
        sessionStorage: stub(), navigator: stub(), location: stub(), console: { log() {}, error() {}, warn() {} },
        setTimeout() {}, setInterval() {}, clearTimeout() {}, URLSearchParams, Intl,
    });
    for (const file of ['i18n.js', 'utils.js', 'app.js', 'alert-activity.js']) vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    return context;
}

const spikeDetail = 'Mailbox user@example.com sent 34 messages in the last 15 minutes (136/hour), about 136.0x its baseline of 1.0/hour over the past 7 days.\n\nThis can indicate a compromised mailbox sending spam.';

test('a volume spike says how much was sent, in which window, and how many times usual', () => {
    const c = load();
    const line = a => c.attentionAlertLine(a);
    assert.equal(line({ alert_type: 'volume_spike', metric_value: 34, baseline_value: 1, detail: spikeDetail }), 'Sent 34 messages in 15 minutes, about 136 times usual.');
    assert.equal(line({ alert_type: 'volume_spike', metric_value: 34, baseline_value: 0, detail: spikeDetail }), 'Sent 34 messages in 15 minutes.');
    assert.equal(line({ alert_type: 'volume_spike', metric_value: 1, baseline_value: 1, detail: 'Something else.' }), 'Sent 1 message.');
    assert.equal(line({ alert_type: 'volume_spike', metric_value: null, detail: spikeDetail }), 'Unusual sending was detected.');
});

test('a sign-in burst and a sending block say what happened in one line', () => {
    const c = load();
    assert.equal(c.attentionAlertLine({ alert_type: 'auth_failure_burst', metric_value: 62, baseline_value: 20,
        detail: "62 authentication failures for 'user@example.com' from 4 source IP(s) in the last 15 minutes.\n\nThis can indicate an attack." }),
    '62 failed sign-ins in 15 minutes.');
    const block = 'SMTP sending was disabled for user@example.com after 140 outbound messages in 60 minutes (limit: 100).\n\nIMAP access is unchanged. App passwords revoked: 0.\nReview the mailbox.';
    assert.equal(c.attentionAlertLine({ alert_type: 'smtp_abuse_block', metric_value: 140, baseline_value: 100, detail: block }), 'Sending stopped after 140 messages in 60 minutes.');
    assert.match(c.attentionAlertAdvice({ alert_type: 'smtp_abuse_block', detail: block }), /Outgoing spam\.$/);
    assert.match(c.attentionAlertAdvice({ alert_type: 'smtp_abuse_block', detail: block.replace('revoked: 0', 'revoked: 2') }), /new app passwords\.$/);
    assert.equal(c.attentionAlertLine({ alert_type: 'something_new', detail: 'x\n\nmore' }), 'x');
});

test('the window and the revoked count come from the alert fields when the server sends them', () => {
    const c = load();
    const translated = 'DE: 140 Nachrichten in 60 Minuten.';
    assert.equal(c.attentionAlertLine({ alert_type: 'smtp_abuse_block', metric_value: 140, window_minutes: 30, app_passwords_revoked: 2, detail: translated }),
        'Sending stopped after 140 messages in 30 minutes.');
    assert.equal(c.attentionAlertLine({ alert_type: 'volume_spike', metric_value: 34, baseline_value: 1, window_minutes: 15, detail: translated }),
        'Sent 34 messages in 15 minutes, about 136 times usual.');
    assert.equal(c.attentionAlertLine({ alert_type: 'auth_failure_burst', metric_value: 62, window_minutes: null, detail: spikeDetail }),
        '62 failed sign-ins.');
    assert.match(c.attentionAlertAdvice({ alert_type: 'smtp_abuse_block', app_passwords_revoked: 2, detail: translated }), /new app passwords\.$/);
    assert.match(c.attentionAlertAdvice({ alert_type: 'smtp_abuse_block', app_passwords_revoked: 0, detail: 'App passwords revoked: 2.' }), /Outgoing spam\.$/);
});

const STORED = [
    ['dmarc_import_failed', 'dmarc', 'DMARC & TLS report import errors', 'Could not fully import 3 report emails.', 'Open fetch history'],
    ['protection_breach', 'security', 'Possible stolen password: user@example.com', 'An unusual sign-in may mean someone else has access.', 'Open Security'],
    ['protection_ban_failed', 'security', 'Protection rules could not ban addresses', 'Could not ban 2 addresses or networks.', 'Open Security'],
];

test('an alert that opens its page shows its stored line, its Open button and Dismiss for its area', () => {
    const c = load();
    for (const [type, area, title, line, open] of STORED) {
        vm.runInContext(`attention.alerts.list = ${JSON.stringify([{ id: 7, alert_type: type, severity: 'warning', title, detail: line, created_at: '2026-11-10T10:00:00Z' }])}`, c);
        for (const where of ['dashboard', 'bell']) {
            const html = c.attentionAlertRows(where);
            assert.match(html, new RegExp(`<p>${line.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}</p>`), type);
            if (where === 'bell') {
                assert.match(html, /onclick="if \(uiAlertRowClick\(event\)\) \{ openStoredAlert\(7, 'bell'\) \}"/, type);
                assert.doesNotMatch(html, new RegExp(`>${open}</button>`), type);
            } else {
                assert.match(html, new RegExp(`onclick="openStoredAlert\\(7, 'page'\\)" class="ui-btn ui-btn-sm">${open}</button>`), type);
            }
            assert.doesNotMatch(html, /Show activity|openAlertActivity/, type);
            assert.match(html, new RegExp(`onclick="acknowledgeSecurityAlertOnce\\(7, this\\)"[^>]*data-acts="alerts ${area}"`), type);
            assert.ok(!/[\u2010-\u2015\u2212]/.test(line + title + open), `${type}: no dash characters`);
        }
    }
    vm.runInContext(`attention.alerts.list = ${JSON.stringify([{ id: 8, alert_type: 'auth_failure_burst', severity: 'warning', title: 't', detail: '', created_at: '2026-11-10T10:00:00Z' }])}`, c);
    assert.match(c.attentionAlertRows('dashboard'), /openAlertActivity\(8\)[\s\S]*data-acts="alerts security"/);
    vm.runInContext(`attention.alerts.list = ${JSON.stringify([{ id: 9, alert_type: 'something_new', severity: 'warning', title: 't', detail: 'x', created_at: '2026-11-10T10:00:00Z' }])}`, c);
    const unknown = c.attentionAlertRows('dashboard');
    assert.doesNotMatch(unknown, /ui-alert-go|openAlertActivity|openStoredAlert/);
    assert.match(unknown, /data-acts="alerts admin"/);
});

test('the row shows the short line, and the activity window the advice', () => {
    const c = load();
    vm.runInContext(`attention.alerts.list = [{ id: 1, alert_type: 'volume_spike', severity: 'critical', title: 'Outbound volume spike: user@example.com',
        metric_value: 34, baseline_value: 1, detail: ${JSON.stringify(spikeDetail)}, created_at: '2026-11-10T10:00:00Z' }]`, c);
    const html = c.attentionAlertRows('dashboard');
    assert.match(html, /<p>Sent 34 messages in 15 minutes, about 136 times usual\.<\/p>/);
    assert.doesNotMatch(html, /compromised/);
    const activity = fs.readFileSync(path.join(frontend, 'alert-activity.js'), 'utf8');
    assert.match(activity, /<p class="ui-aa-advice">\$\{escapeHtml\(attentionAlertAdvice\(a\)\)\}<\/p>/);
});

test('the check rows keep to one short line', () => {
    const c = load();
    const one = (key, data) => c.attentionCheckItems(key, data)[0].detail;
    assert.equal(one('blocklist', { status: 'listed', hosts: [{ hostname: 'mail.example.com', status: 'listed', listed_count: 1, total_blacklists: 1 }] }), 'On 1 of 1 list; some mail may bounce.');
    assert.equal(one('blocklist', { status: 'listed', hosts: [{ hostname: 'a.example.com', status: 'listed' }, { hostname: 'b.example.com', status: 'listed' }] }), 'Mail to some providers may bounce.');
    const insight = (over) => ({ domain: 'example.com', pass_rate: 81.6, new_sources: [], recommendations: [{ type: 'low_pass_rate' }], ...over });
    assert.equal(one('dmarc', { insights: [insight()] }), 'Only 82% passed mail identity checks.');
    assert.equal(one('dmarc', { insights: [insight(), insight({ domain: 'example.org' })] }), 'example.com: Only 82% passed mail identity checks.');
    assert.equal(one('dmarc', { insights: [insight({ recommendations: [{ type: 'monitor' }], new_sources: [{}] })] }), 'Mail from a new source failed identity checks.');
    assert.equal(one('dmarc', { insights: [insight({ recommendations: [{ type: 'tighten_policy' }] })] }), 'Reports suggest stronger protection is safe.');
    for (const [key, data] of [['connection', { connected: false }], ['fail2ban', { legacy_entries: [{ list: 'blacklist', network: '2001:db8::/32', address: '2001:db8::1', entry: '2001:db8::/32' }] }]]) {
        assert.ok(one(key, data).length <= 60, key);
    }
});

test('a kept list that is not synced asks to turn the sync on, and only then', () => {
    const c = load();
    assert.equal(c.serverCheckFound('suppressions', { sync_on: true, total: 5 }).length, 0);
    assert.equal(c.serverCheckFound('suppressions', { sync_on: false, total: 0 }).length, 0);
    const found = c.serverCheckFound('suppressions', { sync_on: false, total: 5 });
    assert.equal(found.length, 1);
    vm.runInContext('appAccess.admin = true', c);
    const [admin] = c.attentionCheckItems('suppressions', { sync_on: false, total: 5 });
    assert.equal(admin.title, 'The suppression list is not synced with Rspamd');
    assert.ok(admin.detail.length <= 60);
    assert.equal(admin.action, 'Open settings');
    vm.runInContext('appAccess.admin = false', c);
    assert.equal(c.attentionCheckItems('suppressions', { sync_on: false, total: 5 })[0].action, 'Open list');
});

test('a DMARC line names its domain only while it fits, and blocklist counts must make sense', () => {
    const c = load();
    const one = (key, data) => c.attentionCheckItems(key, data)[0].detail;
    const line = 'Only 82% passed mail identity checks.';
    const named = length => ({ domain: 'a'.repeat(length - line.length - 2 - '.example.com'.length) + '.example.com', pass_rate: 82, new_sources: [], recommendations: [{ type: 'low_pass_rate' }] });
    const two = first => ({ insights: [first, { ...first, domain: 'example.org' }] });
    assert.equal(one('dmarc', two(named(60))).length, 60);
    assert.equal(one('dmarc', two(named(61))), 'Review mail identity checks and protection settings.');
    const host = over => ({ status: 'listed', hosts: [{ hostname: 'mail.example.com', status: 'listed', listed_count: 1, total_blacklists: 3, ...over }] });
    assert.equal(one('blocklist', host({})), 'On 1 of 3 lists; some mail may bounce.');
    for (const bad of [{ listed_count: null }, { listed_count: -1 }, { listed_count: 1.5 }, { listed_count: 4 }, { listed_count: '' }]) {
        assert.equal(one('blocklist', host(bad)), 'Mail to some providers may bounce.', JSON.stringify(bad));
    }
});

test('a DNS change alert opens its window from the row and from Show changes', () => {
    const c = load();
    vm.runInContext(`attention.alerts.list = ${JSON.stringify([{ id: 7, alert_type: 'dns_change', severity: 'warning', title: 'DNS changes detected for example.com', detail: 'SPF changed.', created_at: '2026-11-10T10:00:00Z' }])}`, c);
    const bell = c.attentionAlertRows('bell');
    assert.match(bell, /onclick="if \(uiAlertRowClick\(event\)\) \{ attnBellOpen\(\); openDnsChanges\(7\) \}"/);
    const dashboard = c.attentionAlertRows('dashboard');
    assert.match(dashboard, /onclick="if \(uiAlertRowClick\(event\)\) \{  openDnsChanges\(7\) \}"/);
    assert.match(dashboard, /onclick="openDnsChanges\(7\)" class="ui-btn ui-btn-sm">Show changes<\/button>/);
    assert.match(dashboard, /<p>SPF changed\.<\/p>/);
    assert.match(dashboard, /data-acts="alerts domains"/);
});

test('the DNS change window shows each record before and now, escaped', () => {
    const c = load();
    const body = c.dnsChangesBody({ changes: [
        { type: 'SPF', before: 'v=spf1 -all', now: 'v=spf1 include:<b>evil</b> -all' },
        { type: 'DKIM', before: 'k=rsa; p=OLD', now: '(removed)' },
    ] });
    assert.deepEqual([...body.matchAll(/<div class="ui-dns-card-head"><b>([^<]*)<\/b>/g)].map(m => m[1]), ['SPF', 'DKIM']);
    assert.deepEqual([...body.matchAll(/<p class="ui-muted">(Before|Now)<\/p>/g)].map(m => m[1]), ['Before', 'Now', 'Before', 'Now']);
    assert.match(body, /<bdi>v=spf1 -all<\/bdi>/);
    assert.match(body, /<bdi>v=spf1 include:&lt;b&gt;evil&lt;\/b&gt; -all<\/bdi>/);
    assert.doesNotMatch(body, /<b>evil<\/b>/);
    assert.match(body, /<bdi>\(removed\)<\/bdi>/);
    assert.match(body, /update the records at your registrar/);
});

test('an older DNS change alert without values says so and keeps its line', () => {
    const c = load();
    const body = c.dnsChangesBody({ changes: null, detail: 'SPF, DKIM and 1 more changed.' });
    assert.match(body, /<p>SPF, DKIM and 1 more changed\.<\/p>/);
    assert.match(body, /did not keep the record values/);
    assert.doesNotMatch(body, /ui-dns-card/);
});

test('mail storage needs attention only above 90%, and an unknown figure is not read as fine', () => {
    const c = load();
    const storage = used_percent => ({ storage: { used_percent, used: '182G', total: '200G', known: true } });
    assert.deepEqual([...c.attentionCheckItems('storage', storage('90%'))], []);
    const [item] = c.attentionCheckItems('storage', storage('91%'));
    assert.deepEqual([item.tone, item.title, item.detail], ['fail', 'Mail storage is 91% full', '182G of 200G used.']);
    assert.equal(c.serverCheckFound('storage', { storage: { used_percent: '0%', known: false } }), null);
});

test('almost full mailboxes are one row that opens the filtered list', () => {
    const c = load();
    const items = (...mailboxes) => c.attentionCheckItems('mailboxes', { mailboxes });
    const one = { username: 'user@example.com', percent_in_use: 97 };
    assert.equal(items().length, 0);
    assert.deepEqual([items(one)[0].title, items(one)[0].detail], ['user@example.com is almost full', '97% of its storage is used.']);
    const many = items(one, { username: 'other@example.com', percent_in_use: 95 });
    assert.equal(many.length, 1);
    assert.deepEqual([many[0].title, many[0].onclick], ['2 mailboxes are almost full', 'openAlmostFullMailboxes()']);
});

test('the server certificate needs attention near its end and after it', () => {
    const c = load();
    const items = (status, days_left) => c.attentionCheckItems('certificate', { certificate: { status, days_left, expires_at: '2026-12-31T12:00:00Z' } });
    const line = item => [item.tone, item.title, item.detail];
    assert.deepEqual(line(items('expiring', 6)[0]), ['warn', 'The TLS certificate expires in 6 days', `It ends on ${c.formatDay('2026-12-31T12:00:00Z')}.`]);
    assert.equal(items('expiring', 1)[0].title, 'The TLS certificate expires in 1 day');
    assert.deepEqual(line(items('expired', 0)[0]), ['fail', 'The TLS certificate has expired', `It ended on ${c.formatDay('2026-12-31T12:00:00Z')}.`]);
    for (const status of ['ok', 'unknown']) assert.equal(c.serverCheckFound('certificate', { certificate: { status } }).length, 0, status);
    assert.equal(c.serverCheckFound('certificate', { certificate: null }).length, 0);
});

test('each address with bad reverse DNS is its own item, an unknown one is none and no failed check', () => {
    const c = load();
    const row = (address, status, name = null) => ({ address, status, name });
    const items = c.attentionCheckItems('reverseDns', { reverse_dns: [row('192.0.2.1', 'missing'), row('2001:db8::1', 'mismatch', 'mail.example.com')] });
    assert.deepEqual([...items].map(i => [i.tone, i.title, i.detail]), [
        ['warn', '192.0.2.1 has no reverse DNS', 'Some providers may refuse its mail.'],
        ['warn', 'The reverse DNS of 2001:db8::1 does not match', 'mail.example.com does not point back to this address.']]);
    assert.equal(c.serverCheckFound('reverseDns', { reverse_dns: [row('192.0.2.1', 'ok', 'mail.example.com'), row('2001:db8::1', 'unknown')] }).length, 0);
    assert.equal(c.serverCheckFound('reverseDns', { reverse_dns: null }).length, 0);
});
