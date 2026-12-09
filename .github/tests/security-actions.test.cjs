const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('./browser-vm.cjs');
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

function load(locale = 'en') {
    const context = vm.createContext({
        document: stub(), window: { matchMedia: () => ({ matches: false }), addEventListener() {} }, localStorage: locale === 'ru' ? { getItem: key => key === 'mailcow.viewer.language' ? locale : null } : stub(), navigator: stub(),
        location: stub(), console: { log() {}, error() {}, warn() {} }, setTimeout() {}, setInterval() {}, appTimezone: 'UTC',
    });
    if (locale === 'ru') for (const code of ['en', 'ru']) vm.runInContext(fs.readFileSync(path.join(frontend, 'i18n', code + '.js'), 'utf8'), context);
    for (const file of ['utils.js', 'app.js', 'smtp-abuse.js', 'protection.js', 'security.js']) {
        vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    }
    return context;
}

function recordRequests(context) {
    const sent = [];
    const asked = [];
    context.showConfirmModal = async options => { asked.push(options.message); return true; };
    context.showToast = () => {};
    context.authenticatedFetch = async (url, options = {}) => {
        sent.push([url, options.body ? JSON.parse(options.body) : null]);
        return { ok: true, json: async () => ({ status: 'success' }) };
    };
    for (const name of ['loadFail2BanSettings', 'smartRefreshNetfilter', 'renderSecurityOverview', 'refreshSecurityAddresses', 'loadSmtpAbusePanel']) {
        context[name] = () => {};
    }
    return { sent, asked };
}

test('a single address goes on the Fail2ban lists as /32 for IPv4 and /128 for IPv6', async () => {
    const context = load();
    const { sent, asked } = recordRequests(context);
    await context.banIP('2001:db8::1');
    await context.allowIP('2001:db8::2');
    await context.unbanIP('2001:db8::3');
    await context.banIP('198.51.100.7');
    await context.banIP('2001:db8::/64');
    assert.deepEqual(sent.map(([url, body]) => [url, body.ip]), [
        ['/api/fail2ban/ban', '2001:db8::1/128'],
        ['/api/fail2ban/allow', '2001:db8::2/128'],
        ['/api/fail2ban/unban', '2001:db8::3/128'],
        ['/api/fail2ban/ban', '198.51.100.7/32'],
        ['/api/fail2ban/ban', '2001:db8::/64'],
    ]);
    assert.ok(asked.every(message => !/2001:db8::\d\/32/.test(message)), asked.join('\n'));
});

test('a /32 IPv6 entry is a network, not the address it starts with', () => {
    const context = load();
    const bare = entry => vm.runInContext(`securityBare(${JSON.stringify(entry)})`, context);
    assert.equal(bare('2001:db8::1/128'), '2001:db8::1');
    assert.equal(bare('2001:db8::1/32'), '2001:db8::1/32');
    assert.equal(bare('198.51.100.7/32'), '198.51.100.7');
});

function address(overrides = {}) {
    return { ip: '203.0.113.7', tries: 4, attempts: 4, users: [], services: [], hits: [], f2b: null, listedAs: null, state: 'quiet', ...overrides };
}

test('the address buttons name the entry they write', () => {
    const context = load();
    vm.runInContext('mailcowRwConfigured = true; fail2banActiveBans = []', context);
    const { acts } = context.securityDescribe(address({ ip: '2001:db8::9' }));
    assert.match(acts, /2001:db8::9\/128/);
    assert.doesNotMatch(acts, /2001:db8::9\/32/);
});

test('the failed logins of an address are counted over the chosen period', () => {
    const context = load();
    vm.runInContext('securityDays = 7', context);
    assert.match(context.securityFailedText(address(), []), /4 in the last 7 days/);
});

const ownedBan = { id: 5, rule: 'trap', status: 'banned', owned: true, reason: 'Tried the trap account admin',
    banned_at: '2026-10-16T10:00:00Z', last_seen: '2026-10-16T10:00:00Z', expires_at: null };

test('a ban the rules wrote offers Undo only with the Read-Write key', () => {
    const context = load();
    const banned = address({ state: 'banned', hits: [ownedBan] });
    vm.runInContext('mailcowRwConfigured = false', context);
    assert.doesNotMatch(context.securityDescribe(banned).acts, /Undo/);
    assert.match(context.securityDescribe(address({ state: 'banned', hits: [{ ...ownedBan, owned: false }] })).acts, /Undo/);
    assert.match(context.securityDescribe(address({ state: 'review', hits: [{ ...ownedBan, status: 'pending' }] })).acts, /Undo/);
    vm.runInContext('mailcowRwConfigured = true', context);
    assert.match(context.securityDescribe(banned).acts, /Undo/);
});

test('the denylist offers Remove on a rule ban only with the Read-Write key', () => {
    const context = load();
    const box = { innerHTML: '' };
    context.document = { getElementById: id => (id === 'security-lists' ? box : null) };
    vm.runInContext(`mailcowRwConfigured = false; fail2banActiveBans = []; fail2banWhitelist = [];
        fail2banBlacklist = ['203.0.113.7/32']; securityHits = [${JSON.stringify({ ...ownedBan, ip: '203.0.113.7' })}]`, context);
    context.renderSecurityLists();
    assert.match(box.innerHTML, /203\.0\.113\.7\/32/);
    assert.doesNotMatch(box.innerHTML, /undoProtectionHit/);
});

test('Outgoing spam counts as on only when its check can run', () => {
    const context = load();
    const abuse = () => context.securityProtectionItems().find(p => p.key === 'abuse');
    vm.runInContext('fail2banPolicy = null; smtpAbuseStatus = { enabled: true, rw_key_configured: false }', context);
    assert.equal(abuse().state, 'off');
    assert.match(abuse().note, /read-write/);
    vm.runInContext('smtpAbuseStatus = { enabled: true, rw_key_configured: true }', context);
    assert.equal(abuse().state, 'on');
});

test('the Outgoing spam card says it stops mailboxes only with the Read-Write key', () => {
    const context = load();
    vm.runInContext(`securityAppSettings = { configuration: { smtp_abuse_enabled: true }, env_locked_keys: [],
        settings_edit_via_ui_enabled: true, settings_migrated: true }; mailcowRwConfigured = false`, context);
    const card = () => vm.runInContext("securityCardHtml('abuse')", context);
    assert.doesNotMatch(card(), /Blocks sending/);
    assert.match(card(), /Needs a read-write API key/);
    vm.runInContext('mailcowRwConfigured = true', context);
    assert.match(card(), /Blocks sending/);
});

test('a Security event stored twice shows once', () => {
    const context = load();
    const box = { innerHTML: '' };
    context.document = { getElementById: id => (id === 'netfilter-logs' ? box : null) };
    vm.runInContext('mailcowRwConfigured = false; fail2banActiveBans = []; fail2banBlacklist = []', context);
    const event = { time: '2026-10-16T10:00:00Z', priority: 'warn', message: '203.0.113.7 matched rule id 3', ip: '203.0.113.7', action: 'warning' };
    context.renderNetfilterData({ data: [event, { ...event, id: 2 }, { ...event, message: '203.0.113.7 matched rule id 4' }], total: 3, page: 1, pages: 1 });
    assert.equal((box.innerHTML.match(/class="ui-ev-desc"/g) || []).length, 2);
});

test('a Security event shows its description in the row and the whole log line on hover', () => {
    const context = load();
    const box = { innerHTML: '' };
    context.document = { getElementById: id => (id === 'netfilter-logs' ? box : null) };
    vm.runInContext('mailcowRwConfigured = false; fail2banActiveBans = []; fail2banBlacklist = []', context);
    const message = '203.0.113.7 matched rule id 3 (MAILCOWAUTH: Login failed for user <b>a</b> with service imap from IP 203.0.113.7)';
    context.renderNetfilterData({ data: [{ time: '2026-10-16T10:00:00Z', priority: 'warn', message, description: 'IMAP login failed',
        ip: '203.0.113.7', action: 'warning' }], total: 1, page: 1, pages: 1 });
    assert.match(box.innerHTML, /<span class="ui-ev-desc" title="203\.0\.113\.7 matched rule id 3 \(MAILCOWAUTH: Login failed for user &lt;b&gt;a&lt;\/b&gt;[^"]*">IMAP login failed<\/span>/);
    assert.doesNotMatch(box.innerHTML, /<b>a<\/b>/);
});

test('a rule number goes to the server as typed, so a decimal is refused instead of cut; the saved number typed again is no change', () => {
    const context = load();
    context.renderProtection = () => {};
    vm.runInContext(`protectionRules = { unknown_accounts: { enabled: true, mode: 'watch', threshold: 5, window_minutes: 60, ban_hours: 168, notify: true } };
        protectionSaved = JSON.parse(JSON.stringify(protectionRules))`, context);
    const handlers = [...context.securityRuleSentence('unknown_accounts', true).matchAll(/onchange="([^"]+)"/g)].map(m => m[1]);
    const type = (field, value) => {
        const handler = handlers.find(h => h.includes(`'${field}'`));
        vm.runInContext(`(function () { ${handler} })`, context).call({ value });
        return vm.runInContext(`protectionRules.unknown_accounts.${field}`, context);
    };
    assert.equal(type('threshold', '3.9'), '3.9');
    assert.equal(type('ban_hours', '24'), '24');
    assert.equal(context.protectionChangeCount(), 2);
    type('threshold', '5');
    type('ban_hours', '168');
    assert.equal(context.protectionChangeCount(), 0);
});


test('Disable SMTP mentions app passwords only when they are revoked', async () => {
    for (const revoke of [false, true]) {
        const context = load();
        const { asked } = recordRequests(context);
        vm.runInContext(`smtpAbuseStatus = { enabled: true, rw_key_configured: true, revoke_app_passwords: ${revoke} }`, context);
        await context.smtpAbuseAction('user@example.com', 'block');
        assert.equal(/app passwords/.test(asked[0]), revoke, asked[0]);
    }
});

test('the Outgoing spam card and its setting do not say IMAP is never affected', () => {
    const intro = revoke => {
        const context = load();
        const panel = { innerHTML: '', insertAdjacentHTML() {} };
        context.document = { getElementById: id => (id === 'smtp-abuse-panel' ? panel : null) };
        context.securityUpdateSaveBar = () => {};
        vm.runInContext(`smtpAbuseStatus = { enabled: true, rw_key_configured: true, revoke_app_passwords: ${revoke},
            window_minutes: 60, mailboxes: [] }`, context);
        context.renderSmtpAbusePanel();
        return panel.innerHTML.match(/ui-sa-intro">([\s\S]*?)<\/p>/)[1];
    };
    assert.doesNotMatch(intro(true), /IMAP/);
    assert.match(intro(true), /revoked app passwords/);
    assert.doesNotMatch(intro(false), /app passwords/);
    const context = load();
    vm.runInContext(fs.readFileSync(path.join(frontend, 'settings.js'), 'utf8'), context);
    assert.doesNotMatch(context.SETTINGS_FIELD_DESCRIPTIONS.smtp_abuse_enabled, /IMAP is never affected/);
    const tab = context.SETTINGS_EDIT_TABS.find(t => t.id === 'smtp_abuse').description;
    assert.doesNotMatch(tab, /IMAP is never affected|Abuse Protection/);
    assert.match(tab, /Security > Settings > Outgoing spam/);
});

test('Unban names and drops the network Fail2ban banned around the address', async () => {
    const context = load();
    const { sent, asked } = recordRequests(context);
    const toasts = [];
    context.showToast = (message, kind) => toasts.push([message, kind]);
    context.authenticatedFetch = async (url, options = {}) => {
        sent.push([url, JSON.parse(options.body)]);
        return { ok: true, json: async () => ({ status: 'success', networks: ['198.51.100.0/24'] }) };
    };
    vm.runInContext(`mailcowRwConfigured = true; fail2banActiveBans = [
        { network: '198.51.100.0/24', ip: '198.51.100.0', banned_until: '00h 20m 00s', queued_for_unban: 0 },
        { network: '203.0.113.5/32', ip: '203.0.113.5', banned_until: '00h 20m 00s', queued_for_unban: 0 }]`, context);
    const { acts } = context.securityDescribe(address({ ip: '198.51.100.0', state: 'banned',
        f2b: { network: '198.51.100.0/24', ip: '198.51.100.0', banned_until: '00h 20m 00s', queued_for_unban: 0 } }));
    assert.match(acts, /unbanIP\('198\.51\.100\.0\/24'/);
    assert.match(acts, /title="Unban 198\.51\.100\.0\/24"/);
    await context.unbanIP('198.51.100.7');
    assert.deepEqual(sent, [['/api/fail2ban/unban', { ip: '198.51.100.7/32' }]]);
    assert.doesNotMatch(asked[0], /\/32/);
    assert.deepEqual(toasts, [['198.51.100.0/24 queued for unbanning', 'success']]);
    assert.equal(vm.runInContext('JSON.stringify(fail2banActiveBans.map(b => b.network))', context), '["203.0.113.5/32"]');
});

test('Ban and Allow say so when the address is already on the list', async () => {
    const context = load();
    recordRequests(context);
    const toasts = [];
    context.showToast = message => toasts.push(message);
    context.authenticatedFetch = async (url, options = {}) => {
        const label = url.endsWith('/allow') ? 'allowlist' : 'denylist';
        const msg = `IP ${JSON.parse(options.body).ip} is already in the ${label}`;
        return { ok: true, json: async () => ({ status: 'success', msg, already: true }) };
    };
    await context.banIP('198.51.100.7');
    await context.allowIP('192.0.2.10');
    assert.deepEqual(toasts, ['IP 198.51.100.7/32 is already in the denylist', 'IP 192.0.2.10/32 is already in the allowlist']);
});

test('a ban says denylist, the name every screen gives the list', async () => {
    const context = load();
    const { asked } = recordRequests(context);
    const toasts = [];
    context.showToast = message => toasts.push(message);
    await context.banIP('198.51.100.7');
    context.authenticatedFetch = async () => ({ ok: true, json: async () => ({ ip: '203.0.113.5' }) });
    context.refreshProtectionHits = () => {};
    context.banProtectionHit(1, null);
    await new Promise(resolve => setImmediate(resolve));
    assert.match(asked[0], /to the Fail2ban denylist/i);
    assert.deepEqual(toasts, ['IP 198.51.100.7 added to the denylist', '203.0.113.5 is on the Fail2ban denylist']);
    for (const text of [...asked, ...toasts]) assert.doesNotMatch(text, /blacklist/i);
});

test('a Fail2ban network ban is a row named by the network, and its attackers are banned through it', async () => {
    const context = load();
    vm.runInContext('mailcowRwConfigured = true; fail2banActiveBans = []', context);
    const ban = { network: '198.51.96.0/20', ip: '198.51.96.0', banned_until: '24m 10s', queued_for_unban: 0 };
    const net = context.securityDescribe(address({ ip: '198.51.96.0/20', state: 'banned', tries: 0, attempts: 0, f2b: ban,
        networkSize: 4096, networkRange: ['198.51.96.0', '198.51.111.255'] }));
    assert.match(net.tag, /Whole network, 4096 addresses/, 'the size is a plain figure in every locale');
    assert.match(net.why, /Every IP from 198\.51\.96\.0 to 198\.51\.111\.255 is banned/);
    assert.match(net.acts, /unbanIP\('198\.51\.96\.0\/20'/);
    assert.doesNotMatch(net.acts, /Ban permanently/, 'a whole network is not banned for good in one click');

    const attacker = context.securityDescribe(address({ ip: '198.51.100.23', state: 'banned', tries: 25, f2b: ban, bannedThrough: '198.51.96.0/20' }));
    assert.match(attacker.tag, /through 198\.51\.96\.0\/20/);
    assert.match(attacker.why, /Unban lifts the whole network/);
    assert.match(attacker.acts, /unbanIP\('198\.51\.96\.0\/20'/);

    const v6 = context.securityDescribe(address({ ip: '2001:db8::/64', state: 'banned', f2b: { ...ban, network: '2001:db8::/64' },
        networkSize: 2 ** 64, networkRange: ['2001:db8::', '2001:db8::ffff:ffff:ffff:ffff'] }));
    assert.match(v6.tag, /Whole network</);

    const { sent } = recordRequests(context);
    await context.unbanIP('198.51.96.0/20');
    assert.deepEqual(sent.map(([url, body]) => [url, body.ip]), [['/api/fail2ban/unban', '198.51.96.0/20']]);
});


test('Russian Fail2ban address descriptions inflect failed logins', () => {
    const c = load('ru');
    for (const [n, text] of [[1, '1 ошибка входа'], [2, '2 ошибки входа'], [11, '11 ошибок входа'], [21, '21 ошибка входа']]) {
        assert.ok(c.securityDescribe(address({tries: n})).why.startsWith(text), text);
    }
});
