const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM, VirtualConsole } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

const html = read('index.html');
const scripts = [...new JSDOM(html).window.document.querySelectorAll('script[src]')]
    .map(el => new URL(el.getAttribute('src'), 'http://localhost').pathname)
    .filter(src => /^\/static\/[\w.-]+\.js$/.test(src))
    .map(src => src.slice('/static/'.length));

const FORWARDS = [
    { source: '@example.org', type: 'alias', targets: ['all@partner.test'], last_forwarded: null },
    { source: 'heidi@example.org', type: 'rule', targets: ['heidi.novak@university.test'], last_forwarded: '2026-12-24T08:15:00Z' },
    { source: 'press@example.com', type: 'alias', targets: ['desk@news.test', '<img src=x>@news.test'], last_forwarded: null },
];

function boot({ address = '/mailbox-stats/forwarding', limited = false, disabled = [], forwards = FORWARDS, status = 200 } = {}) {
    const dom = new JSDOM(html, { runScripts: 'dangerously', pretendToBeVisual: true,
        url: `http://localhost${address}`, virtualConsole: new VirtualConsole() });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    const server = { asked: [], forwards, status };
    const reply = (body, code = 200) => Promise.resolve({ ok: code < 400, status: code, headers: { get: () => null },
        json: async () => body, text: async () => JSON.stringify(body), clone() { return this; } });
    w.fetch = url => {
        const u = String(url);
        server.asked.push(u);
        if (u.startsWith('/api/info')) return reply({ app_title: 'mailcow Logs Viewer', version: '3.0.0', auth_enabled: true,
            disabled_features: disabled, settings_edit_via_ui_enabled: true, timezone: 'UTC' });
        if (u.startsWith('/api/auth/status')) return reply({ authenticated: true, auth_type: 'basic',
            ...(limited ? { is_admin: false, limited: true, scopes: ['mailboxes:read'] } : {}) });
        if (u === '/api/mailbox-stats/forwarding') {
            return server.status === 200 ? reply({ forwards: server.forwards }) : reply({ detail: 'mailcow did not answer' }, server.status);
        }
        return new Promise(() => {});
    };
    for (const name of scripts) {
        const script = w.document.createElement('script');
        script.textContent = read(name);
        w.document.body.appendChild(script);
    }
    return { w, server, close: () => w.close(), $: selector => w.document.querySelector(selector),
        content: () => w.document.getElementById('forwarding-content') };
}

async function until(check) {
    for (let i = 0; i < 200 && !check(); i++) await new Promise(resolve => setTimeout(resolve, 0));
    return check();
}

const asked = p => p.server.asked.filter(u => u === '/api/mailbox-stats/forwarding').length;
const views = p => [...p.w.document.querySelectorAll('#content-mailbox-stats > [id$="-view"], #content-mailbox-stats [id^="mailbox-stats-"][id$="-view"]')]
    .filter(el => !el.classList.contains('hidden')).map(el => el.id);
const loaded = p => until(() => !p.content().classList.contains('hidden'));

async function on(options, check) {
    const p = boot(options);
    try {
        await check(p);
    } finally {
        p.close();
    }
}

test('the address of the tab opens it, with one row for each forward', () => on({}, async p => {
    assert.ok(await loaded(p), p.server.asked.join(', '));
    assert.equal(p.w.location.pathname, '/mailbox-stats/forwarding');
    assert.deepEqual(views(p), ['mailbox-stats-forwarding-view']);
    assert.equal(p.$('#mailbox-stats-view-forwarding').getAttribute('aria-selected'), 'true');
    assert.deepEqual([...p.$('#forwarding-content .ui-tr-head').children].map(el => el.textContent), ['From', 'Type', 'To', 'Last forwarded']);
    const rows = [...p.content().querySelectorAll('[data-forward]')].map(row => {
        const [from, type, to, last] = row.children;
        return { from: from.textContent.replace(/\s+/g, ' ').trim(), type: type.textContent.trim(),
            to: [...to.children].map(el => el.textContent.trim()), never: /-$/.test(last.textContent.trim()), time: /\d|now/.test(last.querySelector('time')?.textContent) };
    });
    assert.deepEqual(rows, [
        { from: '@example.org catch-all', type: 'Alias', to: ['all@partner.test'], never: true, time: false },
        { from: 'heidi@example.org', type: 'Mailbox rule', to: ['heidi.novak@university.test'], never: false, time: true },
        { from: 'press@example.com', type: 'Alias', to: ['desk@news.test', '<img src=x>@news.test'], never: true, time: false },
    ]);
    assert.equal(p.content().querySelector('img'), null);
    assert.ok(p.content().querySelector('[data-entity-value="heidi@example.org"]'), 'a server address opens its card');
    assert.equal(p.content().querySelector('[data-entity-value="heidi.novak@university.test"]'), null, 'an outside address does not');
}));

test('moving between the tabs shows one view at a time and keeps the address', () => on({}, async p => {
    assert.ok(await loaded(p));
    for (const view of ['rate-limits', 'forwarding', 'statistics', 'forwarding']) {
        p.w.mailboxStatsSwitchView(view);
        assert.deepEqual(views(p), [`mailbox-stats-${view}-view`]);
        assert.equal(p.w.location.pathname, view === 'statistics' ? '/mailbox-stats' : `/mailbox-stats/${view}`);
    }
}));

test('an empty list says that no mail is forwarded', () => on({ forwards: [] }, async p => {
    assert.ok(await loaded(p));
    assert.equal(p.content().textContent.trim(), 'No mail is forwarded outside the server.');
}));

test('a failed load offers Try again, and the next answer is shown', () => on({ status: 502 }, async p => {
    assert.ok(await until(() => p.$('#forwarding-loading button')));
    assert.ok(p.$('#forwarding-loading').textContent.includes('Failed to load forwarding'));
    assert.ok(p.content().classList.contains('hidden'));
    p.server.status = 200;
    p.$('#forwarding-loading button').click();
    assert.ok(await loaded(p));
    assert.ok(p.$('#forwarding-loading').classList.contains('hidden'));
    assert.equal(p.content().querySelectorAll('[data-forward]').length, 3);
}));

test('a refresh draws only changed data, and a failed one keeps the rows', () => on({}, async p => {
    assert.ok(await loaded(p));
    const first = p.content().querySelector('[data-forward]');
    await p.w.refreshMailboxStatsPage();
    p.server.status = 502;
    await p.w.refreshMailboxStatsPage();
    assert.equal(asked(p), 3);
    assert.equal(p.content().querySelector('[data-forward]'), first);
    p.server.status = 200;
    p.server.forwards = FORWARDS.slice(1);
    await p.w.refreshMailboxStatsPage();
    assert.equal(p.content().querySelectorAll('[data-forward]').length, 2);
}));

test('a limited user gets Statistics instead, and no tab', () => on({ limited: true }, async p => {
    assert.ok(await until(() => p.w.eval('currentTab') === 'mailbox-stats' && p.w.eval('mailboxStatsView') === 'statistics'));
    assert.deepEqual(views(p), ['mailbox-stats-statistics-view']);
    assert.ok(p.$('#mailbox-stats-view-forwarding').classList.contains('hidden'));
    assert.deepEqual([...p.w.navSubpageTabs('mailbox-stats')].map(tab => tab.id), ['mailbox-stats-view-statistics']);
    assert.equal(asked(p), 0);
}));

test('with Mailbox Stats off only Rate Limits remains', () => on({ disabled: ['mailbox-stats'] }, async p => {
    assert.ok(await until(() => p.w.eval('currentTab') === 'mailbox-stats' && p.w.eval('mailboxStatsView') === 'rate-limits'));
    assert.deepEqual(views(p), ['mailbox-stats-rate-limits-view']);
    assert.equal(p.$('#mailbox-stats-view-forwarding').style.display, 'none');
    assert.equal(asked(p), 0);
}));

test('with Rate Limits off, Statistics and Forwarding stay', () => on({ disabled: ['rate-limits'] }, async p => {
    assert.ok(await loaded(p));
    assert.deepEqual(views(p), ['mailbox-stats-forwarding-view']);
    assert.equal(p.$('#mailbox-stats-view-rate-limits').style.display, 'none');
    assert.equal(p.$('#mailbox-stats-view-forwarding').style.display, '');
}));
