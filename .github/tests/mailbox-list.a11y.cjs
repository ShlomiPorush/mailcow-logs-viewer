const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');
const PAGE = new JSDOM(read('index.html')).window.document;

const MAILBOXES = Array.from({ length: 60 }, (_, i) => ({ username: `user${i}@example.com`, combined_sent: 1, combined_received: 1,
    combined_failure_rate: 0, quota_used_formatted: '1 MB', quota_formatted: '1 GB', attributes: {}, aliases: [] }));

function page() {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body>${PAGE.getElementById('content-mailbox-stats').outerHTML}</body></html>`,
        { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/mailbox-stats' });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    w.IntersectionObserver = class {
        constructor(seen) { this.seen = seen; }
        observe(el) { w.watched = { el, reach: () => this.seen([{ isIntersecting: true }]) }; }
        disconnect() { w.watched = null; }
    };
    const run = source => {
        const script = w.document.createElement('script');
        script.textContent = source;
        w.document.head.appendChild(script);
    };
    ['i18n.js', 'utils.js', 'router.js', 'app.js', 'mailbox-stats.js'].map(read).forEach(run);
    w.answer = url => {
        const asked = new URL(url, 'http://localhost');
        if (!asked.pathname.endsWith('/all')) return { domains: [], total_sent: 1, total_received: 1, sent_failed: 0, failure_rate: 0 };
        const at = Number(asked.searchParams.get('page'));
        return { total: 60, page: at, total_pages: 2, mailboxes: MAILBOXES.slice((at - 1) * 50, at * 50) };
    };
    w.listFails = false;
    run(`authenticatedFetch = async url => listFails && url.includes('/all')
        ? { ok: false, status: 500, headers: { get: () => null }, json: async () => ({ detail: 'Server error' }) }
        : { ok: true, status: 200, json: async () => answer(url) };`);
    return w;
}

const rows = w => w.document.querySelectorAll('.ui-ms-row').length;
const settle = () => new Promise(resolve => setImmediate(resolve));

test('reaching the end of the list loads the next mailboxes', async () => {
    const w = page();
    await w.loadMailboxStats();
    assert.equal(rows(w), 50);
    assert.ok(w.watched.el.closest('#mailbox-stats-list'), 'the end of the list is watched');
    w.watched.reach();
    await settle();
    assert.equal(rows(w), 60);
    assert.equal(w.watched, null);
});

test('a filter whose list could not be read shows the failure, not the previous mailboxes', async () => {
    const w = page();
    await w.loadMailboxStats();
    w.listFails = true;
    w.applyMailboxStatsFilters();
    await settle();
    const list = w.document.getElementById('mailbox-stats-list');
    assert.equal(rows(w), 0);
    assert.equal(w.document.getElementById('mailbox-stats-count').textContent, '');
    assert.match(list.textContent, /Failed to load mailbox statistics/);
    w.listFails = false;
    list.querySelector('button').click();
    await settle();
    assert.equal(rows(w), 50);
});

test('a next page that could not be read can be tried again, and no mailbox is skipped', async () => {
    const w = page();
    await w.loadMailboxStats();
    w.listFails = true;
    w.watched.reach();
    await settle();
    const more = w.document.getElementById('mailbox-stats-next-page');
    assert.match(more.textContent, /Could not load more/);
    more.querySelector('button').click();
    await settle();
    assert.match(more.textContent, /Could not load more/);
    await w.refreshMailboxStats();
    assert.equal(rows(w), 50);
    w.listFails = false;
    more.querySelector('button').click();
    await settle();
    assert.equal(rows(w), 60);
});

test('the refresh after a failed list replaces the failure, also when the answer is empty', async () => {
    for (const mailboxes of [MAILBOXES.slice(0, 1), []]) {
        const w = page();
        w.listFails = true;
        await w.loadMailboxStats();
        const list = w.document.getElementById('mailbox-stats-list');
        assert.match(list.textContent, /Failed to load/);
        w.listFails = false;
        const { answer } = w;
        w.answer = url => (url.includes('/all') ? { total: mailboxes.length, page: 1, total_pages: mailboxes.length, mailboxes } : answer(url));
        await w.refreshMailboxStats();
        assert.doesNotMatch(list.textContent, /Failed to load/);
        assert.equal(rows(w), mailboxes.length);
    }
});
