const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

function quarantineSection() {
    const html = read('index.html');
    const start = html.indexOf('<div class="ui-scroll" id="quarantine-tab-messages"');
    const end = html.indexOf('<div class="ui-scroll hidden" id="quarantine-tab-rules"');
    assert.ok(start > 0 && end > start, 'the Quarantine messages tab is in index.html');
    return html.slice(start, end);
}

const held = (id, fields) => ({ id, qid: `Q${id}`, subject: `Held ${id}`, sender: 'news@sender.test', rcpt: 'anna@one.test',
    action: 'reject', score: 9, created: '2026-12-01T10:00:00Z', ...fields });

const ITEMS = [
    held(1, { subject: 'Invoice 4411', rcpt: 'anna@one.test' }),
    held(2, { sender: 'boss@partner.test', rcpt: 'ben@Two.test' }),
    held(3, { rcpt: 'carl@two.test', qid: 'ABC123' }),
];

async function page(items = ITEMS) {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body>
        <section id="content-quarantine">${quarantineSection()}</section></body></html>`,
    { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/quarantine' });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    const run = source => {
        const script = w.document.createElement('script');
        script.textContent = source;
        w.document.head.appendChild(script);
    };
    [read('i18n.js'), read('utils.js'), read('router.js'), read('app.js')].forEach(run);
    run(`mailcowRwConfigured = true; rwStatusReady = Promise.resolve(); var answer = null;
        authenticatedFetch = async url => answer ? answer(url)
            : ({ ok: true, json: async () => (${JSON.stringify({ data: items, total: items.length })}) });`);
    await w.loadQuarantine();
    const $ = s => w.document.querySelector(s);
    const type = text => {
        $('#quarantine-filter-search').value = text;
        $('#quarantine-filter-search').dispatchEvent(new w.Event('input'));
    };
    const pick = domain => {
        $('#quarantine-filter-domain').value = domain;
        $('#quarantine-filter-domain').dispatchEvent(new w.Event('change'));
    };
    const shown = () => [...w.document.querySelectorAll('.quarantine-checkbox')].map(cb => cb.value);
    return { w, $, type, pick, shown };
}

test('the search finds a message by subject, sender, recipient or queue ID', async () => {
    const p = await page();
    p.type('invoice');
    assert.deepEqual(p.shown(), ['1']);
    p.type('BOSS@partner');
    assert.deepEqual(p.shown(), ['2']);
    p.type('carl@');
    assert.deepEqual(p.shown(), ['3']);
    p.type('abc1');
    assert.deepEqual(p.shown(), ['3']);
    assert.equal(p.$('#quarantine-count').textContent, '1 message');
    assert.ok(!p.$('.ui-clear-filters').classList.contains('hidden'));
});

test('the domain filter lists recipient domains and works with the search', async () => {
    const p = await page();
    assert.ok(!p.$('#quarantine-domain-pick').classList.contains('hidden'));
    assert.deepEqual([...p.$('#quarantine-filter-domain').options].map(o => o.value), ['', 'one.test', 'two.test']);
    p.pick('two.test');
    assert.deepEqual(p.shown(), ['2', '3']);
    p.type('boss');
    assert.deepEqual(p.shown(), ['2']);
});

test('the domain filter stays hidden when every message goes to one domain', async () => {
    const p = await page([held(1), held(2)]);
    assert.ok(p.$('#quarantine-domain-pick').classList.contains('hidden'));
});

test('Release All and Delete All leave while a filter is on, so they never act on hidden messages', async () => {
    const p = await page();
    assert.ok(p.$('#quarantine-release-all-btn'));
    p.type('invoice');
    assert.equal(p.$('#quarantine-release-all-btn'), null);
    assert.equal(p.$('#quarantine-delete-all-btn'), null);
});

test('typing during a release keeps the rows locked, and the filter applies when it ends', async () => {
    const p = await page();
    let finish;
    p.w.answer = url => url === '/api/quarantine/release' ? new Promise(resolve => { finish = resolve; })
        : { ok: true, json: async () => ({ data: ITEMS, total: ITEMS.length }) };
    const acting = p.w.quarantineAction('release', ['2']);
    p.type('invoice');
    assert.deepEqual(p.shown(), ['1', '2', '3']);
    assert.ok(p.w.document.querySelector('.quarantine-checkbox').disabled);
    finish({ ok: false, status: 502, json: async () => ({ detail: 'mailcow did not answer' }) });
    await acting;
    assert.deepEqual(p.shown(), ['1']);
    assert.ok(!p.w.document.querySelector('.quarantine-action-btn').disabled);
});

test('after a failed reload, typing keeps the error instead of bringing back old rows', async () => {
    const p = await page();
    p.w.answer = async () => ({ ok: false, status: 502, json: async () => ({ detail: 'mailcow did not answer' }) });
    await p.w.loadQuarantine();
    p.type('invoice');
    assert.deepEqual(p.shown(), []);
    assert.match(p.$('#quarantine-logs').textContent, /Failed to load quarantine/);
});

test('typing while the list reloads keeps Loading instead of drawing the old rows', async () => {
    const p = await page();
    let finish;
    p.w.answer = () => new Promise(resolve => { finish = resolve; });
    const loading = p.w.loadQuarantine();
    p.type('invoice');
    assert.deepEqual(p.shown(), []);
    assert.ok(p.$('#quarantine-logs .ui-loading'));
    finish({ ok: true, json: async () => ({ data: ITEMS, total: ITEMS.length }) });
    await loading;
    assert.deepEqual(p.shown(), ['1']);
});

test('a Read-Write status that arrives after a failed reload keeps the error', async () => {
    const p = await page();
    p.w.answer = async url => url === '/api/rw-status'
        ? { ok: true, json: async () => ({ rw_configured: true }) }
        : { ok: false, status: 502, json: async () => ({ detail: 'mailcow did not answer' }) };
    await p.w.loadQuarantine();
    p.w.eval(`currentTab = 'quarantine'`);
    await p.w.fetchRwStatus();
    assert.deepEqual(p.shown(), []);
    assert.match(p.$('#quarantine-logs').textContent, /Failed to load quarantine/);
});

test('no match offers Clear filters, which brings every message back', async () => {
    const p = await page();
    p.pick('one.test');
    p.type('nothing like this');
    assert.deepEqual(p.shown(), []);
    assert.match(p.$('#quarantine-logs').textContent, /No quarantined messages match these filters/);
    p.$('#quarantine-logs .ui-empty button').click();
    assert.deepEqual(p.shown(), ['1', '2', '3']);
    assert.equal(p.$('#quarantine-filter-search').value, '');
    assert.equal(p.$('#quarantine-filter-domain').value, '');
    assert.ok(p.$('.ui-clear-filters').classList.contains('hidden'));
    assert.equal(p.$('#quarantine-count').textContent, '3 messages');
});

const scanLink = `https://www.virustotal.com/file/${'a'.repeat(64)}/analysis/`;

async function attachmentsOf(attachments) {
    const p = await page();
    p.w.eval(`answer = async () => ({ ok: true, json: async () => (${JSON.stringify({ subject: 'Held 1', attachments })}) });`);
    await p.w.showQuarantineDetails(1);
    const heading = [...p.w.document.querySelectorAll('#quarantine-detail-content h4')].find(h => h.textContent === 'Attachments');
    return { p, rows: heading ? [...heading.parentElement.querySelectorAll('tbody tr')] : null };
}

test('the details list each attached file with its type, size and VirusTotal link', async () => {
    const { rows } = await attachmentsOf([['offer.pdf', 'application/pdf', 2048, scanLink], ['a.txt', 'text/plain', false]]);
    assert.deepEqual(rows.map(r => [r.querySelector('bdi'), r.querySelector('small'), r.cells[1], r.cells[2]].map(el => el.textContent)),
        [['offer.pdf', 'application/pdf', '2 KB', 'VirusTotal'], ['a.txt', 'text/plain', '-', '']]);
    const link = rows[0].querySelector('a');
    assert.equal(link.href, scanLink);
    assert.equal(link.rel, 'noopener noreferrer');
});

test('a message without attachments has no attachments section', async () => {
    assert.equal((await attachmentsOf(undefined)).rows, null);
    assert.equal((await attachmentsOf([])).rows, null);
});

test('a file name cannot add markup or hide its real ending, and only a VirusTotal link is shown', async () => {
    const { p, rows } = await attachmentsOf([['<img src=x>.pdf', '<b>x</b>', 1, 'javascript:alert(1)'],
        ['invoice\u202Efdp.exe', 'application/pdf', 1, 'https://www.virustotal.com.evil.test/file/' + 'a'.repeat(64) + '/']]);
    assert.equal(rows[0].querySelector('bdi').textContent, '<img src=x>.pdf');
    assert.equal(rows[1].querySelector('bdi').textContent, 'invoicefdp.exe');
    assert.equal(p.$('#quarantine-detail-content img, #quarantine-detail-content tbody b, #quarantine-detail-content a[target]'), null);
});
