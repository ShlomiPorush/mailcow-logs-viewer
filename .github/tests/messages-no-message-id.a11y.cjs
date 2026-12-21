const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));
const axeSource = fs.readFileSync(path.join(modules, 'axe-core', 'axe.min.js'), 'utf8');

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

function messagesPage() {
    const html = read('index.html');
    const start = html.indexOf('<div id="content-messages"');
    const end = html.indexOf('<!-- Netfilter Tab -->');
    assert.ok(start > 0 && end > start, 'the Messages page is found in index.html');
    return html.slice(start, end);
}

const ROW = { correlation_key: 'k1', message_id: '<m1@example.com>', sender: 's@example.com', recipient: 'r@example.org',
    recipient_count: 1, subject: 'Weekly notes', direction: 'inbound', final_status: 'delivered', is_complete: true,
    first_seen: '2026-10-24T10:00:00Z' };
const NOID = { correlation_key: 'noid-41', message_id: null, queue_id: 'D41A', sender: 'scanner@example.com',
    recipient: 'office@example.com', recipient_count: 1, subject: null, direction: null, final_status: 'delivered',
    is_complete: true, first_seen: '2026-10-24T09:00:00Z', queue_id_reused: false };

function page() {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body><main>${messagesPage()}</main></body></html>`,
        { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/messages' });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    w.Element.prototype.getClientRects = function () { return this.isConnected ? [{}] : []; };
    if (!w.document.scrollingElement) Object.defineProperty(w.document, 'scrollingElement', { value: w.document.documentElement });
    const run = source => {
        const script = w.document.createElement('script');
        script.textContent = source;
        w.document.head.appendChild(script);
    };
    [read('i18n.js'), read('utils.js'), read('router.js'), read('app.js')].forEach(run);
    run(`checkAuthentication = async () => false; var asked = []; var noidTotal = 3;
        afterMessagesRendered = () => {};
        authenticatedFetch = async url => {
            asked.push(url);
            const json = url.startsWith('/api/messages/without-message-id')
                ? { total: noidTotal, data: noidTotal ? [${JSON.stringify(NOID)}] : [], next_cursor: null,
                    ...(url.includes('since=') ? { time: { all: noidTotal + 4, today: 1, '7days': noidTotal } } : {}) }
                : url.startsWith('/api/messages/facets') ? { status: { all: 1 }, direction: { all: 1 } }
                : url.startsWith('/api/messages/new') ? { count: 0, watermark: 9 }
                : { total: 1, data: [${JSON.stringify(ROW)}], next_cursor: null, watermark: 9 };
            return { ok: true, status: 200, json: async () => json };
        };`);
    const $ = s => w.document.querySelector(s);
    const settle = () => new Promise(resolve => w.setTimeout(resolve, 0));
    return { w, run, $, settle, asked: () => w.asked };
}

const params = url => new URL(url, 'http://localhost').searchParams;

test('the summary line counts the messages without a Message-ID of the time range and search shown', async () => {
    const p = page();
    p.$('#messages-filter-search').value = 'scanner';
    p.$('#messages-start-date').value = '2026-10-20T00:00:00Z';
    p.w.applyMessagesFilters();
    await p.settle(); await p.settle();
    const link = p.$('#messages-noid');
    assert.ok(!link.classList.contains('hidden'));
    assert.equal(link.textContent, '+ 3 unlinked messages');
    const count = p.asked().find(url => url.startsWith('/api/messages/without-message-id'));
    assert.equal(params(count).get('limit'), '1');
    assert.equal(params(count).get('search'), 'scanner');
    assert.equal(params(count).get('start_date'), '2026-10-20T00:00:00Z');

    p.run('noidTotal = 0');
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    assert.ok(link.classList.contains('hidden'));
});

test('the link shows them in the list, with only the filters that apply, and back', async () => {
    const p = page();
    p.$('#messages-filter-sender').value = 'boss@example.com';
    p.$('#messages-filter-search').value = 'scanner';
    p.$('#messages-filter-status').value = 'bounced';
    p.w.applyMessagesFilters();
    await p.settle(); await p.settle();
    p.asked().length = 0;

    p.$('#messages-noid').click();
    await p.settle(); await p.settle();
    const page_ = p.$('#content-messages');
    assert.ok(page_.classList.contains('is-noid'), 'the page hides what does not apply');
    for (const selector of ['#messages-facet-status', '#messages-facet-direction', '#messages-filters-btn',
        '#messages-more-filters', '#messages-status-host', '#messages-direction-host', '.ui-fct-export']) {
        assert.ok(p.$(selector).hasAttribute('data-noid-hide'), `${selector} is hidden there`);
    }
    assert.deepEqual(JSON.parse(p.w.eval('JSON.stringify(currentFilters.messages)')), { search: 'scanner' });
    assert.equal(p.$('#messages-filter-sender').value, '');
    const list = p.asked().filter(url => url.startsWith('/api/messages'));
    assert.ok(list.every(url => url.startsWith('/api/messages/without-message-id')), list.join(', '));
    assert.equal(params(list[0]).get('search'), 'scanner');
    assert.equal(params(list[0]).get('sender'), null);
    assert.equal(p.$('#messages-count').textContent, '3 unlinked messages');
    const row = p.$('.ui-msg-item[data-key="noid-41"]');
    assert.ok(row, 'the row is drawn by the Messages row');
    assert.match(row.textContent, /No subject/);
    assert.equal(p.$('#messages-noid').textContent, 'Back to main list');
    const counts = Object.fromEntries([...p.w.document.querySelectorAll('.ui-facets .messages-date-preset-btn')]
        .map(btn => [btn.dataset.preset, btn.querySelector('small').textContent]));
    assert.equal(JSON.stringify(counts), JSON.stringify({ '': '7', today: '1', '7days': '3', '30days': '', '90days': '' }));

    p.$('#messages-filter-ip').value = '192.0.2.1';
    p.w.applyMessagesFilters();
    assert.deepEqual(Object.keys(p.w.eval('currentFilters.messages')).sort(), ['search']);

    p.asked().length = 0;
    await p.w.smartRefreshMessages();
    assert.equal(p.asked().length, 0);

    p.$('#messages-noid').click();
    await p.settle(); await p.settle();
    assert.ok(!page_.classList.contains('is-noid'));
    assert.ok(p.asked().some(url => url.startsWith('/api/messages?')));
    assert.equal(p.$('#messages-noid').textContent, '+ 3 unlinked messages');
});

test('the auto refresh counts them again, and a failed count keeps the last one', async () => {
    const p = page();
    p.run('noidTotal = 0');
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    assert.ok(p.$('#messages-noid').classList.contains('hidden'));
    p.run('noidTotal = 1; messagesAtNewEdge = () => false');
    await p.w.smartRefreshMessages();
    await p.settle(); await p.settle();
    assert.equal(p.$('#messages-noid').textContent, '+ 1 unlinked message');
    p.run(`const answer = authenticatedFetch;
        authenticatedFetch = async url => url.startsWith('/api/messages/without-message-id') ? { ok: false, status: 500, json: async () => ({}) } : answer(url);`);
    await p.w.smartRefreshMessages();
    await p.settle(); await p.settle();
    assert.equal(p.$('#messages-noid').textContent, '+ 1 unlinked message');
});

test('a click on an outcome shows only it; a Ctrl or Cmd click adds it or takes it away', async () => {
    const p = page();
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    const pick = async (value, keys = {}) => {
        p.asked().length = 0;
        p.$(`#messages-facet-status [data-value="${value}"]`).dispatchEvent(new p.w.MouseEvent('click', { bubbles: true, ...keys }));
        await p.settle(); await p.settle();
        const list = p.asked().filter(url => url.startsWith('/api/messages?'));
        return params(list[list.length - 1]).get('status');
    };
    const pressed = () => [...p.w.document.querySelectorAll('#messages-facet-status [aria-pressed="true"]')].map(b => b.dataset.value);
    assert.equal(p.$('#messages-facet-status [data-value="deferred"]').title, 'Hold Ctrl (Cmd on a Mac) and click to pick more than one.');
    assert.equal(p.$('#messages-facet-status [data-value=""]').title, '', 'All messages has nothing to add to');
    assert.equal(await pick('deferred'), 'deferred');
    assert.equal(await pick('rejected', { ctrlKey: true }), 'deferred,rejected');
    assert.equal(await pick('bounced', { metaKey: true }), 'deferred,bounced,rejected');
    assert.deepEqual(pressed(), ['deferred', 'bounced', 'rejected']);
    assert.equal(await pick('deferred', { ctrlKey: true }), 'bounced,rejected');
    assert.equal(await pick('spam'), 'spam');
    assert.deepEqual(pressed(), ['spam']);
    assert.equal(await pick('', { ctrlKey: true }), null);
    assert.deepEqual(pressed(), ['']);
});

test('the narrow-screen Outcome list adds each outcome, stays open, and keeps the focus where it is while the counts come back', async () => {
    const p = page();
    p.w.setMessagesFacet('direction', 'outbound');
    await p.settle(); await p.settle();
    const panel = p.$('#messages-status-panel');
    const option = value => p.$(`#messages-status-options [data-value="${value}"]`);
    const status = () => p.$('#messages-filter-status').value;
    assert.equal(panel.getAttribute('aria-multiselectable'), 'true');
    p.$('#messages-status-pick').click();
    assert.ok(!panel.classList.contains('hidden'));
    option('deferred').focus();
    option('deferred').click();
    option('bounced').focus();
    await p.settle(); await p.settle();
    assert.equal(status(), 'deferred');
    assert.equal(p.w.document.activeElement, option('bounced'), 'the focus stays where the arrow keys moved it');
    p.w.document.activeElement.blur();
    option('bounced').click();
    await p.settle(); await p.settle();
    assert.equal(status(), 'deferred,bounced');
    assert.ok(!panel.classList.contains('hidden'), 'the list stays open');
    assert.equal(p.w.document.activeElement, option('bounced'), 'the focus is on the outcome tapped, also where a tap does not focus it');
    assert.equal(p.$('#messages-status-value').textContent, 'Deferred \u2066+1\u2069');
    p.run(axeSource);
    const result = await p.w.axe.run(panel, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
    assert.deepEqual(Array.from(result.violations, v => `${v.id}: ${v.nodes.map(n => n.target).join(', ')}`), []);
    option('').focus();
    option('').click();
    await p.settle(); await p.settle();
    assert.equal(status(), '');
    assert.ok(panel.classList.contains('hidden'), 'All messages clears the choice and closes the list');
    p.$('#messages-direction-pick').click();
    assert.equal(p.w.document.activeElement, p.$('#messages-direction-options [data-value="outbound"]'), 'the Direction list opens on its choice');
});

test('the summary line with the link has no accessibility violations', async () => {
    const p = page();
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    p.run(axeSource);
    const result = await p.w.axe.run(p.$('.ui-msg-summary'), { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
    assert.deepEqual(Array.from(result.violations, v => `${v.id}: ${v.nodes.map(n => n.target).join(', ')}`), []);
});

test('opening Messages with filters from elsewhere shows the whole list again', async () => {
    const p = page();
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    p.$('#messages-noid').click();
    await p.settle(); await p.settle();
    assert.ok(p.$('#content-messages').classList.contains('is-noid'));
    p.asked().length = 0;
    p.w.navigateToMessagesWithFilter({ address: 'boss@example.com' });
    await new Promise(resolve => p.w.setTimeout(resolve, 150));
    await p.settle(); await p.settle();
    assert.ok(!p.$('#content-messages').classList.contains('is-noid'));
    const list = p.asked().filter(url => url.startsWith('/api/messages?'));
    assert.ok(list.length, 'the whole list is asked');
    assert.equal(params(list[list.length - 1]).get('address'), 'boss@example.com');
    p.$('#messages-noid').click();
    await p.settle(); await p.settle();
    p.w.openMessagesRange({ start: '2026-10-24T10:00:00Z', endInclusive: '2026-10-24T10:59:59Z' });
    await p.settle(); await p.settle();
    assert.ok(!p.$('#content-messages').classList.contains('is-noid'));
});

test('Stay over unsaved changes leaves the Messages filters as they were; Leave loads the list once, with the new ones', async () => {
    const p = page();
    p.$('#messages-filter-search').value = 'invoice';
    p.w.applyMessagesFilters();
    await p.settle(); await p.settle();
    const shown = () => JSON.stringify([
        ...['search', 'sender', 'recipient', 'user', 'ip', 'direction', 'status'].map(key => p.$(`#messages-filter-${key}`).value),
        p.$('#messages-start-date').value, p.$('#messages-end-date').value, p.$('#messages-date-range-label').textContent,
        p.$('#messages-exact').innerHTML, p.w.eval('currentFilters.messages')]);
    const before = shown();
    p.w.uiUnsavedRegister('form', { count: () => 1, drop() {} });
    const lists = () => p.asked().filter(url => url.startsWith('/api/messages?'));
    const wait = () => new Promise(resolve => p.w.setTimeout(resolve, 150));
    const opens = [
        () => p.w.navigateToMessagesWithFilter({ address: 'boss@example.com', datePreset: '7days' }),
        () => p.w.openMessagesRange({ start: '2026-10-24T10:00:00Z', endInclusive: '2026-10-24T10:59:59.999Z', label: 'Hour picked' }),
    ];
    for (const open of opens) {
        p.asked().length = 0;
        const moved = open();
        await p.settle();
        p.$('#app-confirm-cancel').click();
        assert.equal(await moved, false);
        await wait();
        assert.equal(shown(), before, 'Stay: fields, period, chip and filters as they were');
        assert.equal(lists().length, 0, 'Stay: nothing loaded');
    }
    p.asked().length = 0;
    let moved = opens[0]();
    await p.settle();
    p.$('#app-confirm-ok').click();
    assert.equal(await moved, true);
    await wait(); await p.settle();
    assert.equal(lists().length, 1);
    assert.equal(params(lists()[0]).get('address'), 'boss@example.com');
    assert.equal(params(lists()[0]).get('search'), null);
    p.asked().length = 0;
    moved = opens[1]();
    await p.settle();
    p.$('#app-confirm-ok').click();
    assert.equal(await moved, true);
    await wait(); await p.settle();
    assert.equal(lists().length, 1);
    assert.equal(params(lists()[0]).get('start_date'), '2026-10-24T10:00:00Z');
    assert.equal(params(lists()[0]).get('end_date'), '2026-10-24T10:59:59.999Z');
    assert.equal(p.$('#messages-date-range-label').textContent, 'Hour picked');
});

test('a redraw of the list by the auto refresh does not drop the count', async () => {
    const p = page();
    p.run('noidTotal = 0');
    await p.w.loadMessages();
    await p.settle(); await p.settle();
    p.run(`noidTotal = 2; messagesAtNewEdge = () => true; lastDataCache.messages = { stale: true };
        const answer = authenticatedFetch;
        authenticatedFetch = async (url, options) => {
            if (url.startsWith('/api/messages/without-message-id')) await new Promise(resolve => setTimeout(resolve, 30));
            return answer(url, options);
        };`);
    await p.w.smartRefreshMessages();
    await new Promise(resolve => p.w.setTimeout(resolve, 60));
    await p.settle();
    assert.equal(p.$('#messages-noid').textContent, '+ 2 unlinked messages');
});

test('the answer for a message opened before another one is not shown', async () => {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body>
        <div id="message-modal" class="hidden"><div id="message-modal-header"></div><div id="message-modal-body"><div id="message-modal-content"></div></div></div>
        </body></html>`, { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/messages' });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    const run = source => { const s = w.document.createElement('script'); s.textContent = source; w.document.head.appendChild(s); };
    [read('i18n.js'), read('utils.js'), read('message-details.js')].forEach(run);
    run(`window.disabledFeatures = []; var release = {};
        authenticatedFetch = url => new Promise(resolve => { release[url.split('/')[3]] = data => resolve({ ok: true, json: async () => data }); });`);
    const details = (key, sender) => ({ correlation_key: key, sender, recipient: 'office@example.com', recipients: ['office@example.com'],
        recipient_count: 1, subject: null, final_status: 'delivered', is_complete: true, first_seen: '2026-10-24T10:00:00Z',
        related_deliveries: [], rspamd: null, dovecot: null, postfix: [], postfix_by_recipient: {}, netfilter: [], client: null, queue_id_reused: false });
    const first = w.viewMessageDetails('noid-1');
    const second = w.viewMessageDetails('noid-2');
    w.release['noid-2'](details('noid-2', 'second@example.com'));
    await second;
    w.release['noid-1'](details('noid-1', 'first@example.com'));
    await first;
    const header = w.document.getElementById('message-modal-header').textContent;
    assert.match(header, /second@example\.com/);
    assert.doesNotMatch(header, /first@example\.com/);

    run(`authenticatedFetch = url => new Promise(resolve => { release[url.split('/')[3]] = status => resolve({ ok: status === 200,
        status, statusText: 'Internal Server Error', json: async () => (${JSON.stringify(details('noid-4', 'fourth@example.com'))}) }); });`);
    const third = w.viewMessageDetails('noid-3');
    const fourth = w.viewMessageDetails('noid-4');
    w.release['noid-4'](200);
    await fourth;
    w.release['noid-3'](500);
    await third;
    assert.doesNotMatch(w.document.getElementById('message-modal-content').textContent, /Failed to load/);
    assert.match(w.document.getElementById('message-modal-header').textContent, /fourth@example\.com/);
});

test('the reading pane shows where the client is and no Spam Analysis tab', async () => {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body>
        <div id="message-modal" class="hidden"><div role="tablist"><button id="modal-tab-overview"></button><button id="modal-tab-spam"></button><button id="modal-tab-netfilter"></button></div>
        <div id="message-modal-header"></div><div id="message-modal-body"><div id="message-modal-content"></div></div></div>
        </body></html>`, { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/messages' });
    const w = dom.window;
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    const run = source => { const s = w.document.createElement('script'); s.textContent = source; w.document.head.appendChild(s); };
    [read('i18n.js'), read('utils.js'), read('message-details.js')].forEach(run);
    const details = (key, client) => ({ correlation_key: key, sender: 'scanner@example.com', recipient: 'office@example.com',
        recipients: ['office@example.com'], recipient_count: 1, subject: null, final_status: 'delivered', is_complete: true,
        first_seen: '2026-10-24T10:00:00Z', related_deliveries: [], rspamd: null, dovecot: null, postfix: [], postfix_by_recipient: {},
        netfilter: [], client, queue_id_reused: false });
    run(`window.disabledFeatures = []; var answer = null; authenticatedFetch = async () => ({ ok: true, json: async () => answer });
        if (typeof getFlagUrl === "undefined") window.getFlagUrl = code => "/static/flags/" + code + ".png";`);
    w.answer = details('noid-5', { ip: '192.0.2.40', host: 'unknown', user: 'scanner@example.com', country_code: 'NL',
        country_name: 'Netherlands', city: 'Amsterdam', asn: 'AS64500', asn_org: 'Example Hosting B.V.' });
    await w.viewMessageDetails('noid-5');
    const content = w.document.getElementById('message-modal-content').textContent;
    assert.match(content, /192\.0\.2\.40/);
    assert.match(content, /Netherlands, Amsterdam/);
    assert.match(content, /Example Hosting B\.V\./);
    assert.equal(w.document.getElementById('modal-tab-spam').style.display, 'none');
    w.answer = { ...details('k1', null), message_id: '<m1@example.com>', rspamd: { score: 1, required_score: 15, action: 'no action', is_spam: false, symbols: {} } };
    await w.viewMessageDetails('k1');
    assert.equal(w.document.getElementById('modal-tab-spam').style.display, '');
});
