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

function loadPage() {
    const elements = {};
    const element = () => {
        const classes = new Set();
        return {
            innerHTML: '', textContent: '', value: '', style: {}, remove() {}, focus() {},
            classList: {
                toggle: (name, on) => { (on === undefined ? !classes.has(name) : on) ? classes.add(name) : classes.delete(name); },
                add: name => classes.add(name), remove: name => classes.delete(name), contains: name => classes.has(name),
            },
        };
    };
    const document = new Proxy(stub(), {
        get: (target, key) => key === 'getElementById' ? id => (elements[id] = elements[id] || element()) : stub(),
    });
    const base = stub();
    const window = new Proxy({}, { get: (_, key) => key === 'matchMedia' ? () => ({ matches: false, addEventListener() {} }) : base[key] });
    const context = vm.createContext({
        document, window, localStorage: stub(), navigator: stub(), location: stub(), IntersectionObserver: function () { return stub(); },
        console: { log() {}, error() {}, warn() {} }, setTimeout() {}, setInterval() {}, appTimezone: 'UTC', URLSearchParams,
    });
    for (const file of ['i18n.js', 'utils.js', 'spam_filter.js']) vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    context.uiFilterBarSync = () => {};
    return { context, elements, hidden: id => elements[id] && elements[id].classList.contains('hidden') };
}

const STATE = on => ({ sync_on: on, active_count: 0, list_count: 0, pending_count: 0, writable: true, readable: on, reason: null });

const ROW = { id: 7, email: 'kept@example.test', reason: 'manual', source: 'manual', active: true, synced_to_rspamd: true,
    bounce_count: 0, hard_bounce_count: 0, soft_bounce_count: 0, expires_at: null, created_at: '2026-11-01T10:00:00Z' };

function answering(page, on) {
    const asked = [];
    page.context.authenticatedFetch = async url => {
        asked.push(url);
        return { ok: true, json: async () => (url.startsWith('/api/suppressions/rspamd/state') ? STATE(on()) : { items: [ROW], total: 1, total_pages: 1, sync_on: on() }) };
    };
    return asked;
}

const readOnly = page => page.elements['outbound-tab-suppressions'].classList.contains('ui-no-act-outbound');

const settle = () => new Promise(resolve => setImmediate(resolve));

test('with the sync off the page shows the kept list read-only', async () => {
    const page = loadPage();
    const asked = answering(page, () => false);
    await page.context.loadSuppressions(1);
    await settle();
    assert.ok(asked.some(url => url.startsWith('/api/suppressions?')), 'the kept list is shown');
    assert.equal(page.hidden('suppression-off-note'), false);
    assert.match(page.elements['suppression-off-note'].innerHTML, /this list cannot be changed and does not reach Rspamd\. Blocks already in Rspamd stay\./);
    assert.notEqual(page.hidden('suppression-list-card'), true);
    assert.equal(page.hidden('suppression-stats'), true);
    assert.equal(readOnly(page), true, 'Add, Import and the row buttons are hidden');
    const list = page.elements['suppression-list'].innerHTML;
    assert.match(list, /title="Sync with Rspamd is off">Off</);
    assert.doesNotMatch(list, /Synced|Pending/);
    assert.match(list, /Block details/);
});

test('the list answer alone draws the rows read-only, also when the sync state cannot be read', async () => {
    const page = loadPage();
    page.context.authenticatedFetch = async url => (url.startsWith('/api/suppressions/rspamd/state')
        ? { ok: false, json: async () => ({}) }
        : { ok: true, json: async () => ({ items: [ROW], total: 1, total_pages: 1, sync_on: false }) });
    await page.context.loadSuppressions(1);
    assert.equal(readOnly(page), true);
    assert.match(page.elements['suppression-list'].innerHTML, /title="Sync with Rspamd is off">Off</);
    assert.doesNotMatch(page.elements['suppression-list'].innerHTML, /Synced/);
});

test('a sync state answer that disagrees with the shown list leaves the buttons as the list says', async () => {
    const page = loadPage();
    let asks = 0;
    page.context.authenticatedFetch = async url => {
        asks += 1;
        return url.startsWith('/api/suppressions/rspamd/state')
            ? { ok: true, json: async () => STATE(true) }
            : { ok: true, json: async () => ({ items: [ROW], total: 1, total_pages: 1, sync_on: false }) };
    };
    await page.context.loadSuppressions(1);
    await settle();
    await page.context.loadSuppressionSyncNote();
    await settle();
    assert.equal(readOnly(page), true);
    assert.ok(asks <= 3, 'no reload loop');
});

test('turned on again, the list can be changed and shows its sync state', async () => {
    const page = loadPage();
    let on = false;
    const asked = answering(page, () => on);
    await page.context.loadSuppressions(1);
    await settle();
    assert.equal(readOnly(page), true);
    on = true;
    asked.length = 0;
    await page.context.loadSuppressionSyncNote();
    await settle();
    assert.equal(readOnly(page), false);
    assert.equal(page.hidden('suppression-off-note'), true);
    assert.ok(asked.some(url => url.startsWith('/api/suppressions?')), 'the list loads again');
    assert.match(page.elements['suppression-list'].innerHTML, /Synced/);
});

function loadSettings() {
    const document = new Proxy(stub(), { get: (target, key) => stub() });
    const base = stub();
    const window = new Proxy({}, { get: (_, key) => key === 'matchMedia' ? () => ({ matches: false, addEventListener() {} }) : base[key] });
    const context = vm.createContext({
        document, window, localStorage: stub(), sessionStorage: stub(), navigator: stub(), location: stub(),
        console: { log() {}, error() {}, warn() {} }, setTimeout() {}, setInterval() {}, appTimezone: 'UTC',
    });
    for (const file of ['i18n.js', 'utils.js', 'settings.js']) vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    return context;
}

test('turning Suppressions off removes the Rspamd blocks the same way and keeps the list', async () => {
    const context = loadSettings();
    const asked = [];
    context.authenticatedFetch = async (url, options) => {
        asked.push([url, options && options.body]);
        return { ok: true, json: async () => ({ removed_blocks: 2 }) };
    };
    const [text, kind] = await context.settingsRspamdAfterSave({ action: 'remove', feature_off: true }, { rspamd_off_transition: 'T2' });
    assert.deepEqual(asked, [['/api/suppressions/rspamd/clear', JSON.stringify({ transition: 'T2' })]]);
    assert.equal(kind, 'success');
    assert.equal(text, 'Suppressions are off. Removed 2 app blocks from Rspamd.');
    assert.equal((await context.settingsRspamdAfterSave({ action: 'keep', feature_off: true }, {}))[0], 'Suppressions are off. Existing Rspamd blocks were kept.');
});

test('Remove runs only with the token of the save that turned the sync off', async () => {
    const context = loadSettings();
    const asked = [];
    context.authenticatedFetch = async (url, options) => {
        asked.push([url, options && options.body]);
        return { ok: true, json: async () => ({ removed_blocks: 3 }) };
    };
    const [text, kind] = await context.settingsRspamdAfterSave({ action: 'remove' }, { rspamd_off_transition: null });
    assert.equal(asked.length, 0, 'nothing is removed');
    assert.equal(kind, 'error');
    assert.match(text, /Another window already turned Sync with Rspamd off\. No Rspamd blocks were removed by this save\./);
    const [done] = await context.settingsRspamdAfterSave({ action: 'remove' }, { rspamd_off_transition: 'T1' });
    assert.deepEqual(asked, [['/api/suppressions/rspamd/clear', JSON.stringify({ transition: 'T1' })]]);
    assert.match(done, /Removed 3 app blocks from Rspamd/);
});

test('the Suppressions buttons start hidden until a list answer says the sync is on', () => {
    const html = fs.readFileSync(path.join(frontend, 'index.html'), 'utf8');
    assert.match(html, /id="outbound-tab-suppressions" class="[^"]*\bui-no-act-outbound\b/);
});
