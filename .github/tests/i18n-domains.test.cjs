const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const frontend = path.join(__dirname, '../../frontend');
const PAYLOAD = '<img src=x onerror=alert(1)>';

function stub() {
    const fn = function () { return proxy; };
    const proxy = new Proxy(fn, {
        get: (_, key) => (key === Symbol.toPrimitive ? () => '' : key === 'length' ? 0 : proxy),
        apply: () => proxy,
        construct: () => proxy,
    });
    return proxy;
}

function load(lang, catalog) {
    const block = { textContent: JSON.stringify(catalog) };
    const root = { lang, dataset: {}, style: { setProperty() {} } };
    const document = new Proxy(stub(), {
        get: (_, key) => (key === 'documentElement' ? root
            : key === 'getElementById' ? id => (id === 'i18n-catalog' ? block : null)
                : key === 'body' ? null : stub()),
    });
    const context = vm.createContext({
        document, window: {}, localStorage: stub(), navigator: stub(), location: stub(),
        console: { log() {}, error() {}, warn() {} }, setTimeout() {}, setInterval() {}, appTimezone: 'UTC', Intl,
    });
    for (const file of ['i18n.js', 'utils.js', 'domains.js']) vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    return context;
}

const domain = name => ({
    domain_name: name, active: true, dns_checks: {}, bytes_total: 0, mboxes_in_domain: 1, aliases_in_domain: 0,
    max_num_mboxes_for_domain: 10, mboxes_left: 9, max_num_aliases_for_domain: 10, aliases_left: 10, msgs_total: 0,
});

function countBadge(html) {
    const match = html.match(/<span id="domain-count-badge" class="ui-count">([\s\S]*?)<\/span>/);
    assert.ok(match, 'the list shows its count badge');
    return match[1];
}

test('a translated plural in the domain count badge is shown as text', () => {
    const context = load('de', { 'domain|domains': { one: PAYLOAD, other: PAYLOAD } });
    const container = { innerHTML: '' };
    context.renderDomains(container, { domains: [domain('a.example'), domain('b.example')], total: 2, active: 2 });
    const badge = countBadge(container.innerHTML);
    assert.equal(badge, '2 &lt;img src=x onerror=alert(1)&gt;');
    assert.doesNotMatch(container.innerHTML, /<img/);
});

test('in English the domain count badge reads as before', () => {
    const context = load('en', { 'domain|domains': { one: PAYLOAD, other: PAYLOAD } });
    const container = { innerHTML: '' };
    context.renderDomains(container, { domains: [domain('a.example')], total: 1, active: 1 });
    assert.equal(countBadge(container.innerHTML), '1 domain');
});
