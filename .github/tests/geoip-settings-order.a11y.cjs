const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || path.join(__dirname, 'node_modules');
const { JSDOM } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');
const PAGE = new JSDOM(read('index.html')).window.document;
PAGE.querySelectorAll('script').forEach(el => el.remove());
const BODY = PAGE.body.innerHTML;
const SCRIPTS = [...read('index.html').matchAll(/src="\/static\/([a-z0-9_-]+\.js)/g)].map(m => m[1]).filter(name => name !== 'session-guard.js');

function settingsPage(source, editable = true) {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body>${BODY}</body></html>`,
        { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/settings' });
    const w = dom.window;
    w.Element.prototype.scrollIntoView = function () {};
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    const run = code => { const s = w.document.createElement('script'); s.textContent = code; w.document.head.appendChild(s); };
    SCRIPTS.forEach(name => run(read(name)));
    run(`authenticatedFetch = () => Promise.resolve({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ data: [], items: [] }), clone() { return this; } });
        uiMayAct = () => true;
        checkAuthentication = async () => false;`);
    const content = w.document.createElement('div');
    w.document.body.appendChild(content);
    w.testContent = content;
    w.testData = {
        configuration: {},
        settings_edit_via_ui_enabled: editable,
        settings_migrated: true,
        editable_config: { geoip_source: source, maxmind_account_id: '', maxmind_license_key: '' },
        geoip_configuration: { enabled: source !== 'off', db_valid: source === 'off' ? null : true, databases: { source } },
    };
    w.eval('renderSettings(window.testContent, window.testData)');
    return { w, content };
}

const shownGroups = content => [...content.querySelectorAll('#settings-tab-panel-geoip .ui-set-group')]
    .filter(group => !group.hidden)
    .map(group => group.querySelector('.ui-set-group-title').textContent);

test('the GeoIP tab shows the source, then the status, then the credentials', () => {
    assert.deepEqual(shownGroups(settingsPage('maxmind').content), ['Source', 'Status', 'Credentials']);
    assert.deepEqual(shownGroups(settingsPage('ip2location').content), ['Source', 'Status']);
});

test('the GeoIP tab shows only the source when GeoIP is off', () => {
    assert.deepEqual(shownGroups(settingsPage('off').content), ['Source']);
});

test('the GeoIP status follows the picked source before saving', () => {
    const { w, content } = settingsPage('ip2location');
    const source = content.querySelector('#edit-geoip_source');
    source.value = 'off';
    source.dispatchEvent(new w.Event('change', { bubbles: true }));
    assert.deepEqual(shownGroups(content), ['Source']);
    source.value = 'maxmind';
    source.dispatchEvent(new w.Event('change', { bubbles: true }));
    assert.deepEqual(shownGroups(content), ['Source', 'Status', 'Credentials']);
});

test('the read-only settings leave the GeoIP status out when GeoIP is off', () => {
    assert.match(settingsPage('ip2location', false).content.textContent, /GeoIP status/);
    assert.doesNotMatch(settingsPage('off', false).content.textContent, /GeoIP status|MaxMind status/);
});
