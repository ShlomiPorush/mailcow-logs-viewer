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

function load(language) {
    const context = vm.createContext({
        document: stub(), window: { matchMedia: () => ({ matches: false }), addEventListener() {} }, localStorage: language ? { getItem: key => key === "mailcow.viewer.language" ? language : null, setItem() {}, removeItem() {} } : stub(),
        sessionStorage: stub(), navigator: stub(), location: stub(), console: { log() {}, error() {}, warn() {} },
        setTimeout() {}, setInterval() {}, clearTimeout() {}, URLSearchParams, Intl,
    });
    if (language) for (const code of ['en', 'ru']) vm.runInContext(fs.readFileSync(path.join(frontend, 'i18n', code + '.js'), 'utf8'), context);
    for (const file of ['utils.js', 'app.js', 'settings.js']) {
        vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    }
    return context;
}

const render = (c, key, value) => vm.runInContext(
    `renderSettingsEditField(${JSON.stringify(key)}, ${JSON.stringify(value)}, SETTINGS_SENSITIVE_KEYS, '', false, '')`, c);

test('Log level is a list, and shows the level that runs', () => {
    const c = load();
    assert.deepEqual([...vm.runInContext('SETTINGS_FIELD_OPTIONS.log_level.map(o => o.value)', c)],
        ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']);
    assert.match(render(c, 'log_level', 'ERROR'), /<select id="edit-log_level"[^>]*>[\s\S]*<option value="ERROR" selected>/);
    assert.match(render(c, 'log_level', 'info'), /<option value="INFO" selected>/);
    for (const stored of ['verbose', '', null]) {
        const html = render(c, 'log_level', stored);
        assert.match(html, /<option value="WARNING" selected>/, String(stored));
        assert.equal((html.match(/ selected>/g) || []).length, 1);
    }
});

test('the session signing key has Generate, empty or stored, and no other secret has it', () => {
    const c = load();
    assert.match(render(c, 'session_secret_key', ''), /onclick="settingsGenerateSecret\(this\)">Generate</);
    assert.match(render(c, 'session_secret_key', '********'), /onclick="settingsGenerateSecret\(this\)">Generate</);
    assert.doesNotMatch(render(c, 'auth_password', ''), /settingsGenerateSecret/);
});

function field() {
    const input = { type: 'password', value: '', events: [], dispatchEvent(e) { this.events.push(e.type); }, focus() {} };
    return { input, btn: { closest: () => ({ querySelector: sel => (sel === 'input[type="password"]' ? input : null) }) } };
}

test('Generate fills a new random key of 64 hex characters', () => {
    const c = load();
    c.crypto = require('node:crypto').webcrypto;
    c.Event = class { constructor(type) { this.type = type; } };
    const a = field(); const b = field();
    c.settingsGenerateSecret(a.btn);
    c.settingsGenerateSecret(b.btn);
    assert.match(a.input.value, /^[0-9a-f]{64}$/);
    assert.notEqual(a.input.value, b.input.value);
    assert.deepEqual(a.input.events, ['input']);
});

test('Remove of the Basic Auth password is off while Basic Auth is on', () => {
    const c = load();
    assert.match(render(c, 'auth_password', '********'), /onclick="settingsRemoveSecret\(this\)" data-needs-basic-off>Remove</);
    assert.doesNotMatch(render(c, 'smtp_password', '********'), /data-needs-basic-off/);

    const removing = { value: false };
    const btn = { disabled: false, title: '', closest: sel => (sel === '.is-removing' && removing.value ? {} : null) };
    const basic = { type: 'checkbox', checked: true };
    const hidden = new Set(['hidden']);
    const note = { classList: { toggle: (name, force) => (force ? hidden.add(name) : hidden.delete(name)) } };
    const parts = { '[data-needs-basic-off]': btn, '#edit-basic_auth_enabled': basic, '[data-remove-note]': note };
    const root = { querySelector: sel => parts[sel] || null };
    assert.match(render(c, 'auth_password', '********'), /<small class="ui-muted hidden" data-remove-note>Turn off Basic Auth to remove the password\.<\/small>/);
    let taken = 0;
    c.settingsRemoveSecret = () => { taken += 1; removing.value = false; };

    c.settingsLockPasswordRemove(root);
    assert.equal(btn.disabled, true);
    assert.match(btn.title, /Basic Auth/);
    assert.equal(hidden.has('hidden'), false);

    basic.checked = false;
    c.settingsLockPasswordRemove(root);
    assert.equal(btn.disabled, false);
    assert.equal(btn.title, '');
    assert.equal(hidden.has('hidden'), true);

    removing.value = true;
    basic.checked = true;
    c.settingsLockPasswordRemove(root);
    assert.equal(taken, 1);
    assert.equal(btn.disabled, true);

    basic.checked = false;
    c.settingsLockPasswordRemove(root, true);
    assert.equal(btn.disabled, true);
    assert.match(btn.title, /AUTH_ENABLED/);
    assert.equal(hidden.has('hidden'), false);
    c.settingsLockPasswordRemove(root, false);
    assert.equal(btn.disabled, false);
});

test('Message linking is a section of Fetch, and has no section of its own', () => {
    const c = load();
    const tabs = vm.runInContext('SETTINGS_EDIT_TABS', c);
    assert.ok(!tabs.some(t => t.id === 'correlation'));
    const fetch = tabs.find(t => t.id === 'fetch');
    assert.ok(fetch.groups.some(g => g.keys.includes('max_correlation_age_minutes') && g.keys.includes('correlation_check_interval')));
    assert.ok(!vm.runInContext('SETTINGS_TAB_GROUPS', c).some(g => g.tabs.includes('correlation')));
});

test('Failures to ignore start closed and say what the app ignores', () => {
    const c = load();
    const html = vm.runInContext(`settingsBounceCodes('hard', { suppression_hard_bounce_excluded_codes: '5.2.1', suppression_hard_bounce_standard_codes: true },
        new Set(), { suppression_hard_bounce_excluded_codes: '', suppression_hard_bounce_standard_codes: true })`, c);
    assert.match(html, /<details class="ui-collapse ui-set-codes-fold"><summary>/);
    assert.doesNotMatch(html, /<details class="ui-collapse ui-set-codes-fold" open/);
    assert.match(html, /<input type="hidden" id="edit-suppression_hard_bounce_excluded_codes"[^>]*><\/div><\/details><button type="button" class="ui-set-clear is-reset"/);
    const says = (standard, count) => c.settingsCodesSummary(standard, count);
    assert.equal(says(true, 0), 'The app ignores problems like a full mailbox.');
    assert.equal(says(true, 1), 'The app ignores problems like a full mailbox, plus failures with 1 code you added.');
    assert.equal(says(true, 2), 'The app ignores problems like a full mailbox, plus failures with 2 codes you added.');
    assert.equal(says(false, 1), 'The app ignores failures with 1 chosen code.');
    assert.equal(says(false, 3), 'The app ignores failures with 3 chosen codes.');
    assert.equal(says(false, 0), says(null, 0));
});

test('search and the save check open a closed area to reach its field', () => {
    for (const file of ['search.js', 'settings.js']) {
        const code = fs.readFileSync(path.join(frontend, file), 'utf8');
        assert.match(code, /closest\('details:not\(\[open\]\)'\); fold; fold = fold\.parentElement\.closest\('details:not\(\[open\]\)'\)\) fold\.open = true;/, file);
    }
});

test('search finds the exception lists by their name on the screen and focuses where a code is typed', () => {
    const c = load();
    assert.equal(c.settingsFieldLabel('suppression_hard_bounce_excluded_codes'), 'Other permanent failures to ignore');
    assert.equal(c.settingsFieldLabel('suppression_soft_bounce_excluded_codes'), 'Other temporary failures to ignore');
    const html = vm.runInContext(`settingsBounceCodes('soft', { suppression_soft_bounce_excluded_codes: '', suppression_soft_bounce_standard_codes: true },
        new Set(), { suppression_soft_bounce_excluded_codes: '', suppression_soft_bounce_standard_codes: true })`, c);
    assert.match(html, /<input type="text" class="ui-input" id="codes-soft-other" data-search-focus/);
    assert.match(html, />Other temporary failures to ignore<\/span>/);
    assert.match(fs.readFileSync(path.join(frontend, 'search.js'), 'utf8'), /row\(el\)\.querySelector\('\[data-search-focus\]:not\(\[disabled\]\)'\)/);
});

test('each failure Action has an "i" that says which mail is deleted, and the permanent choice has no hint under it', () => {
    const c = load();
    for (const kind of ['hard', 'soft']) {
        const html = vm.runInContext(`settingsBounceChoice(${JSON.stringify(kind)}, { suppression_hard_bounce_action: 'suppress', suppression_soft_bounce_action: 'count' }, new Set(), {})`, c);
        const name = kind === 'hard' ? 'Permanent' : 'Temporary';
        assert.match(html, new RegExp(`>Action</span>\\s*<span class="ui-field-help"[^>]*aria-label="More about ${name} delivery failure action"`), kind);
        assert.match(html, /Deleting mail does not tell the person who sent it\./, kind);
    }
    const suppress = vm.runInContext("SETTINGS_FIELD_OPTIONS.suppression_hard_bounce_action.find(o => o.value === 'suppress')", c);
    assert.equal(suppress.hint, undefined);
});

test('Russian bounce settings preserve the read-write and Rspamd dependency flags', () => {
    const c = load('ru');
    assert.equal(vm.runInContext('i18n.language()', c), 'ru');
    assert.equal(vm.runInContext('i18n.t("Dashboard")', c), 'Обзор');
    assert.equal(vm.runInContext('SETTINGS_SOFT_BOUNCE_QUEUE.needs', c), 'rw sync');
    for (const [kind, expected] of [
        ['hard', ['logs rw-queue sync', 'logs rw-queue', '']],
        ['soft', ['rw sync', 'rw', 'logs sync', 'logs sync', '']]
    ]) {
        const html = vm.runInContext(`settingsBounceChoice(${JSON.stringify(kind)}, { suppression_hard_bounce_action: 'suppress', suppression_soft_bounce_action: 'count' }, new Set(), {})`, c);
        assert.deepEqual([...html.matchAll(/data-needs="([^"]*)"/g)].map(m => m[1]), expected, kind);
        assert.equal((html.match(/data-sync-need hidden/g) || []).length, kind === 'hard' ? 1 : 3);
    }
    for (const key of ['rw sync', 'logs rw-queue sync', 'logs rw-queue', 'logs sync']) {
        assert.equal(vm.runInContext(`i18n.t(${JSON.stringify(key)})`, c), key);
    }
});

test('Russian default sort uses the translated header without changing the technical default', () => {
    const c = load('ru');
    const header = { dataset: {}, textContent: vm.runInContext('i18n.t("Held")', c) };
    const table = { dataset: { sortDefault: 'Held:desc' } };
    const result = c.uiSortDefault(table, [header]);
    assert.equal(result?.cell, header);
    assert.equal(result?.dir, -1);
    assert.equal(table.dataset.sortDefault, 'Held:desc');
});

test('Russian grouped numbers sort by their complete numeric value', () => {
    const c = load('ru');
    const cell = text => ({ cloneNode: () => ({ textContent: text, querySelectorAll: () => [] }) });
    for (const n of [999, 1234, 1234567]) {
        assert.equal(c.uiSortValue(cell(n.toLocaleString('ru'))).n, n);
    }
    assert.equal(c.uiSortValue(cell('1\u00a0234,5')).n, 1234.5);
    assert.equal(c.uiSortValue(cell('1\u202f234')).n, 1234);
    assert.equal(load().uiSortValue(cell('1,234')).n, 1234);
});
