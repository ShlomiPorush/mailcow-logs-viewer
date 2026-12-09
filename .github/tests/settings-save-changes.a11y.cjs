const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { loadI18n } = require('./browser-i18n.cjs');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

function page() {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title></head><body><form id="f">
        <input type="checkbox" name="basic_auth_enabled" checked>
        <input type="checkbox" name="oauth2_enabled">
        <input type="text" name="app_title" value="Mail">
        <input type="number" name="fetch_interval" value="60">
        <input type="password" name="smtp_password" value="********">
        <input type="text" name="oauth2_redirect_uri" value="" disabled>
    </form></body></html>`, { runScripts: 'dangerously', url: 'https://logs.example.com/settings' });
    const w = dom.window;
    loadI18n(w);
    const script = w.document.createElement('script');
    script.textContent = read('settings.js');
    w.document.head.appendChild(script);
    const form = w.document.getElementById('f');
    const fieldValue = el => el.type === 'checkbox' ? String(el.checked) : el.value;
    const initialValues = new Map();
    form.querySelectorAll('[name]').forEach(el => initialValues.set(el.name, fieldValue(el)));
    const config = { basic_auth_enabled: true, oauth2_enabled: false, app_title: 'Mail', fetch_interval: 60,
        smtp_password: '********', oauth2_redirect_uri: '' };
    const changed = () => ({ ...w.settingsChangedValues(form, config, initialValues, fieldValue) });
    return { form, changed };
}

test('a save sends only the fields changed since the form loaded', () => {
    const p = page();
    assert.deepEqual(p.changed(), {}, 'nothing changed, nothing sent');
    p.form.elements.app_title.value = 'Logs';
    p.form.elements.oauth2_enabled.checked = true;
    p.form.elements.fetch_interval.value = '30';
    assert.deepEqual(p.changed(), { app_title: 'Logs', oauth2_enabled: true, fetch_interval: 30 });
});

test('a field changed back to its loaded value is not sent', () => {
    const p = page();
    p.form.elements.basic_auth_enabled.checked = false;
    p.form.elements.basic_auth_enabled.checked = true;
    assert.deepEqual(p.changed(), {});
});

test('a masked secret is never sent, a new one is', () => {
    const p = page();
    p.form.elements.smtp_password.value = '';
    assert.deepEqual(p.changed(), { smtp_password: '' });
    p.form.elements.smtp_password.value = '********';
    assert.deepEqual(p.changed(), {});
});

test('the sign-in test opens when OAuth2 becomes or stays the only way in', () => {
    const w = new JSDOM('<!doctype html><html><head></head><body></body></html>', { runScripts: 'dangerously' }).window;
    loadI18n(w);
    const script = w.document.createElement('script');
    script.textContent = read('settings.js');
    w.document.head.appendChild(script);
    const data = (config, extra = {}) => ({ editable_config: config, configuration: config, env_locked_keys: [], ...extra });
    const both = data({ basic_auth_enabled: true, oauth2_enabled: true, auth_username: 'admin' });
    const only = data({ basic_auth_enabled: false, oauth2_enabled: true, auth_username: 'admin' });
    const basicOnly = data({ basic_auth_enabled: true, oauth2_enabled: false, auth_username: 'admin' });
    const needs = (payload, d) => w.settingsNeedsSignInTest(payload, d);
    assert.equal(needs({ oauth2_enabled: true }, basicOnly), true, 'turning OAuth2 on');
    assert.equal(needs({ basic_auth_enabled: false }, both), true, 'turning Basic Auth off');
    assert.equal(needs({ oauth2_client_id: 'new' }, only), true, 'changing the provider while it is the only way in');
    assert.equal(needs({ oauth2_client_id: 'new' }, both), false, 'Basic Auth still lets the built-in admin in');
    assert.equal(needs({ app_title: 'Logs' }, only), false);
    assert.equal(needs({ basic_auth_enabled: false }, data({ basic_auth_enabled: true, oauth2_enabled: true, auth_username: 'admin' }, { legacy_auth_enabled: true })), false);
    assert.equal(needs({ oauth2_client_id: 'new' }, data({ basic_auth_enabled: true, oauth2_enabled: true, auth_username: 'ad:min' })), true, 'a built-in admin name Basic Auth cannot use');
    assert.equal(needs({ auth_username: 'ad:min' }, both), true, 'renaming the built-in admin to a name Basic Auth cannot use');
    assert.equal(needs({ basic_auth_enabled: false }, data({ basic_auth_enabled: true, oauth2_enabled: true, auth_username: 'admin' }, { env_locked_keys: ['basic_auth_enabled'] })), false);
});
