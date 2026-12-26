const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));
const axe = fs.readFileSync(path.join(modules, 'axe-core', 'axe.min.js'), 'utf8');

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

function field(value, locked = false) {
    const dom = new JSDOM('<!doctype html><html lang="en"><head><title>t</title></head><body><form id="f"></form></body></html>',
        { runScripts: 'dangerously', url: 'https://logs.example.com/settings' });
    const w = dom.window;
    const script = w.document.createElement('script');
    script.textContent = `${read('i18n.js')}\n${read('utils.js')}\n${read('settings.js')}\n${axe}`;
    w.document.head.appendChild(script);
    const form = w.document.getElementById('f');
    form.innerHTML = w.renderSettingsEditField('color_dark_page', value, [], '', locked, '#080A0A');
    form.addEventListener('input', w.settingsFollowColor);
    return { w, form, text: form.elements.color_dark_page, swatch: form.querySelector('input[type="color"]') };
}

test('picking a color writes it into the field and counts as an edit', () => {
    const f = field('#080A0A');
    let edits = 0;
    f.form.addEventListener('input', event => { if (event.target === f.text) edits++; });
    f.swatch.value = '#aabbcc';
    f.swatch.dispatchEvent(new f.w.Event('input', { bubbles: true }));
    assert.equal(f.text.value, '#AABBCC');
    assert.equal(edits, 1);
});

test('a typed color moves the swatch, a typed mistake leaves it and is invalid', () => {
    const f = field('#080A0A');
    f.text.value = '#123456';
    f.text.dispatchEvent(new f.w.Event('input', { bubbles: true }));
    assert.equal(f.swatch.value, '#123456');
    f.text.value = 'blue';
    f.text.dispatchEvent(new f.w.Event('input', { bubbles: true }));
    assert.equal(f.swatch.value, '#123456');
    assert.equal(f.text.checkValidity(), false);
});

test('a changed color offers its default and a reset moves the swatch back', () => {
    const f = field('#111827');
    const reset = f.form.querySelector('.settings-clear-btn');
    assert.equal(reset.dataset.default, '#080A0A');
    f.text.value = reset.dataset.default;
    f.w.settingsShowColor(f.text);
    assert.equal(f.swatch.value, '#080a0a');
});

test('a color set by the environment cannot be edited', () => {
    const f = field('#111827', true);
    assert.equal(f.text.disabled, true);
    assert.equal(f.swatch.disabled, true);
    assert.equal(f.form.querySelector('.settings-clear-btn'), null);
});

test('the color field has no accessibility violations and its swatch names the theme', async () => {
    const f = field('#111827');
    assert.equal(f.swatch.getAttribute('aria-label'), 'Dark colors, Page background');
    const result = await f.w.axe.run(f.form, { rules: { 'color-contrast': { enabled: false } } });
    assert.deepEqual(Array.from(result.violations, v => v.id), []);
});
