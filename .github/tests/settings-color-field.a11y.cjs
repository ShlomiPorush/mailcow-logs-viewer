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

const DARK_DEFAULTS = {
    color_dark_page: '#080A0A', color_dark_content: '#0E1110', color_dark_panels: '#171B19',
    color_dark_lines: '#262C29', color_dark_text: '#F2F5F3', color_dark_secondary_text: '#97A29C',
};
const DEFAULTS = {
    color_light_page: '#F4F6F5', color_light_content: '#FFFFFF', color_light_panels: '#F4F6F5',
    color_light_lines: '#E3E7E5', color_light_text: '#111814', color_light_secondary_text: '#5E6863', ...DARK_DEFAULTS,
};
const NAVY = ['#0B1120', '#111827', '#1F2937', '#374151', '#F3F4F6', '#9CA3AF'];

function palettes(changed = {}, locked = []) {
    const dom = new JSDOM('<!doctype html><html lang="en"><head><title>t</title><style id="theme-colors">html.dark{--ui-page:#123456;}</style></head><body><form id="f"></form></body></html>',
        { runScripts: 'dangerously', url: 'https://logs.example.com/settings' });
    const w = dom.window;
    const script = w.document.createElement('script');
    script.textContent = `${read('i18n.js')}\n${read('utils.js')}\n${read('settings.js')}\n${axe}`;
    w.document.head.appendChild(script);
    const config = { ...DARK_DEFAULTS, ...changed };
    const keys = Object.keys(DARK_DEFAULTS);
    const form = w.document.getElementById('f');
    form.innerHTML = '<div class="ui-set-grid">' + w.settingsPalettePicker('dark', 'Dark colors', config, new Set(locked), DARK_DEFAULTS) +
        keys.map(key => w.renderSettingsEditField(key, config[key], [], '', locked.includes(key), DARK_DEFAULTS[key])).join('') + '</div>';
    form.querySelectorAll('.ui-set-palette').forEach(w.settingsShowPaletteFields);
    form.addEventListener('input', w.settingsFollowColor);
    const card = id => form.querySelector(`#palette-dark-${id}`).closest('.ui-set-choice-opt');
    const values = () => keys.map(key => form.elements[key].value);
    const shown = () => keys.filter(key => !form.elements[key].closest('.ui-set-field').hidden);
    const picked = () => form.querySelector('input[name="palette-dark"]:checked').value;
    return { w, form, card, values, shown, picked };
}

test('the default colors pick the first palette and hide the color fields', () => {
    const p = palettes();
    assert.equal(p.picked(), 'black');
    assert.deepEqual(p.shown(), []);
});

test('picking a palette fills the six colors as an edit and keeps the fields hidden', () => {
    const p = palettes();
    let edits = 0;
    p.form.addEventListener('input', () => edits++);
    p.card('navy').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    assert.equal(p.picked(), 'navy');
    assert.ok(p.card('navy').classList.contains('is-picked'));
    assert.ok(!p.card('black').classList.contains('is-picked'));
    assert.deepEqual(p.values(), NAVY);
    assert.deepEqual(p.shown(), []);
    assert.equal(edits, 6);
});

test('a palette clears the error of a color that failed to save', () => {
    const p = palettes();
    p.card('custom').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    p.form.elements.color_dark_page.value = '#12';
    assert.equal(p.w.settingsCheckFields(p.form, new Map(), el => el.value), false);
    assert.equal(p.form.elements.color_dark_page.getAttribute('aria-invalid'), 'true');
    p.card('navy').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    assert.equal(p.form.elements.color_dark_page.hasAttribute('aria-invalid'), false);
    assert.equal(p.form.querySelector('.ui-set-invalid'), null);
});

test('Custom opens the fields with the colors already chosen', () => {
    const p = palettes();
    p.card('navy').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    p.card('custom').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    assert.equal(p.picked(), 'custom');
    assert.deepEqual(p.values(), NAVY);
    assert.equal(p.shown().length, 6);
});

test('saved colors that match no palette open Custom', () => {
    const p = palettes({ color_dark_lines: '#445566' });
    assert.equal(p.picked(), 'custom');
    assert.equal(p.shown().length, 6);
});

test('colors set by the environment show their fields and lock the palettes', () => {
    const p = palettes({}, ['color_dark_text']);
    assert.equal(p.picked(), 'black');
    assert.equal(p.shown().length, 6);
    assert.ok(Array.from(p.form.querySelectorAll('input[name="palette-dark"]')).every(radio => radio.disabled));
});

test('the preview builds the same rule as the server', () => {
    const p = palettes();
    const css = changed => p.w.settingsThemeCss(key => ({ ...DEFAULTS, ...changed })[key], DEFAULTS);
    assert.equal(css({}), '');
    assert.equal(css({ color_dark_lines: '#445566' }), 'html.dark{--ui-page:#080A0A;--ui-line:#445566;}');
    assert.equal(css({ color_dark_lines: '#4455' }), null);
});

test('the preview replaces the saved colors on the page and an unfinished color leaves it alone', () => {
    const p = palettes();
    const style = () => p.w.document.getElementById('theme-colors').textContent;
    const preview = () => p.w.settingsPreviewColors(key => p.form.elements[key] ? p.form.elements[key].value : DEFAULTS[key], DEFAULTS);
    preview();
    assert.equal(style(), '');
    p.card('navy').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    preview();
    assert.ok(style().startsWith('html.dark{--ui-page:#0B1120;'));
    p.form.elements.color_dark_page.value = '#12';
    preview();
    assert.ok(style().startsWith('html.dark{--ui-page:#0B1120;'));
    assert.equal(p.w.document.querySelectorAll('#theme-colors').length, 1);
});

test('search finds a color by its key and falls back to its palettes', () => {
    const p = palettes();
    const hit = p.w.settingsSearchIndex().find(item => item.key === 'color_dark_lines');
    assert.equal(hit.target, 'palette-dark');
    const target = p.form.querySelector('#setting-palette-dark');
    assert.equal(target.type, 'hidden');
    assert.equal(target.closest('.ui-set-field').querySelector('[data-search-focus]').id, 'palette-dark-black');
    p.card('navy').dispatchEvent(new p.w.MouseEvent('click', { bubbles: true }));
    assert.deepEqual(Array.from(p.form.querySelectorAll('[data-search-focus]'), el => el.id), ['palette-dark-navy']);
});

test('the palettes have no accessibility violations', async () => {
    const p = palettes();
    const result = await p.w.axe.run(p.form, { rules: { 'color-contrast': { enabled: false } } });
    assert.deepEqual(Array.from(result.violations, v => v.id), []);
});
