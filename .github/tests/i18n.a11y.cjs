const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM, VirtualConsole } = require(path.join(modules, 'jsdom'));
const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

const CATALOG = {
    'Messages': 'Nachrichten',
    'Search messages': 'Nachrichten suchen',
    'Search...': 'Suchen...',
    'Fish & chips': 'Fisch & Pommes',
    'Close': 'Schließen',
    'Leave without saving?': 'Ohne Speichern verlassen?',
    'This is taking longer than usual.': 'Das dauert "länger" als üblich.',
};

function page(body, { lang = 'de', languages = 'en de', catalog = CATALOG, scripts = ['i18n.js'], url = 'http://localhost/', choice = '' } = {}) {
    const block = lang === 'en' ? '' : `<script type="application/json" id="i18n-catalog">${JSON.stringify(catalog).replace(/</g, '\\u003c')}</script>`;
    const reloads = [];
    const virtualConsole = new VirtualConsole();
    virtualConsole.on('jsdomError', error => {
        if (/navigation|reload/i.test(error.message)) reloads.push(error.message);
        else throw error;
    });
    const dom = new JSDOM(`<!doctype html><html lang="${lang}" data-languages="${languages}"${choice}><head><style>.hidden{display:none}</style></head><body>${body}${block}</body></html>`,
        { runScripts: 'dangerously', pretendToBeVisual: true, url, virtualConsole });
    const w = dom.window;
    w.Element.prototype.getClientRects = function () { return this.isConnected && !this.closest('.hidden') ? [{}] : []; };
    w.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
    w.run = source => {
        const script = w.document.createElement('script');
        script.textContent = source;
        w.document.body.appendChild(script);
    };
    scripts.forEach(name => w.run(read(name)));
    w.reloads = reloads;
    return w;
}

const MENU = '<button type="button" class="ui-icon-btn hidden" data-lang-menu aria-label="Language"><span data-lang-current></span></button>';
const menuItems = w => [...w.document.querySelectorAll('.ui-lang-menu button')];
const checkedCode = w => w.document.querySelector('.ui-lang-menu button[aria-current="true"]').value;
const pick = (w, code) => menuItems(w).find(item => item.value === code).click();

test('the page step translates text and labels once, keeping the spaces around them', () => {
    const w = page(`<nav><span> Messages </span><input placeholder="Search..." aria-label="Search messages" title="Not in the catalog"></nav>
        <p>Fish &amp; chips</p><p>Messages<b>Messages</b></p>`);
    const spans = w.document.querySelectorAll('span, b, p');
    assert.equal(spans[0].textContent, ' Nachrichten ');
    const input = w.document.querySelector('input');
    assert.equal(input.placeholder, 'Suchen...');
    assert.equal(input.getAttribute('aria-label'), 'Nachrichten suchen');
    assert.equal(input.title, 'Not in the catalog');
    assert.equal(spans[1].textContent, 'Fisch & Pommes');
    assert.equal(spans[2].textContent, 'NachrichtenNachrichten');
    w.run('i18n.page()');
    assert.equal(spans[0].textContent, ' Nachrichten ', 'a second run finds nothing to change');
});

test('data, code and typed text stay as they are', () => {
    const w = page(`<div translate="no"><span>Messages</span><button title="Close">Close</button></div>
        <code>Messages</code><pre>Messages</pre><textarea>Messages</textarea><script type="text/plain">Messages</script>`);
    assert.equal(w.document.querySelector('[translate="no"] span').textContent, 'Messages');
    assert.equal(w.document.querySelector('[translate="no"] button').title, 'Close');
    for (const tag of ['code', 'pre', 'textarea']) assert.equal(w.document.querySelector(tag).textContent, 'Messages');
});

test('English pages are left untouched', () => {
    const w = page('<p>Messages</p><button type="button" class="hidden" data-lang-menu></button>', { lang: 'en', languages: 'en' });
    assert.equal(w.document.querySelector('p').textContent, 'Messages');
    assert.equal(w.document.documentElement.style.getPropertyValue('--ui-slow-text'), '');
    w.run('i18n.menus()');
    assert.ok(w.document.querySelector('[data-lang-menu]').classList.contains('hidden'), 'no menu with English alone');
});

test('the slow-load message follows the language', () => {
    const w = page('<p>x</p>', { scripts: ['i18n.js', 'utils.js'] });
    assert.equal(w.document.documentElement.style.getPropertyValue('--ui-slow-text'), '"Das dauert \\"länger\\" als üblich."');
});

test('the menu lists each language under its own name, or its code when the browser has no name', () => {
    const w = page(MENU, { languages: 'en de ru zz-ZZ' });
    w.run('i18n.menus()');
    const opener = w.document.querySelector('[data-lang-menu]');
    assert.ok(!opener.classList.contains('hidden'));
    assert.deepEqual(menuItems(w).map(item => [item.value, item.textContent, item.lang, item.getAttribute('aria-current')]),
        [['en', 'English', 'en', null], ['de', 'Deutsch', 'de', 'true'], ['ru', 'Русский', 'ru', null], ['zz-ZZ', 'zz-ZZ', 'zz-ZZ', null]]);
    const menu = menuItems(w)[0].parentElement;
    assert.equal(opener.getAttribute('popovertarget'), menu.id);
    assert.equal(opener.nextElementSibling, menu, 'Tab reaches the languages right after the button');
    assert.ok(menuItems(w).every(item => item.getAttribute('popovertarget') === menu.id && item.getAttribute('popovertargetaction') === 'hide'));
    assert.equal(opener.querySelector('[data-lang-current]').textContent, 'Deutsch', 'the opener names the language in use');
});

test('choosing the language already in use changes nothing', async () => {
    const w = page(MENU);
    w.run('i18n.menus()');
    pick(w, 'de');
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.equal(w.document.cookie, '');
    assert.equal(w.reloads.length, 0);
});

test('choosing a language on the login page writes the cookie and reloads', async () => {
    const w = page(MENU);
    w.run('i18n.menus()');
    pick(w, 'en');
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.match(w.document.cookie, /(^|; )lang=en(;|$)/);
    assert.equal(w.reloads.length, 1);
});

const APP = `${MENU}<main><section id="content-dashboard" class="ui-page"><h1>Dashboard</h1></section></main>`;
function app({ answer = { ok: true }, saved = '' } = {}) {
    const w = page(APP, { lang: 'en', url: 'http://localhost/dashboard', scripts: ['i18n.js', 'utils.js', 'router.js'],
        choice: ` data-language-saved="${saved}" data-language-automatic="en"` });
    w.sent = [];
    w.fetch = (url, options) => {
        w.sent.push([options.method, url, JSON.parse(options.body)]);
        return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
    };
    w.run(`var currentTab = 'dashboard'; function switchTab(tab) { currentTab = tab; } watchOverlays(); initRouter();`);
    return w;
}
const settle = w => new Promise(resolve => w.requestAnimationFrame(() => setTimeout(resolve, 0)));
async function choose(w, code, answer) {
    const opener = w.document.querySelector('[data-lang-menu]');
    pick(w, code);
    await settle(w);
    if (answer === undefined) return opener;
    const modal = w.document.getElementById('app-confirm-modal');
    assert.ok(modal, 'unsaved changes are asked about');
    assert.equal(w.document.cookie, '', 'nothing is written before the answer');
    w.document.getElementById(answer ? 'app-confirm-ok' : 'app-confirm-cancel').click();
    await settle(w);
    return opener;
}

test('switching with unsaved changes asks once: Stay keeps the page and the menu', async () => {
    const w = app();
    w.uiUnsavedRegister('form', { count: () => 1 });
    w.document.querySelector('[data-lang-menu]').getClientRects = () => [{ width: 1, height: 1 }];
    const opener = await choose(w, 'de', false);
    assert.equal(checkedCode(w), '');
    assert.equal(opener.disabled, false);
    assert.equal(w.document.activeElement, opener, 'focus comes back to the language button, not to a closed menu');
    assert.deepEqual(w.sent, []);
    assert.equal(w.document.cookie, '');
    assert.equal(w.reloads.length, 0);
});

test('switching with unsaved changes asks once: Leave saves the choice on the server, then drops them and reloads without a second prompt', async () => {
    const w = app();
    let dropped = 0;
    w.uiUnsavedRegister('form', { count: () => 1, drop: () => { dropped++; } });
    w.uiUnsavedRegister('draft', { count: () => 1 });
    await choose(w, 'de', true);
    assert.deepEqual(w.sent, [['PUT', '/api/auth/language', { language: 'de' }]]);
    assert.equal(dropped, 1);
    assert.equal(w.document.cookie, '', 'the server decides where the choice is kept');
    assert.equal(w.reloads.length, 1);
    const unload = new w.Event('beforeunload', { cancelable: true });
    w.dispatchEvent(unload);
    assert.equal(unload.defaultPrevented, false, 'the browser does not ask a second time');
});

test('a refused save without unsaved changes leaves no claim on where the next dialog returns focus', async () => {
    const w = app({ answer: { ok: false } });
    const opener = w.document.querySelector('[data-lang-menu]');
    opener.getClientRects = () => [{ width: 1, height: 1 }];
    await choose(w, 'de');
    await settle(w);
    w.run("showConfirmModal({ title: 'Delete?', message: 'Sure?', confirmText: 'Delete', cancelText: 'Cancel' })");
    await settle(w);
    w.document.getElementById('app-confirm-cancel').click();
    await settle(w);
    assert.notEqual(w.document.activeElement, opener);
});

test('switching without unsaved changes saves and reloads at once', async () => {
    const w = app();
    await choose(w, 'de');
    assert.equal(w.document.getElementById('app-confirm-modal'), null);
    assert.deepEqual(w.sent, [['PUT', '/api/auth/language', { language: 'de' }]]);
    assert.equal(w.reloads.length, 1);
});

for (const [name, answer] of [['refused', { ok: false }], ['lost', new Error('offline')]]) {
    test(`a ${name} save keeps the unsaved changes, the menu and the page`, async () => {
        const w = app({ answer });
        let dropped = 0;
        w.uiUnsavedRegister('form', { count: () => 1, drop: () => { dropped++; } });
        const opener = await choose(w, 'de', true);
        await settle(w);
        assert.equal(dropped, 0);
        assert.equal(w.reloads.length, 0);
        assert.equal(checkedCode(w), '');
        assert.equal(opener.disabled, false);
        assert.ok(w.document.body.textContent.includes('The language change was not confirmed. Try again.'));
    });
}

test('the menu starts on Automatic, or on the saved language, and Automatic sends null', async () => {
    const w = app({ saved: 'de' });
    assert.deepEqual(menuItems(w).map(item => [item.value, item.textContent]), [['', 'Automatic (English)'], ['en', 'English'], ['de', 'Deutsch']]);
    assert.equal(checkedCode(w), 'de');
    await choose(w, '');
    assert.deepEqual(w.sent, [['PUT', '/api/auth/language', { language: null }]]);
    assert.equal(checkedCode(app({ saved: 'xx' })), '', 'a saved language no longer offered shows Automatic');
});

test('Escape closes a dialog by its X marker, whatever its label says', async () => {
    const w = page(`<div id="m" class="ui-dialog-backdrop" role="dialog"><div class="ui-dialog-head"><h3>Messages</h3>
        <button type="button" data-dialog-x aria-label="Close" onclick="document.getElementById('m').classList.add('hidden')">x</button></div></div>`,
    { url: 'http://localhost/dashboard', scripts: ['i18n.js', 'utils.js', 'router.js'] });
    assert.equal(w.document.querySelector('[data-dialog-x]').getAttribute('aria-label'), 'Schließen');
    w.run(`var currentTab = 'dashboard'; function switchTab() {} watchOverlays(); initRouter();`);
    w.document.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await settle(w);
    assert.ok(w.document.getElementById('m').classList.contains('hidden'));
});
