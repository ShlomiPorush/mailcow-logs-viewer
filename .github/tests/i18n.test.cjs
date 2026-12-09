const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const { collect, serialize, KEY_FILE } = require('../scripts/i18n-keys.cjs');

const frontend = path.join(__dirname, '../../frontend');
const catalogDir = path.join(frontend, 'i18n');
const PLURAL_FORMS = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);

function load(lang, catalog, files = []) {
    const block = catalog === undefined ? null : { textContent: typeof catalog === 'string' ? catalog : JSON.stringify(catalog) };
    const context = vm.createContext({
        document: {
            documentElement: { lang, dataset: {}, style: { setProperty() {} } },
            getElementById: id => (id === 'i18n-catalog' ? block : null),
            addEventListener() {},
        },
        window: { addEventListener() {} },
        Intl,
    });
    for (const file of ['i18n.js', ...files]) vm.runInContext(fs.readFileSync(path.join(frontend, file), 'utf8'), context);
    context.i18n = vm.runInContext('i18n', context);
    return context;
}

function scan(files, python = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'i18n-keys-'));
    const backend = path.join(dir, 'app');
    try {
        fs.mkdirSync(path.join(backend, 'routers'), { recursive: true });
        for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
        for (const [name, text] of Object.entries(python)) fs.writeFileSync(path.join(backend, name), text);
        return collect(dir, backend);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

test('the English key list matches the code', () => {
    const { catalog, errors } = collect();
    assert.deepEqual(errors, []);
    assert.equal(fs.readFileSync(KEY_FILE, 'utf8'), serialize(catalog),
        'frontend/i18n/en.json is out of date; run: node .github/scripts/i18n-keys.cjs');
});

test('every catalog is valid JSON with text or plural values and a canonical language tag as its name', () => {
    for (const file of fs.readdirSync(catalogDir).filter(f => f.endsWith('.json'))) {
        const code = file.slice(0, -5);
        assert.equal(Intl.getCanonicalLocales(code)[0], code, `${file}: the name must be a canonical language tag, such as de or pt-BR`);
        const catalog = JSON.parse(fs.readFileSync(path.join(catalogDir, file), 'utf8'));
        assert.ok(catalog && typeof catalog === 'object' && !Array.isArray(catalog), `${file}: must be one JSON object`);
        for (const [key, value] of Object.entries(catalog)) {
            if (typeof value === 'string') {
                assert.ok(value, `${file}: "${key}" is empty`);
                continue;
            }
            assert.ok(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length,
                `${file}: "${key}" must be text or plural forms`);
            for (const [form, text] of Object.entries(value)) {
                assert.ok(PLURAL_FORMS.has(form), `${file}: "${key}" has an unknown plural form "${form}"`);
                assert.ok(typeof text === 'string' && text, `${file}: "${key}" form "${form}" must be text`);
            }
        }
    }
});

test('English shows the key with its values filled in', () => {
    const { i18n } = load('en', { Save: 'never used' });
    assert.equal(i18n.lang, 'en');
    assert.equal(i18n.t('Save'), 'Save');
    assert.equal(i18n.t('{0} of {1} sent', 3, 10), '3 of 10 sent');
    assert.equal(i18n.t('{0} and {2}', 'a'), 'a and {2}');
    assert.equal(i18n.t('{0}', '{1}', 'x'), '{1}', 'a value is not filled in again');
    assert.equal(i18n.mark('Queue'), 'Queue');
});

test('a translated key is used, a missing one falls back to English', () => {
    const { i18n } = load('de', { Save: 'Speichern', '{0} of {1} sent': '{1} gesamt, {0} gesendet', Empty: '' });
    assert.equal(i18n.t('Save'), 'Speichern');
    assert.equal(i18n.t('{0} of {1} sent', 3, 10), '10 gesamt, 3 gesendet');
    assert.equal(i18n.t('Not translated'), 'Not translated');
    assert.equal(i18n.t('Empty'), 'Empty');
    assert.equal(i18n.t('toString'), 'toString');
});

test('th escapes the message and every value, and lets only markup through', () => {
    const { i18n } = load('de', { 'Hello {0}': '<img src=x onerror=alert(1)> {0}', 'Sent {0}': '{0} "gesendet"' });
    assert.equal(i18n.th('Hello {0}', '<b>'), '&lt;img src=x onerror=alert(1)&gt; &lt;b&gt;');
    assert.equal(i18n.th('Sent {0}', i18n.markup('<b>5</b>')), '<b>5</b> &quot;gesendet&quot;');
    assert.equal(i18n.th("Don't"), 'Don&#039;t');
});

test('plural forms follow the language rules and fall back to English', () => {
    const ru = { 'message|messages': { one: 'сообщение', few: 'сообщения', many: 'сообщений' }, messages: 'Сообщения', 'domain|domains': 'домены', 'user|users': ['x'], users: { one: 'x', other: 'y' } };
    const { i18n } = load('ru', ru);
    assert.equal(i18n.plural(1, 'message', 'messages'), 'сообщение');
    assert.equal(i18n.plural(3, 'message', 'messages'), 'сообщения');
    assert.equal(i18n.plural(5, 'message', 'messages'), 'сообщений');
    assert.equal(i18n.plural(1.5, 'message', 'messages'), 'messages', 'a missing form is English');
    assert.equal(i18n.plural(2, 'domain', 'domains'), 'домены');
    assert.equal(i18n.plural(1, 'user', 'users'), 'user');
    assert.equal(i18n.plural(2, 'user', 'users'), 'users');
    assert.equal(i18n.t('messages'), 'Сообщения', 'a label with the same text as a plural is its own key');
});

test('uiCountLabel returns plain text with a translated plural', () => {
    const context = load('de', { 'domain|domains': { one: '<i>Domäne</i>', other: 'Domänen' } }, ['utils.js']);
    assert.equal(context.uiCountLabel(0, 'domain', 'domains'), '0 Domänen');
    assert.equal(context.uiCountLabel(1, 'domain', 'domains'), '1 <i>Domäne</i>');
    assert.equal(load('en', undefined, ['utils.js']).uiCountLabel(2, 'domain', 'domains'), '2 domains');
});

test('direction and status tags show translated words as text', () => {
    const payload = '"><img src=x onerror=alert(1)>';
    const context = load('de', { In: payload, inbound: payload, delivered: payload }, ['utils.js']);
    for (const html of [context.uiDirectionTag('inbound', { short: true }), context.uiDirectionTag('inbound'), context.uiStatusTag('delivered')]) {
        assert.doesNotMatch(html, /<img/);
        assert.match(html, /&quot;&gt;&lt;img src=x onerror=alert\(1\)&gt;/);
    }
    const english = load('en', undefined, ['utils.js']);
    assert.equal(english.uiDirectionTag('inbound', { short: true }),
        '<span class="ui-tag ui-tag-dir ui-dir-inbound" title="inbound"><span aria-hidden="true">In</span><span class="ui-sr-only">inbound</span></span>');
    assert.equal(english.uiStatusTag('delivered'), '<span class="ui-tag ui-tag-ok">delivered</span>');
    assert.equal(english.uiStatusTag('queued'), '<span class="ui-tag">queued</span>');
});

test('a broken catalog leaves the page in English', () => {
    for (const broken of ['{"Save": ', '["Speichern"]', 'null']) {
        assert.equal(load('de', broken).i18n.t('Save'), 'Save');
    }
});

test('the key list takes literal keys, plural pairs and page text', () => {
    const { catalog, errors } = scan({
        'a.js': [
            "i18n.t('Save');",
            'i18n.th("Saved {0} of {1}", a(b, c), d);',
            'i18n.mark(`Queue`);',
            "i18n.t(label);",
            "uiCountLabel(list.filter(x => x.ok).length, 'domain', 'domains');",
            "function uiCountLabel(n, one, many) {}",
            "i18n.t('Path /a/b', /x/.test(y));",
        ].join('\n'),
        'index.html': [
            '<html><head><title>Not a key</title></head><body>',
            '<p title="Shown &amp; told">  Fish &amp;\n chips </p>',
            '<div translate="no"><span>Data</span><div><b>More data</b></div></div>',
            '<pre>code</pre><code>x</code><textarea>typed</textarea>',
            '<script>const x = "<p>not text</p>"; i18n.t(\'From script\');</script>',
            '<input placeholder="Search..." aria-label="Search"><img alt="">',
            '<p>After</p><p>-</p><p>Left<!-- <b>not text</b> -->Right</p>',
            '</body></html>',
        ].join('\n'),
    });
    assert.deepEqual(errors, []);
    assert.deepEqual(catalog, {
        'After': 'After',
        'Fish & chips': 'Fish & chips',
        'Left': 'Left',
        'From script': 'From script',
        'Path /a/b': 'Path /a/b',
        'Queue': 'Queue',
        'Right': 'Right',
        'Save': 'Save',
        'Saved {0} of {1}': 'Saved {0} of {1}',
        'Search': 'Search',
        'Search...': 'Search...',
        'Shown & told': 'Shown & told',
        'domain|domains': { one: 'domain', other: 'domains' },
    });
});

test('the key list takes server texts from Python string literals', () => {
    const { catalog, errors } = scan({}, {
        'routers/a.py': [
            'from .. import i18n',
            'X = i18n.mark("Saved")',
            'raise HTTPException(status_code=400, detail=i18n.t(',
            '    "Domain {0} is not "  # the reason',
            "    'hosted here', domain))",
            'i18n.t("Say \\"hi\\" and don\\\'t")',
            "i18n.tn(n, '{0} attempt left', '{0} attempts left', n)",
            'i18n.t(X)',
            'i18n.t(f"x {y}")',
        ].join('\n'),
    });
    assert.deepEqual(errors, ['app/routers/a.py:9: a key cannot be an f-string: pass values as {0}, {1}']);
    assert.deepEqual(catalog, {
        'Domain {0} is not hosted here': 'Domain {0} is not hosted here',
        'Saved': 'Saved',
        'Say "hi" and don\'t': 'Say "hi" and don\'t',
        '{0} attempt left|{0} attempts left': { one: '{0} attempt left', other: '{0} attempts left' },
    });
});

test('the key list refuses Python keys it cannot read exactly', () => {
    const { errors } = scan({}, {
        'b.py': [
            'i18n.t("""Long""")',
            'i18n.t(r"raw")',
            'i18n.t("new\\nline")',
            'i18n.t("a" + b)',
            'i18n.tn(n, ONE, "many")',
            'i18n.t(" padded")',
            'i18n.mark(("Grouped"))',
            'i18n.t(key="Named")',
            'i18n.t ((f"{x}"))',
            'i18n.t("Total: {0}", (a + b))',
            'i18n.tn((a + b), "{0} item", "{0} items", a + b)',
        ].join('\n'),
    });
    assert.equal(errors.length, 9, errors.join('\n'));
    assert.match(errors[0], /b\.py:1: a key cannot be a triple-quoted string/);
    assert.match(errors[1], /b\.py:2: a key must be a plain string literal, without a prefix/);
    assert.match(errors[2], /b\.py:3: a key can only escape/);
    assert.match(errors[3], /b\.py:4: a key must be plain string literals only/);
    assert.match(errors[4], /b\.py:5: i18n\.tn needs its singular and plural text/);
    assert.match(errors[5], /b\.py:6: i18n\.t key must be trimmed/);
    for (const [i, line] of [[6, 7], [7, 8], [8, 9]]) assert.match(errors[i], new RegExp(`b\\.py:${line}: i18n\\.\\w+ takes its texts as plain positional arguments`));
});

test('the key list refuses keys the page step could never match', () => {
    const { errors } = scan({
        'a.js': [
            "i18n.t('Updated ');",
            'i18n.t(`Hello ${name}`);',
            "i18n.th('Two  spaces');",
            "uiCountLabel(n, 'mouse', 'mice|rats');",
        ].join('\n'),
    });
    assert.equal(errors.length, 4, errors.join('\n'));
    assert.match(errors[0], /a\.js:1: i18n\.t key must be trimmed/);
    assert.match(errors[1], /a\.js:2: a key cannot contain \$\{\.\.\.\}/);
    assert.match(errors[2], /a\.js:3: i18n\.th key must be trimmed/);
    assert.match(errors[3], /a\.js:4: uiCountLabel text cannot contain "\|"/);
});
