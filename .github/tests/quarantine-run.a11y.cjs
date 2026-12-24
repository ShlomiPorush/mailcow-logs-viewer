const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test, afterEach } = require('node:test');

const modules = process.env.A11Y_MODULES || '/tmp/a11y/node_modules';
const { JSDOM } = require(path.join(modules, 'jsdom'));

const frontend = path.join(__dirname, '../../frontend');
const read = name => fs.readFileSync(path.join(frontend, name), 'utf8');

const held = (id, fields) => ({ id, qid: `Q${id}`, subject: `Held ${id}`, sender: 'news@sender.test', rcpt: 'anna@one.test',
    action: 'reject', score: 9, created: '2026-12-01T10:00:00Z', ...fields });
const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });
const done = json({ status: 'success', msg: ['item_released', '1'] });
const refused = json({ status: 'error', msg: 'access_denied' });

const opened = [];
afterEach(() => { while (opened.length) opened.pop().close(); });

async function page(items, answer = () => done) {
    const dom = new JSDOM(`<!doctype html><html lang="en"><head><title>t</title><style>.hidden { display: none; }</style></head><body>
        <section id="content-quarantine"><span id="quarantine-count"></span><div id="quarantine-logs"></div></section></body></html>`,
    { runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost/quarantine',
        beforeParse: win => {
            win.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
            win.fetch = () => new Promise(() => {});
            win.console = { log() {}, info() {}, warn() {}, error() {}, debug() {} };
        } });
    const w = dom.window;
    opened.push(w);
    const run = source => {
        const script = w.document.createElement('script');
        script.textContent = source;
        w.document.head.appendChild(script);
    };
    [read('i18n.js'), read('utils.js'), read('router.js'), read('app.js')].forEach(run);
    run('mailcowRwConfigured = true; rwStatusReady = Promise.resolve();');
    const sent = [];
    const questions = [];
    let lists = 0;
    w.showToast = () => {};
    w.showConfirmModal = async options => { questions.push(options.message); return true; };
    w.authenticatedFetch = async (url, options) => {
        if (url === '/api/quarantine') { lists++; return json({ data: items, total: items.length }); }
        const ids = JSON.parse(options.body).items;
        sent.push([url.split('/').pop(), ...ids]);
        return answer(ids[0], sent.length);
    };
    await w.loadQuarantine();
    const $ = s => w.document.querySelector(s);
    const rows = () => [...w.document.querySelectorAll('#quarantine-run-modal .ui-run-step')]
        .map(row => row.querySelector('[data-run-detail]').textContent);
    const select = (...ids) => w.document.querySelectorAll('.quarantine-checkbox').forEach(cb => { cb.checked = ids.includes(Number(cb.value)); });
    return { w, $, rows, select, sent, questions, lists: () => lists,
        count: () => $('#quarantine-run-count').textContent, button: () => $('#quarantine-run-btn'),
        bar: () => $('#quarantine-run-bar').className };
}

test('Release All sends one message at a time and reads the list again once', async () => {
    let open = 0;
    let most = 0;
    const p = await page([held(1), held(2), held(3)], async () => {
        most = Math.max(most, ++open);
        await new Promise(resolve => setTimeout(resolve, 5));
        open--;
        return done;
    });
    await p.w.quarantineReleaseAll();
    assert.deepEqual(p.sent, [['release', '1'], ['release', '2'], ['release', '3']]);
    assert.equal(most, 1);
    assert.equal(p.lists(), 2);
    assert.deepEqual(p.rows(), ['Released', 'Released', 'Released']);
    assert.equal(p.count(), '3 of 3');
    assert.equal(p.button().textContent, 'Close');
    p.button().click();
    assert.equal(p.$('#quarantine-run-modal'), null);
});

test('a message mailcow refuses is marked, and the rest go on', async () => {
    const p = await page([held(1), held(2), held(3)], id => (id === '2' ? refused : done));
    await p.w.quarantineReleaseAll();
    assert.equal(p.sent.length, 3);
    assert.deepEqual(p.rows(), ['Released', 'mailcow refused it (access_denied).', 'Released']);
    assert.equal(p.count(), '2 of 3 done');
    assert.match(p.bar(), /ui-fail/);
});

for (const [name, answer, text] of [
    ['the connection drops', () => { throw new TypeError('Failed to fetch'); }, /^No answer\. It may have gone through/],
    ['a proxy gives up', () => ({ ok: false, status: 504, json: async () => { throw new SyntaxError(); } }), /^No answer\. It may have gone through/],
    ['the app reports a mailcow failure', () => json({ detail: 'mailcow did not answer' }, 502), /^mailcow did not answer\.$/],
    ['there are too many requests', () => json({ detail: 'Too many requests' }, 429), /^Too many requests\.$/],
]) {
    test(`the run ends when ${name}, and nothing is sent twice`, async () => {
        const p = await page([held(1), held(2), held(3)], (id, call) => (call === 2 ? answer() : done));
        await p.w.quarantineReleaseAll();
        assert.deepEqual(p.sent, [['release', '1'], ['release', '2']]);
        const rows = p.rows();
        assert.equal(rows[0], 'Released');
        assert.match(rows[1], text);
        assert.equal(rows[2], 'Not tried');
        assert.equal(p.count(), '1 of 3 done');
    });
}

test('Stop lets the current message finish and leaves the rest', async () => {
    let finish;
    const p = await page([held(1), held(2)], () => new Promise(resolve => { finish = resolve; }));
    const running = p.w.quarantineReleaseAll();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(p.$('[data-dialog-x]').disabled, true);
    p.button().click();
    assert.ok(p.$('#quarantine-run-modal'), 'the window stays until the message is done');
    finish(done);
    await running;
    assert.deepEqual(p.sent, [['release', '1']]);
    assert.deepEqual(p.rows(), ['Released', 'Not tried']);
    assert.match(p.bar(), /ui-warn/);
    p.$('[data-dialog-x]').click();
    assert.equal(p.$('#quarantine-run-modal'), null);
});

test('Release All leaves out copies of delivered messages and says so', async () => {
    const p = await page([held(1), held(2, { action: 'add header' }), held(3, { action: 'Rewrite Subject' })]);
    await p.w.quarantineReleaseAll();
    assert.deepEqual(p.sent, [['release', '1']]);
    assert.equal(p.questions[0], 'Release the 1 undelivered message?\n2 other messages were already delivered and will stay in Quarantine.');
});

test('there is no Release All when only copies are listed', async () => {
    const p = await page([held(2, { action: 'add header' })]);
    assert.equal(p.$('#quarantine-release-all-btn'), null);
    assert.ok(p.$('#quarantine-delete-all-btn'));
});

test('a chosen copy is released after a warning, and learning runs one by one too', async () => {
    const p = await page([held(1), held(2, { action: 'add header' })]);
    p.select(1, 2);
    await p.w.quarantineBulkRelease();
    assert.match(p.questions[0], /\n1 was already delivered and will be sent again\.$/);
    p.$('#quarantine-run-modal').remove();
    p.select(1, 2);
    await p.w.quarantineBulkLearnSpam();
    assert.deepEqual(p.sent.slice(2), [['learnspam', '1'], ['learnspam', '2']]);
    assert.deepEqual(p.rows(), ['Deleted and learned as spam', 'Deleted and learned as spam']);
});

test('releasing one copy asks first, and a held message is released without a question', async () => {
    const p = await page([held(1), held(2, { action: 'add header' })]);
    await p.w.quarantineRelease(1);
    assert.deepEqual([p.questions, p.sent], [[], [['release', '1']]]);
    p.w.showConfirmModal = async options => { p.questions.push(options.message); return false; };
    await p.w.quarantineRelease(2);
    assert.deepEqual(p.questions, ['This message was already delivered, possibly to Junk.']);
    assert.equal(p.sent.length, 1);
    p.w.showConfirmModal = async options => { p.questions.push(options.message); return true; };
    await p.w.quarantineRelease(2);
    await p.w.quarantineLearnHam(1);
    await p.w.quarantineLearnHam(2);
    assert.deepEqual(p.sent.slice(1), [['release', '2'], ['learnham', '1'], ['learnham', '2']]);
    assert.doesNotMatch(p.questions[2], /already delivered/);
    assert.match(p.questions[3], /\nThis message was already delivered, possibly to Junk\.$/);
});

test('Delete All stays one request', async () => {
    const p = await page([held(1), held(2)]);
    await p.w.quarantineDeleteAll();
    assert.deepEqual(p.sent, [['delete', '1', '2']]);
});

test('a single release that fails still reads the list again', async () => {
    const p = await page([held(1)], () => refused);
    await p.w.quarantineRelease('1');
    assert.equal(p.lists(), 2);
});
