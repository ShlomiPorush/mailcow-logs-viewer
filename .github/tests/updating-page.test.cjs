const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('./browser-vm.cjs');
const { test } = require('node:test');

const page = fs.readFileSync(path.join(__dirname, '../../frontend/updating.html'), 'utf8');
const scripts = [...page.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
const pollScript = scripts.find(code => code.includes('/api/startup'));
const WAITING = 'Waiting for the app. It may be restarting; its log says why.';

function fakeElement() {
    const classes = new Set();
    const attributes = {};
    return {
        textContent: '',
        hidden: false,
        attributes,
        firstElementChild: { style: {} },
        classList: {
            add: name => classes.add(name),
            remove: name => classes.delete(name),
            contains: name => classes.has(name),
        },
        setAttribute: (name, value) => { attributes[name] = String(value); },
        removeAttribute: name => { delete attributes[name]; },
    };
}

function answer(status, body) {
    return { ok: status >= 200 && status < 300, status, json: async () => body };
}

function openPage(answers) {
    const elements = {};
    const requests = [];
    const timers = [];
    const delays = [];
    let nextTimer = 0;
    const reloads = [];
    const context = vm.createContext({
        document: { getElementById: id => (elements[id] ??= fakeElement()) },
        fetch: async (url, options) => {
            requests.push({ url, options });
            const next = answers.shift();
            if (next instanceof Error) throw next;
            return next;
        },
        setTimeout: (callback, delay) => {
            const id = ++nextTimer;
            timers.push({ id, callback, delay });
            delays.push(delay);
            return id;
        },
        clearTimeout: id => {
            const index = timers.findIndex(timer => timer.id === id);
            if (index >= 0) timers.splice(index, 1);
        },
        AbortController: class { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } },
        location: { reload: () => reloads.push(true) },
    });
    vm.runInContext(pollScript, context);
    const settle = () => new Promise(resolve => setImmediate(resolve));
    return {
        step: () => elements['updating-step'],
        detail: () => elements['updating-detail'],
        bar: () => elements['updating-bar'],
        requests, timers, delays, reloads,
        async nextPoll() {
            const timer = timers.shift();
            timer.callback();
            await settle();
        },
        settle,
    };
}

test('a numbered step shows the step, its description and the bar', async () => {
    const view = openPage([answer(200, { state: 'starting', step: 17, total: 22, title: 'Keep the last SOGo login of a mailbox.' })]);
    await view.settle();
    assert.equal(view.requests[0].url, '/api/startup');
    assert.equal(view.requests[0].options.cache, 'no-store');
    assert.ok(view.requests[0].options.signal, 'a request a proxy holds open is aborted, so the waiting text shows');
    assert.ok(view.delays.includes(5000));
    assert.equal(view.step().textContent, 'Step 17 of 22');
    assert.equal(view.detail().textContent, 'Keep the last SOGo login of a mailbox.');
    assert.equal(view.detail().hidden, false);
    assert.equal(view.bar().attributes['aria-valuenow'], '16');
    assert.equal(view.bar().attributes['aria-valuemax'], '22');
    assert.equal(view.bar().classList.contains('ui-busy'), false);
    assert.equal(view.timers.length, 1);
    assert.equal(view.timers[0].delay, 2000);
});

test('a step without numbers shows its title and a busy bar', async () => {
    const view = openPage([answer(200, { state: 'starting', step: null, total: null, title: 'Starting the app' })]);
    await view.settle();
    assert.equal(view.step().textContent, 'Starting the app');
    assert.equal(view.detail().hidden, true);
    assert.equal(view.bar().classList.contains('ui-busy'), true);
    assert.equal('aria-valuenow' in view.bar().attributes, false);
});

test('the page reloads itself once the app is ready and stops polling', async () => {
    const view = openPage([
        answer(200, { state: 'starting', step: 1, total: 2, title: 'First step.' }),
        answer(200, { state: 'ready' }),
    ]);
    await view.settle();
    await view.nextPoll();
    assert.equal(view.reloads.length, 1);
    assert.equal(view.timers.length, 0);
});

test('a server that does not answer is waited for, and the steps come back when it does', async () => {
    const view = openPage([
        new TypeError('Failed to fetch'),
        answer(502, null),
        answer(200, { state: 'starting', step: 3, total: 22, title: 'Third step.' }),
    ]);
    await view.settle();
    assert.equal(view.step().textContent, WAITING);
    assert.equal(view.detail().hidden, true);
    await view.nextPoll();
    assert.equal(view.step().textContent, WAITING);
    await view.nextPoll();
    assert.equal(view.step().textContent, 'Step 3 of 22');
    assert.equal(view.reloads.length, 0);
    assert.equal(view.timers.length, 1);
});

test('every inline script parses and the text has no long dashes', () => {
    assert.ok(pollScript);
    for (const code of scripts) new vm.Script(code);
    assert.doesNotMatch(page, new RegExp(`[${String.fromCharCode(0x2013, 0x2014)}]`));
});
