const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const frontend = path.join(__dirname, '../../frontend');
const source = fs.readFileSync(path.join(frontend, 'dmarc.js'), 'utf8');
const start = source.indexOf('function dmarcFlow(');
const end = source.indexOf('let dmarcFlowResize', start);
assert.ok(start > 0 && end > start);

function load() {
    const opened = [], dialogs = [], routed = [];
    const context = vm.createContext({
        dmarcState: {},
        escapeHtml: value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;'),
        escapeJsArg: value => String(value),
        dmarcNum: value => String(value),
        dmarcPct: value => `${Math.round(value)}%`,
        dmarcTone: pct => (pct >= 95 ? 'ok' : pct >= 80 ? 'warn' : 'fail'),
        loadSourceDetails: (domain, ip) => opened.push([domain, ip]),
        uiDialog: options => dialogs.push(options),
        navigateToDmarc: (domain, type, id) => routed.push([domain, type, id]),
        document: { getElementById: () => null },
    });
    vm.runInContext(source.slice(start, end), context);
    return { context, opened, dialogs, routed };
}

const ip = (source_ip, reporters) => ({ source_ip, reporters });
const domain = {
    name: 'example.com',
    totals: { total_messages: 30, dmarc_pass_pct: 10 },
    groups: [
        { key: 'Spoof Net', name: 'Spoof Net', total: 27, passPct: 0,
          ips: [ip('192.0.2.1', [{ org_name: 'google.com', count: 5, dmarc_pass: 0 }]),
                ip('192.0.2.2', [{ org_name: 'google.com', count: 12, dmarc_pass: 0 }, { org_name: 'Yahoo', count: 10, dmarc_pass: 0 }])],
          reporters: [{ org_name: 'google.com', count: 17, dmarc_pass: 0 }, { org_name: 'Yahoo', count: 10, dmarc_pass: 0 }] },
        { key: 'Own Server', name: 'Own Server', total: 3, passPct: 100,
          ips: [ip('198.51.100.7', [{ org_name: 'google.com', count: 3, dmarc_pass: 3 }])],
          reporters: [{ org_name: 'google.com', count: 3, dmarc_pass: 3 }] },
    ],
};

test('a line from a sender to a reporter opens what that reporter said about that sender', () => {
    const { context, dialogs } = load();
    context.dmarcFlow(domain);
    const recv = context.dmarcState.flow.recv.map(r => r.name);
    context.dmarcFlowReport(0, recv.indexOf('google.com'));
    assert.equal(dialogs.length, 1);
    const [dialog] = dialogs;
    assert.equal(dialog.title, 'Spoof Net, reported by google.com');
    assert.equal(dialog.size, 'md');
    assert.equal(typeof dialog.backdropClose, 'function');
    assert.match(dialog.body, /<b>17 messages<\/b>/);
    assert.match(dialog.body, /0% passed DMARC/);
    const rows = dialog.body.match(/dmarcFlowOpenSender\('([^']+)'\)/g);
    assert.deepEqual(rows, ["dmarcFlowOpenSender('192.0.2.2')", "dmarcFlowOpenSender('192.0.2.1')"], 'only its addresses, busiest first');
    assert.doesNotMatch(dialog.body, /198\.51\.100\.7/);
    assert.match(dialog.foot, /Open sender/);
});

test('a reporter that saw only some addresses lists only those', () => {
    const { context, dialogs } = load();
    context.dmarcFlow(domain);
    const recv = context.dmarcState.flow.recv.map(r => r.name);
    context.dmarcFlowReport(0, recv.indexOf('Yahoo'));
    assert.match(dialogs[0].body, /<b>10 messages<\/b>/);
    assert.equal((dialogs[0].body.match(/dmarcFlowOpenSender\('/g) || []).length, 1);
});

test('a line from the domain to a sender, and an address in the window, open the sender page', () => {
    const { context, opened, routed } = load();
    context.dmarcFlow(domain);
    context.dmarcFlowSender(1);
    context.dmarcFlowOpenSender('192.0.2.1');
    assert.deepEqual(opened, [['example.com', '198.51.100.7']]);
    assert.deepEqual(routed, [['example.com', 'source', '192.0.2.1']], 'the router replaces the window in the history');
});

test('each line carries its words in the drawn HTML, so a refresh that changes them redraws', () => {
    const { context } = load();
    const html = context.dmarcFlow(domain);
    assert.match(html, /Spoof Net, reported by google.com: 17 messages, 0% passed DMARC/);
    assert.match(html, /Own Server: 3 messages, 100% passed DMARC. Opens the sender/);
    const changed = JSON.parse(JSON.stringify(domain));
    changed.groups[1].reporters[0].dmarc_pass = 0;
    assert.notEqual(context.dmarcFlow(changed), html);
});

test('the window pauses the page refresh, and the pass rate per day sits in the side column', () => {
    assert.match(source, /'dmarc-flow-report-modal'\]\.some\(open\)/);
    assert.match(source, /<aside>\$\{dmarcTodoCard\(dmarcDomainTasks\(x\)\)\}\$\{dmarcCalendarCard\(x\)\}/);
});
