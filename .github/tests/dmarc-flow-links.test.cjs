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
    const context = vm.createContext({
        dmarcState: {},
        escapeHtml: value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;'),
        escapeJsArg: value => String(value),
        dmarcNum: value => String(value),
        dmarcPct: value => `${Math.round(value)}%`,
        dmarcTone: pct => (pct >= 95 ? 'ok' : pct >= 80 ? 'warn' : 'fail'),
        document: { getElementById: () => null },
    });
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../../frontend/i18n.js'), 'utf8'), context);
    vm.runInContext(source.slice(start, end), context);
    return context;
}

const ip = (source_ip, reporters) => ({ source_ip, reporters });
const domain = {
    name: 'example.com',
    totals: { total_messages: 30, evaluated: 30, dmarc_pass_pct: 10 },
    groups: [
        { key: 'Spoof Net', name: 'Spoof Net', total: 27, passPct: 0,
          ips: [ip('192.0.2.1', [{ org_name: 'google.com', count: 5, dmarc_pass: 0 }]),
                ip('192.0.2.2', [{ org_name: 'google.com', count: 12, dmarc_pass: 0 }, { org_name: 'Yahoo', count: 10, dmarc_pass: 0 }])],
          reporters: [{ org_name: 'google.com', count: 17, dmarc_pass: 0 }, { org_name: 'Yahoo', count: 10, dmarc_pass: 0 }] },
        { key: 'Own Server', name: 'Own Server', total: 3, passPct: 100,
          ips: [ip('198.51.100.7', [{ org_name: 'google.com', count: 3, dmarc_pass: 3 }])],
          reporters: [{ org_name: 'google.com', count: 3, dmarc_pass: 3 }] },
    ],
    excludedGroups: [],
};

test('a line from a sender to a reporter tells what that reporter said about that sender', () => {
    const context = load();
    context.dmarcFlow(domain);
    const recv = context.dmarcState.flow.recv.map(r => r.name);
    assert.equal(context.dmarcFlowLabel(0, recv.indexOf('google.com')), 'Spoof Net, reported by google.com: 17 messages, 0% passed DMARC');
    assert.equal(context.dmarcFlowLabel(1, recv.indexOf('google.com')), 'Own Server, reported by google.com: 3 messages, 100% passed DMARC');
    assert.equal(context.dmarcFlowLabel(0, recv.indexOf('Yahoo')), 'Spoof Net, reported by Yahoo: 10 messages, 0% passed DMARC');
});

test('a line from the domain to a sender tells that sender\'s messages', () => {
    const context = load();
    context.dmarcFlow(domain);
    assert.equal(context.dmarcFlowLabel(1), 'Own Server: 3 messages, 100% passed DMARC');
});

test('the lines show a tooltip and open nothing', () => {
    const html = load().dmarcFlow(domain);
    assert.match(html, /onpointermove="dmarcFlowTip\(event\)"/);
    assert.match(html, /<div class="ui-dm-flow-tip" role="tooltip" hidden><\/div>/);
    assert.doesNotMatch(source, /dmarc-flow-report-modal|dmarcFlowReport|onclick="\$\{line/);
});

test('a reporter name with quotes keeps the drawn data readable', () => {
    const context = load();
    const quoted = JSON.parse(JSON.stringify(domain));
    quoted.groups[0].reporters[0].org_name = 'Example "Mail"';
    quoted.groups[0].ips[1].reporters[0].org_name = 'Example "Mail"';
    const html = context.dmarcFlow(quoted);
    const raw = html.match(/data-l='([^']*)'/)[1].replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&amp;/g, '&');
    assert.ok(Array.isArray(JSON.parse(raw)));
});

test('the pass rate per day sits in the side column', () => {
    assert.match(source, /<aside>\$\{dmarcTodoCard\(dmarcDomainTasks\(x\)\)\}\$\{dmarcCalendarCard\(x\)\}/);
});

test('an excluded sender is grey volume in the flow and leaves the reporter pass rate alone', () => {
    const filter = { key: 'excluded:52.212.19.177/32', name: 'Recipient filter', total: 212, passPct: 0, exclusion: { range: '52.212.19.177/32' },
        ips: [ip('52.212.19.177', [{ org_name: 'Enterprise Outlook', count: 212, dmarc_pass: 0 }])],
        reporters: [{ org_name: 'Enterprise Outlook', count: 212, dmarc_pass: 0 }] };
    const own = { key: 'Own Server', name: 'Own Server', total: 100, passPct: 100,
        ips: [ip('198.51.100.7', [{ org_name: 'Enterprise Outlook', count: 100, dmarc_pass: 100 }])],
        reporters: [{ org_name: 'Enterprise Outlook', count: 100, dmarc_pass: 100 }] };
    const context = load();
    const html = context.dmarcFlow({ name: 'example.com', totals: { total_messages: 312, evaluated: 100, dmarc_pass_pct: 100 }, groups: [own], excludedGroups: [filter] });
    assert.match(html, /Enterprise Outlook<\/b><small>312 · 100% pass/);
    assert.match(html, /ui-dm-mut[^>]*data-col="1"[^>]*><b>Recipient filter<\/b><small>212 · excluded/);
    assert.equal(context.dmarcFlowLabel(1, 0), 'Recipient filter, reported by Enterprise Outlook: 212 messages from an excluded sender');

    const all = context.dmarcFlow({ name: 'example.com', totals: { total_messages: 212, evaluated: 0, dmarc_pass_pct: 0 }, groups: [], excludedGroups: [filter] });
    assert.match(all, /ui-dm-mut[^>]*data-col="0"[^>]*><b>example.com<\/b><small>212 messages · excluded/);
});
