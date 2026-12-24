const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../frontend/dmarc.js'), 'utf8');
const start = source.indexOf('function dmarcFailedOutcome');
const end = source.indexOf('async function loadSourceDetails', start);
assert.ok(start > 0 && end > start);
const context = vm.createContext({ dmarcNum: value => String(value) });
vm.runInContext(fs.readFileSync(path.join(__dirname, '../../frontend/i18n.js'), 'utf8'), context);
vm.runInContext(source.slice(start, end), context);

const answer = (refused, spam, through) => ({ totals: { failed_refused: refused, failed_quarantined: spam, failed_let_through: through } });

const shown = html => [...html.matchAll(/<small>(.*?)<\/small><b class="is-big">(.*?)<\/b>/g)].map(m => [m[1], m[2]]);

test('the outcome adds up what receivers reported for every address of the sender', () => {
    assert.deepEqual(shown(context.dmarcFailedOutcome([answer(30, 0, 2), answer(0, 8, 0)])),
        [['Rejected', '30'], ['Treated as spam', '8'], ['No DMARC action', '2']]);
});

test('an outcome no receiver reported is left out', () => {
    assert.deepEqual(shown(context.dmarcFailedOutcome([answer(0, 988, 0)])), [['Treated as spam', '988']]);
});

test('an address that could not be read, or no reported outcome, leaves the card out', () => {
    assert.equal(context.dmarcFailedOutcome([answer(30, 0, 0), null]), '');
    assert.equal(context.dmarcFailedOutcome([answer(0, 0, 0)]), '');
});
