const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const frontend = path.join(__dirname, '../../frontend');

// Run the actual formatting functions with isolated data, without mailcow or a DOM.
function load(locale) {
    const context = vm.createContext({ localStorage: { getItem: () => locale } });
    const read = file => fs.readFileSync(path.join(frontend, file), 'utf8');
    const section = (file, start, end) => {
        const source = read(file);
        const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
        assert.ok(a >= 0 && b > a, `${file}: ${start}`);
        return source.slice(a, b);
    };
    for (const name of ['core', 'en', 'ru']) vm.runInContext(read(`i18n/${name}.js`), context);
    const lengths = read('protection.js').match(/^const PROTECTION_BAN_LENGTHS = .*;$/m);
    assert.ok(lengths);
    vm.runInContext(lengths[0], context);
    // These are the same formatting helpers used by the Security cards.
    vm.runInContext(section('utils.js', 'function formatSeconds(', 'function formatSize('), context);
    vm.runInContext(section('security.js', 'const securityNum =', 'function securityCardBody('), context);
    Object.assign(context, {
        escapeHtml: value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[c]),
        mailcowRwConfigured: false,
        securityF2bValues: () => ({ max_attempts: 1, retry_window: 9600, ban_time: 864000, ban_time_increment: true, max_ban_time: 997200 }),
        securityAppSettings: { env_locked_keys: [] },
        securityAppSettingsEditable: () => false,
        securityAbuseValue: key => ({ smtp_abuse_threshold: 100, smtp_abuse_window_minutes: 60, smtp_abuse_unblock_grace_minutes: 10 })[key],
        protectionCaps: { can_ban: true, geoip: true },
        protectionRules: Object.fromEntries(['trap','country','unknown_accounts','repeat_offender','subnet','breach'].map(key => [key, {
            mode: 'watch', notify: true, ban_hours: 168, names: [], countries: [], threshold: 5,
            window_minutes: 60, window_days: 30, window_hours: 24, failures: 3, new_country: true,
        }])),
    });
    return context;
}
const plain = html => html.replace(/<[^>]*>/g, '');

test('Security duration formatting preserves English and localizes single and combined units', () => {
    const en = load('en'), ru = load('ru');
    for (const [seconds, english, russian] of [
        [10, '10s', '10 с.'], [60, '1m', '1 мин.'], [3600, '1h', '1 ч.'],
        [864000, '10d', '10 д.'], [9600, '2h 40m', '2 ч. 40 мин.'],
        [997200, '11d 13h', '11 д. 13 ч.'],
    ]) {
        assert.equal(en.formatSeconds(seconds), english);
        assert.equal(ru.formatSeconds(seconds), russian);
    }
});

test('Security cards localize Fail2ban and the outgoing-spam description', () => {
    const en = load('en'), ru = load('ru');
    assert.equal(plain(ru.securityF2bSentence(false)), 'IP-адрес блокируется (срок: 10 д.), если число неудачных попыток входа за 2 ч. 40 мин. достигает 1. При повторных нарушениях срок увеличивается (максимум: 11 д. 13 ч.).');
    assert.match(plain(en.securityF2bSentence(false)), /1 failed logins within 2h 40m is banned for 10d/);
    assert.match(plain(en.securityF2bSentence(false)), /11d 13h/);
    assert.match(plain(ru.securityAbuseSentence(false)), /100, период: 60 мин\.\)\. Получение почты не ограничивается\./);
    assert.match(plain(en.securityAbuseSentence(false)), /more than 100 messages within 60 minutes\. Receiving is never affected\./);
    ru.securityF2bValues = () => ({ max_attempts: '<img src=x>', retry_window: 60, ban_time: 3600, ban_time_increment: false });
    assert.match(ru.securityF2bSentence(false), /&lt;img src=x&gt;/);
    assert.doesNotMatch(ru.securityF2bSentence(false), /<img|максимум/);
});

test('Security rule descriptions retain watch and enforce modes and the edit controls', () => {
    const en = load('en'), ru = load('ru');
    assert.equal(en.securityBanText(168), 'for 7 days');
    assert.equal(ru.securityBanText(168), 'на 7 дней');
    assert.equal(ru.securityBanText(2), 'на 2 часа');
    assert.equal(ru.securityBanText(0), 'до снятия блокировки вручную');
    for (const key of ['trap','country','unknown_accounts','repeat_offender','subnet']) {
        const watch = plain(ru.securityRuleSentence(key, false));
        assert.match(watch, /без блокировки.*на 7 дней, с отправкой уведомления/);
        assert.doesNotMatch(watch, /\bfor\b|\{\d+\}/);
        ru.protectionRules[key].mode = 'enforce';
        assert.match(plain(ru.securityRuleSentence(key, false)), /Блокирует.*Блокировка устанавливается на 7 дней/);
        ru.protectionCaps.can_ban = false;
        assert.match(plain(ru.securityRuleSentence(key, false)), /без блокировки/);
        ru.protectionCaps.can_ban = true;
    }
    const edit = ru.securityRuleSentence('unknown_accounts', true);
    for (const field of ['threshold','window_minutes','ban_hours']) assert.ok(edit.includes(`'${field}'`));
    assert.match(edit, /value="168" selected/);
    assert.match(edit, /на 7 дней/);
    assert.match(plain(ru.securityRuleSentence('breach', false)), /Блокировки не применяются/);
});
