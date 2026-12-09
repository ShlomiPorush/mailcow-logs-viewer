const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const dir = path.join(__dirname, '../../frontend/i18n');

function load(stored) {
    const context = vm.createContext({ localStorage: { getItem: () => stored } });
    for (const name of ['core', 'en', 'ru']) vm.runInContext(fs.readFileSync(path.join(dir, name + '.js'), 'utf8'), context);
    return vm.runInContext('i18n', context);
}

test('Mailcow diagnostics localize known errors and escape job details once', () => {
    const offline = 'mailcow cannot be reached. It is tried again within 30 seconds.';
    const failed = 'Failed to connect to mailcow API: All connection attempts failed';
    const unknown = 'socket <img> & "timeout"';
    const utils = fs.readFileSync(path.join(dir, '../utils.js'), 'utf8');
    for (const locale of ['ru', 'en']) {
        const context = vm.createContext({ i18n: load(locale), window: {}, document: { addEventListener() {} } });
        vm.runInContext(utils, context);
        const ru = locale === 'ru';
        const reason = ru ? 'Не удалось подключиться к API Mailcow: все попытки подключения завершились ошибкой.' : failed;
        assert.equal(context.uiHttpErrorText(503, { detail: offline }), ru
            ? 'Сервер Mailcow недоступен. Повторная попытка подключения в течение 30 секунд.' : offline);
        assert.equal(context.uiHttpErrorText(502, { detail: failed }), reason);
        assert.equal(context.uiHttpErrorText(502, { detail: unknown }), unknown);
        assert.equal(context.uiJobErrorText(unknown), unknown);
        for (const service of ['Postfix', 'Netfilter']) {
            const prefix = 'Could not import ' + service + ':';
            const translated = ru ? 'Не удалось импортировать журналы ' + service + ':' : prefix;
            const error = prefix + ' ' + failed + '; Rspamd: ' + unknown;
            const card = context.renderJobCard('Import', 'fetch_logs', { error, enabled: false });
            assert.ok(card.includes(translated + ' ' + reason + '; Rspamd: socket &lt;img&gt; &amp; &quot;timeout&quot;</p>'));
        }
    }
});

test('remembered locale, English fallback and literal arguments', () => {
    const ru = load('ru');
    assert.equal(ru.language(), 'ru');
    assert.equal(load('xx').language(), 'en');
    assert.equal(load().t('Dashboard'), 'Dashboard');
    assert.equal(ru.t('Dashboard'), 'Обзор');
    assert.equal(ru.t('Untranslated {0}', 'Dashboard'), 'Untranslated Dashboard');
    assert.equal(ru.t('Untranslated {0}', '{1} $&'), 'Untranslated {1} $&');
    assert.equal(ru.t('__proto__'), '__proto__');
    assert.equal(ru.t('constructor'), 'constructor');
});

test('contextual labels preserve the original English interface', () => {
    const en = load('en');
    for (const [key, expected] of [
        ['Outbound message', 'Outbound'], ['Failed deliveries (count)', 'Failed'],
        ['Browser date format', 'browser'], ['24-hour time format', '24h'],
        ['in the file', 'in'], ['Sign-in requirement', 'Sign-in'], ['Sign-in optional', 'Open'],
        ['Time range filter', 'Time'], ['Time range filter:', 'Time:']
    ]) assert.equal(en.t(key), expected);
    assert.equal(en.t('Failed count: {0}', 3), '3 failed');
});

test('Russian status messages preserve job names and distinguish delivery and correlation counts', () => {
    const ru = load('ru');
    assert.equal(ru.t('{0} failed', 'Сбор журналов'), 'Ошибка выполнения: Сбор журналов');
    assert.equal(ru.t('Failed count: {0}', 3), 'С ошибкой: 3');
    assert.equal(ru.t('{0} {1} blocked.', 2, ru.word(2, 'recipient', 'recipients')), '2 получателя в списке исключений доставки.');
    assert.equal(ru.t('{0} other', 2), 'Прочие: 2');
    assert.equal(ru.t('{0} deliveries', 0), 'Доставлено: 0');
    assert.equal(ru.t('{0} of {1} complete', 0, 0), 'Полностью сопоставлено: 0 из 0');
    assert.equal(ru.t('{0} of {1} complete, {2} waiting', 5, 8, 3),
        'Полностью сопоставлено: 5 из 8. Ожидают сопоставления: 3');
    assert.equal(ru.html('{0} of {1} complete, {2} incomplete, {3} expired', 5, 8, 2, 1),
        'Полностью сопоставлено: 5 из 8. Сопоставление не завершено: 2. Истёк срок ожидания: 1');
    assert.equal(ru.t('{0} per request', 250), '250 за запрос');
    assert.equal(ru.t('Signing in with {0}.', 'Basic Auth'), 'Вход с использованием Basic Auth.');
});

test('Russian counts use the number, including teens, zero and fractions', () => {
    const ru = load('ru');
    for (const [n, expected] of [[0, '0 сообщений'], [1, '1 сообщение'], [2, '2 сообщения'], [5, '5 сообщений'],
        [11, '11 сообщений'], [12, '12 сообщений'], [21, '21 сообщение'], [22, '22 сообщения'], [1.5, '1,5 сообщения']]) {
        assert.equal(ru.count(n, 'message', 'messages'), expected);
    }
    assert.equal(load('en').count(1000, 'message', 'messages'), '1,000 messages');
});

test('HTML messages escape translated literals and preserve the original escaped arguments', () => {
    const lang = load('ru');
    lang.register('ru', { 'Subject: {0}': '"<{0}>"' }, {});
    assert.equal(lang.html('Subject: {0}', '&lt;img&gt;'), '&quot;&lt;&lt;img&gt;&gt;&quot;');
    assert.equal(lang.t('Subject: {0}', 'Dashboard'), '"<Dashboard>"');
});

test('bundled catalogs have the same keys, parameters and a local help file for each release topic', () => {
    const catalogs = {};
    for (const code of ['en', 'ru']) {
        const catalog = fs.readFileSync(path.join(dir, code + '.js'), 'utf8');
        vm.runInNewContext(catalog, { i18n: { register: (lang, messages) => { catalogs[lang] = messages; } } });
    }
    assert.deepEqual(Object.keys(catalogs.en).sort(), Object.keys(catalogs.ru).sort());
    for (const [key, value] of Object.entries(catalogs.ru)) {
        const slots = text => (text.match(/\{(?:\d+|count|minutes)\}/g) || []).sort();
        assert.deepEqual(slots(value), slots(key), key);
    }
    const names = path.join(dir, '../../documentation/HelpDocs');
    assert.deepEqual(fs.readdirSync(path.join(dir, 'help/ru')).sort(), fs.readdirSync(names).sort());
});


test('technical identifiers stay outside localization', () => {
    const frontend = path.join(__dirname, '../../frontend');
    for (const name of fs.readdirSync(frontend).filter(n => /\.(js|html)$/.test(n))) {
        const source = fs.readFileSync(path.join(frontend, name), 'utf8');
        assert.doesNotMatch(source, /matchMedia\s*\(\s*i18n\./, name);
    }
    const details = fs.readFileSync(path.join(frontend, 'message-details.js'), 'utf8');
    assert.match(details, /data\.subject !== ["']Postfix Log Details["']/);
    const utils = fs.readFileSync(path.join(frontend, 'utils.js'), 'utf8');
    assert.match(utils, /box\.className = `markdown-alert markdown-alert-\$\{type\}`/);
    const ru = load('ru');
    assert.equal(ru.t('Dashboard'), 'Обзор');
    for (const name of ['(max-width: 760px)', '(min-width: 1000px)', '(prefers-color-scheme: dark)']) {
        assert.equal(ru.t(name), name);
    }
});


test('Russian operational counts have no English plural suffixes', () => {
    const ru = load('ru'), en = load('en');
    for (const [n, failed, containers, recipients, reports] of [
        [0, '0 ошибок входа', '0 контейнеров', '0 получателей', '0 отчётов DMARC'],
        [1, '1 ошибка входа', '1 контейнер', '1 получатель', '1 отчёт DMARC'],
        [2, '2 ошибки входа', '2 контейнера', '2 получателя', '2 отчёта DMARC'],
        [11, '11 ошибок входа', '11 контейнеров', '11 получателей', '11 отчётов DMARC'],
        [21, '21 ошибка входа', '21 контейнер', '21 получатель', '21 отчёт DMARC'],
        [22, '22 ошибки входа', '22 контейнера', '22 получателя', '22 отчёта DMARC'],
    ]) {
        assert.equal(ru.count(n, 'failed login', 'failed logins'), failed);
        assert.equal(ru.t('{0} stopped', ru.count(n, 'container', 'containers')), 'Остановлено: ' + containers);
        assert.equal(ru.count(n, 'recipient', 'recipients'), recipients);
        assert.equal(ru.t('{0} {1} {2}', n, 'DMARC', ru.word(n, 'report', 'reports')), reports);
        assert.equal(en.t('{0} {1} {2}', n, 'DMARC', en.word(n, 'report', 'reports')), `${n} DMARC report${n === 1 ? '' : 's'}`);
    }
    assert.equal(ru.word(22, 'matching report', 'matching reports'), 'найденных отчёта');
    assert.equal(ru.count(11, 'time', 'times'), '11 раз');
    assert.equal(ru.count(2, 'trap name', 'trap names'), '2 имени учётных записей');
    assert.equal(ru.count(21, 'country', 'countries'), '21 страна');
});

test('concurrent settings save does not claim that Rspamd blocks were removed', () => {
    const ru = load('ru');
    assert.match(ru.t('Another window already turned {0} off. No Rspamd blocks were removed by this save.', 'Исключения доставки'), /ни одна блокировка Rspamd не была удалена/);
});
