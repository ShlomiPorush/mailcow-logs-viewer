let usersData = null;
let usersSeq = 0;
let usersFailed = false;

const USERS_ACCESS_LABELS = { admin: i18n.t('Admin'), operator: i18n.t('Operator'), viewer: i18n.t('Viewer'), limited: i18n.t('Limited'), custom: i18n.t('Custom'), own: i18n.t('Own mail only'), none: i18n.t('No access') };
const USERS_LIMIT_MAX = 100;
const USERS_LIMIT_ENTRY_MAX = 320;
const USERS_LIMIT_EMPTY = i18n.t('Enter at least one address or domain whose mail this user may see.');
const USERS_OWN_NOTE = i18n.t('Each person sees only mail to or from the address they signed in with.');
const USERS_ACCESS_TONES = { admin: 'warn', operator: 'info', viewer: '' };

const USERS_ICON_PERSON = '<svg class="ui-channel-icon" width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4" stroke-width="2"></circle><path stroke-linecap="round" stroke-width="2" d="M4 20c1.5-3.5 4.5-5 8-5s6.5 1.5 8 5"></path></svg>';
const USERS_ICON_KEY = '<svg class="ui-channel-icon" width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="15" r="4" stroke-width="2"></circle><path stroke-linecap="round" stroke-width="2" d="M11 12l9-9M17 6l3 3M15 8l2 2"></path></svg>';

async function loadUsersPanel() {
    const panel = document.getElementById('users-panel');
    if (!panel) return;
    const seq = ++usersSeq;
    try {
        const response = await authenticatedFetch('/api/users');
        if (!response.ok) throw await responseError(response);
        const data = await response.json();
        if (seq !== usersSeq) return;
        usersData = data;
        renderUsersPanel();
    } catch (e) {
        if (seq !== usersSeq) return;
        console.error('Users error:', e);
        usersFailed = true;
        uiReplaceKeepingFocus(panel, `<section class="ui-panel ui-set-channels"><p class="ui-empty ui-text-fail">${i18n.th('Could not load users: {0}', i18n.markup(escapeHtml(uiSentence(uiErrorText(e)))))}${uiRetryButton('loadUsersPanel()')}</p></section>`);
    }
}

function usersName(user) {
    return (user.kind === 'oauth2' ? user.email : user.username) || '';
}

function usersAreaLabels() {
    const labels = {};
    (usersData.areas || []).forEach(a => { labels[a.id] = a.label; });
    return labels;
}

function usersPresetAreas(level) {
    const preset = (usersData.presets || []).find(p => p.id === level);
    return preset ? { ...(preset.areas || {}) } : {};
}

function usersPresetLines(level) {
    const settingsLine = i18n.t('Cannot manage Settings, users, or AI agents');
    if (level === 'admin') return [i18n.t('Views every page and takes every action'), i18n.t('Manages Settings, users and AI agents')];
    if (level === 'viewer') return [i18n.t('Views all monitoring pages'), i18n.t('Takes no action'), settingsLine];
    if (level === 'custom') return [i18n.t('Choose below what this user may view and do in each area'), settingsLine];
    if (level === 'limited') return [i18n.t('Views Messages, Quarantine, Mailbox Stats and Devices, only for mail to or from the addresses and domains below'),
        i18n.t('Releases and deletes their own quarantined messages'), settingsLine];
    const operator = usersPresetAreas('operator');
    const labels = usersAreaLabels();
    const acts = (usersData.areas || []).filter(a => operator[a.id] === 'act').map(a => a.label);
    const viewOnly = (usersData.areas || []).filter(a => a.act && operator[a.id] === 'view');
    const lines = [i18n.t('Views all monitoring pages'), i18n.t('Takes every action: {0}', usersAnd(acts))];
    if (viewOnly.length === 1 && viewOnly[0].id === 'rspamd') lines.push(i18n.t('Views Rspamd maps, but cannot edit them'));
    else if (viewOnly.length) lines.push(i18n.t('Views {0}, but takes no action there', viewOnly.map(a => labels[a.id] || a.id).join(', ')));
    lines.push(settingsLine);
    return lines;
}

const USERS_PASSWORD_SHORT = i18n.t('Use at least 8 characters.');
const USERS_PASSWORD_LONG = i18n.t('Use at most 256 characters.');
const USERS_PASSWORD_CHECKING = i18n.t('Checking the password. Try again in a moment.');
const USERS_PASSWORD_UNCHECKED = i18n.t('Could not check the password. Try again.');
const USERS_PASSWORD_RULES = [
    ['length', i18n.t('8 or more characters'), text => [...text].length >= 8],
    ['upper', i18n.t('An uppercase letter'), text => /\p{Lu}/u.test(text)],
    ['lower', i18n.t('A lowercase letter'), text => /\p{Ll}/u.test(text)],
    ['digit', i18n.t('A number'), text => /\p{Nd}/u.test(text)],
    ['symbol', i18n.t('A symbol'), text => /[^\p{L}\p{Nd}]/u.test(text)],
];
const USERS_STRENGTH = ['', i18n.t('Weak'), i18n.t('Fair'), i18n.t('Good'), i18n.t('Strong')];

function usersPasswordCheck(password) {
    const text = String(password || '');
    const met = {};
    USERS_PASSWORD_RULES.forEach(([id, , test]) => { met[id] = test(text); });
    const length = [...text].length;
    const complete = Object.values(met).every(Boolean);
    const level = !text ? 0 : !complete ? 1 : length >= 14 ? 4 : length >= 10 ? 3 : 2;
    return { met, level };
}

const USERS_PASSWORD_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const USERS_PASSWORD_LOWER = 'abcdefghijkmnpqrstuvwxyz';
const USERS_PASSWORD_DIGITS = '23456789';
const USERS_PASSWORD_SYMBOLS = '!@#$%*-_';

function usersRandomIndex(n) {
    const limit = Math.floor(0x100000000 / n) * n;
    const draw = new Uint32Array(1);
    for (;;) {
        crypto.getRandomValues(draw);
        if (draw[0] < limit) return draw[0] % n;
    }
}

function usersShuffle(items) {
    for (let i = items.length - 1; i > 0; i--) {
        const j = usersRandomIndex(i + 1);
        [items[i], items[j]] = [items[j], items[i]];
    }
    return items;
}

function usersGeneratePassword(length) {
    const pick = set => set[usersRandomIndex(set.length)];
    const symbols = Math.max(1, Math.floor(length / 8));
    const plain = USERS_PASSWORD_UPPER + USERS_PASSWORD_LOWER + USERS_PASSWORD_DIGITS;
    const body = [pick(USERS_PASSWORD_UPPER), pick(USERS_PASSWORD_LOWER), pick(USERS_PASSWORD_DIGITS)];
    while (body.length < length - symbols) body.push(pick(plain));
    usersShuffle(body);
    let places;
    do {
        places = new Set(usersShuffle(Array.from({ length: length - 2 }, (_, i) => i + 1)).slice(0, symbols));
    } while ([...places].some(at => places.has(at + 1)));
    let next = 0;
    return Array.from({ length }, (_, i) => (places.has(i) ? pick(USERS_PASSWORD_SYMBOLS) : body[next++])).join('');
}

function usersPasswordMeterHtml(hidden) {
    return `<div class="ui-pw-tools">
        <button type="button" class="ui-btn ui-btn-sm" id="user-edit-pw-generate">${i18n.th('Generate')}</button>
        <label class="ui-pw-length" for="user-edit-pw-length">${i18n.th('Length')}
            <input type="range" id="user-edit-pw-length" class="ui-pw-range" min="12" max="64" value="20" data-guard-skip>
            <output id="user-edit-pw-length-value" for="user-edit-pw-length">20</output></label>
        <button type="button" class="ui-btn ui-btn-sm" id="user-edit-pw-copy" aria-label="${i18n.th('Copy the password')}" disabled>${i18n.th('Copy')}</button>
    </div>
    <div class="ui-pw-meter${hidden ? ' hidden' : ''}" id="user-edit-pw-meter" data-level="0">
        <div class="ui-pw-bar" aria-hidden="true"><i></i><i></i><i></i><i></i></div>
        <div id="user-edit-pw-status" aria-live="polite">
            <p class="ui-pw-label" id="user-edit-pw-label"></p>
            <p class="ui-field-problem hidden" id="user-edit-pw-problem"></p>
        </div>
        <ul class="ui-pw-rules" aria-label="${i18n.th('Password strength checks')}">
            ${USERS_PASSWORD_RULES.map(([id, label]) => `<li data-rule="${id}" data-met="false"><span class="ui-pw-mark" aria-hidden="true">✗</span>${escapeHtml(label)}<span class="ui-sr-only">${i18n.th(', not met')}</span></li>`).join('')}
        </ul>
    </div>`;
}

function usersShowPasswordMeter(modal, password, keepWhenEmpty) {
    const meter = modal.querySelector('#user-edit-pw-meter');
    if (!meter) return;
    const check = usersPasswordCheck(password);
    meter.classList.toggle('hidden', keepWhenEmpty && !password);
    meter.dataset.level = String(check.level);
    const label = meter.querySelector('#user-edit-pw-label');
    const words = check.level ? i18n.t('Password strength: {0}', USERS_STRENGTH[check.level]) : '';
    if (label.textContent !== words) label.textContent = words;
    meter.querySelectorAll('li[data-rule]').forEach(item => {
        const on = !!check.met[item.dataset.rule];
        item.dataset.met = String(on);
        item.querySelector('.ui-pw-mark').textContent = on ? '✓' : '✗';
        item.querySelector('.ui-sr-only').textContent = on ? i18n.t(', met') : i18n.t(', not met');
    });
}

function usersShowProblem(modal, id, text) {
    const line = modal.querySelector(`#${id}`);
    if (!line) return;
    if (line.textContent !== text) line.textContent = text;
    line.classList.toggle('hidden', !text);
}

let usersPwCheck = { seq: 0, value: '', answer: null, timer: null };

function usersCheckPassword(modal, value, now, retry = true) {
    clearTimeout(usersPwCheck.timer);
    const seq = ++usersPwCheck.seq;
    usersPwCheck = { seq, value, answer: null, timer: null };
    usersShowProblem(modal, 'user-edit-pw-problem', '');
    usersValidate(modal);
    if (!value) return Promise.resolve();
    const ask = async () => {
        let answer = { ok: false, failed: true, problem: USERS_PASSWORD_UNCHECKED };
        try {
            const response = await authenticatedFetch('/api/users/password-check', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: value }) });
            const data = response.ok ? await response.json().catch(() => null) : null;
            if (response.status === 422) answer = { ok: false, problem: USERS_PASSWORD_LONG };
            else if (data && typeof data.ok === 'boolean' && (data.ok || typeof data.problem === 'string')) {
                answer = { ok: data.ok, problem: data.ok ? '' : data.problem };
            }
        } catch (e) {}
        if (seq !== usersPwCheck.seq || !modal.isConnected) return;
        usersPwCheck.answer = answer;
        usersShowProblem(modal, 'user-edit-pw-problem', answer.problem);
        usersValidate(modal);
        if (answer.failed && retry) {
            usersPwCheck.timer = setTimeout(() => {
                if (usersPwCheck.seq === seq && modal.isConnected) usersCheckPassword(modal, value, true, false);
            }, 3000);
        }
    };
    if (now) return ask();
    usersPwCheck.timer = setTimeout(ask, 300);
    return Promise.resolve();
}

const USERS_USERNAME_RULE = i18n.t('A username has 1 to 64 characters: letters, digits and . _ @ -');
function usersUsernameProblem(value) {
    const name = String(value || '').trim();
    if (!name) return i18n.t('Enter a username.');
    return [...name].length > 64 ? USERS_USERNAME_RULE : '';
}

function usersEmailProblem(value, field) {
    if (!String(value || '').trim()) return i18n.t('Enter the email address.');
    return field && field.validity && field.validity.typeMismatch ? i18n.t('Enter one email address.') : '';
}

function usersFormProblem(modal) {
    const adding = !modal.dataset.version;
    const kind = modal.querySelector('#user-edit-kind-value').value;
    if (adding) {
        const email = modal.querySelector('#user-edit-email');
        const problem = kind === 'local' ? usersUsernameProblem(modal.querySelector('#user-edit-name')?.value)
            : usersEmailProblem(email?.value, email);
        if (problem) return problem;
    }
    const field = modal.querySelector('#user-edit-pass');
    if (kind === 'local' && field && (adding || field.value)) {
        if (!field.value) return USERS_PASSWORD_SHORT;
        if (usersPwCheck.value !== field.value || !usersPwCheck.answer) return USERS_PASSWORD_CHECKING;
        if (!usersPwCheck.answer.ok) return usersPwCheck.answer.problem || USERS_PASSWORD_UNCHECKED;
    }
    if (modal.querySelector('#user-edit-level-value').value === 'custom'
        && !modal.querySelector('#user-edit-grid input[data-kind="view"]:checked')) return i18n.t('Select View for at least one area.');
    return usersLimitProblem(modal);
}

function usersLimitEntries(modal) {
    return [...new Set(String(modal.querySelector('#user-edit-limit')?.value || '').split(/[\s,;]+/).filter(Boolean))];
}

function usersLimitProblem(modal) {
    if (modal.querySelector('#user-edit-level-value').value !== 'limited') return '';
    const entries = usersLimitEntries(modal);
    if (!entries.length) return USERS_LIMIT_EMPTY;
    if (entries.length > USERS_LIMIT_MAX) return i18n.t('Enter at most {0} addresses and domains.', USERS_LIMIT_MAX);
    const long = entries.find(entry => entry.length > USERS_LIMIT_ENTRY_MAX);
    return long ? i18n.t('{0} is not an email address or a domain. Enter one such as alice@example.com or example.com.', long.slice(0, 80)) : '';
}

function usersIsLimitAnswer(modal, text) {
    if (modal.querySelector('#user-edit-level-value').value !== 'limited') return false;
    if (text.includes(USERS_LIMIT_EMPTY) || text.includes(i18n.t('Enter at most {0} addresses and domains.', USERS_LIMIT_MAX))) return true;
    return usersLimitEntries(modal).some(entry => text.includes(entry.slice(0, 80)));
}

function usersValidate(modal) {
    const problem = usersFormProblem(modal);
    modal.querySelector('#user-edit-save')?.setAttribute('aria-disabled', String(!!problem));
    const field = modal.querySelector('#user-edit-pass');
    const copy = modal.querySelector('#user-edit-pw-copy');
    if (field && copy) copy.disabled = !(field.value && usersPwCheck.value === field.value && usersPwCheck.answer && usersPwCheck.answer.ok);
    return problem;
}

function usersWirePassword(modal, keepWhenEmpty) {
    const field = modal.querySelector('#user-edit-pass');
    if (!field) return;
    const length = modal.querySelector('#user-edit-pw-length');
    const copy = modal.querySelector('#user-edit-pw-copy');
    let generated = false;
    const update = now => {
        usersShowPasswordMeter(modal, field.value, keepWhenEmpty);
        usersCheckPassword(modal, field.value, now);
    };
    const fill = () => {
        field.value = usersGeneratePassword(Number(length.value));
        field.type = 'text';
        generated = true;
        update(true);
    };
    modal.querySelector('#user-edit-pw-generate').addEventListener('click', fill);
    length.addEventListener('input', () => {
        modal.querySelector('#user-edit-pw-length-value').textContent = length.value;
        if (generated) fill();
    });
    field.addEventListener('input', () => {
        if (generated) {
            generated = false;
            field.type = 'password';
        }
        update(false);
    });
    copy.addEventListener('click', event => copyToClipboard(field.value, event, i18n.t('Password')));
    update(false);
}

function usersWireForm(modal) {
    [['#user-edit-name', 'user-edit-name-problem', usersUsernameProblem], ['#user-edit-email', 'user-edit-email-problem', usersEmailProblem]]
        .forEach(([selector, id, problemOf]) => {
            const field = modal.querySelector(selector);
            if (!field) return;
            field.addEventListener('change', () => usersShowProblem(modal, id, field.value.trim() ? problemOf(field.value, field) : ''));
            field.addEventListener('input', () => { if (!problemOf(field.value, field)) usersShowProblem(modal, id, ''); });
        });
    const limit = modal.querySelector('#user-edit-limit');
    limit.addEventListener('change', () => usersShowProblem(modal, 'user-edit-limit-problem', limit.value.trim() ? usersLimitProblem(modal) : ''));
    limit.addEventListener('input', () => { if (!usersLimitProblem(modal)) usersShowProblem(modal, 'user-edit-limit-problem', ''); });
    modal.addEventListener('input', () => usersValidate(modal));
    modal.addEventListener('change', () => usersValidate(modal));
    modal.addEventListener('click', () => usersValidate(modal));
    usersValidate(modal);
}

function usersPresetText(level) {
    return `<ul class="ui-users-preset">${usersPresetLines(level).map(line => `<li>${escapeHtml(line)}</li>`).join('')}</ul>`;
}

function usersAreaChips(areas) {
    const labels = usersAreaLabels();
    const entries = Object.entries(areas || {});
    if (!entries.length) return `<span class="ui-muted">${i18n.th('No access')}</span>`;
    const acts = entries.filter(([, mode]) => mode === 'act');
    const views = entries.filter(([, mode]) => mode !== 'act');
    const chips = acts.map(([id]) => uiTag(i18n.t('{0}: Take action', labels[id] || id), 'warn'));
    if (views.length && entries.length === (usersData.areas || []).length) {
        chips.push(uiTag(acts.length ? i18n.t('All other areas: View only') : i18n.t('All areas: View only'), ''));
    } else {
        views.forEach(([id]) => chips.push(uiTag(i18n.t('{0}: View only', labels[id] || id), '')));
    }
    return chips.join(' ');
}

function usersAccessChips(user) {
    if (user.access === 'custom') return usersAreaChips(user.areas);
    if (user.access === 'limited') {
        const entries = user.limit_to || [];
        const shown = entries.slice(0, 3).join(', ');
        const rest = entries.length - 3;
        return `${uiTag(USERS_ACCESS_LABELS.limited, '')} <span class="ui-muted">${escapeHtml(rest > 0 ? i18n.t('{0} and {1} more', shown, rest) : shown)}</span>`;
    }
    return uiTag(USERS_ACCESS_LABELS[user.access] || user.access, USERS_ACCESS_TONES[user.access] || '');
}

function usersWhen(iso) {
    return iso ? uiTime(iso, formatTime(iso, { seconds: false })) : `<span class="ui-muted">${i18n.th('never')}</span>`;
}

function usersProvider() {
    const name = usersData && usersData.oauth2 && typeof usersData.oauth2.provider_name === 'string' ? usersData.oauth2.provider_name.trim() : '';
    return name || 'OAuth2';
}

function usersYou() {
    return (usersData && usersData.you) || { kind: 'builtin', user_id: null, via_default: false, email: null };
}

function usersNormEmail(value) {
    return String(value || '').trim().normalize('NFKC').toLowerCase().trim();
}

function usersIsYou(user) {
    const you = usersYou();
    return !!user && you.user_id != null && you.kind === user.kind && you.user_id === user.id;
}

function usersAccessOf(level, areas) {
    if (level === 'none') return { admin: false, areas: {} };
    return { admin: level === 'admin', areas: level === 'custom' ? (areas || {}) : usersPresetAreas(level === 'own' ? 'limited' : level) };
}

function usersAccessNow() {
    const areas = {};
    (usersData.areas || []).forEach(a => {
        if (a.act && userCan(a.id, 'write')) areas[a.id] = 'act';
        else if (userCan(a.id)) areas[a.id] = 'view';
    });
    return { admin: userIsAdmin(), areas };
}

function usersLoss(before, after) {
    const lost = { admin: before.admin && !after.admin, views: [], acts: [] };
    (usersData.areas || []).forEach(a => {
        const was = before.admin ? (a.act ? 'act' : 'view') : before.areas[a.id];
        const will = after.admin ? (a.act ? 'act' : 'view') : after.areas[a.id];
        if (was && !will) lost.views.push(a.label);
        else if (was === 'act' && will !== 'act') lost.acts.push(a.label);
    });
    return lost.admin || lost.views.length || lost.acts.length ? lost : null;
}

function usersAnd(items) {
    return items.length > 1 ? i18n.t('{0} and {1}', items.slice(0, -1).join(', '), items[items.length - 1]) : items.join('');
}

function usersLossText(lost) {
    const parts = [];
    if (lost.admin) parts.push(i18n.t('Settings, Users and AI agents'));
    if (lost.views.length) parts.push(usersAnd(lost.views));
    if (lost.acts.length) parts.push(i18n.t('the actions you can take in {0}', usersAnd(lost.acts)));
    return i18n.t('you will lose {0}', parts.length > 1 ? i18n.t('{0}, and {1}', parts.slice(0, -1).join(', '), parts[parts.length - 1]) : parts[0]);
}

function usersSelfWarning(change) {
    const you = usersYou();
    const provider = usersProvider();
    const label = value => USERS_ACCESS_LABELS[value] || value;
    if (change.kind === 'default') {
        if (you.kind !== 'oauth2' || !you.via_default) return null;
        const start = i18n.t('You signed in with {0} and get the access for everyone else.', provider);
        if (change.value === 'none') return { message: `${start} ${i18n.t('Changing it to No access signs you out at once.')}`, confirmText: i18n.t('Change my access') };
        const lost = usersLoss(usersAccessNow(), usersAccessOf(change.value));
        return lost ? { message: `${start} ${i18n.t('Changing it to {0} changes your own access too: {1}.', label(change.value), usersLossText(lost))}`, confirmText: i18n.t('Change my access') } : null;
    }
    if (change.kind === 'add') {
        if (you.kind !== 'oauth2' || !you.via_default || !you.email || usersNormEmail(change.email) !== you.email) return null;
        const own = i18n.t('This is your own email address.');
        if (change.disabled) return { message: `${own} ${i18n.t('Adding it with sign-in disabled signs you out at once.')}`, confirmText: i18n.t('Disable my sign-in') };
        const lost = usersLoss(usersAccessNow(), usersAccessOf(change.level, change.areas));
        return lost ? { message: `${own} ${i18n.t('Adding it gives you this access instead of yours now: {0}.', usersLossText(lost))}`, confirmText: i18n.t('Change my access') } : null;
    }
    if (!usersIsYou(change.user)) return null;
    const local = change.user.kind === 'local';
    const own = local ? i18n.t('This is your own account.') : i18n.t('This is your own entry.');
    if (change.kind === 'delete') {
        if (local) return { message: `${own} ${i18n.t('Deleting it signs you out at once, and you can no longer sign in.')}`, confirmText: i18n.t('Delete my account') };
        const value = usersData.oauth2.default_access;
        if (value === 'none') return { message: `${own} ${i18n.t('Without it you cannot sign in, because users who are not on the list have no access.')}`, confirmText: i18n.t('Delete my account') };
        const lost = usersLoss(usersAccessNow(), usersAccessOf(value));
        return lost ? { message: `${own} ${i18n.t('Without it you get the access for everyone else ({0}): {1}.', label(value), usersLossText(lost))}`, confirmText: i18n.t('Delete my account') } : null;
    }
    if (change.disabled && !change.user.disabled) return { message: `${own} ${i18n.t('Disabling sign-in signs you out at once.')}`, confirmText: i18n.t('Disable my sign-in') };
    const lost = usersLoss(usersAccessNow(), usersAccessOf(change.level, change.areas));
    if (!lost) return null;
    return { message: `${own} ${local ? i18n.t('Changing its access signs you out at once, and {0}.', usersLossText(lost)) : i18n.t('Changing its access changes yours: {0}.', usersLossText(lost))}`, confirmText: i18n.t('Change my access') };
}

function usersAskSelf(warning) {
    return showConfirmModal({ title: i18n.t('Your own access'), message: warning.message, confirmText: warning.confirmText, isDangerous: true, focusCancel: true });
}

function usersBuiltinRow() {
    const builtin = usersData.builtin;
    const form = !!document.querySelector('[data-tab-extra="users"]');
    const where = form ? i18n.th('Change the username and password in Settings > Authentication.') : i18n.th('Change its name and password in {0}.', i18n.markup('<code>.env</code>'));
    return `
        <div class="ui-channel ui-agent" data-key="user-builtin">
            ${USERS_ICON_KEY}
            <div class="ui-q-who">
                <div class="ui-agent-title"><b>${escapeHtml(builtin.username || '')}</b> ${uiTag(i18n.t('Admin'), 'warn')} ${uiTag(i18n.t('Built-in'), 'info')}${usersYou().kind === 'builtin' && appAccess.name ? ' ' + uiTag(i18n.t('You'), 'info') : ''}</div>
                <small>${i18n.th('The built-in admin always has full access and cannot be deleted.')} ${where}</small>
            </div>
        </div>`;
}

function usersRow(user) {
    const id = Number(user.id);
    const blocked = user.disabled || user.name_conflict;
    const state = user.disabled ? ` ${uiTag(i18n.t('Sign-in disabled'), 'fail')}` : user.name_conflict ? ` ${uiTag(i18n.t('Cannot sign in'), 'fail')}` : '';
    const how = user.name_conflict ? i18n.th('It cannot sign in, because the built-in admin has the same name.')
        : user.kind === 'oauth2' ? i18n.th('Signs in with {0}', i18n.markup(escapeHtml(usersProvider())))
            : i18n.th('Signs in with a password · last signed in {0}', i18n.markup(usersWhen(user.last_login_at)));
    return `
        <div class="ui-channel ui-agent${blocked ? ' is-off' : ''}" data-key="user-${id}">
            ${USERS_ICON_PERSON}
            <div class="ui-q-who">
                <div class="ui-agent-title"><b>${escapeHtml(usersName(user))}</b>${usersIsYou(user) ? ' ' + uiTag(i18n.t('You'), 'info') : ''}${state} ${usersAccessChips(user)}</div>
                <small>${how}</small>
            </div>
            <div class="ui-row-actions">
                <button type="button" onclick="editUser(${id})" class="ui-btn ui-btn-sm">${i18n.th('Edit')}</button>
                <button data-acts="admin" type="button" onclick="deleteUser(${id})" class="ui-btn ui-btn-sm ui-btn-danger">${i18n.th('Delete')}</button>
            </div>
        </div>`;
}

function usersDefaultPanel() {
    const oauth2 = usersData.oauth2;
    if (!oauth2.enabled) return '';
    const value = oauth2.default_access;
    const note = value === 'none' ? i18n.th('Only users on the list can sign in.') : value === 'own' ? escapeHtml(USERS_OWN_NOTE) : i18n.th('Applies at once, also to people who are signed in now.');
    return `
        <section class="ui-panel ui-set-channels ui-users-default" aria-labelledby="users-default-h" data-key="oauth2-default">
            <div class="ui-list-head"><h4 class="ui-md-h" id="users-default-h">${i18n.th('Everyone else who signs in with {0}', i18n.markup(escapeHtml(usersProvider())))}</h4></div>
            <p class="ui-set-desc">${i18n.th('Sets access for {0} users who are not listed above. Add a user by email to give them different access.', i18n.markup(escapeHtml(usersProvider())))}</p>
            <div class="ui-sec-mode">
                <div class="ui-seg" role="group" aria-labelledby="users-default-h">
                    ${['admin', 'operator', 'viewer', 'own', 'none'].map(level => `<button data-acts="admin" type="button" aria-pressed="${value === level}" onclick="setUsersDefaultOnce('${level}', this)">${escapeHtml(USERS_ACCESS_LABELS[level])}</button>`).join('')}
                </div>
                <span class="ui-muted">${note}</span>
            </div>
        </section>`;
}

function renderUsersPanel() {
    const panel = document.getElementById('users-panel');
    if (!panel || !usersData) return;
    usersFailed = false;
    uiReplaceKeepingFocus(panel, usersPanelHtml());
}

async function refreshUsersPanel() {
    const panel = document.getElementById('users-panel');
    const busy = () => !!document.querySelector('.ui-dialog-backdrop:not(.hidden)');
    if (!panel || !panel.getClientRects().length || busy()) return;
    const seq = ++usersSeq;
    try {
        const response = await authenticatedFetch('/api/users', { timeout: PAGE_REFRESH_TIMEOUT });
        if (!response.ok) return;
        const data = await response.json();
        if (seq !== usersSeq || busy() || (!usersFailed && JSON.stringify(data) === JSON.stringify(usersData))) return;
        usersData = data;
        renderUsersPanel();
    } catch (e) {
    }
}

function usersPanelHtml() {
    const users = usersData.users || [];
    const builtin = usersData.builtin.basic_auth_enabled ? usersBuiltinRow() : '';
    const count = users.length + (builtin ? 1 : 0);
    const signInOff = !usersData.builtin.basic_auth_enabled && !usersData.oauth2.enabled;
    return `
        <section class="ui-panel ui-set-channels" aria-labelledby="users-list-h">
            <div class="ui-list-head" data-key="users-head">
                <h4 class="ui-md-h" id="users-list-h">${escapeHtml(uiCountLabel(count, 'user', 'users'))}</h4>
                <button type="button" onclick="editUser(null)" class="ui-btn ui-btn-sm ui-btn-primary ui-head-actions">${i18n.th('Add user')}</button>
            </div>
            ${signInOff ? uiLocked(i18n.t('Sign-in is off'), i18n.th('Turn on Basic Auth or OAuth2 in Settings > Authentication. Until then, anyone who can reach this app has full access.'), '') : ''}
            <div class="ui-channels">${builtin}${users.map(usersRow).join('') || (builtin ? '' : `<p class="ui-empty">${i18n.th('No users yet.')}</p>`)}</div>
        </section>
        ${usersDefaultPanel()}`;
}

function setUsersDefaultOnce(value, button) {
    return uiOnce('users-default', () => setUsersDefault(value), button);
}
async function setUsersDefault(value) {
    if (!uiMayAct('admin')) return;
    const oauth2 = usersData && usersData.oauth2;
    if (!oauth2 || oauth2.default_access === value) return;
    const self = usersSelfWarning({ kind: 'default', value });
    if (self && !(await usersAskSelf(self))) return;
    usersSeq++;
    try {
        const response = await authenticatedFetch('/api/users/oauth2-default', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ value, version: oauth2.version }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            showToast(i18n.t('Could not change the access: {0}', uiHttpErrorText(response.status, body)), 'error');
            if (response.status === 409) loadUsersPanel();
            return;
        }
        usersSeq++;
        const current = usersData.oauth2;
        const latest = Number(body.version) >= Number(current.version);
        if (latest) {
            current.default_access = body.default_access || value;
            current.version = body.version;
        }
        renderUsersPanel();
        if (latest) showToast(value === 'none' ? i18n.t('Only users on the list can sign in now') : i18n.t('Access changed'), 'success');
        else showToast(i18n.t('Someone else changed this access since. It is shown as it is now.'), 'info');
    } catch (e) {
        showToast(i18n.t('Could not change the access: {0}', uiErrorText(e)), 'error');
    }
}

function usersKinds() {
    const kinds = [];
    if (usersData.builtin.basic_auth_enabled) kinds.push('local');
    if (usersData.oauth2.enabled) kinds.push('oauth2');
    return kinds.length ? kinds : ['local', 'oauth2'];
}

function editUser(userId) {
    if (!usersData) return;
    const user = userId == null ? null : (usersData.users || []).find(u => u.id === userId);
    if (userId != null && !user) return;
    document.getElementById('user-edit-modal')?.remove();
    const kinds = usersKinds();
    const kind = user ? user.kind : kinds[0];
    const level = user ? user.access : 'operator';
    const areas = user ? (user.areas || {}) : usersPresetAreas('operator');
    const name = user ? usersName(user) : '';
    const box = (area, mode, on) => `<label class="ui-consent-box"><input type="checkbox" class="ui-check" data-area="${escapeHtml(area.id)}"
        data-kind="${mode}" ${on ? 'checked' : ''} aria-label="${mode === 'act' ? i18n.th('Action: {0}', i18n.markup(escapeHtml(area.label))) : i18n.th('View: {0}', i18n.markup(escapeHtml(area.label)))}"></label>`;
    const rows = (usersData.areas || []).map(area => `
        <div class="ui-consent-row">
            <div class="ui-consent-area"><b>${escapeHtml(area.label)}</b><small>${escapeHtml(area.view || '')}</small>
                ${area.act ? `<small class="ui-consent-act-text">${i18n.th('Actions: {0}', i18n.markup(escapeHtml(area.act)))}</small>` : ''}</div>
            ${box(area, 'view', !!areas[area.id])}
            ${area.act ? box(area, 'act', areas[area.id] === 'act') : `<span class="ui-consent-box"><small class="ui-muted">${i18n.th('No actions')}</small></span>`}
        </div>`).join('');
    const kindChoice = !user && kinds.length > 1 ? `
        <div><span class="ui-label" id="user-edit-kind-h">${i18n.th('Signs in with')}</span>
            <div class="ui-seg" role="group" aria-labelledby="user-edit-kind-h" id="user-edit-kind">
                ${kinds.map(k => `<button type="button" aria-pressed="${k === kind}" data-kind="${k}">${k === 'local' ? i18n.th('Password') : escapeHtml(usersProvider())}</button>`).join('')}
            </div>
        </div>` : '';
    const localFields = user && user.kind !== 'local' ? '' : `
        <div data-for="local" class="ui-form${kind === 'local' ? '' : ' hidden'}">
            ${user ? '' : `<label for="user-edit-name"><span class="ui-label">${i18n.th('Username')}</span>
                <input id="user-edit-name" class="ui-input" autocomplete="off" maxlength="64" spellcheck="false" aria-describedby="user-edit-name-problem"></label>
                <p class="ui-field-problem hidden" id="user-edit-name-problem" aria-live="polite"></p>`}
            <label for="user-edit-pass"><span class="ui-label">${user ? i18n.th('New password') : i18n.th('Password')}</span>
                <input id="user-edit-pass" type="password" class="ui-input" autocomplete="new-password" placeholder="${i18n.th('At least 8 characters')}" aria-describedby="user-edit-pw-status"></label>
            ${usersPasswordMeterHtml(!!user)}
            ${user ? `<p class="ui-set-desc">${i18n.th('Leave it empty to keep the current password. A new password signs {0} out.', i18n.markup(escapeHtml(name)))}</p>` : ''}
        </div>`;
    const oauthFields = user ? (user.kind === 'oauth2' ? `<p class="ui-set-desc">${i18n.th('Signs in with {0}.', i18n.markup(escapeHtml(usersProvider())))}</p>` : '') : `
        <div data-for="oauth2" class="ui-form${kind === 'oauth2' ? '' : ' hidden'}">
            <label for="user-edit-email"><span class="ui-label">${i18n.th('Email')}</span>
                <input id="user-edit-email" type="email" class="ui-input" autocomplete="off" maxlength="320" placeholder="user@example.com" aria-describedby="user-edit-email-problem"></label>
            <p class="ui-field-problem hidden" id="user-edit-email-problem" aria-live="polite"></p>
            <p class="ui-set-desc">${i18n.th('The email address {0} reports for this user.', i18n.markup(escapeHtml(usersProvider())))}</p>
        </div>`;
    const { backdrop: modal } = uiDialog({
        id: 'user-edit-modal', title: user ? i18n.t('Edit {0}', name) : i18n.t('Add user'), titleId: 'user-edit-h', size: 'md', close: closeUserEditModal,
        dataset: { version: user ? String(user.row_version) : '' },
        bodyClass: 'ui-form ui-agent-edit',
        form: { id: 'user-edit-form', onsubmit: `saveUserOnce(event, ${user ? Number(user.id) : 'null'})` },
        body: `
            <div>
                <label class="ui-sec-inline"><input type="checkbox" class="ui-check" id="user-edit-disabled" ${user && user.disabled ? 'checked' : ''}> ${i18n.th('Disable sign-in')}</label>
                <p class="ui-set-desc">${user ? i18n.th('When saved, signs this user out and prevents sign-in until you enable it again.') : i18n.th('Creates the user with sign-in disabled. You can enable it later.')}</p>
            </div>
            <input type="hidden" id="user-edit-kind-value" value="${kind}">
            <input type="hidden" id="user-edit-level-value" value="${level}">
            ${kindChoice}
            ${localFields}
            ${oauthFields}
            <div><span class="ui-label" id="user-edit-level-h">${i18n.th('Access')}</span>
                <div class="ui-seg" role="group" aria-labelledby="user-edit-level-h" id="user-edit-level">
                    ${['admin', 'operator', 'viewer', 'limited', 'custom'].map(l => `<button type="button" aria-pressed="${l === level}" data-level="${l}">${escapeHtml(USERS_ACCESS_LABELS[l])}</button>`).join('')}
                </div>
                <div id="user-edit-level-text">${usersPresetText(level)}</div>
            </div>
            <div id="user-edit-limit-box"${level === 'limited' ? '' : ' class="hidden"'}>
                <label for="user-edit-limit"><span class="ui-label">${i18n.th('Addresses and domains')}</span>
                    <textarea id="user-edit-limit" class="ui-textarea" rows="3" autocomplete="off" spellcheck="false" dir="ltr" aria-describedby="user-edit-limit-help user-edit-limit-problem">${escapeHtml(user && user.access === 'limited' ? (user.limit_to || []).join('\n') : '')}</textarea></label>
                <p class="ui-field-problem hidden" id="user-edit-limit-problem" aria-live="polite"></p>
                <p class="ui-set-desc" id="user-edit-limit-help">${i18n.th('Only mail to or from these, such as example.com or alice@example.com.')}</p>
            </div>
            <div class="ui-consent-areas${level === 'custom' ? '' : ' hidden'}" role="group" aria-label="${i18n.th('What this user may do')}" id="user-edit-grid">
                <div class="ui-consent-row ui-consent-row-head" aria-hidden="true"><span>${i18n.th('Area')}</span><span>${i18n.th('View')}</span><span>${i18n.th('Action')}</span></div>
                ${rows}
            </div>`,
        footClass: 'ui-agent-edit-foot',
        foot: `<p id="user-edit-error" class="ui-text-fail hidden" role="alert"></p>
            <button type="button" onclick="closeUserEditModal()" class="ui-btn">${i18n.th('Cancel')}</button>
            <button type="submit" form="user-edit-form" class="ui-btn ui-btn-primary" id="user-edit-save" aria-disabled="true">${user ? i18n.th('Save') : i18n.th('Add')}</button>`,
    });
    const press = (group, chosen) => group.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === chosen)));
    const grid = modal.querySelector('#user-edit-grid');
    modal.querySelector('#user-edit-level').addEventListener('click', event => {
        const button = event.target.closest('button[data-level]');
        if (!button) return;
        const chosen = button.dataset.level;
        const was = modal.querySelector('#user-edit-level-value').value;
        modal.querySelector('#user-edit-level-value').value = chosen;
        press(button.parentElement, button);
        modal.querySelector('#user-edit-level-text').innerHTML = usersPresetText(chosen);
        grid.classList.toggle('hidden', chosen !== 'custom');
        modal.querySelector('#user-edit-limit-box').classList.toggle('hidden', chosen !== 'limited');
        if (chosen !== 'limited') usersShowProblem(modal, 'user-edit-limit-problem', '');
        if (chosen === 'custom' && was !== 'custom') {
            const from = usersPresetAreas(was);
            grid.querySelectorAll('input[data-area]').forEach(input => {
                input.checked = input.dataset.kind === 'act' ? from[input.dataset.area] === 'act' : !!from[input.dataset.area];
            });
        }
    });
    modal.querySelector('#user-edit-kind')?.addEventListener('click', event => {
        const button = event.target.closest('button[data-kind]');
        if (!button) return;
        press(button.parentElement, button);
        modal.querySelector('#user-edit-kind-value').value = button.dataset.kind;
        modal.querySelectorAll('[data-for]').forEach(el => el.classList.toggle('hidden', el.dataset.for !== button.dataset.kind));
    });
    grid.addEventListener('change', event => {
        const changed = event.target;
        if (!changed.dataset || !changed.dataset.area) return;
        const other = grid.querySelector(`input[data-area="${CSS.escape(changed.dataset.area)}"][data-kind="${changed.dataset.kind === 'act' ? 'view' : 'act'}"]`);
        if (changed.dataset.kind === 'act' && changed.checked && other) other.checked = true;
        if (changed.dataset.kind === 'view' && !changed.checked && other) other.checked = false;
    });
    usersWirePassword(modal, !!user);
    usersWireForm(modal);
    uiGuardDialog(modal);
}

function closeUserEditModal(saved = false) {
    const modal = document.getElementById('user-edit-modal');
    const close = () => modal?.remove();
    if (saved || !modal) {
        uiDialogSaved(modal);
        close();
    } else uiCloseGuarded(modal, close);
}

function saveUserOnce(event, userId) {
    event.preventDefault();
    const button = event.submitter || document.getElementById('user-edit-save');
    return uiOnce(button || 'user-save', () => saveUser(event, userId), button, i18n.t('Saving...'));
}
async function saveUser(event, userId) {
    event.preventDefault();
    if (!uiMayAct('admin')) return;
    const modal = document.getElementById('user-edit-modal');
    const error = document.getElementById('user-edit-error');
    const say = text => { error.textContent = text; error.classList.remove('hidden'); };
    let problem = usersFormProblem(modal);
    if (problem === USERS_PASSWORD_CHECKING || problem === USERS_PASSWORD_UNCHECKED) {
        await usersCheckPassword(modal, modal.querySelector('#user-edit-pass').value, true);
        if (!modal.isConnected) return;
        problem = usersFormProblem(modal);
    }
    const limitField = modal.querySelector('#user-edit-limit');
    const sayLimit = text => { usersShowProblem(modal, 'user-edit-limit-problem', text); limitField.focus(); };
    if (problem && problem === usersLimitProblem(modal)) return sayLimit(problem);
    if (problem) return say(problem);
    const kind = modal.querySelector('#user-edit-kind-value').value;
    const level = modal.querySelector('#user-edit-level-value').value;
    const chosen = mode => [...modal.querySelectorAll(`#user-edit-grid input[data-kind="${mode}"]:checked`)].map(i => i.dataset.area);
    const custom = level === 'custom';
    const disabled = modal.querySelector('#user-edit-disabled').checked;
    const password = modal.querySelector('#user-edit-pass')?.value || '';
    let url = '/api/users';
    let method = 'POST';
    let body;
    if (userId == null) {
        const field = kind === 'local' ? modal.querySelector('#user-edit-name') : modal.querySelector('#user-edit-email');
        const name = (field ? field.value : '').trim();
        body = kind === 'local' ? { kind, username: name, password } : { kind, email: name };
    } else {
        url = `/api/users/${Number(userId)}`;
        method = 'PUT';
        body = { row_version: Number(modal.dataset.version) };
        if (password) body.password = password;
    }
    Object.assign(body, { access: level, views: custom ? chosen('view') : [], acts: custom ? chosen('act') : [],
        limit_to: level === 'limited' ? usersLimitEntries(modal) : [], disabled });
    const areas = {};
    body.views.forEach(id => { areas[id] = 'view'; });
    body.acts.forEach(id => { areas[id] = 'act'; });
    const change = userId != null ? { kind: 'edit', user: usersData.users.find(u => u.id === userId), level, areas, disabled }
        : body.kind === 'oauth2' ? { kind: 'add', email: body.email, level, areas, disabled } : null;
    const self = change && usersSelfWarning(change);
    if (self && !(await usersAskSelf(self))) return;
    try {
        usersSeq++;
        const response = await authenticatedFetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        if (!response.ok) {
            const answer = await response.json().catch(() => ({}));
            const text = uiHttpErrorText(response.status, answer);
            if (userId != null && (response.status === 409 || response.status === 404)) {
                closeUserEditModal(true);
                showToast(i18n.t('Could not save the user: {0}', text), 'error');
                loadUsersPanel();
                return;
            }
            if (response.status === 422 && usersIsLimitAnswer(modal, text)) return sayLimit(text);
            return say(text);
        }
        const saved = await response.json().catch(() => ({}));
        closeUserEditModal(true);
        showToast(userId == null ? i18n.t('{0} added', usersName(saved) || i18n.t('User')) : i18n.t('Changes saved'), 'success');
    } catch (e) {
        return say(i18n.t('Could not save the user: {0}', uiErrorText(e)));
    }
    loadUsersPanel();
}

async function deleteUser(userId) {
    if (!uiMayAct('admin')) return;
    const user = (usersData?.users || []).find(u => u.id === userId);
    if (!user) return;
    const name = usersName(user);
    const oauth2 = usersData.oauth2;
    const message = user.kind !== 'oauth2' || !oauth2.enabled
        ? i18n.t('Delete {0}? They are signed out at once and can no longer sign in.', name)
        : oauth2.default_access === 'none'
            ? i18n.t('Delete {0}? They can no longer sign in, because users who are not on the list have no access.', name)
            : i18n.t('Delete {0}? They can still sign in with {1} and then get the access for everyone else ({2}). To block them, edit them and turn on Disable sign-in.', name, usersProvider(), USERS_ACCESS_LABELS[oauth2.default_access] || oauth2.default_access);
    const self = usersSelfWarning({ kind: 'delete', user });
    const confirmed = await showConfirmModal({ title: i18n.t('Delete user'), message: `${self ? self.message : message} ${i18n.t('This cannot be undone.')}`,
        confirmText: self ? self.confirmText : i18n.t('Delete'), isDangerous: true, focusCancel: !!self });
    if (!confirmed) return;
    try {
        usersSeq++;
        const response = await authenticatedFetch(`/api/users/${Number(userId)}`, { method: 'DELETE' });
        if (!response.ok && response.status !== 404) {
            const answer = await response.json().catch(() => ({}));
            showToast(i18n.t('Could not delete the user: {0}', uiHttpErrorText(response.status, answer)), 'error');
        } else {
            showToast(i18n.t('{0} deleted', name), 'success');
        }
    } catch (e) {
        showToast(i18n.t('Could not delete the user: {0}', uiErrorText(e)), 'error');
    }
    loadUsersPanel();
}
