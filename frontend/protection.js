let protectionRules = null;
let protectionCaps = { can_ban: false, geoip: false, raw_logs: false };
let protectionSuggestions = [];
let protectionCountrySuggestions = [];
let protectionDirty = false;
let protectionSaved = null;

const PROTECTION_RULE_LABELS = {
    trap: i18n.t('Trap account'),
    unknown_accounts: i18n.t('Unknown accounts'),
    repeat_offender: i18n.t('Repeat offender'),
    subnet: i18n.t('Attacking network'),
    country: i18n.t('Country'),
    breach: i18n.t('Possible stolen password')
};
const PROTECTION_BAN_RULES = ['trap', 'unknown_accounts', 'repeat_offender', 'subnet', 'country'];
const PROTECTION_BAN_LENGTHS = [[1, i18n.t('1 hour')], [6, i18n.t('6 hours')], [24, i18n.t('1 day')], [168, i18n.t('7 days')], [720, i18n.t('30 days')], [2160, i18n.t('90 days')], [0, i18n.t('Until removed by hand')]];

let protectionLoadError = null;

async function loadProtection() {
    try {
        const rulesRes = await authenticatedFetch('/api/protection/rules');
        if (!rulesRes.ok) throw await responseError(rulesRes);
        const rulesData = await rulesRes.json();
        if (!protectionDirty) {
            protectionRules = rulesData.rules;
            protectionSaved = JSON.parse(JSON.stringify(rulesData.rules));
        }
        protectionCaps = rulesData.capabilities || protectionCaps;
        protectionSuggestions = rulesData.trap_suggestions || [];
        protectionCountrySuggestions = rulesData.country_suggestions || [];
        protectionLoadError = null;
        renderProtection();
    } catch (error) {
        console.error('Failed to load protection rules:', error);
        protectionLoadError = uiErrorText(error);
        renderSecuritySettings();
    }
    loadProtectionOverview();
}

function refreshProtectionHits() {
    if (protectionLoadError || !protectionRules) return loadProtection();
    loadProtectionOverview();
}

function renderProtection() {
    renderSecuritySettings();
    markProtectionDirty();
    renderSecurityOverview();
    renderSecurityCountries();
}

const PROTECTION_NOT_COUNTRIES = new Set(('EU EZ UN QO XA XB ZZ AC CP CQ DG EA IC TA '
    + 'AN BU CS DD DY FX NT SU TP YD YU ZR HV NH RH UK VD').split(' '));
let protectionCountryList = null;

function protectionCountries() {
    if (protectionCountryList) return protectionCountryList;
    protectionCountryList = [];
    let names;
    try {
        names = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
    } catch (e) {
        return protectionCountryList;
    }
    for (let a = 65; a <= 90; a++) {
        for (let b = 65; b <= 90; b++) {
            const code = String.fromCharCode(a, b);
            const name = PROTECTION_NOT_COUNTRIES.has(code) ? null : names.of(code);
            if (name && name !== code) protectionCountryList.push({ code, name });
        }
    }
    protectionCountryList.sort((x, y) => x.name.localeCompare(y.name));
    return protectionCountryList;
}

function protectionCountryName(code) {
    const known = protectionCountrySuggestions.find(s => s.code === code) || protectionCountries().find(c => c.code === code);
    return known ? `${known.name} (${code})` : code;
}

function protectionCountryCode(value) {
    const text = String(value || '').trim();
    const typed = (text.match(/\(([A-Za-z]{2})\)$/) || [])[1] || (/^[A-Za-z]{2}$/.test(text) ? text : '');
    if (typed) {
        const code = typed.toUpperCase();
        const known = protectionCountries().some(c => c.code === code) || protectionCountrySuggestions.some(s => s.code === code);
        return known ? code : '';
    }
    const named = protectionCountries().find(c => c.name.toLowerCase() === text.toLowerCase());
    return named ? named.code : '';
}

function protectionCountryPicked(field) {
    if (/\([A-Za-z]{2}\)$/.test(field.value.trim()) && addProtectionCountry(field.value)) field.value = '';
}

function protectionStatus(hit) {
    switch (hit.status) {
        case 'watching': return uiTag(i18n.t('Watching'), 'warn');
        case 'pending': return uiTag(hit.error ? i18n.t('Not banned yet') : i18n.t('Banning'), 'warn');
        case 'banned': return uiTag(hit.expires_at ? i18n.t('Banned until {0}', formatTime(hit.expires_at)) : i18n.t('Banned until removed'), 'fail');
        case 'alert': return uiTag(i18n.t('Alert'), 'fail');
        case 'expired': return uiTag(hit.mode === 'watch' ? i18n.t('No new activity') : i18n.t('Ban ended'), '');
        case 'undone': return uiTag(i18n.t('Ban undone'), '');
        case 'dismissed': return uiTag(i18n.t('Dismissed'), '');
        default: return uiTag(hit.status, '');
    }
}

function protectionChangeCount() {
    if (!protectionRules || !protectionSaved) return 0;
    let n = 0;
    for (const [rule, values] of Object.entries(protectionRules)) {
        for (const [key, value] of Object.entries(values)) {
            const saved = (protectionSaved[rule] || {})[key];
            if (String(JSON.stringify(value)).replace(/"/g, '') !== String(JSON.stringify(saved)).replace(/"/g, '')) n++;
        }
    }
    return n;
}

function markProtectionDirty() {
    const n = protectionChangeCount();
    protectionDirty = n > 0;
    securityUpdateSaveBar();
}

function discardProtectionRules() {
    protectionRules = JSON.parse(JSON.stringify(protectionSaved));
    protectionDirty = false;
    renderProtection();
}

function setProtectionRule(rule, key, value) {
    if (!protectionRules) return;
    protectionRules[rule][key] = value;
    renderProtection();
}

function setProtectionMode(rule, mode) {
    if (!protectionRules) return;
    protectionRules[rule].mode = mode;
    renderProtection();
}

const protectionListedKey = rule => rule.list_type === 'allow' ? 'allowed_countries' : 'countries';
const protectionListed = rule => rule[protectionListedKey(rule)];

async function setProtectionCountryListType(listType) {
    if (!protectionRules || protectionRules.country.list_type === listType) return;
    const rule = protectionRules.country;
    const countries = protectionListed(rule);
    const count = countries.length;
    const allow = listType === 'allow';
    const clear = count > 0 && await showConfirmModal({
        title: allow ? i18n.t('Switch to an allowlist') : i18n.t('Switch to a denylist'),
        message: `${i18n.tn(count, 'The list has {0} country.', 'The list has {0} countries.', count)} ${allow
            ? i18n.t('On an allowlist they are allowed, and failed logins from every other country are caught.')
            : i18n.t('On a denylist, failed logins from them are caught.')}\n${i18n.t('Clear the list to start over, or keep these countries.')}`,
        confirmText: i18n.t('Clear the list'), cancelText: i18n.t('Keep the countries'),
    });
    rule[protectionListedKey(rule)] = [];
    rule.list_type = listType;
    rule[protectionListedKey(rule)] = clear ? [] : countries;
    renderProtection();
}

function addTrapName(value) {
    const name = String(value || '').trim().toLowerCase();
    if (!name || !protectionRules) return;
    if (!protectionRules.trap.names.includes(name)) protectionRules.trap.names.push(name);
    renderProtection();
}

function removeTrapName(name) {
    if (!protectionRules) return;
    protectionRules.trap.names = protectionRules.trap.names.filter(n => n !== name);
    renderProtection();
}

function addProtectionCountry(value) {
    if (!String(value || '').trim() || !protectionRules) return false;
    const code = protectionCountryCode(value);
    if (!code) {
        showToast(i18n.t('No such country. Pick one from the list, or type its two-letter code.'), 'error');
        return false;
    }
    const listed = protectionListed(protectionRules.country);
    if (!listed.includes(code)) listed.push(code);
    renderProtection();
    const field = document.querySelector('#security-card-country input[name="code"]');
    if (field) field.focus();
    return true;
}

function removeProtectionCountry(code) {
    if (!protectionRules) return;
    const rule = protectionRules.country;
    rule[protectionListedKey(rule)] = protectionListed(rule).filter(c => c !== code);
    renderProtection();
}

async function saveProtectionRules(quiet = false) {
    if (!uiMayAct('security')) return;
    try {
        const res = await authenticatedFetch('/api/protection/rules', {
            method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rules: protectionRules })
        });
        if (!res.ok) throw await responseError(res);
        const data = await res.json().catch(() => ({}));
        protectionRules = data.rules;
        protectionSaved = JSON.parse(JSON.stringify(data.rules));
        protectionDirty = false;
        if (!quiet) showToast(i18n.t('Protection rules saved'), 'success');
        loadProtection();
    } catch (error) {
        showToast(i18n.t('Could not save the rules: {0}', uiErrorText(error)), 'error');
        return false;
    }
    return true;
}

async function protectionHitAction(id, action, button, done) {
    if (!uiMayAct('security')) return;
    if (button) button.disabled = true;
    try {
        const res = await authenticatedFetch(`/api/protection/hits/${id}/${action}`, { method: 'POST' });
        if (!res.ok) throw await responseError(res);
        const data = await res.json().catch(() => ({}));
        if (done) showToast(done(data), 'success');
        refreshProtectionHits();
        if (action !== 'dismiss') {
            fail2banSettingsLoaded = false;
            loadFail2BanSettings();
        }
    } catch (error) {
        const failed = { ban: i18n.mark('Could not ban: {0}'), undo: i18n.mark('Could not undo: {0}'), dismiss: i18n.mark('Could not dismiss: {0}') }[action];
        showToast(i18n.t(failed, uiErrorText(error)), 'error');
        if (button) button.disabled = false;
    }
}

function banProtectionHit(id, button) {
    protectionHitAction(id, 'ban', button, hit => i18n.t('{0} is on the Fail2ban denylist', hit.ip));
}

function undoProtectionHit(id, button) {
    protectionHitAction(id, 'undo', button, hit => i18n.t('The ban on {0} is lifted', hit.ip));
}

function dismissProtectionHit(id) {
    protectionHitAction(id, 'dismiss', null, null);
}
