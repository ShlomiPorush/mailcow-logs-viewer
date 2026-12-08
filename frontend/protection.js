let protectionRules = null;
let protectionCaps = { can_ban: false, geoip: false, raw_logs: false };
let protectionSuggestions = [];
let protectionCountrySuggestions = [];
let protectionDirty = false;
let protectionSaved = null;

const PROTECTION_RULE_LABELS = {
    trap: 'Trap account',
    unknown_accounts: 'Unknown accounts',
    repeat_offender: 'Repeat offender',
    subnet: 'Attacking network',
    country: 'Country',
    breach: 'Possible stolen password'
};
const PROTECTION_BAN_RULES = ['trap', 'unknown_accounts', 'repeat_offender', 'subnet', 'country'];
const PROTECTION_BAN_LENGTHS = [[1, '1 hour'], [6, '6 hours'], [24, '1 day'], [168, '7 days'], [720, '30 days'], [2160, '90 days'], [0, 'Until removed by hand']];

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
    const picked = text.match(/\(([A-Za-z]{2})\)$/);
    if (picked) return picked[1].toUpperCase();
    if (/^[A-Za-z]{2}$/.test(text)) {
        const code = text.toUpperCase();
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
        case 'watching': return uiTag('Watching', 'warn');
        case 'pending': return uiTag(hit.error ? 'Not banned yet' : 'Banning', 'warn');
        case 'banned': return uiTag(hit.expires_at ? `Banned until ${formatTime(hit.expires_at)}` : 'Banned until removed', 'fail');
        case 'alert': return uiTag('Alert', 'fail');
        case 'expired': return uiTag(hit.mode === 'watch' ? 'No new activity' : 'Ban ended', '');
        case 'undone': return uiTag('Ban undone', '');
        case 'dismissed': return uiTag('Dismissed', '');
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
        title: allow ? 'Switch to an allowlist' : 'Switch to a denylist',
        message: `The list has ${count} countr${count === 1 ? 'y' : 'ies'}. ${allow
            ? 'On an allowlist they are allowed, and failed logins from every other country are caught.'
            : 'On a denylist, failed logins from them are caught.'}\nClear the list to start over, or keep these countries.`,
        confirmText: 'Clear the list', cancelText: 'Keep the countries',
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
        showToast('No such country. Pick one from the list, or type its two-letter code.', 'error');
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
        if (!quiet) showToast('Protection rules saved', 'success');
        loadProtection();
    } catch (error) {
        showToast(`Could not save the rules: ${uiErrorText(error)}`, 'error');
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
        showToast(`Could not ${action === 'ban' ? 'ban' : action}: ${uiErrorText(error)}`, 'error');
        if (button) button.disabled = false;
    }
}

function banProtectionHit(id, button) {
    protectionHitAction(id, 'ban', button, hit => `${hit.ip} is on the Fail2ban denylist`);
}

function undoProtectionHit(id, button) {
    protectionHitAction(id, 'undo', button, hit => `The ban on ${hit.ip} is lifted`);
}

function dismissProtectionHit(id) {
    protectionHitAction(id, 'dismiss', null, null);
}
