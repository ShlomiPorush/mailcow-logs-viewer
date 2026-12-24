let securityOverview = null;
let securityHits = [];
let securityHistory = null;
let securityFilter = 'review';
let securityCountry = null;
let securityNetwork = null;
let securityOpenRow = null;
let securityRawLog = {};
let securityPage = null;
let securityPageError = null;
let securityPageLoading = false;
let securityPageSeq = 0;
let securityRefreshTimer = null;
let securityLastCounts = null;
let securityToTop = false;
let securityMoreObserver = null;
let securityDays = 1;
let securityCountries = null;
let securityNetworks = null;
let fail2banLoadError = false;
let securityStripOpen = false;

const securityPhone = () => window.matchMedia('(max-width: 760px)').matches;

const SECURITY_PAGE_SIZE = 50;
const SECURITY_DAYS = [1, 7, 30, 90];
const SECURITY_FILTERS = [['review', i18n.t('To review')], ['banned', i18n.t('Banned')], ['history', i18n.t('History')]];
const SECURITY_RULE_ORDER = ['trap', 'unknown_accounts', 'repeat_offender', 'subnet', 'country', 'breach'];
const SECURITY_RULE_NAMES = {
    trap: i18n.t('Trap accounts'), unknown_accounts: i18n.t('Unknown accounts'), repeat_offender: i18n.t('Repeat offenders'),
    subnet: i18n.t('Attacking networks'), country: i18n.t('Countries'), breach: i18n.t('Possible stolen password')
};

let securityTab = 'overview';
const SECURITY_TAB_ALIASES = { protection: null, fail2ban: 'fail2ban', abuse: 'abuse' };

function securityShowTab(tab) {
    let card;
    if (tab in SECURITY_TAB_ALIASES) {
        card = SECURITY_TAB_ALIASES[tab];
        tab = 'settings';
    }
    securityTab = tab;
    routerSyncSubpage('netfilter', tab, card !== undefined);
    document.querySelectorAll('.ui-se-tabs .modal-tab').forEach(btn => {
        const on = btn.id === `security-tab-btn-${tab}`;
        btn.classList.toggle('active', on);
        btn.setAttribute('aria-selected', on);
    });
    ['overview', 'lists', 'settings', 'events'].forEach(name => {
        const panel = document.getElementById(`security-tab-${name}`);
        if (panel) panel.classList.toggle('hidden', name !== tab);
    });
    if (tab !== 'overview' && document.getElementById('security-sheet')) securityCloseSheet();
    if (card) securityOpenCard(card);
}

async function loadSecurityOverview() {
    try {
        const res = await authenticatedFetch('/api/logs/netfilter/overview?hours=24');
        if (!res.ok) throw await responseError(res);
        securityOverview = await res.json();
        renderSecurityOverview();
        refreshSecurityAddresses();
    } catch (err) {
        console.error('Failed to load security overview:', err);
        const list = document.getElementById('security-list');
        if (list) list.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Could not load Security: {0}', uiSentence(uiErrorText(err)))}${uiRetryButton('loadSecurityOverview()')}</p>`;
    }
}

async function loadProtectionOverview() {
    try {
        const res = await authenticatedFetch('/api/protection/hits?status=active&limit=500');
        if (!res.ok) throw await responseError(res);
        const data = await res.json();
        securityHits = data.hits || [];
        if (securityFilter === 'history') loadSecurityHistory();
        refreshSecurityAddresses();
        renderSecurityOverview();
        if (!securityListsTyping()) renderSecurityLists();
        if (!securityEditing()) renderSecuritySettings();
    } catch (error) {
        console.error('Failed to load the protection hits:', error);
    }
}

async function loadSecurityHistory() {
    try {
        const res = await authenticatedFetch('/api/protection/hits?status=history&limit=200');
        if (!res.ok) throw await responseError(res);
        securityHistory = (await res.json()).hits || [];
    } catch (error) {
        securityHistory = [];
        showToast(i18n.t('Could not load the history: {0}', uiErrorText(error)), 'error');
    }
    renderSecurityOverview();
}

const securityBare = entry => fail2banBare(entry);

function securityFlag(code) {
    const url = code ? getFlagUrl(code, '16x12') : '';
    return url ? `<img class="ui-sec-flag" src="${url}" alt="" width="16" height="12" onerror="this.remove()">` : '';
}

function securityCountryCode(name) {
    const row = securityCountries && securityCountries.data.find(r => r.country_name === name);
    if (row) return row.country_code;
    const source = securityOverview && securityOverview.sources.find(s => s.country_name === name);
    if (source) return source.country_code;
    const listed = securityPage && securityPage.items.find(a => a.country === name);
    return listed ? listed.countryCode : '';
}
function securityFromServer(x) {
    return {
        ip: x.ip, state: x.state, tries: x.tries, attempts: x.attempts, users: x.users, services: x.services, hits: x.hits,
        country: x.country || '', countryCode: x.country_code || '', city: x.city || '', org: x.org || '', last: x.last_seen || '', f2b: x.f2b,
        listedAs: x.listed_as || '',
        networkSize: x.network_size || 0, networkRange: x.network_range || null, bannedThrough: x.banned_through || ''
    };
}

async function loadSecurityAddresses(more = false, limit = SECURITY_PAGE_SIZE) {
    if (securityFilter === 'history') return;
    if (more && (!securityPage || !securityPage.next || securityPageLoading)) return;
    const seq = ++securityPageSeq;
    securityPageLoading = true;
    const params = new URLSearchParams({ list: securityFilter, limit: String(limit), days: String(securityDays) });
    if (securityCountry) params.set('country', securityCountry);
    if (securityNetwork) params.set('network', securityNetwork);
    if (more) params.set('after', securityPage.next);
    try {
        const res = await authenticatedFetch(`/api/security/addresses?${params}`);
        if (!res.ok) throw await responseError(res);
        const data = await res.json();
        if (seq !== securityPageSeq) return;
        const items = data.items.map(securityFromServer);
        if (more) {
            const have = new Set(securityPage.items.map(a => a.ip));
            data.items = securityPage.items.concat(items.filter(a => !have.has(a.ip)));
        } else {
            data.items = items;
        }
        securityPage = data;
        securityPageError = null;
        securityCountries = { data: data.countries || [], since: data.since };
        securityNetworks = { data: data.networks || [], since: data.since };
        renderSecurityCountries();
    } catch (err) {
        if (seq !== securityPageSeq) return;
        console.error('Failed to load the security addresses:', err);
        securityPageError = uiErrorText(err);
    } finally {
        if (seq === securityPageSeq) securityPageLoading = false;
    }
    if (seq !== securityPageSeq) return;
    renderSecurityOverview();
    if (securityToTop && !more) {
        securityToTop = false;
        securityListToTop();
    }
}

function refreshSecurityAddresses() {
    clearTimeout(securityRefreshTimer);
    securityRefreshTimer = setTimeout(() => {
        const shown = securityPage ? securityPage.items.length : 0;
        if (shown <= 200) loadSecurityAddresses(false, Math.max(SECURITY_PAGE_SIZE, shown));
        else reloadSecurityAddresses(shown);
    }, 150);
}

async function reloadSecurityAddresses(shown) {
    if (securityFilter === 'history' || securityPageLoading) return;
    const seq = ++securityPageSeq;
    securityPageLoading = true;
    try {
        let page = null;
        const items = [];
        do {
            const params = new URLSearchParams({ list: securityFilter, limit: String(Math.min(200, shown - items.length)), days: String(securityDays) });
            if (securityCountry) params.set('country', securityCountry);
            if (securityNetwork) params.set('network', securityNetwork);
            if (page) params.set('after', page.next);
            const res = await authenticatedFetch(`/api/security/addresses?${params}`);
            if (!res.ok) throw await responseError(res);
            page = await res.json();
            if (seq !== securityPageSeq) return;
            const have = new Set(items.map(a => a.ip));
            items.push(...page.items.map(securityFromServer).filter(a => !have.has(a.ip)));
        } while (page.next && items.length < shown);
        const first = { ...page, items };
        securityPage = first;
        securityPageError = null;
        securityCountries = { data: page.countries || [], since: page.since };
        securityNetworks = { data: page.networks || [], since: page.since };
        renderSecurityCountries();
    } catch (err) {
        if (seq !== securityPageSeq) return;
        console.error('Failed to refresh the security addresses:', err);
        securityPageError = uiErrorText(err);
    } finally {
        if (seq === securityPageSeq) securityPageLoading = false;
    }
    if (seq === securityPageSeq) renderSecurityOverview();
}

function securityProtectionItems() {
    const rules = (typeof protectionSaved !== 'undefined' && protectionSaved) || (typeof protectionRules !== 'undefined' && protectionRules);
    const caps = typeof protectionCaps !== 'undefined' ? protectionCaps : {};
    const item = (state, name, note, key) => ({ state, name, note, key });
    const f2b = fail2banLoadError ? item('unknown', 'Fail2ban', i18n.t('mailcow did not answer'), 'fail2ban')
        : fail2banPolicy ? item('on', 'Fail2ban', i18n.t('{0} attempts, {1}', fail2banPolicy.max_attempts, formatSeconds(fail2banPolicy.ban_time)), 'fail2ban')
        : item('unknown', 'Fail2ban', '', 'fail2ban');
    const rule = key => {
        if (!rules || !rules[key]) return '';
        const r = rules[key];
        const needs = key === 'country' && !caps.geoip ? i18n.t('needs MaxMind GeoIP') : '';
        if (needs) return item('off', SECURITY_RULE_NAMES[key], needs, key);
        if (!r.enabled) return item('off', SECURITY_RULE_NAMES[key], '', key);
        if (key === 'breach') return item('watch', SECURITY_RULE_NAMES[key], i18n.t('alerts'), key);
        const bans = r.mode === 'enforce' && caps.can_ban;
        return item(bans ? 'on' : 'watch', SECURITY_RULE_NAMES[key], bans ? i18n.t('bans') : i18n.t('watching'), key);
    };
    const abuse = typeof smtpAbuseStatus !== 'undefined' && smtpAbuseStatus
        ? smtpAbuseStatus.enabled && !smtpAbuseStatus.rw_key_configured ? item('off', i18n.t('Outgoing spam'), i18n.t('needs a read-write API key'), 'abuse')
        : item(smtpAbuseStatus.enabled ? 'on' : 'off', i18n.t('Outgoing spam'), '', 'abuse') : '';
    return [f2b, ...SECURITY_RULE_ORDER.map(rule), abuse].filter(Boolean);
}

const securityProtectionOn = p => p.state === 'on' || p.state === 'watch';

const SECURITY_EYE = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    + '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle></svg>';
function securityProtectionMark(state) {
    return state === 'on' ? '✓' : state === 'watch' ? SECURITY_EYE : state === 'unknown' ? '?' : '✕';
}

function securityProtectionButton({ state, name, note, key }, opener = 'securityOpenProtection') {
    const label = { on: i18n.t('On'), watch: i18n.t('Watching only'), unknown: i18n.t('Unknown') }[state] || i18n.t('Off');
    return `<button type="button" class="ui-prot-item is-${state}" onclick="${opener}('${key}')" title="${escapeHtml(note ? i18n.t('{0}: {1}, {2}', name, label, note) : i18n.t('{0}: {1}', name, label))}">
        <span class="ui-prot-mark" aria-label="${escapeHtml(label)}">${securityProtectionMark(state)}</span>${escapeHtml(name)}${note ? `<small>${escapeHtml(note)}</small>` : ''}</button>`;
}

function securityProtections() {
    const protections = securityProtectionItems();
    const items = protections.map(p => securityProtectionButton(p));
    const on = protections.filter(securityProtectionOn).length;
    const summary = `<button type="button" class="ui-prot-sum" aria-expanded="${securityStripOpen}" onclick="securityStripOpen = !securityStripOpen; renderSecurityOverview()">
        ${i18n.th('Protection {0}', i18n.markup(`<b>${i18n.th('{0} of {1} on', on, items.length)}</b>`))}</button>`;
    return `${summary}<span class="ui-prot-title">${i18n.th('Protection')}</span>${items.join('')}`;
}

function securityRuleName(rule) {
    return SECURITY_RULE_NAMES[rule] || rule;
}

function securityRuleTags(hits) {
    return `<span class="ui-sec-tags">${[...new Set(hits.map(h => securityRuleName(h.rule)))].map(name => uiTag(name, 'warn')).join('')}</span>`;
}

function securityBanLength(hit) {
    const rule = typeof protectionSaved !== 'undefined' && protectionSaved ? protectionSaved[hit.rule] : null;
    const hours = Number(rule && rule.ban_hours !== undefined ? rule.ban_hours : hit.ban_hours) || 0;
    if (!hours) return { text: i18n.t('Ban permanently'), title: i18n.t('Ban it permanently: this rule\'s bans do not end') };
    const unit = hours % 168 === 0 ? i18n.t('{0}w', hours / 168) : hours % 24 === 0 ? i18n.t('{0}d', hours / 24) : i18n.t('{0}h', hours);
    return { text: i18n.t('Ban {0}', unit), title: i18n.t('Ban it for {0}; the ban is lifted then', formatSeconds(hours * 3600)) };
}

function securityFailedLogins(a) {
    return i18n.tn(a.tries, '{0} failed login {1}', '{0} failed logins {1}', Number(a.tries).toLocaleString(), securityWindowText());
}

function securityWithServices(a, text) {
    return a.services.length ? i18n.th('{0} ({1})', text, a.services.join(', ')) : escapeHtml(text);
}

function securityBold(text) {
    return i18n.markup(`<b>${escapeHtml(text)}</b>`);
}

function securityDescribe(a) {
    const rw = mailcowRwConfigured;
    const ipArg = escapeJsArg(a.ip);
    const hit = a.hits.find(h => h.status === 'banned') || a.hits.find(h => h.status === 'alert')
        || a.hits.find(h => h.status === 'pending') || a.hits.find(h => h.status === 'watching');
    const known = fail2banActiveBans !== null;
    const id = hit ? Number(hit.id) : 0;
    const B = 'type="button" class="ui-btn ui-btn-sm"';
    const undo = `<button ${B} onclick="undoProtectionHit(${id}, this)" title="${i18n.th('Lift the ban; the rule leaves it alone for a week')}">${i18n.th('Undo')}</button>`;
    const dismiss = `<button ${B} onclick="dismissProtectionHit(${id})" title="${i18n.th('Not an attack: the rule leaves it alone for a week')}">${i18n.th('Dismiss')}</button>`;
    const attempts = i18n.markup(securityWithServices(a, a.tries ? securityFailedLogins(a)
        : i18n.tn(Number(a.attempts) || 0, '{0} attempt {1}', '{0} attempts {1}', (Number(a.attempts) || 0).toLocaleString(), securityWindowText())));
    const listedBy = a.listedAs && securityBare(a.listedAs) !== a.ip ? `<span class="ui-sec-by">${i18n.th('as {0}', a.listedAs)}</span>` : '';
    const left = a.f2b && a.f2b.banned_until ? i18n.t('{0} left', a.f2b.banned_until) : '';
    const unbanning = a.f2b && a.f2b.queued_for_unban ? ` ${i18n.th('Unbanning...')}` : '';
    if (a.state === 'allow') {
        return {
            tag: `${uiTag(i18n.t('Allowlisted'), 'ok')}${listedBy}`,
            why: i18n.th('{0}. On the allowlist, so it is never banned.', attempts),
            acts: rw && a.listedAs ? `<button data-acts="security" ${B} onclick="securityRemoveFromList('whitelist', '${escapeJsArg(a.listedAs)}', this)" title="${i18n.th('Remove {0} from the allowlist', a.listedAs)}">${i18n.th('Remove from allowlist')}</button>` : ''
        };
    }
    if (a.state === 'deny') {
        return {
            tag: `${uiTag(i18n.t('Denylisted'), 'fail')}${listedBy}`,
            why: i18n.th('{0}. On the denylist: {1}.', attempts, securityBold(i18n.t('banned until removed'))),
            acts: rw && a.listedAs ? `<button data-acts="security" ${B} onclick="securityRemoveFromList('blacklist', '${escapeJsArg(a.listedAs)}', this)" title="${i18n.th('Remove {0} from the denylist', a.listedAs)}">${i18n.th('Remove from denylist')}</button>` : ''
        };
    }
    if (a.state === 'banned' && hit && hit.status === 'banned') {
        return {
            tag: `${uiTag(i18n.t('Banned'), 'fail')}<span class="ui-sec-by">${i18n.th('by {0}', securityRuleName(hit.rule))}</span>`,
            why: i18n.th('{0}. Banned {1}, {2}.', hit.reason || '', formatAgo(hit.banned_at || hit.last_seen),
                securityBold(hit.expires_at ? i18n.t('until {0}', formatTime(hit.expires_at)) : i18n.t('until removed'))),
            acts: rw || !hit.owned ? undo : ''
        };
    }
    if (a.state === 'banned' && a.networkSize) {
        const size = a.ip.includes(':') ? i18n.t('Whole network') : i18n.t('Whole network, {0} addresses', Number(a.networkSize));
        const range = a.networkRange ? i18n.th('Every IP from {0} to {1} is banned.', a.networkRange[0], a.networkRange[1]) : i18n.th('Every IP in this network is banned.');
        return {
            tag: `${uiTag(i18n.t('Banned'), 'fail')}<span class="ui-sec-by">${i18n.th('by {0}', 'Fail2ban')}</span>${uiTag(size, 'warn')}`,
            why: `${range} ${i18n.th('{0}, then Fail2ban lets them try again.', securityBold(left || i18n.t('Banned now')))}${unbanning}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(a.ip)}', this)" title="${i18n.th('Unban {0}', a.ip)}">${i18n.th('Unban')}</button>` : ''
        };
    }
    if (a.state === 'banned' && a.bannedThrough) {
        const until = securityBold(left || i18n.t('banned now'));
        return {
            tag: `${uiTag(i18n.t('Banned'), 'fail')}<span class="ui-sec-by">${i18n.th('through {0}', a.bannedThrough)}</span>`,
            why: `${a.tries ? i18n.th('{0}. Banned with its whole network: {1}. Unban lifts the whole network.', i18n.markup(securityWithServices(a, securityFailedLogins(a))), until)
                : i18n.th('Banned with its whole network: {0}. Unban lifts the whole network.', until)}${unbanning}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(a.bannedThrough)}', this)" title="${i18n.th('Unban {0}', a.bannedThrough)}">${i18n.th('Unban')}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.th('Put it on the denylist')}">${i18n.th('Ban permanently')}</button>` : ''
        };
    }
    if (a.state === 'banned') {
        const until = securityBold(left || i18n.t('Banned now'));
        return {
            tag: `${uiTag(i18n.t('Banned'), 'fail')}<span class="ui-sec-by">${i18n.th('by {0}', 'Fail2ban')}</span>`,
            why: `${a.tries ? i18n.th('{0}. {1}, then Fail2ban lets it try again.', securityFailedLogins(a), until)
                : i18n.th('{0}, then Fail2ban lets it try again.', until)}${unbanning}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(fail2banBare(a.f2b.network || a.ip))}', this)" title="${i18n.th('Unban {0}', fail2banBare(a.f2b.network || a.ip))}">${i18n.th('Unban')}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.th('Put it on the denylist')}">${i18n.th('Ban permanently')}</button>` : ''
        };
    }
    if (a.state === 'review' && hit.status === 'alert') {
        return {
            tag: uiTag(securityRuleName(hit.rule), 'fail'),
            why: i18n.th('{0}, {1}. {2}', hit.reason || '', formatAgo(hit.last_seen), securityBold(i18n.t('Alert only: nothing was banned.'))),
            acts: dismiss
        };
    }
    if (a.state === 'review' && hit.status === 'pending') {
        return {
            tag: uiTag(hit.error ? i18n.t('Not banned yet') : i18n.t('Banning'), 'warn'),
            why: hit.error ? `${i18n.th('{0}: {1}.', securityRuleName(hit.rule), hit.reason || '')} <span class="ui-text-fail">${escapeHtml(hit.error)}</span>`
                : i18n.th('{0}: {1}. The ban is written on the next run.', securityRuleName(hit.rule), hit.reason || ''),
            acts: undo
        };
    }
    if (a.state === 'review') {
        const canBan = typeof protectionCaps !== 'undefined' && protectionCaps.can_ban;
        const length = securityBanLength(hit);
        return {
            tag: securityRuleTags(a.hits.filter(h => h.status === 'watching')),
            why: i18n.th('{0}, {1}. The rule is watching, so nothing was banned.', hit.reason || '', formatAgo(hit.last_seen)),
            acts: (canBan ? `<button type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banProtectionHit(${id}, this)" title="${escapeHtml(length.title)}">${escapeHtml(length.text)}</button>` : '') + dismiss
        };
    }
    return {
        tag: '',
        why: fail2banPolicy ? i18n.th('{0}. Fail2ban bans at {1} within {2}.', attempts, String(fail2banPolicy.max_attempts), formatSeconds(fail2banPolicy.retry_window))
            : i18n.th('{0}.', attempts),
        acts: rw && known ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.th('Put {0} on the denylist; it stays until removed', fail2banEntry(a.ip))}">${i18n.th('Ban permanently')}</button>
            <button data-acts="security" ${B} onclick="allowIP('${ipArg}', this)" title="${i18n.th('Add {0} to the allowlist', fail2banEntry(a.ip))}">${i18n.th('Allow')}</button>` : ''
    };
}

function securityAttempts(a) {
    const n = a.attempts || (a.hits || []).reduce((sum, h) => sum + (h.attempts || 0), 0);
    return n ? `<span class="ui-sec-attempts" title="${i18n.th('Attempts {0}', securityWindowText())}">${escapeHtml(uiCountLabel(n, 'attempt', 'attempts'))}</span>` : '';
}

function securityPlaceFlag(code, country) {
    return `<span class="ui-sec-pflag"${country ? ` title="${escapeHtml(country)}"` : ''}>${country ? securityFlag(code) : ''}</span>`;
}

function securityRow(a) {
    const d = securityDescribe(a);
    if (!userCan('security', 'write')) d.acts = '';
    const open = securityOpenRow === a.ip;
    const where = a.country || a.last ? `${a.country ? escapeHtml(a.country) : ''}${a.country && a.last ? ' · ' : ''}${a.last ? escapeHtml(formatAgo(a.last)) : ''}` : '';
    if (a.networkSize) {
        return `
        <div class="ui-sec-row is-static is-net">
            <div class="ui-sec-main">
                <div class="ui-sec-top">${securityPlaceFlag('', '')}<b class="ui-mono">${copyableText(a.ip)}</b>${d.tag}</div>
                <p class="ui-sec-why">${d.why}</p>
            </div>
            <div class="ui-sec-acts">${d.acts}</div>
        </div>`;
    }
    return `
        <div class="ui-sec-row${open ? ' is-open' : ''}" onclick="securityRowClick(event, '${escapeJsArg(a.ip)}')" role="button" tabindex="0"
             onkeydown="if ((event.key === 'Enter' || event.key === ' ') && event.target === this) { event.preventDefault(); securityToggleRow('${escapeJsArg(a.ip)}'); }" aria-expanded="${open}">
            <div class="ui-sec-main">
                <div class="ui-sec-top">${securityPlaceFlag(a.countryCode, a.country)}<b class="ui-mono">${uiEntity('ip', a.ip, { mono: true })}</b>${securityAttempts(a)}${d.tag}${where ? `<small class="ui-muted ui-sec-where">${where}</small>` : ''}</div>
                <p class="ui-sec-why">${d.why}</p>
            </div>
            <div class="ui-sec-acts">${d.acts}</div>
            ${open && !securityPhone() ? securityDetail(a) : ''}
        </div>`;
}

function renderSecuritySheet(addresses) {
    const a = securityPhone() && securityOpenRow && securityTab === 'overview' && addresses.find(x => x.ip === securityOpenRow);
    if (!a) {
        uiSheetClose('security-sheet');
        return;
    }
    const d = securityDescribe(a);
    if (!userCan('security', 'write')) d.acts = '';
    uiSheetShow('security-sheet', {
        label: a.ip,
        head: `<div class="ui-sec-top"><b class="ui-mono">${uiEntity('ip', a.ip, { mono: true })}</b>${securityAttempts(a)}${d.tag}</div>`,
        body: `<p class="ui-sec-why">${d.why}</p>${d.acts ? `<div class="ui-sec-acts">${d.acts}</div>` : ''}${securityDetail(a)}`,
        onClose: securityCloseSheet
    });
}

function securityCloseSheet() {
    securityOpenRow = null;
    renderSecurityOverview();
}

function securityDetail(a) {
    const lines = securityRawLog[a.ip];
    const hitsText = a.hits.map(h => `<div class="ui-sec-ev"><time title="${escapeHtml(formatTime(h.last_seen))}">${escapeHtml(formatAgo(h.last_seen))}</time><span>${i18n.th('{0}: {1}', securityRuleName(h.rule), h.reason || '')}</span>${protectionStatus(h)}</div>`).join('');
    const raw = lines === 'loading' ? `<p class="ui-muted">${i18n.th('Loading...')}</p>`
        : lines === 'error' ? `<p class="ui-text-fail">${i18n.th('Could not load log entries. Reload this page to try again.')}</p>`
        : !lines || !lines.length ? `<p class="ui-muted">${i18n.th('No stored log entries for this IP.')}</p>`
        : `<pre class="ui-sec-raw">${lines.map(e => `<span class="ui-muted">${escapeHtml(formatTime(e.time))}</span> <span class="ui-sec-act is-${escapeHtml(e.action || '')}">${escapeHtml((e.action || '').padEnd(7))}</span> ${escapeHtml(e.message || '')}`).join('\n')}</pre>`;
    const logged = Array.isArray(lines) ? lines.find(e => e.country_name || e.asn_org) : null;
    if (logged) a = { ...a, country: a.country || logged.country_name || '', countryCode: a.countryCode || logged.country_code || '', city: a.city || logged.city || '', org: a.org || logged.asn_org || '' };
    const fact = (label, value) => `<div class="ui-sec-kv"><span>${escapeHtml(label)}</span><span>${value}</span></div>`;
    const place = a.country || a.org
        ? `${a.country ? `${securityFlag(a.countryCode)}${escapeHtml(a.country)}` : ''}${a.org ? `${a.country ? ' ' : ''}<span class="ui-muted">(${escapeHtml(a.org)})</span>` : ''}`
        : `<span class="ui-muted">${i18n.th('Unknown')}</span>`;
    return `
        <div class="ui-sec-detail" onclick="event.stopPropagation()">
            <div class="ui-sec-facts">
                ${fact(i18n.t('From'), `<span title="${escapeHtml([a.city, a.country].filter(Boolean).join(', '))}">${place}</span>`)}
                ${fact(i18n.t('Failed logins'), securityFailedText(a, lines))}
                ${a.hits.length ? fact(i18n.t('Caught by'), securityRuleTags(a.hits)) : ''}
            </div>
            ${a.users.length ? `<div><h4>${i18n.th('Login names tried')}</h4><div class="ui-chip-row">${a.users.map(u => `<span class="ui-sec-chip">${uiEntity('address', u)}</span>`).join('')}</div></div>` : ''}
            ${hitsText ? `<div><h4>${i18n.th('Rule matches')}</h4>${hitsText}</div>` : ''}
            <div><h4>${i18n.th('Raw log')}${Array.isArray(lines) && lines.length ? ` <span class="ui-muted">${i18n.th('{0} newest lines', lines.length)}</span>` : ''}</h4>${raw}
                <div class="ui-sec-more"><button type="button" class="ui-btn ui-btn-sm" onclick="securityOpenEvents('${escapeJsArg(a.ip)}')">${i18n.th('View all events for this IP')}</button></div></div>
        </div>`;
}

function securityRowClick(event, ip) {
    if (event.target.closest('button, a, input, .copyable, .ui-ent, .ui-sec-detail') || uiRowHeld(event)) return;
    securityToggleRow(ip);
}

function securityFailedText(a, lines) {
    const services = a.services.length ? ` <span class="ui-muted">(${escapeHtml(a.services.join(', '))})</span>` : '';
    if (a.tries) return `${i18n.th('{0} {1}', Number(a.tries).toLocaleString(), securityWindowText())}${services}`;
    if (!Array.isArray(lines)) return `<span class="ui-muted">${i18n.th('Counting...')}</span>`;
    const tries = lines.filter(e => e.rule_id !== null && e.rule_id !== undefined);
    const recent = tries.filter(e => Date.now() - new Date(e.time).getTime() < 24 * 3600 * 1000);
    if (recent.length) return i18n.th('{0} in the last 24 hours', `${recent.length.toLocaleString()}${lines.length >= 40 && recent.length === tries.length ? '+' : ''}`);
    return tries.length ? i18n.th('None in the last 24 hours. The last was {0}', formatAgo(tries[0].time)) : `<span class="ui-muted">${i18n.th('None')}</span>`;
}

async function securityToggleRow(ip) {
    securityOpenRow = securityOpenRow === ip ? null : ip;
    renderSecurityOverview();
    if (!securityOpenRow || Array.isArray(securityRawLog[ip])) return;
    securityRawLog[ip] = 'loading';
    try {
        const res = await authenticatedFetch(`/api/logs/netfilter?ip=${encodeURIComponent(ip)}&exact_ip=true&limit=40`);
        if (!res.ok) throw await responseError(res);
        securityRawLog[ip] = (await res.json()).data || [];
    } catch (e) {
        securityRawLog[ip] = 'error';
    }
    renderSecurityOverview();
}

function securityOpenEvents(ip) {
    securityShowTab('events');
    const field = document.getElementById('netfilter-filter-ip');
    if (field) field.value = ip;
    netfilterExact = null;
    applyNetfilterFilters();
}

async function openSecurityEventsFor({ ip = '', username = '', domain = '', start = '', end = '', period = '' } = {}) {
    ['netfilter-filter-action', 'netfilter-filter-country'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
    });
    const ipField = document.getElementById('netfilter-filter-ip');
    if (ipField) ipField.value = ip;
    const userField = document.getElementById('netfilter-filter-username');
    if (userField) userField.value = username;
    netfilterExact = { ip, username, domain, start_date: start, end_date: end, period };
    currentFilters.netfilter = netfilterWithExact(netfilterFilterFields());
    currentPage.netfilter = 1;
    const page = document.getElementById('content-netfilter');
    const already = !!page && !page.classList.contains('hidden');
    if (!(await navigateTo('netfilter', { sub: 'events' }))) return false;
    if (already) loadNetfilterLogs(1);
    return true;
}

function securityEditing() {
    const focus = document.activeElement;
    return securityCard !== null || securityChangeCount() > 0
        || !!(focus && focus.closest && focus.closest('#security-cards'));
}

function securityListsTyping() {
    return [...document.querySelectorAll('#security-lists .ui-sec-ladd input')].some(field => field.value.trim());
}

function setSecurityFilter(key) {
    securityFilter = key;
    securityOpenRow = null;
    securityPage = null;
    if (key === 'history' && securityHistory === null) loadSecurityHistory();
    securityToTop = key !== 'history';
    if (key !== 'history') loadSecurityAddresses();
    renderSecurityOverview();
    securityListToTop();
}

function securityListToTop() {
    const box = document.getElementById('security-list');
    if (box) requestAnimationFrame(() => securityScrollTo(box, true));
}

function setSecurityDays(days) {
    securityDays = days;
    securityOpenRow = null;
    securityPage = null;
    securityToTop = true;
    loadSecurityAddresses();
    renderSecurityOverview();
    securityListToTop();
}

function pickSecurityCountry(name) {
    securityCountry = securityCountry === name ? null : name;
    securityOpenRow = null;
    securityPage = null;
    const fromPicker = uiPickerIsOpen('security-country');
    if (fromPicker) uiPickerClose('security-country');
    securityToTop = true;
    loadSecurityAddresses();
    renderSecurityOverview();
    securityListToTop();
    renderSecurityCountries();
    if (fromPicker) uiPickerFocusButton('security-country');
}

function pickSecurityNetwork(name) {
    securityNetwork = securityNetwork === name ? null : name;
    securityOpenRow = null;
    securityPage = null;
    const fromPicker = uiPickerIsOpen('security-network');
    if (fromPicker) uiPickerClose('security-network');
    securityToTop = true;
    loadSecurityAddresses();
    renderSecurityOverview();
    securityListToTop();
    renderSecurityCountries();
    if (fromPicker) uiPickerFocusButton('security-network');
}

function securityNetworkPanel() {
    const rows = securityNetworks ? securityNetworks.data : null;
    return `<span class="ui-sec-cpanel-head"><b>${i18n.th('Networks with the most attempts')}</b><span class="ui-muted">${escapeHtml(securityPeriodLabel())}</span></span>
        ${rows === null ? `<span class="ui-muted">${i18n.th('Loading...')}</span>` : !rows.length ? `<span class="ui-muted">${i18n.th('No network data for the IPs in this period.')}</span>`
            : `<span class="ui-sec-nets">${securityNetworkRows()}</span>`}
        ${securityNetwork ? `<button type="button" class="ui-btn ui-btn-sm ui-sec-call" onclick="pickSecurityNetwork(null)">${i18n.th('All networks')}</button>` : ''}`;
}

function securityAddressCount(n) {
    return i18n.tn(Number(n), '{0} address', '{0} addresses', Number(n).toLocaleString());
}

function securityNetworkRows() {
    return (securityNetworks ? securityNetworks.data : []).map(n => `<button type="button" class="ui-sec-net${securityNetwork === n.asn_org ? ' is-on' : ''}" onclick="pickSecurityNetwork('${escapeJsArg(n.asn_org)}')"
        aria-pressed="${securityNetwork === n.asn_org}" title="${i18n.th('{0}: {1} attempts from {2}', n.asn_org, n.attempts.toLocaleString(), securityAddressCount(n.addresses))}"><span>${escapeHtml(n.asn_org)}</span>
        <small class="ui-muted">${escapeHtml(securityAddressCount(n.addresses))}</small><b>${Number(n.attempts).toLocaleString()}</b></button>`).join('');
}

function securityHistoryRows() {
    if (securityHistory === null) return `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`;
    const rows = securityHistory.filter(h => !securityCountry || h.country_name === securityCountry);
    if (!rows.length) return `<p class="ui-empty">${i18n.th('No past rule matches yet; expired, undone, dismissed, and inactive matches appear here.')}</p>`;
    return rows.map(h => `
        <div class="ui-sec-row is-static">
            <div class="ui-sec-main">
                <div class="ui-sec-top">${securityPlaceFlag(h.country_code, h.country_name)}<b class="ui-mono">${uiEntity('ip', h.ip, { mono: true })}</b>${protectionStatus(h)}<span class="ui-sec-by">${escapeHtml(securityRuleName(h.rule))}</span>
                    <small class="ui-muted ui-sec-where">${h.country_name ? `${escapeHtml(h.country_name)} · ` : ''}${escapeHtml(formatAgo(h.ended_at || h.last_seen))}</small></div>
                <p class="ui-sec-why">${escapeHtml(h.reason || '')}</p>
            </div>
        </div>`).join('');
}

function renderSecurityOverview() {
    const strip = document.getElementById('security-protections');
    if (strip) {
        strip.innerHTML = securityProtections();
        strip.classList.toggle('is-open', securityStripOpen);
    }
    const box = document.getElementById('security-list');
    if (!box) return;

    const page = securityPage && securityPage.list === securityFilter && (securityPage.country || null) === (securityCountry || null)
        && (securityPage.network || null) === (securityNetwork || null) ? securityPage : null;
    if (page) securityLastCounts = { counts: page.counts, review: page.all_counts.review };
    const counts = securityLastCounts ? securityLastCounts.counts : null;
    const reviewCount = securityLastCounts ? securityLastCounts.review : 0;
    const tabCount = document.getElementById('security-tab-n-overview');
    if (tabCount) {
        tabCount.textContent = reviewCount ? reviewCount.toLocaleString() : '';
        tabCount.classList.toggle('hidden', !reviewCount);
    }

    const segs = SECURITY_FILTERS.map(([key, label]) => {
        const n = key === 'history' || !counts ? null : counts[key];
        return `<button type="button" aria-pressed="${securityFilter === key}" onclick="setSecurityFilter('${key}')">${escapeHtml(label)}${n === null || n === undefined ? '' : ` <b>${Number(n).toLocaleString()}</b>`}</button>`;
    }).join('');
    const list = page ? page.items : [];
    const rwNote = !mailcowRwConfigured && securityFilter !== 'history' && userCan('security', 'write')
        ? `<div class="ui-list-note">${uiLocked(i18n.t('Ban controls are unavailable'), i18n.th('Changing Fail2ban from this list requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()))}</div>` : '';
    const f2bDown = fail2banLoadError || (page && page.fail2ban_known === false);
    const liftable = securityFilter === 'banned' && !f2bDown && mailcowRwConfigured && userCan('security', 'write') ? fail2banLiftable().length : 0;
    const unbanAll = liftable ? `<div class="ui-sec-bulk"><p><b>${escapeHtml(i18n.tn(liftable, '{0} ban by Fail2ban.', '{0} bans by Fail2ban.', liftable.toLocaleString()))}</b> ${i18n.th('Bans by the protection rules and the denylist are not changed.')}</p>
        <button type="button" data-acts="security" class="ui-btn ui-btn-sm" onclick="unbanAllFail2ban(this)">${i18n.th('Unban all ({0})', liftable.toLocaleString())}</button></div>` : '';
    const f2bNote = f2bDown && securityFilter !== 'history'
        ? `<p class="ui-sec-note ui-text-fail">${i18n.th('mailcow did not answer about Fail2ban, so its bans are not shown and nothing can be banned from here. The next refresh tries again.')}</p>` : '';
    const empty = {
        review: i18n.t('No IPs to review for this period and these filters.'),
        banned: f2bDown ? i18n.t('Bans are unavailable because mailcow did not respond.') : i18n.t('No banned IPs match this period and these filters.'),
    }[securityFilter];
    const rows = securityFilter === 'history' ? securityHistoryRows()
        : !page && securityPageError ? `<p class="ui-empty ui-text-fail">${i18n.th('Could not load IPs: {0}', uiSentence(securityPageError))}${uiRetryButton('loadSecurityAddresses()')}</p>`
        : !page ? `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`
        : list.map(securityRow).join('') || `<p class="ui-empty">${escapeHtml(empty)}</p>`;
    const footer = securityFilter === 'history' || !page ? ''
        : page.next ? `<p id="security-more" class="ui-msg-more" aria-live="polite">${securityPageError ? i18n.th('Could not load more IPs. Reload this page to try again. Details: {0}', securityPageError) : i18n.th('Loading more...')}</p>`
        : page.total > SECURITY_PAGE_SIZE ? `<p class="ui-msg-more">${i18n.th('All {0} shown', Number(page.total).toLocaleString())}</p>` : '';

    box.innerHTML = `
        <div class="ui-panel-head ui-sec-head">
            <div class="ui-seg ui-sec-seg" role="group" aria-label="${i18n.th('Show')}">${segs}</div>
            ${securityFilter === 'history' ? '' : `<span class="ui-sec-days">${uiPicker({
                id: 'security-days', label: i18n.t('Period'), hostClass: 'ui-sec-dhost', value: escapeHtml(securityDaysLabel(securityDays)),
                options: SECURITY_DAYS.map(d => ({ label: securityDaysLabel(d), selected: securityDays === d, onclick: `setSecurityDays(${d})` })),
            })}${securityPeriodSince() ? `<small class="ui-muted" title="${i18n.th('The oldest log line kept')}">${i18n.th('since {0}', securityPeriodSince())}</small>` : ''}</span>`}
            ${uiPicker({
                id: 'security-country', label: i18n.t('Country'), hostClass: 'ui-sec-chost', set: !!securityCountry, panelClass: 'ui-sec-cpanel', panelLabel: i18n.t('Attempts by country'),
                value: securityCountry ? `${securityFlag(securityCountryCode(securityCountry))}${escapeHtml(securityCountry)}` : i18n.th('All'), panel: securityCountryPanel(),
            })}
            ${uiPicker({
                id: 'security-network', label: i18n.t('Network'), hostClass: 'ui-sec-chost', set: !!securityNetwork, panelClass: 'ui-sec-cpanel', panelLabel: i18n.t('Networks with the most attempts'),
                value: securityNetwork ? escapeHtml(securityNetwork) : i18n.th('All'), panel: securityNetworkPanel(),
            })}
            ${securityCountry ? `<span class="ui-sec-filter">${securityFlag(securityCountryCode(securityCountry))}${escapeHtml(securityCountry)}<button type="button" onclick="pickSecurityCountry(null)" aria-label="${i18n.th('Show every country')}" title="${i18n.th('Show every country')}">&times;</button></span>` : ''}
            ${securityNetwork ? `<span class="ui-sec-filter">${escapeHtml(securityNetwork)}<button type="button" onclick="pickSecurityNetwork(null)" aria-label="${i18n.th('Show every network')}" title="${i18n.th('Show every network')}">&times;</button></span>` : ''}
        </div>
        ${rwNote}${f2bNote}${unbanAll}
        <div class="ui-sec-list">${rows}</div>
        ${footer}`;
    const tabs = document.querySelector('.ui-se-tabs');
    if (tabs) box.style.setProperty('--ui-sec-stick', `${tabs.offsetHeight}px`);
    renderSecuritySheet(list);
    uiPickerRefocus();
    securityWatchMore(!!(page && page.next && !securityPageError));
}

function securityPeriodSince() {
    const since = securityPage && securityPage.days === securityDays ? securityPage.since : null;
    return since ? formatDay(since) : null;
}

function securityDaysLabel(days) {
    return days === 1 ? i18n.t('Last 24 hours') : i18n.t('Last {0} days', days);
}

function securityPeriodLabel() {
    const since = securityPeriodSince();
    return since ? i18n.t('Since {0}', since) : securityDays === 1 ? i18n.t('Last 24 hours') : i18n.tn(securityDays, '{0} day', '{0} days', securityDays);
}

function securityWindowText() {
    const since = securityPeriodSince();
    return since ? i18n.t('since {0}', since) : securityDays === 1 ? i18n.t('in the last 24 hours') : i18n.t('in the last {0} days', securityDays);
}

function securityWatchMore(more) {
    if (securityMoreObserver) securityMoreObserver.disconnect();
    securityMoreObserver = null;
    const sentinel = document.getElementById('security-more');
    if (!more || !sentinel || typeof IntersectionObserver === 'undefined') return;
    securityMoreObserver = new IntersectionObserver(entries => {
        if (!entries.some(e => e.isIntersecting)) return;
        securityMoreObserver.disconnect();
        loadSecurityAddresses(true);
    }, { rootMargin: '0px 0px 400px 0px' });
    securityMoreObserver.observe(sentinel);
}

function securityWatchedCountries() {
    const rule = typeof protectionSaved !== 'undefined' && protectionSaved && protectionSaved.country;
    const geoip = typeof protectionCaps !== 'undefined' && protectionCaps.geoip;
    if (!rule || !rule.enabled || !geoip || !protectionListed(rule).length) return () => false;
    const listed = new Set(protectionListed(rule));
    return code => !!code && (rule.list_type === 'allow' ? !listed.has(code) : listed.has(code));
}

function securityCountryBars() {
    const watched = securityWatchedCountries();
    const rows = securityCountries ? securityCountries.data : [];
    const max = rows.length ? Math.max(...rows.map(r => r.attempts)) : 1;
    return rows.map(r => {
        const part = (n, cls, label) => n ? `<i class="${cls}" style="width:${(n / max) * 100}%" title="${i18n.th(label, Number(n).toLocaleString())}"></i>` : '';
        const addresses = securityAddressCount(r.addresses);
        return `<button type="button" class="ui-sec-bar${securityCountry === r.country_name ? ' is-on' : ''}" onclick="pickSecurityCountry('${escapeJsArg(r.country_name)}')"
                title="${i18n.th('{0}: {1} attempts from {2}', r.country_name, r.attempts.toLocaleString(), addresses)}" aria-pressed="${securityCountry === r.country_name}">
            <span class="ui-sec-bar-name">${securityFlag(r.country_code)}${escapeHtml(r.country_name)}${watched(r.country_code) ? `<i class="ui-sec-watch" title="${i18n.th('Watched by the Countries rule')}"></i>` : ''}</span>
            <span class="ui-sec-bar-track">${part(r.review, 'is-warn', i18n.mark('{0} attempts to review'))}${part(r.banned, 'is-ban', i18n.mark('{0} attempts from banned addresses'))}</span>
            <small class="ui-muted">${escapeHtml(addresses)}</small><em>${Number(r.attempts).toLocaleString()}</em></button>`;
    }).join('');
}

function securityCountryPanel() {
    const rows = securityCountries ? securityCountries.data : null;
    return `<span class="ui-sec-cpanel-head"><b>${i18n.th('Attempts by country')}</b><span class="ui-muted">${escapeHtml(securityPeriodLabel())}</span></span>
        ${rows === null ? `<span class="ui-muted">${i18n.th('Loading...')}</span>`
            : !rows.length ? `<span class="ui-muted">${i18n.th('No country data for these IPs; check Settings > MaxMind.')}</span>`
            : `<span class="ui-sec-bars">${securityCountryBars()}</span>`}
        ${securityCountry ? `<button type="button" class="ui-btn ui-btn-sm ui-sec-call" onclick="pickSecurityCountry(null)">${i18n.th('All countries')}</button>` : ''}`;
}

function renderSecurityCountries() {
    const box = document.getElementById('security-countries');
    if (!box) return;
    const watched = securityWatchedCountries();
    const rows = securityCountries ? securityCountries.data : null;
    const networks = securityNetworks ? securityNetworks.data : null;
    const period = escapeHtml(securityPeriodLabel());
    box.innerHTML = `
        <section class="ui-panel">
            <div class="ui-panel-head">${i18n.th('Attempts by country')} <span class="ui-count">${period}</span></div>
            ${rows === null ? `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`
                : !rows.length ? `<p id="country-chart-empty" class="ui-empty">${i18n.th('No country data for these IPs; check Settings > MaxMind.')}</p>`
                : `<div class="ui-sec-bars">${securityCountryBars()}</div>
                   <p class="ui-sec-legend"><span><i class="is-warn"></i>${i18n.th('To review')}</span><span><i class="is-ban"></i>${i18n.th('Banned')}</span>${rows.some(r => watched(r.country_code)) ? `<span><i class="ui-sec-watch"></i>${i18n.th('Watched by the Countries rule')}</span>` : ''}</p>
                   <p class="ui-sec-note">${i18n.th('Select a country to filter the IP list.')}</p>`}
        </section>
        <section class="ui-panel ui-sec-networks">
            <div class="ui-panel-head">${i18n.th('Networks with the most attempts')} <span class="ui-count">${period}</span></div>
            ${networks === null ? '' : !networks.length ? `<p class="ui-empty">${i18n.th('No network data for these IPs.')}</p>`
                : `<div class="ui-sec-nets">${securityNetworkRows()}</div><p class="ui-sec-note">${i18n.th('Select a network to filter the IP list.')}</p>`}
        </section>`;
}


function renderSecurityLists() {
    const box = document.getElementById('security-lists');
    if (!box) return;
    const count = document.getElementById('security-tab-n-lists');
    if (count) {
        const n = fail2banActiveBans === null ? 0 : fail2banWhitelist.length + fail2banBlacklist.length;
        count.textContent = n ? n.toLocaleString() : '';
        count.classList.toggle('hidden', !n);
    }
    if (fail2banLoadError) {
        box.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('mailcow did not answer about Fail2ban, so its lists cannot be shown.')}${uiRetryButton('loadFail2BanSettings()')}</p>`;
        return;
    }
    if (fail2banActiveBans === null) {
        box.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`;
        return;
    }
    const mayAct = userCan('security', 'write');
    const rw = mailcowRwConfigured && mayAct;
    const tried = ip => {
        const s = securityOverview && securityOverview.sources.find(src => src.ip === securityBare(ip));
        return s ? s.failed_logins : 0;
    };
    const ruleBans = new Map(securityHits.filter(h => h.status === 'banned' && h.owned).map(h => [h.ip, h]));
    const addForm = (list, placeholder) => rw ? `
        <form class="ui-sec-ladd" onsubmit="event.preventDefault(); securityAddToList('${list}', this.elements.ip.value, this)">
            <input type="text" name="ip" class="ui-input" placeholder="${escapeHtml(placeholder)}" aria-label="${i18n.th('Address or network')}" maxlength="64">
            <button type="submit" class="ui-btn">${i18n.th('Add')}</button>
        </form>` : '';
    const row = (entry, note, action) => `
        <div class="ui-sec-lrow"><b class="ui-mono">${uiEntity('ip', entry, { mono: true })}</b><span class="ui-sec-why">${note}</span><span class="ui-sec-acts">${action}</span></div>`;
    const legacyRow = (list, entry) => {
        const old = fail2banLegacy.find(l => l.list === list && l.entry === entry);
        if (!old) return '';
        const effect = list === 'whitelist' ? i18n.th('Exempts the whole {0} network from Fail2ban.', old.network) : i18n.th('Bans the whole {0} network.', old.network);
        return row(entry, `${uiTag(i18n.t('Whole network'), 'warn')} ${effect} ${i18n.th('An earlier version wrote this single address as a network.')}`,
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRepairListEntry('${list}', '${escapeJsArg(entry)}', this)" title="${i18n.th('Replace it with {0}', `${old.address}/128`)}">${i18n.th('Repair')}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('${list}', '${escapeJsArg(entry)}', this)">${i18n.th('Remove')}</button>` : '');
    };
    const allowRows = fail2banWhitelist.map(entry => {
        const legacy = legacyRow('whitelist', entry);
        if (legacy) return legacy;
        const n = tried(entry);
        return row(entry, n ? escapeHtml(i18n.tn(Number(n), 'Failed {0} login in the last 24 hours, never banned', 'Failed {0} logins in the last 24 hours, never banned', Number(n).toLocaleString())) : '',
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('whitelist', '${escapeJsArg(entry)}', this)">${i18n.th('Remove')}</button>` : '');
    }).join('');
    const denyRows = fail2banBlacklist.map(entry => {
        const legacy = legacyRow('blacklist', entry);
        if (legacy) return legacy;
        const hit = ruleBans.get(securityBare(entry));
        if (hit) {
            return row(entry, hit.expires_at ? i18n.th('Added by {0}, until {1}', securityRuleName(hit.rule), formatTime(hit.expires_at)) : i18n.th('Added by {0}, until removed', securityRuleName(hit.rule)),
                rw ? `<button type="button" class="ui-btn ui-btn-sm" onclick="undoProtectionHit(${Number(hit.id)}, this)" title="${i18n.th('Lift the ban; the rule leaves it alone for a week')}">${i18n.th('Remove')}</button>` : '');
        }
        const n = tried(entry);
        return row(entry, n ? escapeHtml(i18n.tn(Number(n), 'Added by hand, still tried {0} time in the last 24 hours', 'Added by hand, still tried {0} times in the last 24 hours', Number(n).toLocaleString())) : i18n.th('Added by hand'),
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('blacklist', '${escapeJsArg(entry)}', this)">${i18n.th('Remove')}</button>` : '');
    }).join('');
    box.innerHTML = `
        ${rw || !mayAct ? '' : `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('List editing is unavailable'), i18n.th('Changing the allowlist and the denylist requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()))}</div>`}
        <div class="ui-sec-lists">
            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.th('Allowlist')} <span class="ui-count">${fail2banWhitelist.length}</span></div>
                <p class="ui-sec-note">${i18n.th('Exempts these IPs and networks from Fail2ban and the protection rules unless they are also denylisted.')}</p>
                ${addForm('whitelist', i18n.t('Address or network, like {0}', '192.0.2.0/24'))}
                ${allowRows || `<p class="ui-empty">${i18n.th('The allowlist is empty.')}</p>`}
            </section>
            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.th('Denylist')} <span class="ui-count">${fail2banBlacklist.length}</span></div>
                <p class="ui-sec-note">${i18n.th('Bans these IPs and networks until removed, even if allowlisted. Changes take a few seconds to apply.')}</p>
                ${addForm('blacklist', i18n.t('Address or network'))}
                ${denyRows || `<p class="ui-empty">${i18n.th('The denylist is empty.')}</p>`}
            </section>
        </div>`;
}

async function securityAddToList(list, value, form) {
    const ip = String(value || '').trim();
    if (!ip) return;
    const button = form && form.querySelector('button');
    const done = list === 'whitelist' ? await allowIP(ip, button) : await banIP(ip, button);
    if (done && form) form.reset();
}

async function securityRemoveFromList(list, entry, button) {
    if (!uiMayAct('security')) return;
    const allow = list === 'whitelist';
    if (!await showConfirmModal({
        title: allow ? i18n.t('Remove from the allowlist') : i18n.t('Remove from the denylist'),
        message: allow ? i18n.t('Remove {0} from the Fail2ban allowlist?', entry) : i18n.t('Remove {0} from the Fail2ban denylist?', entry),
        confirmText: i18n.t('Remove'), focusCancel: true
    })) return;
    if (button) button.disabled = true;
    try {
        const res = await authenticatedFetch('/api/fail2ban/remove', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip: entry, list })
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok || result.status !== 'success') throw new Error(actionErrorText(res, result));
        showToast(allow ? i18n.t('{0} removed from the allowlist', entry) : i18n.t('{0} removed from the denylist', entry), 'success');
        fail2banSettingsLoaded = false;
        loadFail2BanSettings();
    } catch (error) {
        showToast(i18n.t('Could not remove {0}: {1}', entry, uiErrorText(error)), 'error');
        if (button) button.disabled = false;
    }
}

async function securityRepairListEntry(list, entry, button) {
    if (!uiMayAct('security')) return;
    const old = fail2banLegacy.find(l => l.list === list && l.entry === entry);
    if (!old) return;
    const single = `${old.address}/128`;
    const allow = list === 'whitelist';
    const question = allow ? i18n.t('Replace {0} with {1} on the allowlist?', entry, single) : i18n.t('Replace {0} with {1} on the denylist?', entry, single);
    const effect = allow
        ? i18n.t('Only {0} stays exempt from Fail2ban; the rest of {1} can be banned again.', old.address, old.network)
        : i18n.t('Only {0} stays banned; the rest of {1} is no longer banned.', old.address, old.network);
    if (!await showConfirmModal({ title: i18n.t('Repair the entry'), message: `${question}\n\n${effect}`, confirmText: i18n.t('Repair'), focusCancel: true })) return;
    if (button) button.disabled = true;
    try {
        const res = await authenticatedFetch('/api/fail2ban/repair', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ entry, list })
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok || result.status !== 'success') throw new Error(actionErrorText(res, result));
        showToast(allow ? i18n.t('{0} replaced with {1} on the allowlist', entry, single) : i18n.t('{0} replaced with {1} on the denylist', entry, single), 'success');
    } catch (error) {
        showToast(i18n.t('Could not repair {0}: {1}', entry, uiErrorText(error)), 'error');
        if (button) button.disabled = false;
    }
    fail2banSettingsLoaded = false;
    loadFail2BanSettings();
}

let securityCard = null;
let securityF2bDraft = null;
let securityAppSettings = null;
let securityAbuseDraft = {};

const SECURITY_CARDS = ['fail2ban', 'trap', 'unknown_accounts', 'repeat_offender', 'subnet', 'country', 'breach', 'abuse'];
const SECURITY_ABUSE_KEYS = ['smtp_abuse_enabled', 'smtp_abuse_threshold', 'smtp_abuse_window_minutes',
    'smtp_abuse_unblock_grace_minutes', 'smtp_abuse_revoke_app_passwords', 'smtp_abuse_help_address'];
const SECURITY_F2B_KEYS = ['max_attempts', 'retry_window', 'ban_time', 'ban_time_increment', 'max_ban_time', 'netban_ipv4', 'netban_ipv6'];

function securityAppSettingsEditable() {
    return !!(securityAppSettings && securityAppSettings.settings_edit_via_ui_enabled && securityAppSettings.settings_migrated);
}

async function loadSecurityAppSettings() {
    if (!userIsAdmin()) {
        securityAppSettings = null;
        renderSecuritySettings();
        return;
    }
    try {
        const res = await authenticatedFetch('/api/settings');
        if (!res.ok) throw await responseError(res);
        securityAppSettings = await res.json();
    } catch (error) {
        console.error('Failed to load the app settings:', error);
        securityAppSettings = null;
    }
    renderSecuritySettings();
}

function openSecurityList(key) {
    securityFilter = key;
    securityOpenRow = null;
    securityPage = null;
    securityToTop = true;
    return navigateTo('netfilter', { sub: 'overview' });
}

function openSecuritySettings() {
    navigateTo('netfilter', { sub: 'settings' });
}

function openSecurityProtection(key) {
    navigateTo('netfilter', { sub: 'settings' }).then(moved => { if (moved) securityOpenCard(key); });
}

function securityOpenProtection(key) {
    securityShowTab('settings');
    securityOpenCard(key);
}

function securityOpenCard(key) {
    securityCard = key;
    renderSecuritySettings();
    if (!key) return;
    requestAnimationFrame(() => {
        const card = document.getElementById(`security-card-${key}`);
        if (!card) return;
        securityScrollTo(card);
        card.focus({ preventScroll: true });
    });
}

function securityScrollTo(el, onlyIfAbove = false) {
    let scroller = el.parentElement;
    while (scroller && !(scroller.scrollHeight > scroller.clientHeight && /(auto|scroll)/.test(getComputedStyle(scroller).overflowY))) {
        scroller = scroller.parentElement;
    }
    scroller = scroller || document.scrollingElement;
    if (!scroller) return;
    const view = scroller === document.scrollingElement ? 0 : scroller.getBoundingClientRect().top;
    const tabs = document.querySelector('.ui-se-tabs');
    const covered = tabs && scroller.contains(tabs) && getComputedStyle(tabs).position === 'sticky' ? tabs.offsetHeight : 0;
    const offset = el.getBoundingClientRect().top - view - covered - 10;
    if (onlyIfAbove && offset >= 0) return;
    scroller.scrollTop += offset;
}

function securityF2bValues() {
    return { ...(fail2banPolicy || {}), ...(securityF2bDraft || {}) };
}

function securityF2bChanges() {
    if (!securityF2bDraft || !fail2banPolicy) return [];
    return SECURITY_F2B_KEYS.filter(k => k in securityF2bDraft && String(securityF2bDraft[k]) !== String(fail2banPolicy[k]));
}

function securityAbuseValue(key) {
    if (key in securityAbuseDraft) return securityAbuseDraft[key];
    if (securityAppSettings) return securityAppSettings.configuration[key];
    const field = { smtp_abuse_enabled: 'enabled', smtp_abuse_threshold: 'threshold', smtp_abuse_window_minutes: 'window_minutes',
        smtp_abuse_unblock_grace_minutes: 'unblock_grace_minutes', smtp_abuse_revoke_app_passwords: 'revoke_app_passwords' }[key];
    return field && typeof smtpAbuseStatus !== 'undefined' && smtpAbuseStatus ? smtpAbuseStatus[field] : undefined;
}

function securityAbuseChanges() {
    if (!securityAppSettings) return [];
    return Object.keys(securityAbuseDraft).filter(k => String(securityAbuseDraft[k]) !== String(securityAppSettings.configuration[k]));
}

function securityChangeCount() {
    return protectionChangeCount() + securityF2bChanges().length + securityAbuseChanges().length
        + (smtpAbuseWhitelistDraft !== null ? 1 : 0);
}

uiUnsavedRegister('security', { count: () => securityChangeCount(), keeps: () => true });

function securityUpdateSaveBar() {
    uiSaveBarUpdate('security-savebar', securityChangeCount());
}

function setSecurityF2b(key, value) {
    securityF2bDraft = { ...(securityF2bDraft || {}), [key]: value };
    renderSecuritySettings();
}

function setSecurityAbuse(key, value) {
    securityAbuseDraft = { ...securityAbuseDraft, [key]: value };
    renderSecuritySettings();
}

function discardSecuritySettings() {
    if (protectionSaved) protectionRules = JSON.parse(JSON.stringify(protectionSaved));
    protectionDirty = false;
    securityF2bDraft = null;
    securityAbuseDraft = {};
    smtpAbuseWhitelistDraft = null;
    renderProtection();
    renderSmtpAbusePanel();
    securityUpdateSaveBar();
}

async function saveSecuritySettings() {
    uiSaveBarBusy('security-savebar', true);
    const saved = [];
    if (protectionChangeCount() && await saveProtectionRules(true)) saved.push(i18n.t('the protection rules'));
    if (securityF2bChanges().length && await saveSecurityF2b()) saved.push('Fail2ban');
    if (securityAbuseChanges().length && await saveSecurityAbuse()) saved.push(i18n.t('outgoing spam'));
    if (smtpAbuseWhitelistDraft !== null && await saveSmtpAbuseWhitelist(true)) saved.push(i18n.t('the allowlist'));
    uiSaveBarBusy('security-savebar', false);
    securityUpdateSaveBar();
    if (saved.length) {
        const list = saved.length > 1 ? i18n.t('{0} and {1}', saved.slice(0, -1).join(', '), saved[saved.length - 1]) : saved[0];
        showToast(i18n.t('Saved {0}', list), 'success');
    }
}

async function saveSecurityF2b() {
    if (!uiMayAct('security')) return;
    const values = securityF2bValues();
    try {
        const res = await authenticatedFetch('/api/fail2ban/policy', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Object.fromEntries(SECURITY_F2B_KEYS.map(k => [k, values[k]])))
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok || result.status !== 'success') throw new Error(actionErrorText(res, result));
        securityF2bDraft = null;
        fail2banSettingsLoaded = false;
        await loadFail2BanSettings();
        return true;
    } catch (error) {
        showToast(i18n.t('Could not save Fail2ban settings: {0}', uiErrorText(error)), 'error');
        return false;
    }
}

async function saveSecurityAbuse() {
    if (!uiMayAct('admin')) return;
    const body = Object.fromEntries(securityAbuseChanges().map(k => [k, securityAbuseDraft[k]]));
    try {
        const res = await authenticatedFetch('/api/settings', {
            method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(uiHttpErrorText(res.status, result));
        securityAbuseDraft = {};
        await loadSecurityAppSettings();
        loadSmtpAbusePanel();
        return true;
    } catch (error) {
        showToast(i18n.t('Could not save outgoing spam settings: {0}', uiErrorText(error)), 'error');
        return false;
    }
}

const securityNum = (value, onchange, min, max, label, width = 5, disabled = false) =>
    `<input type="number" class="ui-sec-in" style="width:${width + 2}ch" min="${min}"${max ? ` max="${max}"` : ''} value="${escapeHtml(String(value ?? ''))}"
        onchange="${onchange}" aria-label="${escapeHtml(label)}" ${disabled ? 'disabled' : ''}>`;

function securityBanText(hours) {
    const h = Number(hours);
    const known = PROTECTION_BAN_LENGTHS.find(([v]) => v === h);
    return h === 0 ? i18n.t('until removed by hand') : i18n.t('for {0}', known ? known[1] : i18n.tn(h, '{0} hour', '{0} hours', h));
}

function securityBanSelect(rule, hours) {
    const h = Number(hours);
    const lengths = PROTECTION_BAN_LENGTHS.some(([v]) => v === h) ? PROTECTION_BAN_LENGTHS : [...PROTECTION_BAN_LENGTHS, [h, i18n.tn(h, '{0} hour', '{0} hours', h)]];
    return `<select class="ui-sec-in" onchange="setProtectionRule('${rule}', 'ban_hours', this.value)" aria-label="${i18n.th('Ban length')}">
        ${lengths.map(([v, text]) => `<option value="${v}" ${v === h ? 'selected' : ''}>${v === 0 ? i18n.th('until removed by hand') : i18n.th('for {0}', text)}</option>`).join('')}</select>`;
}

function securityRuleSentence(key, edit) {
    const r = protectionRules[key];
    const caps = protectionCaps;
    const num = (field, min, max, label, width) => i18n.markup(edit
        ? securityNum(r[field], `setProtectionRule('${key}', '${field}', this.value)`, min, max, label, width)
        : `<b>${escapeHtml(String(r[field]))}</b>`);
    const banning = r.mode === 'enforce' && caps.can_ban;
    const mail = !edit && r.notify;
    const who = {
        trap: () => i18n.th('any IP that tries one of {0}', securityBold(i18n.tn(r.names.length, '{0} trap name', '{0} trap names', r.names.length))),
        unknown_accounts: () => i18n.th('an IP that tries {0} login names that do not exist within {1} minutes',
            num('threshold', 2, 100, i18n.t('Number of accounts'), 3), num('window_minutes', 5, 1440, i18n.t('Minutes'), 4)),
        repeat_offender: () => i18n.th('an IP Fail2ban banned {0} times within {1} days',
            num('threshold', 2, 50, i18n.t('Number of bans'), 3), num('window_days', 1, 365, i18n.t('Days'), 3)),
        subnet: () => i18n.th('a whole network (IPv4 /24) when {0} of its addresses attack within {1} hours',
            num('threshold', 2, 256, i18n.t('Number of addresses'), 3), num('window_hours', 1, 168, i18n.t('Hours'), 3)),
        country: () => r.list_type === 'allow'
            ? i18n.th('an IP with a failed login from outside the {0}', securityBold(i18n.tn(protectionListed(r).length, '{0} allowed country', '{0} allowed countries', protectionListed(r).length)))
            : i18n.th('an IP with a failed login from one of {0}', securityBold(i18n.tn(protectionListed(r).length, '{0} country', '{0} countries', protectionListed(r).length))),
    }[key];
    if (key === 'country' && !edit && !protectionListed(r).length) {
        return r.list_type === 'allow' ? i18n.th('The allowlist is empty, so the rule catches nothing.') : i18n.th('The denylist is empty, so the rule catches nothing.');
    }
    if (who) {
        const target = i18n.markup(who());
        if (edit) return i18n.th('Ban {0} {1}.', target, i18n.markup(securityBanSelect(key, r.ban_hours)));
        if (banning) return `${i18n.th('Bans {0}. The ban lasts {1}.', target, securityBanText(r.ban_hours))}${mail ? ` ${i18n.th('You get a notification.')}` : ''}`;
        return mail ? i18n.th('Watches {0} without banning. In Ban mode, the ban lasts {1}, and you get a notification.', target, securityBanText(r.ban_hours))
            : i18n.th('Watches {0} without banning. In Ban mode, the ban lasts {1}.', target, securityBanText(r.ban_hours));
    }
    switch (key) {
        case 'breach': {
            const failures = num('failures', 1, 50, i18n.t('Number of failed tries'), 3);
            const minutes = num('window_minutes', 5, 1440, i18n.t('Minutes'), 4);
            const sentence = edit ? i18n.th('Alert when a mailbox logs in from an address it did not use before, after {0} failed tries from that address within {1} minutes. Never bans.', failures, minutes)
                : r.new_country && caps.geoip ? i18n.th('Alerts when a mailbox logs in from an address it did not use before, after {0} failed tries from that address within {1} minutes, or from a country it did not use in 30 days. Never bans.', failures, minutes)
                : i18n.th('Alerts when a mailbox logs in from an address it did not use before, after {0} failed tries from that address within {1} minutes. Never bans.', failures, minutes);
            return `${sentence}${mail ? ` ${i18n.th('You get a notification.')}` : ''}`;
        }
        default: return '';
    }
}

function securityF2bSentence(edit) {
    const v = securityF2bValues();
    const off = !mailcowRwConfigured;
    if (!edit) {
        const tries = securityBold(i18n.t('{0} failed logins', String(v.max_attempts)));
        return v.ban_time_increment
            ? i18n.th('An IP with {0} within {1} is banned for {2}, longer each time it comes back, up to {3}.', tries,
                securityBold(formatSeconds(v.retry_window)), securityBold(formatSeconds(v.ban_time)), securityBold(formatSeconds(v.max_ban_time)))
            : i18n.th('An IP with {0} within {1} is banned for {2}.', tries, securityBold(formatSeconds(v.retry_window)), securityBold(formatSeconds(v.ban_time)));
    }
    const n = (key, min, max, label, width) => i18n.markup(securityNum(v[key], `setSecurityF2b('${key}', this.value)`, min, max, label, width, off));
    const hint = key => i18n.markup(`<span class="ui-sec-hint">${escapeHtml(formatSeconds(v[key]))}</span>`);
    const longer = i18n.markup(`<label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${v.ban_time_increment ? 'checked' : ''} ${off ? 'disabled' : ''} onchange="setSecurityF2b('ban_time_increment', this.checked)"> ${i18n.th('longer each time it comes back')}</label>`);
    return i18n.th('An IP with {0} failed logins within {1} seconds {2} is banned for {3} seconds {4}, {5}, up to {6} seconds {7}.',
        n('max_attempts', 1, 0, i18n.t('Failed logins before a ban'), 3), n('retry_window', 1, 0, i18n.t('Retry window in seconds'), 6), hint('retry_window'),
        n('ban_time', 60, 0, i18n.t('Ban time in seconds'), 6), hint('ban_time'), longer,
        n('max_ban_time', 60, 0, i18n.t('Longest ban in seconds'), 7), hint('max_ban_time'));
}

function securityAbuseSentence(edit) {
    const val = key => securityAbuseValue(key);
    if (!securityAppSettings && !(typeof smtpAbuseStatus !== 'undefined' && smtpAbuseStatus)) return i18n.th('Blocks sending from mailboxes that exceed a fixed message limit.');
    const editable = securityAppSettingsEditable();
    const locked = key => !editable || (securityAppSettings.env_locked_keys || []).includes(key);
    if (!edit) {
        return i18n.th('Stops a mailbox from sending when it sends more than {0} within {1}. Receiving is never affected.',
            securityBold(i18n.t('{0} messages', String(val('smtp_abuse_threshold')))), securityBold(i18n.t('{0} minutes', String(val('smtp_abuse_window_minutes')))));
    }
    const n = (key, min, label, width) => i18n.markup(securityNum(val(key), `setSecurityAbuse('${key}', Number(this.value))`, min, 0, label, width, locked(key)));
    return `${i18n.th('Stop a mailbox from sending when it sends more than {0} messages within {1} minutes.',
        n('smtp_abuse_threshold', 1, i18n.t('Messages'), 5), n('smtp_abuse_window_minutes', 1, i18n.t('Minutes the messages are counted in'), 4))}
        ${i18n.th('After you let it send again, wait {0} minutes before it can be stopped again.', n('smtp_abuse_unblock_grace_minutes', 0, i18n.t('Minutes before it can be stopped again'), 4))}`;
}

function securityCardBody(key) {
    const caps = protectionCaps;
    const R = protectionRules;
    if (key === 'fail2ban') {
        const v = securityF2bValues();
        const off = mailcowRwConfigured && userCan('security', 'write') ? '' : 'disabled';
        return `
            <div class="ui-sec-fields">
                <label class="ui-sec-field"><span>${i18n.th('IPv4 ban prefix length')}<small>${Number(v.netban_ipv4) === 32 ? i18n.th('Prefix length; {0} bans just the address', String(v.netban_ipv4)) : i18n.th('Prefix length; {0} bans the whole network', String(v.netban_ipv4))}</small></span>
                    <input type="number" class="ui-input" min="8" max="32" value="${escapeHtml(String(v.netban_ipv4))}" onchange="setSecurityF2b('netban_ipv4', this.value)" ${off}></label>
                <label class="ui-sec-field"><span>${i18n.th('IPv6 ban prefix length')}<small>${Number(v.netban_ipv6) === 128 ? i18n.th('Prefix length; {0} bans just the address', String(v.netban_ipv6)) : i18n.th('Prefix length; {0} bans the whole network', String(v.netban_ipv6))}</small></span>
                    <input type="number" class="ui-input" min="8" max="128" value="${escapeHtml(String(v.netban_ipv6))}" onchange="setSecurityF2b('netban_ipv6', this.value)" ${off}></label>
            </div>
            <p class="ui-sec-note ui-flush">${i18n.th('The allowlist and the denylist are on the Lists tab.')}</p>`;
    }
    if (key === 'abuse') {
        const editable = securityAppSettingsEditable();
        const envLocked = k => securityAppSettings && (securityAppSettings.env_locked_keys || []).includes(k);
        const revoke = securityAbuseValue('smtp_abuse_revoke_app_passwords');
        const code = text => i18n.markup(`<code>${escapeHtml(text)}</code>`);
        return `
            ${securityAppSettings && !securityAppSettings.settings_edit_via_ui_enabled ? uiLocked(i18n.t('Editing settings is off'), i18n.th('To edit settings here, set {0} in {1} and run {2}.', code('SETTINGS_EDIT_VIA_UI_ENABLED=true'), code('.env'), code('docker compose up -d'))) : ''}
            ${securityAppSettings && securityAppSettings.settings_edit_via_ui_enabled && !securityAppSettings.settings_migrated
                ? uiLocked(i18n.t('Settings are not migrated yet'), i18n.th('These values are read-only until the configuration is copied into the database: click {0} on the Settings page.', i18n.markup(`<strong>${i18n.th('Migrate Settings from ENV')}</strong>`)), `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings')">${i18n.th('Open Settings')}</button>`) : ''}
            <div class="ui-sec-fields">
                <label class="ui-sec-field"><span>${i18n.th('Revoke app passwords when blocking')}<small>${i18n.th('Mail apps using these passwords lose access')}</small></span>
                    <span><input type="checkbox" class="ui-check" ${revoke ? 'checked' : ''} ${!editable || envLocked('smtp_abuse_revoke_app_passwords') ? 'disabled' : ''} onchange="setSecurityAbuse('smtp_abuse_revoke_app_passwords', this.checked)"> ${i18n.th('On')}</span></label>
                <label class="ui-sec-field"><span>${i18n.th('Support email')}<small>${i18n.th('Shown in the email sent to the blocked mailbox owner')}</small></span>
                    <input type="text" class="ui-input" value="${escapeHtml(securityAbuseValue('smtp_abuse_help_address') || '')}" ${!editable || envLocked('smtp_abuse_help_address') ? 'disabled' : ''} onchange="setSecurityAbuse('smtp_abuse_help_address', this.value)" placeholder="support@example.com"></label>
            </div>
            <div id="smtp-abuse-panel"></div>`;
    }
    const r = R[key];
    const mode = key === 'breach' ? '' : `
        <div class="ui-sec-mode">
            <div class="ui-seg" role="group" aria-label="${i18n.th('What the rule does')}">
                <button type="button" aria-pressed="${r.mode !== 'enforce'}" onclick="setProtectionMode('${key}', 'watch')" title="${i18n.th('Record matching IPs without banning them')}">${i18n.th('Watch first')}</button>
                <button type="button" aria-pressed="${r.mode === 'enforce'}" onclick="setProtectionMode('${key}', 'enforce')" ${caps.can_ban ? '' : 'disabled'} title="${caps.can_ban ? i18n.th('Add matching IPs to the Fail2ban denylist') : i18n.th('Banning requires a read-write API key')}">${i18n.th('Ban')}</button>
            </div>
            <span class="ui-muted">${r.mode === 'enforce' ? i18n.th('Bans an IP as soon as it matches.') : i18n.th('Records matching IPs without banning them. Review matches in Security > Overview.')}</span>
        </div>`;
    const notify = `<label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${r.notify ? 'checked' : ''} onchange="setProtectionRule('${key}', 'notify', this.checked)"> ${key === 'breach' ? i18n.th('Send notifications for every alert') : i18n.th('Send notifications about bans')}</label>`;
    let extra = '';
    if (key === 'trap') {
        const suggest = protectionSuggestions.filter(s => !r.names.includes(s.name));
        extra = `
            <h4>${i18n.th('Trap names')}</h4>
            <div class="ui-chip-row">${r.names.length ? r.names.map(name => `<span class="ui-sec-chip">${escapeHtml(name)}<button type="button" onclick="removeTrapName('${escapeJsArg(name)}')" aria-label="${i18n.th('Remove {0}', name)}" title="${i18n.th('Remove')}">&times;</button></span>`).join('') : `<span class="ui-muted">${i18n.th('No trap names yet')}</span>`}</div>
            <form class="ui-sec-ladd ui-flush" onsubmit="event.preventDefault(); addTrapName(this.elements.name.value); this.reset();">
                <input type="text" name="name" class="ui-input" placeholder="${i18n.th('admin or admin@example.com')}" aria-label="${i18n.th('Trap account name')}" maxlength="255">
                <button type="submit" class="ui-btn">${i18n.th('Add')}</button>
            </form>
            ${suggest.length ? `<h4>${i18n.th('Nonexistent login names tried in the last 7 days')}</h4>
                <div class="ui-chip-row">${suggest.map(s => `<button type="button" class="ui-chip" onclick="addTrapName('${escapeJsArg(s.name)}')" title="${escapeHtml(i18n.tn(Number(s.addresses), '{0} tries from {1} address', '{0} tries from {1} addresses', String(s.tries), String(s.addresses)))}">+ ${escapeHtml(s.name)} <small>${escapeHtml(String(s.tries))}</small></button>`).join('')}</div>` : ''}
            <p class="ui-sec-note ui-flush">${i18n.th('Existing mailboxes and aliases cannot be trap names.')}</p>`;
    } else if (key === 'country') {
        const allow = r.list_type === 'allow';
        const suggest = allow ? [] : protectionCountrySuggestions.filter(s => !protectionListed(r).includes(s.code));
        extra = `
            <div class="ui-sec-mode">
                <div class="ui-seg" role="group" aria-label="${i18n.th('Which countries the rule catches')}">
                    <button type="button" aria-pressed="${!allow}" onclick="setProtectionCountryListType('deny')">${i18n.th('Denylist')}</button>
                    <button type="button" aria-pressed="${allow}" onclick="setProtectionCountryListType('allow')">${i18n.th('Allowlist')}</button>
                </div>
                <span class="ui-muted">${allow ? i18n.th('Catches failed logins from every country except the ones below.') : i18n.th('Catches failed logins from the countries below.')}</span>
            </div>
            <h4>${allow ? i18n.th('Allowed countries') : i18n.th('Countries to catch')}</h4>
            <div class="ui-chip-row">${protectionListed(r).length ? protectionListed(r).map(code => `<span class="ui-sec-chip">${securityFlag(code)}${escapeHtml(protectionCountryName(code))}<button type="button" onclick="removeProtectionCountry('${escapeJsArg(code)}')" aria-label="${i18n.th('Remove {0}', code)}" title="${i18n.th('Remove')}">&times;</button></span>`).join('') : `<span class="ui-muted">${i18n.th('No countries yet. The rule catches nothing until you add one.')}</span>`}</div>
            <form class="ui-sec-ladd ui-flush" onsubmit="event.preventDefault(); if (addProtectionCountry(this.elements.code.value)) this.reset();">
                <input type="text" name="code" class="ui-input" placeholder="${i18n.th('Start typing a country, or its two-letter code')}" aria-label="${i18n.th('Country')}"
                    list="protection-country-options" autocomplete="off" maxlength="80" oninput="protectionCountryPicked(this)">
                <datalist id="protection-country-options">${protectionCountries().filter(c => !protectionListed(r).includes(c.code))
                    .map(c => `<option value="${escapeHtml(`${c.name} (${c.code})`)}"></option>`).join('')}</datalist>
                <button type="submit" class="ui-btn">${i18n.th('Add')}</button>
            </form>
            ${suggest.length ? `<h4>${i18n.th('Countries with failed logins in the last 7 days')}</h4>
                <div class="ui-chip-row">${suggest.map(s => `<button type="button" class="ui-chip" onclick="addProtectionCountry('${escapeJsArg(s.code)}')" title="${i18n.th('{0} failed logins', String(s.tries))}">+ ${securityFlag(s.code)}${escapeHtml(s.name)} <small>${escapeHtml(String(s.tries))}</small></button>`).join('')}</div>` : ''}
            <p class="ui-sec-note ui-flush">${i18n.th('Matches failed logins only. Successful logins do not trigger this rule.')}${allow ? ` ${i18n.th('IPs with no known country are not caught.')}` : ''}</p>`;
    } else if (key === 'unknown_accounts') {
        extra = `<p class="ui-sec-note ui-flush">${i18n.th('Excludes IPs with a successful login in the last 24 hours.')}</p>`;
    } else if (key === 'subnet') {
        extra = `<p class="ui-sec-note ui-flush">${i18n.th('Excludes networks containing an allowlisted IP, an internal IP, or the mailcow server.')}</p>`;
    } else if (key === 'breach') {
        extra = `
            <label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${r.new_country ? 'checked' : ''} ${caps.geoip ? '' : 'disabled'} onchange="setProtectionRule('breach', 'new_country', this.checked)"> ${caps.geoip ? i18n.th('Also alert on a login from a country the mailbox did not use in 30 days') : i18n.th('Also alert on a login from a country the mailbox did not use in 30 days (needs GeoIP)')}</label>
            <p class="ui-sec-note ui-flush">${caps.raw_logs ? i18n.th('SMTP and IMAP logins are checked.') : i18n.th('Only SMTP logins are checked. IMAP checks require Dovecot log collection.')}</p>`;
    }
    return `${mode}<div class="ui-sec-card-foot">${notify}</div>${extra}`;
}

function securityCardHtml(key) {
    const mayAct = userCan('security', 'write');
    const canOpen = mayAct || key === 'abuse';
    const open = canOpen && securityCard === key;
    const isRule = !!SECURITY_RULE_NAMES[key];
    const name = isRule ? SECURITY_RULE_NAMES[key] : key === 'fail2ban' ? 'Fail2ban' : i18n.t('Outgoing spam');
    let on = true, toggle = '', status = '', locked = '', sentence = '', caught = '';
    if (key === 'fail2ban') {
        if (fail2banLoadError) return securityCardShell(key, name, open, uiTag(i18n.t('No answer'), 'warn'), '', '', `<p class="ui-text-fail">${i18n.th('mailcow did not answer about Fail2ban. The next refresh tries again.')}</p>`, '');
        if (!fail2banPolicy) return securityCardShell(key, name, open, '', '', '', `<p class="ui-muted">${i18n.th('Loading...')}</p>`, '');
        status = uiTag(i18n.t('Always on'), 'ok');
        sentence = securityF2bSentence(open);
        if (open && !mailcowRwConfigured) locked = uiLocked(i18n.t('Fail2ban editing is unavailable'), i18n.th('Editing requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()));
    } else if (key === 'abuse') {
        const enabled = securityAbuseValue('smtp_abuse_enabled');
        const editable = securityAppSettingsEditable()
            && !(securityAppSettings.env_locked_keys || []).includes('smtp_abuse_enabled');
        on = !!enabled;
        toggle = securityToggle(name, on, !editable, `setSecurityAbuse('smtp_abuse_enabled', this.checked)`, editable ? ''
            : !userIsAdmin() ? i18n.t('Only an admin can change this') : securityAppSettings && securityAppSettings.settings_edit_via_ui_enabled && !securityAppSettings.settings_migrated ? i18n.t('Settings are not migrated yet') : i18n.t('Editing settings is off'));
        status = `${!on ? '' : mailcowRwConfigured ? uiTag(i18n.t('Blocks sending'), 'fail') : uiTag(i18n.t('Needs a read-write API key'), '')}
            <button type="button" onclick="event.stopPropagation(); showHelpModal('Abuse_Protection', 'Outgoing spam')" class="ui-icon-btn ui-help-btn" title="${i18n.th('Help - Outgoing spam')}" aria-label="${i18n.th('Help - Outgoing spam')}"><svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg></button>`;
        sentence = securityAbuseSentence(open);
    } else {
        if (protectionLoadError) return securityCardShell(key, name, open, '', '', '', `<p class="ui-text-fail">${i18n.th('Could not load protection rules. Reload this page to try again. Details: {0}', protectionLoadError)}</p>`, '');
        if (!protectionRules) return securityCardShell(key, name, open, '', '', '', `<p class="ui-muted">${i18n.th('Loading...')}</p>`, '');
        const r = protectionRules[key];
        const needsGeo = key === 'country' && !protectionCaps.geoip;
        on = r.enabled && !needsGeo;
        toggle = securityToggle(name, on, needsGeo || !mayAct, `setProtectionRule('${key}', 'enabled', this.checked)`,
            needsGeo ? i18n.t('Needs MaxMind GeoIP') : !mayAct ? i18n.t('You do not have permission to change this') : '');
        status = needsGeo ? uiTag(i18n.t('Needs MaxMind GeoIP'), '') : !r.enabled ? '' : key === 'breach' ? uiTag(i18n.t('Alerts'), 'warn')
            : r.mode === 'enforce' && protectionCaps.can_ban ? uiTag(i18n.t('Bans'), 'fail') : uiTag(i18n.t('Watching'), 'warn');
        if (needsGeo) locked = uiLocked(i18n.t('Needs GeoIP'), i18n.th('Set up MaxMind GeoIP in Settings > MaxMind to use this rule.'));
        sentence = securityRuleSentence(key, open);
    }
    return securityCardShell(key, name, open, `${status}${caught}`, toggle, locked, `<p class="ui-sec-sent">${sentence}</p>`, open ? securityCardBody(key) : '', on, canOpen);
}

function securityToggle(name, on, disabled, action, why) {
    return `<label class="ui-sec-switch${on ? ' is-on' : ''}" onclick="event.stopPropagation()" title="${escapeHtml(disabled ? why : on ? i18n.t('Turn {0} off', name) : i18n.t('Turn {0} on', name))}">
        <input type="checkbox" role="switch" ${on ? 'checked' : ''} ${disabled ? 'disabled' : ''} onchange="${action}" aria-label="${escapeHtml(name)}">
        <span class="ui-sec-switch-track" aria-hidden="true"></span></label>`;
}

function securityCardShell(key, name, open, status, toggle, locked, sentence, body, on = true, canOpen = userCan('security', 'write') || key === 'abuse') {
    return `
        <article class="ui-sec-card${open ? ' is-open' : ''}${on ? '' : ' is-off'}" id="security-card-${key}" tabindex="-1" aria-label="${escapeHtml(name)}" ${open || !canOpen ? '' : `onclick="if (!uiRowHeld(event)) securityOpenCard('${key}')"`}>
            <div class="ui-sec-card-head">${toggle || '<span class="ui-sec-switch-space"></span>'}<span class="ui-sec-card-name"><h3>${escapeHtml(name)}</h3>${status}</span>
                <span class="ui-sec-card-act">${open
                    ? `<button type="button" class="ui-btn ui-btn-sm" onclick="event.stopPropagation(); securityOpenCard(null)">${i18n.th('Done')}</button>`
                    : !canOpen ? ''
                    : userCan('security', 'write') ? `<button type="button" class="ui-btn ui-btn-sm" aria-label="${i18n.th('Edit {0}', name)}">${i18n.th('Edit')}</button>`
                    : `<button type="button" class="ui-btn ui-btn-sm" aria-label="${i18n.th('Open {0}', name)}">${i18n.th('Open')}</button>`}</span></div>
            ${locked}
            ${sentence}
            ${body}
        </article>`;
}

function renderSecuritySettings() {
    const box = document.getElementById('security-cards');
    if (!box) return;
    box.innerHTML = SECURITY_CARDS.map(securityCardHtml).join('');
    if (securityCard === 'abuse') renderSmtpAbusePanel();
    securityUpdateSaveBar();
}
