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

const securityPhone = () => window.matchMedia("(max-width: 760px)").matches;

const SECURITY_PAGE_SIZE = 50;
const SECURITY_DAYS = [1, 7, 30, 90];
const SECURITY_FILTERS = [['review', i18n.t("To review")], ['banned', i18n.t("Banned")], ['history', i18n.t("History")]];
const SECURITY_RULE_ORDER = ['trap', 'unknown_accounts', 'repeat_offender', 'subnet', 'country', 'breach'];
const SECURITY_RULE_NAMES = {
    trap: i18n.t("Trap accounts"), unknown_accounts: i18n.t("Unknown accounts"), repeat_offender: i18n.t("Repeat offenders"),
    subnet: i18n.t("Attacking networks"), country: i18n.t("Countries"), breach: i18n.t("Possible stolen password")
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
        if (list) list.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.html("Could not load Security: {0}{1}", escapeHtml(uiSentence(uiErrorText(err))), uiRetryButton('loadSecurityOverview()'))}</p>`;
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
        showToast(i18n.t("Could not load the history: {0}", uiErrorText(error)), 'error');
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
    const f2b = fail2banLoadError ? item('unknown', 'Fail2ban', i18n.t("mailcow did not answer"), 'fail2ban')
        : fail2banPolicy ? item('on', 'Fail2ban', i18n.t("{0} attempts, {1}", fail2banPolicy.max_attempts, formatSeconds(fail2banPolicy.ban_time)), 'fail2ban')
        : item('unknown', 'Fail2ban', '', 'fail2ban');
    const rule = key => {
        if (!rules || !rules[key]) return '';
        const r = rules[key];
        const needs = key === 'country' && !caps.geoip ? i18n.t("needs MaxMind GeoIP") : '';
        if (needs) return item('off', SECURITY_RULE_NAMES[key], needs, key);
        if (!r.enabled) return item('off', SECURITY_RULE_NAMES[key], '', key);
        if (key === 'breach') return item('watch', SECURITY_RULE_NAMES[key], 'alerts', key);
        const bans = r.mode === 'enforce' && caps.can_ban;
        return item(bans ? 'on' : 'watch', SECURITY_RULE_NAMES[key], bans ? 'bans' : 'watching', key);
    };
    const abuse = typeof smtpAbuseStatus !== 'undefined' && smtpAbuseStatus
        ? smtpAbuseStatus.enabled && !smtpAbuseStatus.rw_key_configured ? item('off', i18n.t("Outgoing spam"), i18n.t("needs a read-write API key"), 'abuse')
        : item(smtpAbuseStatus.enabled ? 'on' : 'off', i18n.t("Outgoing spam"), '', 'abuse') : '';
    return [f2b, ...SECURITY_RULE_ORDER.map(rule), abuse].filter(Boolean);
}

const securityProtectionOn = p => p.state === 'on' || p.state === 'watch';

const SECURITY_EYE = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    + '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle></svg>';
function securityProtectionMark(state) {
    return state === 'on' ? '✓' : state === 'watch' ? SECURITY_EYE : state === 'unknown' ? '?' : '✕';
}

function securityProtectionButton({ state, name, note, key }, opener = 'securityOpenProtection') {
    const label = { on: i18n.t("On"), watch: i18n.t("Watching only"), unknown: i18n.t("Unknown") }[state] || i18n.t("Off");
    return `<button type="button" class="ui-prot-item is-${state}" onclick="${opener}('${key}')" title="${escapeHtml(`${name}: ${label}${note ? `, ${note}` : ''}`)}">
        <span class="ui-prot-mark" aria-label="${label}">${securityProtectionMark(state)}</span>${escapeHtml(name)}${note ? `<small>${escapeHtml(note)}</small>` : ''}</button>`;
}

function securityProtections() {
    const protections = securityProtectionItems();
    const items = protections.map(p => securityProtectionButton(p));
    const on = protections.filter(securityProtectionOn).length;
    const summary = `<button type="button" class="ui-prot-sum" aria-expanded="${securityStripOpen}" onclick="securityStripOpen = !securityStripOpen; renderSecurityOverview()">
        ${i18n.html("Protection")} <b>${i18n.html("{0} of {1} on", on, items.length)}</b></button>`;
    return `${summary}<span class="ui-prot-title">${i18n.html("Protection")}</span>${items.join('')}`;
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
    if (!hours) return { label: 'permanently', title: i18n.t("Ban it permanently: this rule's bans do not end") };
    const label = hours % 168 === 0 ? `${hours / 168}w` : hours % 24 === 0 ? `${hours / 24}d` : `${hours}h`;
    return { label, title: i18n.t("Ban it for {0}; the ban is lifted then", formatSeconds(hours * 3600)) };
}

function securityDescribe(a) {
    const rw = mailcowRwConfigured;
    const ipArg = escapeJsArg(a.ip);
    const hit = a.hits.find(h => h.status === 'banned') || a.hits.find(h => h.status === 'alert')
        || a.hits.find(h => h.status === 'pending') || a.hits.find(h => h.status === 'watching');
    const known = fail2banActiveBans !== null;
    const id = hit ? Number(hit.id) : 0;
    const B = 'type="button" class="ui-btn ui-btn-sm"';
    const undo = `<button ${B} onclick="undoProtectionHit(${id}, this)" title="${i18n.html("Lift the ban; the rule leaves it alone for a week")}">${i18n.html("Undo")}</button>`;
    const dismiss = `<button ${B} onclick="dismissProtectionHit(${id})" title="${i18n.html("Not an attack: the rule leaves it alone for a week")}">${i18n.html("Dismiss")}</button>`;
    const attemptsText = `${a.tries ? i18n.count(a.tries, 'failed login', 'failed logins') : uiCountLabel(a.attempts, 'attempt', 'attempts')} ${securityWindowText()}${a.services.length ? ` (${escapeHtml(a.services.join(', '))})` : ''}`;
    const listedBy = a.listedAs && securityBare(a.listedAs) !== a.ip ? `<span class="ui-sec-by">${i18n.html("as {0}", escapeHtml(a.listedAs))}</span>` : '';
    if (a.state === 'allow') {
        return {
            tag: `${uiTag(i18n.t("Allowlisted"), 'ok')}${listedBy}`,
            why: i18n.t("{0}. On the allowlist, so it is never banned.", attemptsText),
            acts: rw && a.listedAs ? `<button data-acts="security" ${B} onclick="securityRemoveFromList('whitelist', '${escapeJsArg(a.listedAs)}', this)" title="${i18n.html("Remove {0} from the allowlist", escapeHtml(a.listedAs))}">${i18n.html("Remove from allowlist")}</button>` : ''
        };
    }
    if (a.state === 'deny') {
        return {
            tag: `${uiTag(i18n.t("Denylisted"), 'fail')}${listedBy}`,
            why: `${i18n.html("{0}. On the denylist:", attemptsText)} <b>${i18n.html("banned until removed")}</b>.`,
            acts: rw && a.listedAs ? `<button data-acts="security" ${B} onclick="securityRemoveFromList('blacklist', '${escapeJsArg(a.listedAs)}', this)" title="${i18n.html("Remove {0} from the denylist", escapeHtml(a.listedAs))}">${i18n.html("Remove from denylist")}</button>` : ''
        };
    }
    if (a.state === 'banned' && hit && hit.status === 'banned') {
        return {
            tag: `${uiTag(i18n.t("Banned"), 'fail')}<span class="ui-sec-by">${i18n.html("by {0}", escapeHtml(securityRuleName(hit.rule)))}</span>`,
            why: `${i18n.html("{0}. Banned {1},", escapeHtml(hit.reason || ''), formatAgo(hit.banned_at || hit.last_seen))} <b>${hit.expires_at ? `until ${escapeHtml(formatTime(hit.expires_at))}` : i18n.t("until removed")}</b>.`,
            acts: rw || !hit.owned ? undo : ''
        };
    }
    if (a.state === 'banned' && a.networkSize) {
        const size = a.ip.includes(':') ? i18n.t("Whole network") : i18n.t("Whole network, {0} addresses", Number(a.networkSize));
        const range = a.networkRange ? i18n.t("Every IP from {0} to {1} is banned. ", escapeHtml(a.networkRange[0]), escapeHtml(a.networkRange[1])) : i18n.t("Every IP in this network is banned. ");
        return {
            tag: `${uiTag(i18n.t("Banned"), 'fail')}<span class="ui-sec-by">${i18n.html("by Fail2ban")}</span>${uiTag(size, 'warn')}`,
            why: `${range}<b>${a.f2b.banned_until ? i18n.t("{0} left", escapeHtml(a.f2b.banned_until)) : i18n.t("Banned now")}</b>${i18n.html(", then Fail2ban lets them try again.{0}", a.f2b.queued_for_unban ? i18n.t(" Unbanning...") : '')}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(a.ip)}', this)" title="${i18n.html("Unban {0}", escapeHtml(a.ip))}">${i18n.html("Unban")}</button>` : ''
        };
    }
    if (a.state === 'banned' && a.bannedThrough) {
        const tries = a.tries ? i18n.t("{0} {1}{2}. ", i18n.count(a.tries, 'failed login', 'failed logins'), securityWindowText(), a.services.length ? ` (${escapeHtml(a.services.join(', '))})` : '') : '';
        return {
            tag: `${uiTag(i18n.t("Banned"), 'fail')}<span class="ui-sec-by">${i18n.html("through {0}", escapeHtml(a.bannedThrough))}</span>`,
            why: `${i18n.html("{0}Banned with its whole network:", tries)} <b>${a.f2b.banned_until ? i18n.t("{0} left", escapeHtml(a.f2b.banned_until)) : i18n.t("banned now")}</b>. Unban lifts the whole network.${a.f2b.queued_for_unban ? i18n.t(" Unbanning...") : ''}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(a.bannedThrough)}', this)" title="${i18n.html("Unban {0}", escapeHtml(a.bannedThrough))}">${i18n.html("Unban")}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.html("Put it on the denylist")}">${i18n.html("Ban permanently")}</button>` : ''
        };
    }
    if (a.state === 'banned') {
        const tries = a.tries ? i18n.t("{0} {1}. ", i18n.count(a.tries, 'failed login', 'failed logins'), securityWindowText()) : '';
        return {
            tag: `${uiTag(i18n.t("Banned"), 'fail')}<span class="ui-sec-by">${i18n.html("by Fail2ban")}</span>`,
            why: `${tries}<b>${a.f2b.banned_until ? i18n.t("{0} left", escapeHtml(a.f2b.banned_until)) : i18n.t("Banned now")}</b>${i18n.html(", then Fail2ban lets it try again.{0}", a.f2b.queued_for_unban ? i18n.t(" Unbanning...") : '')}`,
            acts: rw && !a.f2b.queued_for_unban ? `<button data-acts="security" ${B} onclick="unbanIP('${escapeJsArg(fail2banBare(a.f2b.network || a.ip))}', this)" title="${i18n.html("Unban {0}", escapeHtml(fail2banBare(a.f2b.network || a.ip)))}">${i18n.html("Unban")}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.html("Put it on the denylist")}">${i18n.html("Ban permanently")}</button>` : ''
        };
    }
    if (a.state === 'review' && hit.status === 'alert') {
        return {
            tag: uiTag(securityRuleName(hit.rule), 'fail'),
            why: `${escapeHtml(hit.reason || '')}, ${formatAgo(hit.last_seen)}. <b>${i18n.html("Alert only: nothing was banned.")}</b>`,
            acts: dismiss
        };
    }
    if (a.state === 'review' && hit.status === 'pending') {
        return {
            tag: uiTag(hit.error ? i18n.t("Not banned yet") : i18n.t("Banning"), 'warn'),
            why: `${escapeHtml(securityRuleName(hit.rule))}: ${escapeHtml(hit.reason || '')}.${hit.error ? ` <span class="ui-text-fail">${escapeHtml(hit.error)}</span>` : i18n.t(" The ban is written on the next run.")}`,
            acts: undo
        };
    }
    if (a.state === 'review') {
        const canBan = typeof protectionCaps !== 'undefined' && protectionCaps.can_ban;
        const length = securityBanLength(hit);
        return {
            tag: securityRuleTags(a.hits.filter(h => h.status === 'watching')),
            why: i18n.t("{0}, {1}. The rule is watching, so nothing was banned.", escapeHtml(hit.reason || ''), formatAgo(hit.last_seen)),
            acts: (canBan ? `<button type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banProtectionHit(${id}, this)" title="${escapeHtml(length.title)}">${i18n.html("Ban {0}", escapeHtml(length.label))}</button>` : '') + dismiss
        };
    }
    const policy = fail2banPolicy ? i18n.t(" Fail2ban bans at {0} within {1}.", escapeHtml(String(fail2banPolicy.max_attempts)), escapeHtml(formatSeconds(fail2banPolicy.retry_window))) : '';
    return {
        tag: '',
        why: `${attemptsText}.${policy}`,
        acts: rw && known ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm ui-btn-danger" onclick="banIP('${ipArg}', this)" title="${i18n.html("Put {0} on the denylist; it stays until removed", escapeHtml(fail2banEntry(a.ip)))}">${i18n.html("Ban permanently")}</button>
            <button data-acts="security" ${B} onclick="allowIP('${ipArg}', this)" title="${i18n.html("Add {0} to the allowlist", escapeHtml(fail2banEntry(a.ip)))}">${i18n.html("Allow")}</button>` : ''
    };
}

function securityAttempts(a) {
    const n = a.attempts || (a.hits || []).reduce((sum, h) => sum + (h.attempts || 0), 0);
    return n ? `<span class="ui-sec-attempts" title="${i18n.html("Attempts {0}", securityWindowText())}">${uiCountLabel(n, 'attempt', 'attempts')}</span>` : '';
}

function securityPlaceFlag(code, country) {
    return `<span class="ui-sec-pflag"${country ? ` title="${escapeHtml(country)}"` : ''}>${country ? securityFlag(code) : ''}</span>`;
}

function securityRow(a) {
    const d = securityDescribe(a);
    if (!userCan('security', 'write')) d.acts = '';
    const open = securityOpenRow === a.ip;
    const where = a.country || a.last ? `${a.country ? escapeHtml(a.country) : ''}${a.country && a.last ? ' · ' : ''}${a.last ? formatAgo(a.last) : ''}` : '';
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
    const hitsText = a.hits.map(h => `<div class="ui-sec-ev"><time title="${escapeHtml(formatTime(h.last_seen))}">${formatAgo(h.last_seen)}</time><span>${escapeHtml(securityRuleName(h.rule))}: ${escapeHtml(h.reason || '')}</span>${protectionStatus(h)}</div>`).join('');
    const raw = lines === 'loading' ? `<p class="ui-muted">${i18n.html("Loading...")}</p>`
        : lines === 'error' ? `<p class="ui-text-fail">${i18n.html("Could not load log entries. Reload this page to try again.")}</p>`
        : !lines || !lines.length ? `<p class="ui-muted">${i18n.html("No stored log entries for this IP.")}</p>`
        : `<pre class="ui-sec-raw">${lines.map(e => `<span class="ui-muted">${escapeHtml(formatTime(e.time))}</span> <span class="ui-sec-act is-${escapeHtml(e.action || '')}">${escapeHtml((e.action || '').padEnd(7))}</span> ${escapeHtml(e.message || '')}`).join('\n')}</pre>`;
    const logged = Array.isArray(lines) ? lines.find(e => e.country_name || e.asn_org) : null;
    if (logged) a = { ...a, country: a.country || logged.country_name || '', countryCode: a.countryCode || logged.country_code || '', city: a.city || logged.city || '', org: a.org || logged.asn_org || '' };
    const fact = (label, value) => `<div class="ui-sec-kv"><span>${label}</span><span>${value}</span></div>`;
    const place = a.country || a.org
        ? `${a.country ? `${securityFlag(a.countryCode)}${escapeHtml(a.country)}` : ''}${a.org ? `${a.country ? ' ' : ''}<span class="ui-muted">(${escapeHtml(a.org)})</span>` : ''}`
        : `<span class="ui-muted">${i18n.html("Unknown")}</span>`;
    return `
        <div class="ui-sec-detail" onclick="event.stopPropagation()">
            <div class="ui-sec-facts">
                ${fact(i18n.t("From"), `<span title="${escapeHtml([a.city, a.country].filter(Boolean).join(', '))}">${place}</span>`)}
                ${fact(i18n.t("Failed logins"), securityFailedText(a, lines))}
                ${a.hits.length ? fact(i18n.t("Caught by"), securityRuleTags(a.hits)) : ''}
            </div>
            ${a.users.length ? `<div><h4>${i18n.html("Login names tried")}</h4><div class="ui-chip-row">${a.users.map(u => `<span class="ui-sec-chip">${uiEntity('address', u)}</span>`).join('')}</div></div>` : ''}
            ${hitsText ? `<div><h4>${i18n.html("Rule matches")}</h4>${hitsText}</div>` : ''}
            <div><h4>${i18n.html("Raw log{0}", Array.isArray(lines) && lines.length ? ` <span class="ui-muted">${i18n.html("{0} newest lines", lines.length)}</span>` : '')}</h4>${raw}
                <div class="ui-sec-more"><button type="button" class="ui-btn ui-btn-sm" onclick="securityOpenEvents('${escapeJsArg(a.ip)}')">${i18n.html("View all events for this IP")}</button></div></div>
        </div>`;
}

function securityRowClick(event, ip) {
    if (event.target.closest('button, a, input, .copyable, .ui-ent, .ui-sec-detail') || uiRowHeld(event)) return;
    securityToggleRow(ip);
}

function securityFailedText(a, lines) {
    const services = a.services.length ? ` <span class="ui-muted">(${escapeHtml(a.services.join(', '))})</span>` : '';
    if (a.tries) return `${Number(a.tries).toLocaleString(i18n.language())} ${securityWindowText()}${services}`;
    if (!Array.isArray(lines)) return `<span class="ui-muted">${i18n.html("Counting...")}</span>`;
    const tries = lines.filter(e => e.rule_id !== null && e.rule_id !== undefined);
    const recent = tries.filter(e => Date.now() - new Date(e.time).getTime() < 24 * 3600 * 1000);
    if (recent.length) return i18n.t("{0}{1} in the last 24 hours", recent.length.toLocaleString(i18n.language()), lines.length >= 40 && recent.length === tries.length ? '+' : '');
    return tries.length ? i18n.t("None in the last 24 hours. The last was {0}", formatAgo(tries[0].time)) : `<span class="ui-muted">${i18n.html("None")}</span>`;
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
    return `<span class="ui-sec-cpanel-head"><b>${i18n.html("Networks with the most attempts")}</b><span class="ui-muted">${escapeHtml(securityPeriodLabel())}</span></span>
        ${rows === null ? `<span class="ui-muted">${i18n.html("Loading...")}</span>` : !rows.length ? `<span class="ui-muted">${i18n.html("No network data for the IPs in this period.")}</span>`
            : `<span class="ui-sec-nets">${securityNetworkRows()}</span>`}
        ${securityNetwork ? `<button type="button" class="ui-btn ui-btn-sm ui-sec-call" onclick="pickSecurityNetwork(null)">${i18n.html("All networks")}</button>` : ''}`;
}

function securityNetworkRows() {
    return (securityNetworks ? securityNetworks.data : []).map(n => `<button type="button" class="ui-sec-net${securityNetwork === n.asn_org ? ' is-on' : ''}" onclick="pickSecurityNetwork('${escapeJsArg(n.asn_org)}')"
        aria-pressed="${securityNetwork === n.asn_org}" title="${escapeHtml(i18n.t("{0}: {1} from {2}", n.asn_org, i18n.count(n.attempts, 'attempt', 'attempts'), i18n.count(n.addresses, 'address', 'addresses')))}"><span>${escapeHtml(n.asn_org)}</span>
        <small class="ui-muted">${i18n.html("{0} address{1}", Number(n.addresses).toLocaleString(i18n.language()), n.addresses === 1 ? '' : 'es')}</small><b>${Number(n.attempts).toLocaleString(i18n.language())}</b></button>`).join('');
}

function securityHistoryRows() {
    if (securityHistory === null) return `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.html("Loading...")}</p></div>`;
    const rows = securityHistory.filter(h => !securityCountry || h.country_name === securityCountry);
    if (!rows.length) return `<p class="ui-empty">${i18n.html("No past rule matches yet; expired, undone, dismissed, and inactive matches appear here.")}</p>`;
    return rows.map(h => `
        <div class="ui-sec-row is-static">
            <div class="ui-sec-main">
                <div class="ui-sec-top">${securityPlaceFlag(h.country_code, h.country_name)}<b class="ui-mono">${uiEntity('ip', h.ip, { mono: true })}</b>${protectionStatus(h)}<span class="ui-sec-by">${escapeHtml(securityRuleName(h.rule))}</span>
                    <small class="ui-muted ui-sec-where">${h.country_name ? `${escapeHtml(h.country_name)} · ` : ''}${formatAgo(h.ended_at || h.last_seen)}</small></div>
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
        tabCount.textContent = reviewCount ? reviewCount.toLocaleString(i18n.language()) : '';
        tabCount.classList.toggle('hidden', !reviewCount);
    }

    const segs = SECURITY_FILTERS.map(([key, label]) => {
        const n = key === 'history' || !counts ? null : counts[key];
        return `<button type="button" aria-pressed="${securityFilter === key}" onclick="setSecurityFilter('${key}')">${label}${n === null || n === undefined ? '' : ` <b>${Number(n).toLocaleString(i18n.language())}</b>`}</button>`;
    }).join('');
    const list = page ? page.items : [];
    const rwNote = !mailcowRwConfigured && securityFilter !== 'history' && userCan('security', 'write')
        ? `<div class="ui-list-note">${uiLocked(i18n.t("Ban controls are unavailable"), i18n.t("Changing Fail2ban from this list {0}", UI_RW_KEY_TEXT))}</div>` : '';
    const f2bDown = fail2banLoadError || (page && page.fail2ban_known === false);
    const liftable = securityFilter === 'banned' && !f2bDown && mailcowRwConfigured && userCan('security', 'write') ? fail2banLiftable().length : 0;
    const unbanAll = liftable ? `<div class="ui-sec-bulk"><p><b>${i18n.html("{0} by Fail2ban.", uiCountLabel(liftable, 'ban', 'bans'))}</b> ${i18n.html("Bans by the protection rules and the denylist are not changed.")}</p>
        <button type="button" data-acts="security" class="ui-btn ui-btn-sm" onclick="unbanAllFail2ban(this)">${i18n.html("Unban all ({0})", liftable.toLocaleString(i18n.language()))}</button></div>` : '';
    const f2bNote = f2bDown && securityFilter !== 'history'
        ? `<p class="ui-sec-note ui-text-fail">${i18n.html("mailcow did not answer about Fail2ban, so its bans are not shown and nothing can be banned from here. The next refresh tries again.")}</p>` : '';
    const empty = {
        review: i18n.t("No IPs to review for this period and these filters."),
        banned: f2bDown ? i18n.t("Bans are unavailable because mailcow did not respond.") : i18n.t("No banned IPs match this period and these filters."),
    }[securityFilter];
    const rows = securityFilter === 'history' ? securityHistoryRows()
        : !page && securityPageError ? `<p class="ui-empty ui-text-fail">${i18n.html("Could not load IPs: {0}{1}", escapeHtml(uiSentence(securityPageError)), uiRetryButton('loadSecurityAddresses()'))}</p>`
        : !page ? `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.html("Loading...")}</p></div>`
        : list.map(securityRow).join('') || `<p class="ui-empty">${escapeHtml(empty)}</p>`;
    const footer = securityFilter === 'history' || !page ? ''
        : page.next ? `<p id="security-more" class="ui-msg-more" aria-live="polite">${securityPageError ? i18n.t("Could not load more IPs. Reload this page to try again. Details: {0}", escapeHtml(securityPageError)) : i18n.t("Loading more...")}</p>`
        : page.total > SECURITY_PAGE_SIZE ? `<p class="ui-msg-more">${i18n.html("All {0} shown", Number(page.total).toLocaleString(i18n.language()))}</p>` : '';

    box.innerHTML = `
        <div class="ui-panel-head ui-sec-head">
            <div class="ui-seg ui-sec-seg" role="group" aria-label="${i18n.html("Show")}">${segs}</div>
            ${securityFilter === 'history' ? '' : `<span class="ui-sec-days">${uiPicker({
                id: 'security-days', label: i18n.t("Period"), hostClass: 'ui-sec-dhost', value: escapeHtml(securityDaysLabel(securityDays)),
                options: SECURITY_DAYS.map(d => ({ label: securityDaysLabel(d), selected: securityDays === d, onclick: `setSecurityDays(${d})` })),
            })}${securityPeriodSince() ? `<small class="ui-muted" title="${i18n.html("The oldest log line kept")}">${i18n.html("since {0}", escapeHtml(securityPeriodSince()))}</small>` : ''}</span>`}
            ${uiPicker({
                id: 'security-country', label: i18n.t("Country"), hostClass: 'ui-sec-chost', set: !!securityCountry, panelClass: 'ui-sec-cpanel', panelLabel: i18n.t("Attempts by country"),
                value: securityCountry ? `${securityFlag(securityCountryCode(securityCountry))}${escapeHtml(securityCountry)}` : i18n.t("All"), panel: securityCountryPanel(),
            })}
            ${uiPicker({
                id: 'security-network', label: i18n.t("Network"), hostClass: 'ui-sec-chost', set: !!securityNetwork, panelClass: 'ui-sec-cpanel', panelLabel: i18n.t("Networks with the most attempts"),
                value: securityNetwork ? escapeHtml(securityNetwork) : i18n.t("All"), panel: securityNetworkPanel(),
            })}
            ${securityCountry ? `<span class="ui-sec-filter">${securityFlag(securityCountryCode(securityCountry))}${escapeHtml(securityCountry)}<button type="button" onclick="pickSecurityCountry(null)" aria-label="${i18n.html("Show every country")}" title="${i18n.html("Show every country")}">&times;</button></span>` : ''}
            ${securityNetwork ? `<span class="ui-sec-filter">${escapeHtml(securityNetwork)}<button type="button" onclick="pickSecurityNetwork(null)" aria-label="${i18n.html("Show every network")}" title="${i18n.html("Show every network")}">&times;</button></span>` : ''}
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
    return days === 1 ? i18n.t("Last 24 hours") : i18n.t("Last {0} days", days);
}

function securityPeriodLabel() {
    const since = securityPeriodSince();
    return since ? i18n.t("Since {0}", since) : securityDays === 1 ? i18n.t("Last 24 hours") : i18n.count(securityDays, 'day', 'days');
}

function securityWindowText() {
    const since = securityPeriodSince();
    return since ? `since ${since}` : securityDays === 1 ? i18n.t("in the last 24 hours") : i18n.t("in the last {0} days", securityDays);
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
    return new Set(((typeof protectionSaved !== 'undefined' && protectionSaved && protectionSaved.country) || {}).countries || []);
}

function securityCountryBars() {
    const watched = securityWatchedCountries();
    const rows = securityCountries ? securityCountries.data : [];
    const max = rows.length ? Math.max(...rows.map(r => r.attempts)) : 1;
    return rows.map(r => {
        const part = (n, cls, label) => n ? `<i class="${cls}" style="width:${(n / max) * 100}%" title="${Number(n).toLocaleString(i18n.language())} ${label}"></i>` : '';
        const addresses = `${Number(r.addresses).toLocaleString(i18n.language())} address${r.addresses === 1 ? '' : 'es'}`;
        return `<button type="button" class="ui-sec-bar${securityCountry === r.country_name ? ' is-on' : ''}" onclick="pickSecurityCountry('${escapeJsArg(r.country_name)}')"
                title="${escapeHtml(i18n.t("{0}: {1} attempts from {2}", r.country_name, r.attempts.toLocaleString(i18n.language()), addresses))}" aria-pressed="${securityCountry === r.country_name}">
            <span class="ui-sec-bar-name">${securityFlag(r.country_code)}${escapeHtml(r.country_name)}${watched.has(r.country_code) ? `<i class="ui-sec-watch" title="${i18n.html("Watched by the Countries rule")}"></i>` : ''}</span>
            <span class="ui-sec-bar-track">${part(r.review, 'is-warn', i18n.t("attempts to review"))}${part(r.banned, 'is-ban', i18n.t("attempts from banned addresses"))}</span>
            <small class="ui-muted">${addresses}</small><em>${Number(r.attempts).toLocaleString(i18n.language())}</em></button>`;
    }).join('');
}

function securityCountryPanel() {
    const rows = securityCountries ? securityCountries.data : null;
    return `<span class="ui-sec-cpanel-head"><b>${i18n.html("Attempts by country")}</b><span class="ui-muted">${escapeHtml(securityPeriodLabel())}</span></span>
        ${rows === null ? `<span class="ui-muted">${i18n.html("Loading...")}</span>`
            : !rows.length ? `<span class="ui-muted">${i18n.html("No country data for these IPs; check Settings > MaxMind.")}</span>`
            : `<span class="ui-sec-bars">${securityCountryBars()}</span>`}
        ${securityCountry ? `<button type="button" class="ui-btn ui-btn-sm ui-sec-call" onclick="pickSecurityCountry(null)">${i18n.html("All countries")}</button>` : ''}`;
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
            <div class="ui-panel-head">${i18n.html("Attempts by country")} <span class="ui-count">${period}</span></div>
            ${rows === null ? `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.html("Loading...")}</p></div>`
                : !rows.length ? `<p id="country-chart-empty" class="ui-empty">${i18n.html("No country data for these IPs; check Settings > MaxMind.")}</p>`
                : `<div class="ui-sec-bars">${securityCountryBars()}</div>
                   <p class="ui-sec-legend"><span><i class="is-warn"></i>${i18n.html("To review")}</span><span><i class="is-ban"></i>${i18n.html("Banned")}</span>${watched.size ? `<span><i class="ui-sec-watch"></i>${i18n.html("Watched by the Countries rule")}</span>` : ''}</p>
                   <p class="ui-sec-note">${i18n.html("Select a country to filter the IP list.")}</p>`}
        </section>
        <section class="ui-panel ui-sec-networks">
            <div class="ui-panel-head">${i18n.html("Networks with the most attempts")} <span class="ui-count">${period}</span></div>
            ${networks === null ? '' : !networks.length ? `<p class="ui-empty">${i18n.html("No network data for these IPs.")}</p>`
                : `<div class="ui-sec-nets">${securityNetworkRows()}</div><p class="ui-sec-note">${i18n.html("Select a network to filter the IP list.")}</p>`}
        </section>`;
}


function renderSecurityLists() {
    const box = document.getElementById('security-lists');
    if (!box) return;
    const count = document.getElementById('security-tab-n-lists');
    if (count) {
        const n = fail2banActiveBans === null ? 0 : fail2banWhitelist.length + fail2banBlacklist.length;
        count.textContent = n ? n.toLocaleString(i18n.language()) : '';
        count.classList.toggle('hidden', !n);
    }
    if (fail2banLoadError) {
        box.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.html("mailcow did not answer about Fail2ban, so its lists cannot be shown.{0}", uiRetryButton('loadFail2BanSettings()'))}</p>`;
        return;
    }
    if (fail2banActiveBans === null) {
        box.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.html("Loading...")}</p></div>`;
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
            <input type="text" name="ip" class="ui-input" placeholder="${placeholder}" aria-label="${i18n.html("Address or network")}" maxlength="64">
            <button type="submit" class="ui-btn">${i18n.html("Add")}</button>
        </form>` : '';
    const row = (entry, note, action) => `
        <div class="ui-sec-lrow"><b class="ui-mono">${uiEntity('ip', entry, { mono: true })}</b><span class="ui-sec-why">${note}</span><span class="ui-sec-acts">${action}</span></div>`;
    const legacyRow = (list, entry) => {
        const old = fail2banLegacy.find(l => l.list === list && l.entry === entry);
        if (!old) return '';
        const effect = list === 'whitelist' ? i18n.t("Exempts the whole {0} network from Fail2ban.", escapeHtml(old.network)) : i18n.t("Bans the whole {0} network.", escapeHtml(old.network));
        return row(entry, i18n.t("{0} {1} An earlier version wrote this single address as a network.", uiTag(i18n.t("Whole network"), 'warn'), effect),
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRepairListEntry('${list}', '${escapeJsArg(entry)}', this)" title="${i18n.html("Replace it with {0}/128", escapeHtml(old.address))}">${i18n.html("Repair")}</button>
                <button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('${list}', '${escapeJsArg(entry)}', this)">${i18n.html("Remove")}</button>` : '');
    };
    const allowRows = fail2banWhitelist.map(entry => {
        const legacy = legacyRow('whitelist', entry);
        if (legacy) return legacy;
        const n = tried(entry);
        return row(entry, n ? i18n.t(Number(n) === 1 ? "Failed {0} login in the last 24 hours, never banned" : "Failed {0} logins in the last 24 hours, never banned", Number(n).toLocaleString(i18n.language())) : '',
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('whitelist', '${escapeJsArg(entry)}', this)">${i18n.html("Remove")}</button>` : '');
    }).join('');
    const denyRows = fail2banBlacklist.map(entry => {
        const legacy = legacyRow('blacklist', entry);
        if (legacy) return legacy;
        const hit = ruleBans.get(securityBare(entry));
        if (hit) {
            return row(entry, i18n.t("Added by {0}, {1}", escapeHtml(securityRuleName(hit.rule)), hit.expires_at ? `until ${escapeHtml(formatTime(hit.expires_at))}` : i18n.t("until removed")),
                rw ? `<button type="button" class="ui-btn ui-btn-sm" onclick="undoProtectionHit(${Number(hit.id)}, this)" title="${i18n.html("Lift the ban; the rule leaves it alone for a week")}">${i18n.html("Remove")}</button>` : '');
        }
        const n = tried(entry);
        return row(entry, i18n.t("Added by hand{0}", n ? i18n.t(", still tried {0} in the last 24 hours", i18n.count(n, 'time', 'times')) : ''),
            rw ? `<button data-acts="security" type="button" class="ui-btn ui-btn-sm" onclick="securityRemoveFromList('blacklist', '${escapeJsArg(entry)}', this)">${i18n.html("Remove")}</button>` : '');
    }).join('');
    box.innerHTML = `
        ${rw || !mayAct ? '' : `<div class="ui-list-note ui-flush">${uiLocked(i18n.t("List editing is unavailable"), i18n.t("Changing the allowlist and the denylist {0}", UI_RW_KEY_TEXT))}</div>`}
        <div class="ui-sec-lists">
            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.html("Allowlist")} <span class="ui-count">${fail2banWhitelist.length}</span></div>
                <p class="ui-sec-note">${i18n.html("Exempts these IPs and networks from Fail2ban and the protection rules unless they are also denylisted.")}</p>
                ${addForm('whitelist', i18n.t("Address or network, like 192.0.2.0/24"))}
                ${allowRows || `<p class="ui-empty">${i18n.html("The allowlist is empty.")}</p>`}
            </section>
            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.html("Denylist")} <span class="ui-count">${fail2banBlacklist.length}</span></div>
                <p class="ui-sec-note">${i18n.html("Bans these IPs and networks until removed, even if allowlisted. Changes take a few seconds to apply.")}</p>
                ${addForm('blacklist', i18n.t("Address or network"))}
                ${denyRows || `<p class="ui-empty">${i18n.html("The denylist is empty.")}</p>`}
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
    const label = list === 'whitelist' ? 'allowlist' : 'denylist';
    if (!await showConfirmModal({ title: i18n.t("Remove from the {0}", label), message: i18n.t("Remove {0} from the Fail2ban {1}?", entry, label), confirmText: i18n.t("Remove"), focusCancel: true })) return;
    if (button) button.disabled = true;
    try {
        const res = await authenticatedFetch('/api/fail2ban/remove', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip: entry, list })
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok || result.status !== 'success') throw new Error(actionErrorText(res, result));
        showToast(i18n.t("{0} removed from the {1}", entry, label), 'success');
        fail2banSettingsLoaded = false;
        loadFail2BanSettings();
    } catch (error) {
        showToast(i18n.t("Could not remove {0}: {1}", entry, uiErrorText(error)), 'error');
        if (button) button.disabled = false;
    }
}

async function securityRepairListEntry(list, entry, button) {
    if (!uiMayAct('security')) return;
    const old = fail2banLegacy.find(l => l.list === list && l.entry === entry);
    if (!old) return;
    const single = `${old.address}/128`;
    const label = list === 'whitelist' ? 'allowlist' : 'denylist';
    const effect = list === 'whitelist'
        ? i18n.t("Only {0} stays exempt from Fail2ban; the rest of {1} can be banned again.", old.address, old.network)
        : i18n.t("Only {0} stays banned; the rest of {1} is no longer banned.", old.address, old.network);
    if (!await showConfirmModal({ title: i18n.t("Repair the entry"), message: i18n.t("Replace {0} with {1} on the {2}?\n\n{3}", entry, single, label, effect), confirmText: i18n.t("Repair"), focusCancel: true })) return;
    if (button) button.disabled = true;
    try {
        const res = await authenticatedFetch('/api/fail2ban/repair', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ entry, list })
        });
        const result = await res.json().catch(() => ({}));
        if (!res.ok || result.status !== 'success') throw new Error(actionErrorText(res, result));
        showToast(i18n.t("{0} replaced with {1} on the {2}", entry, single, label), 'success');
    } catch (error) {
        showToast(i18n.t("Could not repair {0}: {1}", entry, uiErrorText(error)), 'error');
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
    if (protectionChangeCount() && await saveProtectionRules(true)) saved.push(i18n.t("the protection rules"));
    if (securityF2bChanges().length && await saveSecurityF2b()) saved.push('Fail2ban');
    if (securityAbuseChanges().length && await saveSecurityAbuse()) saved.push(i18n.t("outgoing spam"));
    if (smtpAbuseWhitelistDraft !== null && await saveSmtpAbuseWhitelist(true)) saved.push(i18n.t("the allowlist"));
    uiSaveBarBusy('security-savebar', false);
    securityUpdateSaveBar();
    if (saved.length) {
        const list = saved.length > 1 ? `${saved.slice(0, -1).join(', ')} and ${saved[saved.length - 1]}` : saved[0];
        showToast(i18n.t("Saved {0}", list), 'success');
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
        showToast(i18n.t("Could not save Fail2ban settings: {0}", uiErrorText(error)), 'error');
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
        showToast(i18n.t("Could not save outgoing spam settings: {0}", uiErrorText(error)), 'error');
        return false;
    }
}

const securityNum = (value, onchange, min, max, label, width = 5, disabled = false) =>
    `<input type="number" class="ui-sec-in" style="width:${width + 2}ch" min="${min}"${max ? ` max="${max}"` : ''} value="${escapeHtml(String(value ?? ''))}"
        onchange="${onchange}" aria-label="${escapeHtml(label)}" ${disabled ? 'disabled' : ''}>`;

function securityBanText(hours) {
    const h = Number(hours);
    const known = PROTECTION_BAN_LENGTHS.find(([v]) => v === h);
    return h === 0 ? i18n.t("until removed by hand") : i18n.t("for {0}", known ? known[1] : i18n.count(h, 'hour', 'hours'));
}

function securityBanSelect(rule, hours) {
    const h = Number(hours);
    const lengths = PROTECTION_BAN_LENGTHS.some(([v]) => v === h) ? PROTECTION_BAN_LENGTHS : [...PROTECTION_BAN_LENGTHS, [h, i18n.count(h, 'hour', 'hours')]];
    return `<select class="ui-sec-in" onchange="setProtectionRule('${rule}', 'ban_hours', this.value)" aria-label="${i18n.html("Ban length")}">
        ${lengths.map(([v, text]) => `<option value="${v}" ${v === h ? 'selected' : ''}>${escapeHtml(v === 0 ? i18n.t("until removed by hand") : i18n.t("for {0}", text))}</option>`).join('')}</select>`;
}

function securityRuleSentence(key, edit) {
    const r = protectionRules[key];
    const caps = protectionCaps;
    const num = (field, min, max, label, width) => edit
        ? securityNum(r[field], `setProtectionRule('${key}', '${field}', this.value)`, min, max, label, width)
        : `<b>${escapeHtml(String(r[field]))}</b>`;
    const banning = r.mode === 'enforce' && caps.can_ban;
    const mail = !edit && r.notify ? i18n.t(" You get a notification.") : '';
    const who = {
        trap: () => i18n.html("any IP that tries one of {0}", `<b>${escapeHtml(i18n.count(r.names.length, 'trap name', 'trap names'))}</b>`),
        unknown_accounts: () => i18n.t("an IP that tries {0} login names that do not exist within {1} minutes", num('threshold', 2, 100, i18n.t("Number of accounts"), 3), num('window_minutes', 5, 1440, i18n.t("Minutes"), 4)),
        repeat_offender: () => i18n.t("an IP Fail2ban banned {0} times within {1} days", num('threshold', 2, 50, i18n.t("Number of bans"), 3), num('window_days', 1, 365, i18n.t("Days"), 3)),
        subnet: () => i18n.t("a whole network (IPv4 /24) when {0} of its addresses attack within {1} hours", num('threshold', 2, 256, i18n.t("Number of addresses"), 3), num('window_hours', 1, 168, i18n.t("Hours"), 3)),
        country: () => i18n.html("an IP with a failed login from one of {0}", `<b>${escapeHtml(i18n.count(r.countries.length, 'country', 'countries'))}</b>`),
    }[key];
    if (who) {
        if (edit) return i18n.t("Ban {0} {1}.", who(), securityBanSelect(key, r.ban_hours));
        if (banning) return i18n.t("Bans {0}. The ban lasts {1}.{2}", who(), securityBanText(r.ban_hours), mail);
        return i18n.t("Watches {0} without banning. In Ban mode, the ban lasts {1}{2}.", who(), securityBanText(r.ban_hours), mail ? i18n.t(", and you get a notification") : '');
    }
    switch (key) {
        case 'breach': return i18n.t("{0} when a mailbox logs in after {1} failed tries from the same address within {2} minutes{3}. Never bans.{4}", edit ? i18n.t("Alert") : i18n.t("Alerts"), num('failures', 1, 50, i18n.t("Number of failed tries"), 3), num('window_minutes', 5, 1440, i18n.t("Minutes"), 4), !edit && r.new_country && caps.geoip ? i18n.t(", or from a country it did not use in 30 days") : '', mail);
        default: return '';
    }
}

function securityF2bSentence(edit) {
    const v = securityF2bValues();
    const off = !mailcowRwConfigured;
    if (!edit) {
        const bold = value => `<b>${escapeHtml(String(value))}</b>`;
        return i18n.html("An IP with {0} failed logins within {1} is banned for {2}.",
            bold(v.max_attempts), bold(formatSeconds(v.retry_window)), bold(formatSeconds(v.ban_time)))
            + (v.ban_time_increment ? i18n.html(" The ban grows each time it comes back, up to {0}.", bold(formatSeconds(v.max_ban_time))) : '');
    }
    const n = (key, min, max, label, width) => securityNum(v[key], `setSecurityF2b('${key}', this.value)`, min, max, label, width, off);
    const hint = key => `<span class="ui-sec-hint">${escapeHtml(formatSeconds(v[key]))}</span>`;
    return `${i18n.html("An IP with {0} failed logins within {1} seconds {2}\n        is banned for {3} seconds {4},", n('max_attempts', 1, 0, i18n.t("Failed logins before a ban"), 3), n('retry_window', 1, 0, i18n.t("Retry window in seconds"), 6), hint('retry_window'), n('ban_time', 60, 0, i18n.t("Ban time in seconds"), 6), hint('ban_time'))}
        <label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${v.ban_time_increment ? 'checked' : ''} ${off ? 'disabled' : ''} onchange="setSecurityF2b('ban_time_increment', this.checked)"> ${i18n.html("longer each time it comes back")}</label>${i18n.html(",\n        up to {0} seconds {1}.", n('max_ban_time', 60, 0, i18n.t("Longest ban in seconds"), 7), hint('max_ban_time'))}`;
}

function securityAbuseSentence(edit) {
    const val = key => securityAbuseValue(key);
    if (!securityAppSettings && !(typeof smtpAbuseStatus !== 'undefined' && smtpAbuseStatus)) return i18n.t("Blocks sending from mailboxes that exceed a fixed message limit.");
    const editable = securityAppSettingsEditable();
    const locked = key => !editable || (securityAppSettings.env_locked_keys || []).includes(key);
    if (!edit) {
        return i18n.html("Stops a mailbox from sending when it sends more than {0} messages within {1} minutes. Receiving is never affected.",
            `<b>${escapeHtml(String(val('smtp_abuse_threshold')))}</b>`,
            `<b>${escapeHtml(String(val('smtp_abuse_window_minutes')))}</b>`);
    }
    const n = (key, min, label, width) => securityNum(val(key), `setSecurityAbuse('${key}', Number(this.value))`, min, 0, label, width, locked(key));
    return i18n.t("Stop a mailbox from sending when it sends more than {0} messages within {1} minutes.\n        After you let it send again, wait {2} minutes before it can be stopped again.", n('smtp_abuse_threshold', 1, i18n.t("Messages"), 5), n('smtp_abuse_window_minutes', 1, i18n.t("Minutes the messages are counted in"), 4), n('smtp_abuse_unblock_grace_minutes', 0, i18n.t("Minutes before it can be stopped again"), 4));
}

function securityCardBody(key) {
    const caps = protectionCaps;
    const R = protectionRules;
    if (key === 'fail2ban') {
        const v = securityF2bValues();
        const off = mailcowRwConfigured && userCan('security', 'write') ? '' : 'disabled';
        return `
            <div class="ui-sec-fields">
                <label class="ui-sec-field"><span>${i18n.html("IPv4 ban prefix length")}<small>${i18n.html("Prefix length; {0} bans {1}", escapeHtml(String(v.netban_ipv4)), Number(v.netban_ipv4) === 32 ? i18n.t("just the address") : i18n.t("the whole network"))}</small></span>
                    <input type="number" class="ui-input" min="8" max="32" value="${escapeHtml(String(v.netban_ipv4))}" onchange="setSecurityF2b('netban_ipv4', this.value)" ${off}></label>
                <label class="ui-sec-field"><span>${i18n.html("IPv6 ban prefix length")}<small>${i18n.html("Prefix length; {0} bans {1}", escapeHtml(String(v.netban_ipv6)), Number(v.netban_ipv6) === 128 ? i18n.t("just the address") : i18n.t("the whole network"))}</small></span>
                    <input type="number" class="ui-input" min="8" max="128" value="${escapeHtml(String(v.netban_ipv6))}" onchange="setSecurityF2b('netban_ipv6', this.value)" ${off}></label>
            </div>
            <p class="ui-sec-note ui-flush">${i18n.html("The allowlist and the denylist are on the Lists tab.")}</p>`;
    }
    if (key === 'abuse') {
        const editable = securityAppSettingsEditable();
        const envLocked = k => securityAppSettings && (securityAppSettings.env_locked_keys || []).includes(k);
        const revoke = securityAbuseValue('smtp_abuse_revoke_app_passwords');
        return `
            ${securityAppSettings && !securityAppSettings.settings_edit_via_ui_enabled ? uiLocked(i18n.t("Editing settings is off"), `${i18n.html("To edit settings here, set")} <code>SETTINGS_EDIT_VIA_UI_ENABLED=true</code> ${i18n.html("in the file")} <code>.env</code> ${i18n.html("and run")} <code>docker compose up -d</code>.`) : ''}
            ${securityAppSettings && securityAppSettings.settings_edit_via_ui_enabled && !securityAppSettings.settings_migrated
                ? uiLocked(i18n.t("Settings are not migrated yet"), `${i18n.html("These values are read-only until the configuration is copied into the database: click")} <strong>${i18n.html("Migrate Settings from ENV")}</strong> ${i18n.html("on the Settings page.")}`, `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings')">${i18n.html("Open Settings")}</button>`) : ''}
            <div class="ui-sec-fields">
                <label class="ui-sec-field"><span>${i18n.html("Revoke app passwords when blocking")}<small>${i18n.html("Mail apps using these passwords lose access")}</small></span>
                    <span><input type="checkbox" class="ui-check" ${revoke ? 'checked' : ''} ${!editable || envLocked('smtp_abuse_revoke_app_passwords') ? 'disabled' : ''} onchange="setSecurityAbuse('smtp_abuse_revoke_app_passwords', this.checked)"> ${i18n.html("On")}</span></label>
                <label class="ui-sec-field"><span>${i18n.html("Support email")}<small>${i18n.html("Shown in the email sent to the blocked mailbox owner")}</small></span>
                    <input type="text" class="ui-input" value="${escapeHtml(securityAbuseValue('smtp_abuse_help_address') || '')}" ${!editable || envLocked('smtp_abuse_help_address') ? 'disabled' : ''} onchange="setSecurityAbuse('smtp_abuse_help_address', this.value)" placeholder="support@example.com"></label>
            </div>
            <div id="smtp-abuse-panel"></div>`;
    }
    const r = R[key];
    const mode = key === 'breach' ? '' : `
        <div class="ui-sec-mode">
            <div class="ui-seg" role="group" aria-label="${i18n.html("What the rule does")}">
                <button type="button" aria-pressed="${r.mode !== 'enforce'}" onclick="setProtectionMode('${key}', 'watch')" title="${i18n.html("Record matching IPs without banning them")}">${i18n.html("Watch first")}</button>
                <button type="button" aria-pressed="${r.mode === 'enforce'}" onclick="setProtectionMode('${key}', 'enforce')" ${caps.can_ban ? '' : 'disabled'} title="${caps.can_ban ? i18n.t("Add matching IPs to the Fail2ban denylist") : i18n.t("Banning requires a read-write API key")}">${i18n.html("Ban")}</button>
            </div>
            <span class="ui-muted">${r.mode === 'enforce' ? i18n.t("Bans an IP as soon as it matches.") : i18n.t("Records matching IPs without banning them. Review matches in Security > Overview.")}</span>
        </div>`;
    const notify = `<label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${r.notify ? 'checked' : ''} onchange="setProtectionRule('${key}', 'notify', this.checked)"> ${key === 'breach' ? i18n.t("Send notifications for every alert") : i18n.t("Send notifications about bans")}</label>`;
    let extra = '';
    if (key === 'trap') {
        const suggest = protectionSuggestions.filter(s => !r.names.includes(s.name));
        extra = `
            <h4>${i18n.html("Trap names")}</h4>
            <div class="ui-chip-row">${r.names.length ? r.names.map(name => `<span class="ui-sec-chip">${escapeHtml(name)}<button type="button" onclick="removeTrapName('${escapeJsArg(name)}')" aria-label="${i18n.html("Remove {0}", escapeHtml(name))}" title="${i18n.html("Remove")}">&times;</button></span>`).join('') : `<span class="ui-muted">${i18n.html("No trap names yet")}</span>`}</div>
            <form class="ui-sec-ladd ui-flush" onsubmit="event.preventDefault(); addTrapName(this.elements.name.value); this.reset();">
                <input type="text" name="name" class="ui-input" placeholder="${i18n.html("admin or admin@example.com")}" aria-label="${i18n.html("Trap account name")}" maxlength="255">
                <button type="submit" class="ui-btn">${i18n.html("Add")}</button>
            </form>
            ${suggest.length ? `<h4>${i18n.html("Nonexistent login names tried in the last 7 days")}</h4>
                <div class="ui-chip-row">${suggest.map(s => `<button type="button" class="ui-chip" onclick="addTrapName('${escapeJsArg(s.name)}')" title="${i18n.html("{0} tries from {1} address{2}", escapeHtml(String(s.tries)), escapeHtml(String(s.addresses)), s.addresses === 1 ? '' : 'es')}">+ ${escapeHtml(s.name)} <small>${escapeHtml(String(s.tries))}</small></button>`).join('')}</div>` : ''}
            <p class="ui-sec-note ui-flush">${i18n.html("Existing mailboxes and aliases cannot be trap names.")}</p>`;
    } else if (key === 'country') {
        const suggest = protectionCountrySuggestions.filter(s => !r.countries.includes(s.code));
        extra = `
            <h4>${i18n.html("Countries")}</h4>
            <div class="ui-chip-row">${r.countries.length ? r.countries.map(code => `<span class="ui-sec-chip">${securityFlag(code)}${escapeHtml(protectionCountryName(code))}<button type="button" onclick="removeProtectionCountry('${escapeJsArg(code)}')" aria-label="${i18n.html("Remove {0}", escapeHtml(code))}" title="${i18n.html("Remove")}">&times;</button></span>`).join('') : `<span class="ui-muted">${i18n.html("No countries yet")}</span>`}</div>
            <form class="ui-sec-ladd ui-flush" onsubmit="event.preventDefault(); if (addProtectionCountry(this.elements.code.value)) this.reset();">
                <input type="text" name="code" class="ui-input" placeholder="${i18n.html("Start typing a country, or its two-letter code")}" aria-label="${i18n.html("Country")}"
                    list="protection-country-options" autocomplete="off" maxlength="80" oninput="protectionCountryPicked(this)">
                <datalist id="protection-country-options">${protectionCountries().filter(c => !r.countries.includes(c.code))
                    .map(c => `<option value="${escapeHtml(`${c.name} (${c.code})`)}"></option>`).join('')}</datalist>
                <button type="submit" class="ui-btn">${i18n.html("Add")}</button>
            </form>
            ${suggest.length ? `<h4>${i18n.html("Countries with failed logins in the last 7 days")}</h4>
                <div class="ui-chip-row">${suggest.map(s => `<button type="button" class="ui-chip" onclick="addProtectionCountry('${escapeJsArg(s.code)}')" title="${i18n.html("{0} failed logins", escapeHtml(String(s.tries)))}">+ ${securityFlag(s.code)}${escapeHtml(s.name)} <small>${escapeHtml(String(s.tries))}</small></button>`).join('')}</div>` : ''}
            <p class="ui-sec-note ui-flush">${i18n.html("Matches failed logins only. Successful logins do not trigger this rule.")}</p>`;
    } else if (key === 'unknown_accounts') {
        extra = `<p class="ui-sec-note ui-flush">${i18n.html("Excludes IPs with a successful login in the last 24 hours.")}</p>`;
    } else if (key === 'subnet') {
        extra = `<p class="ui-sec-note ui-flush">${i18n.html("Excludes networks containing an allowlisted IP, an internal IP, or the mailcow server.")}</p>`;
    } else if (key === 'breach') {
        extra = `
            <label class="ui-sec-inline"><input type="checkbox" class="ui-check" ${r.new_country ? 'checked' : ''} ${caps.geoip ? '' : 'disabled'} onchange="setProtectionRule('breach', 'new_country', this.checked)"> ${i18n.html("Also alert on a login from a country the mailbox did not use in 30 days{0}", caps.geoip ? '' : i18n.t(" (needs GeoIP)"))}</label>
            <p class="ui-sec-note ui-flush">${caps.raw_logs ? i18n.t("SMTP and IMAP logins are checked.") : i18n.t("Only SMTP logins are checked. IMAP checks require Dovecot log collection.")}</p>`;
    }
    return `${mode}<div class="ui-sec-card-foot">${notify}</div>${extra}`;
}

function securityCardHtml(key) {
    const mayAct = userCan('security', 'write');
    const canOpen = mayAct || key === 'abuse';
    const open = canOpen && securityCard === key;
    const isRule = !!SECURITY_RULE_NAMES[key];
    const name = isRule ? SECURITY_RULE_NAMES[key] : key === 'fail2ban' ? 'Fail2ban' : i18n.t("Outgoing spam");
    let on = true, toggle = '', status = '', locked = '', sentence = '', caught = '';
    if (key === 'fail2ban') {
        if (fail2banLoadError) return securityCardShell(key, name, open, uiTag(i18n.t("No answer"), 'warn'), '', '', `<p class="ui-text-fail">${i18n.html("mailcow did not answer about Fail2ban. The next refresh tries again.")}</p>`, '');
        if (!fail2banPolicy) return securityCardShell(key, name, open, '', '', '', `<p class="ui-muted">${i18n.html("Loading...")}</p>`, '');
        status = uiTag(i18n.t("Always on"), 'ok');
        sentence = securityF2bSentence(open);
        if (open && !mailcowRwConfigured) locked = uiLocked(i18n.t("Fail2ban editing is unavailable"), i18n.t("Editing {0}", UI_RW_KEY_TEXT));
    } else if (key === 'abuse') {
        const enabled = securityAbuseValue('smtp_abuse_enabled');
        const editable = securityAppSettingsEditable()
            && !(securityAppSettings.env_locked_keys || []).includes('smtp_abuse_enabled');
        on = !!enabled;
        toggle = securityToggle(name, on, !editable, `setSecurityAbuse('smtp_abuse_enabled', this.checked)`, editable ? ''
            : !userIsAdmin() ? i18n.t("Only an admin can change this") : securityAppSettings && securityAppSettings.settings_edit_via_ui_enabled && !securityAppSettings.settings_migrated ? i18n.t("Settings are not migrated yet") : i18n.t("Editing settings is off"));
        status = `${!on ? '' : mailcowRwConfigured ? uiTag(i18n.t("Blocks sending"), 'fail') : uiTag(i18n.t("Needs a read-write API key"), '')}
            <button type="button" onclick="event.stopPropagation(); showHelpModal('Abuse_Protection', 'Outgoing spam')" class="ui-icon-btn ui-help-btn" title="${i18n.html("Help - Outgoing spam")}" aria-label="${i18n.html("Help - Outgoing spam")}"><svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg></button>`;
        sentence = securityAbuseSentence(open);
    } else {
        if (protectionLoadError) return securityCardShell(key, name, open, '', '', '', `<p class="ui-text-fail">${i18n.html("Could not load protection rules. Reload this page to try again. Details: {0}", escapeHtml(protectionLoadError))}</p>`, '');
        if (!protectionRules) return securityCardShell(key, name, open, '', '', '', `<p class="ui-muted">${i18n.html("Loading...")}</p>`, '');
        const r = protectionRules[key];
        const needsGeo = key === 'country' && !protectionCaps.geoip;
        on = r.enabled && !needsGeo;
        toggle = securityToggle(name, on, needsGeo || !mayAct, `setProtectionRule('${key}', 'enabled', this.checked)`,
            needsGeo ? i18n.t("Needs MaxMind GeoIP") : !mayAct ? i18n.t("You do not have permission to change this") : '');
        status = needsGeo ? uiTag(i18n.t("Needs MaxMind GeoIP"), '') : !r.enabled ? '' : key === 'breach' ? uiTag(i18n.t("Alerts"), 'warn')
            : r.mode === 'enforce' && protectionCaps.can_ban ? uiTag(i18n.t("Bans"), 'fail') : uiTag(i18n.t("Watching"), 'warn');
        if (needsGeo) locked = uiLocked(i18n.t("Needs GeoIP"), i18n.t("Set up MaxMind GeoIP in Settings > MaxMind to use this rule."));
        sentence = securityRuleSentence(key, open);
    }
    return securityCardShell(key, name, open, `${status}${caught}`, toggle, locked, `<p class="ui-sec-sent">${sentence}</p>`, open ? securityCardBody(key) : '', on, canOpen);
}

function securityToggle(name, on, disabled, action, why) {
    return `<label class="ui-sec-switch${on ? ' is-on' : ''}" onclick="event.stopPropagation()" title="${escapeHtml(disabled ? why : on ? i18n.t("Turn {0} off", name) : i18n.t("Turn {0} on", name))}">
        <input type="checkbox" role="switch" ${on ? 'checked' : ''} ${disabled ? 'disabled' : ''} onchange="${action}" aria-label="${escapeHtml(name)}">
        <span class="ui-sec-switch-track" aria-hidden="true"></span></label>`;
}

function securityCardShell(key, name, open, status, toggle, locked, sentence, body, on = true, canOpen = userCan('security', 'write') || key === 'abuse') {
    return `
        <article class="ui-sec-card${open ? ' is-open' : ''}${on ? '' : ' is-off'}" id="security-card-${key}" tabindex="-1" aria-label="${escapeHtml(name)}" ${open || !canOpen ? '' : `onclick="if (!uiRowHeld(event)) securityOpenCard('${key}')"`}>
            <div class="ui-sec-card-head">${toggle || '<span class="ui-sec-switch-space"></span>'}<span class="ui-sec-card-name"><h3>${escapeHtml(name)}</h3>${status}</span>
                <span class="ui-sec-card-act">${open
                    ? `<button type="button" class="ui-btn ui-btn-sm" onclick="event.stopPropagation(); securityOpenCard(null)">${i18n.html("Done")}</button>`
                    : !canOpen ? ''
                    : userCan('security', 'write') ? `<button type="button" class="ui-btn ui-btn-sm" aria-label="${i18n.html("Edit {0}", escapeHtml(name))}">${i18n.html("Edit")}</button>`
                    : `<button type="button" class="ui-btn ui-btn-sm" aria-label="${i18n.html("Open {0}", escapeHtml(name))}">${i18n.html("Open")}</button>`}</span></div>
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
