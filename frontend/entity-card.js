const ENTITY_DAYS_NEW = 7;
const ENTITY_DAYS_STALE = 30;
const ENTITY_RECENT = 5;

let entityCardSeq = 0;
let entityCardState = null;

const ENTITY_SOURCE_NAMES = { messages: i18n.t('Messages'), security: i18n.t('Security events'), protection: i18n.t('Protection catches'), devices: i18n.t('Devices') };
const ENTITY_TIMELINE_GROUPS = [
    ['all', i18n.t('All')], ['message', i18n.t('Messages')], ['security', i18n.t('Security events')], ['protection', i18n.t('Protection')], ['device', i18n.t('Devices')],
];
const ENTITY_TIMELINE_GROUP = {
    message: 'message', security: 'security', ban: 'security', unban: 'security', protection: 'protection',
    device_first_seen: 'device', device_last_seen: 'device',
};

function openEntityCard(kind, value, { from = null } = {}) {
    if (!UI_ENTITY_KINDS.includes(kind) || !value) return;
    if (!userCanOpenEntity(kind)) { uiNotPermitted(); return; }
    const card = document.getElementById('entity-card');
    if (!card) return;
    entityRblStop();
    const seq = ++entityCardSeq;
    const wasOpen = !card.classList.contains('hidden');
    if (!wasOpen && from && typeof uiLayerOpener === 'function') uiLayerOpener(from);
    entityCardPlace(card, from, wasOpen);
    entityCardState = { kind, value: String(value), data: null, tab: 'overview', filter: 'all' };

    card.classList.remove('hidden');
    const body = document.getElementById('entity-card-body');
    if (body) body.scrollTop = 0;
    entityCardTitle(kind, null);
    entityCardHeader(null);
    const tabs = document.getElementById('entity-card-tabs');
    if (tabs) tabs.innerHTML = '';
    const content = document.getElementById('entity-card-content');
    if (content) content.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`;
    if (wasOpen && typeof layerFocusIn === 'function') requestAnimationFrame(() => { if (seq === entityCardSeq) layerFocusIn(card); });
    entityCardLoad(seq, kind, String(value));
}

function entityCardPlace(card, from, wasOpen) {
    const open = typeof openOverlays === 'function' ? openOverlays() : [];
    const onTop = wasOpen && open[open.length - 1] === card;
    if (!onTop) document.body.appendChild(card);
    const sheet = from && from.closest ? from.closest('.ui-sheet') : null;
    if (sheet && sheet.id && typeof uiSheetDismiss === 'function') uiSheetDismiss(sheet.id);
    if (wasOpen && from && !card.contains(from) && !sheet && typeof uiLayerReturn === 'function') uiLayerReturn(card, from);
}

function closeEntityCard() {
    const card = document.getElementById('entity-card');
    if (!card) return;
    entityCardSeq++;
    entityCardState = null;
    entityRblStop();
    card.classList.add('hidden');
    const header = document.getElementById('entity-card-header');
    if (header) header.innerHTML = '';
    const tabs = document.getElementById('entity-card-tabs');
    if (tabs) tabs.innerHTML = '';
    const content = document.getElementById('entity-card-content');
    if (content) content.innerHTML = '';
}

async function entityCardSettings() {
    const moved = await navigateTo('settings');
    if (!moved) return;
    closeEntityCard();
    entityCardCloseViews();
}

function entityCardCloseViews() {
    if (typeof openOverlays !== 'function') return;
    const views = openOverlays().filter(el => el.matches('.ui-dialog-backdrop') && el.id !== 'entity-card'
        && !el.querySelector('form, textarea, select, input:not([type="search"]):not([type="hidden"])'));
    views.reverse().forEach(el => {
        const close = el.querySelector('.ui-dialog-head [data-dialog-x]');
        if (close) close.click();
    });
}

async function entityCardLoad(seq, kind, value, { keep = false } = {}) {
    let data = null;
    let problem = '';
    try {
        const response = await authenticatedFetch(`/api/entities/${kind}?value=${encodeURIComponent(value)}`);
        const body = await response.json().catch(() => null);
        if (!response.ok) problem = uiSentence(uiHttpErrorText(response.status, body));
        else data = body;
        if (kind === 'ip' && !entityRwAsked && typeof mailcowRwConfigured !== 'undefined' && !mailcowRwConfigured
            && typeof fetchRwStatus === 'function') {
            entityRwAsked = true;
            await fetchRwStatus();
        }
    } catch (error) {
        problem = i18n.t('The server could not be reached.');
    }
    if (seq !== entityCardSeq || !entityCardState) return;
    if (!data || typeof data !== 'object' || !data.sources) {
        if (keep) {
            showToast(`${i18n.t('The card could not be read again.')} ${problem || ''}`.trim(), 'error');
            return;
        }
        const content = document.getElementById('entity-card-content');
        if (content) content.innerHTML = `<div class="ui-empty" role="alert"><b class="ui-text-fail">${i18n.th('Could not load this card')}</b>${escapeHtml(problem || i18n.t('The answer was not readable.'))}</div>`;
        return;
    }
    const body = document.getElementById('entity-card-body');
    const scroll = keep && body ? body.scrollTop : 0;
    const focused = keep ? entityCardFocusKey() : null;
    entityCardState.data = data;
    entityCardTitle(kind, data);
    entityCardHeader(data);
    entityCardDrawTabs();
    entityCardShowTab(keep ? entityCardState.tab : 'overview');
    if (keep) {
        if (body) body.scrollTop = scroll;
        entityCardRefocus(focused);
    }
}

function entityCardRefresh() {
    const state = entityCardState;
    if (!state || !state.data) return;
    entityCardLoad(++entityCardSeq, state.kind, state.value, { keep: true });
}

function entityCardFocusKey() {
    const card = document.getElementById('entity-card');
    const el = document.activeElement;
    if (!card || !el || !card.contains(el) || el === card) return null;
    const act = el.closest('[data-ent-act]');
    return act ? `[data-ent-act="${act.dataset.entAct}"]` : el.id ? `#${el.id}` : '.ui-ent-value';
}

function entityCardRefocus(key) {
    if (!key) return;
    const card = document.getElementById('entity-card');
    const el = card && (card.querySelector(`${key}:not([disabled])`) || card.querySelector('.ui-ent-value'));
    if (el) el.focus();
}

function entityCardTitle(kind, data) {
    const title = document.getElementById('entity-card-title');
    if (!title) return;
    let text = { ip: i18n.t('IP address'), address: i18n.t('Email address'), domain: i18n.t('Domain') }[kind] || i18n.t('Details');
    const mailbox = data && data.sources && data.sources.mailbox;
    if (kind === 'address' && mailbox && mailbox.state === 'ok') {
        if (mailbox.mailbox) text = i18n.t('Mailbox');
        else if (mailbox.alias) text = i18n.t('Alias');
    }
    title.textContent = text;
}

function entityCardHeader(data) {
    const header = document.getElementById('entity-card-header');
    if (!header || !entityCardState) return;
    const shown = data ? (data.display || data.value) : entityCardState.value;
    const facts = data ? entityCardFacts(data) : [];
    const verdict = data ? entityCardVerdict(data) : null;
    const v = uiEntityAttr(shown);
    header.innerHTML = `
        <h2 class="ui-md-subject ui-ent-title"><button type="button" class="copyable ui-ent-value" data-entity-copy="${v}" title="${i18n.th('Click to copy')}" aria-label="${i18n.th('Copy {0}', i18n.markup(v))}"><bdi>${v}</bdi><svg class="copy-icon w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"></path></svg></button></h2>
        ${facts.length ? `<div class="ui-md-who ui-ent-who">${facts.map(([label, html]) => `<span>${escapeHtml(label)}</span><div>${html}</div>`).join('')}</div>` : ''}
        ${verdict ? `<div class="ui-md-verdict-bar${verdict.tone ? ` ui-md-verdict-${verdict.tone}` : ''}"><div>${escapeHtml(verdict.text)}${verdict.note ? `<small>${escapeHtml(verdict.note)}</small>` : ''}</div></div>` : ''}
        ${data ? entityCardActionsHtml(data) : ''}`;
}

const entitySrc = (data, name) => (data && data.sources && data.sources[name]) || { state: 'error', reason: null };
const entityOk = src => src && src.state === 'ok';
const entityNum = n => (Number(n) || 0).toLocaleString();

function entityRangeDays(data) {
    const r = data && data.range;
    const start = r ? new Date(r.start).getTime() : NaN;
    const end = r ? new Date(r.end).getTime() : NaN;
    if (isNaN(start) || isNaN(end)) return 7;
    return Math.max(1, Math.round((end - start) / 86400000));
}
function entityRangeText(data) {
    const days = entityRangeDays(data);
    return i18n.tn(days, 'the last day', 'the last {0} days', days);
}

function entityCardValue(kind, value, opts = {}) {
    if (!value) return '<span class="ui-muted">-</span>';
    const own = entityCardState && String(value).trim().toLowerCase() === String(entityCardState.data ? entityCardState.data.value : entityCardState.value).toLowerCase();
    if (own) return `<bdi>${escapeHtml(value)}</bdi>`;
    return uiEntity(kind, value, { ...opts });
}

function entityLeftOut(data) {
    const left = data && data.timeline && Array.isArray(data.timeline.left_out) ? data.timeline.left_out : [];
    return left.map(name => ENTITY_SOURCE_NAMES[name] || name);
}

function entityNothingText(data, short = false) {
    const left = entityLeftOut(data);
    if (left.length && short) return i18n.t('Nothing found in the sources that could be read. Not included: {0}', left.join(', '));
    return left.length
        ? i18n.t('Nothing found in {0} in the sources that could be read. Not included, because they are turned off or could not be read: {1}.', entityRangeText(data), left.join(', '))
        : i18n.t('Nothing stored in {0}.', entityRangeText(data));
}

function entityCardSeen(data) {
    const timeline = data.timeline;
    if (!timeline || !Array.isArray(timeline.items)) return null;
    const items = timeline.items.filter(i => i && i.time);
    if (!items.length) return `<span class="ui-muted">${escapeHtml(entityNothingText(data, true))}</span>`;
    const last = items[0].time;
    const first = items[items.length - 1].time;
    const left = entityLeftOut(data);
    const missing = left.length ? `<span class="ui-muted">. ${i18n.th('Not included: {0}', i18n.markup(escapeHtml(left.join(', '))))}</span>` : '';
    if (timeline.truncated) return `${i18n.th('Last {0}', i18n.markup(uiTime(last, formatAgo(last), { title: formatTime(last) })))}${missing}`;
    return `${i18n.th('First {0}, last {1}', i18n.markup(uiTime(first, formatDay(first), { title: formatTime(first) })), i18n.markup(uiTime(last, formatAgo(last), { title: formatTime(last) })))}${missing}`;
}

function entityCardFacts(data) {
    const facts = [];
    if (data.kind === 'ip') {
        const geo = entitySrc(data, 'geo');
        if (entityOk(geo) && (geo.country_name || geo.city || geo.asn_org)) {
            const flag = geo.country_code ? getFlagUrl(geo.country_code, '16x12') : '';
            const place = [geo.country_name, geo.city].filter(Boolean).join(', ');
            const network = [geo.asn, geo.asn_org].filter(Boolean).join(' ');
            facts.push([i18n.t('From'), `${flag ? `<img class="ui-sec-flag" src="${flag}" alt="" width="16" height="12" onerror="this.remove()">` : ''}<bdi>${escapeHtml(place || i18n.t('Unknown place'))}</bdi>${network ? ` <span class="ui-muted">&middot; <bdi>${escapeHtml(network)}</bdi></span>` : ''}`]);
        } else if (geo.state !== 'ok') {
            facts.push([i18n.t('From'), `<span class="ui-muted">${escapeHtml(geo.state === 'disabled' ? (geo.reason || i18n.t('GeoIP is not set up.')) : i18n.t('The place could not be read.'))}</span>`]);
        }
        const seen = entityCardSeen(data);
        if (seen) facts.push([i18n.t('Seen'), seen]);
        const lists = entitySrc(data, 'lists');
        if (entityOk(lists) && !lists.ban && !lists.denylisted_as && !lists.allowlisted_as) facts.push(['Fail2ban', i18n.th('Not on the allowlist or denylist')]);
        if (!entityRblListed(data)) facts.push([i18n.t('Blocklists'), entityRblTile(data)]);
        if (entityShows(data, 'dmarc')) {
            const dmarc = entitySrc(data, 'dmarc');
            facts.push(['DMARC', entityOk(dmarc) ? i18n.th('{0} in {1}', uiCountLabel(dmarc.messages, 'message', 'messages'), uiCountLabel(dmarc.reports, 'report', 'reports')) : entityStateText(dmarc)]);
        }
    } else if (data.kind === 'address') {
        const mailbox = entitySrc(data, 'mailbox');
        if (entityOk(mailbox) && mailbox.mailbox && mailbox.mailbox.name) facts.push([i18n.t('Name'), `<bdi>${escapeHtml(mailbox.mailbox.name)}</bdi>`]);
        if (entityOk(mailbox) && mailbox.alias && mailbox.alias.goto) {
            const targets = String(mailbox.alias.goto).split(',').map(s => s.trim()).filter(Boolean);
            facts.push([i18n.t('Goes to'), targets.slice(0, 6).map(t => entityCardValue('address', t)).join(', ') + (targets.length > 6 ? ` <span class="ui-muted">${i18n.th('and {0} more', targets.length - 6)}</span>` : '')]);
        }
        if (data.domain) facts.push([i18n.t('Domain'), entityCardValue('domain', data.domain)]);
        const seen = entityCardSeen(data);
        if (seen) facts.push([i18n.t('Seen'), seen]);
        if (entityShows(data, 'devices')) {
            const devices = entitySrc(data, 'devices');
            const shown = !entityOk(devices) ? entityStateText(devices) : devices.count ? escapeHtml(uiCountLabel(devices.count, 'device', 'devices')) : i18n.th('None in {0}', entityRangeText(data));
            facts.push([i18n.t('Devices'), `<button type="button" class="ui-link-row ui-link" onclick="entityCardTab('devices')">${shown}</button>`]);
        }
    } else {
        const hosted = data.hosted === true ? i18n.th('This server') : data.hosted === false ? i18n.th('External') : `<span class="ui-muted">${i18n.th('Not known yet')}</span>`;
        if (data.hosted == null || entityDomainSuppressed(data)) facts.push([i18n.t('Hosted'), hosted]);
        if (data.display && data.value && data.display !== data.value) facts.push(['ASCII', `<span class="ui-mono">${escapeHtml(data.value)}</span>`]);
        if (entityOwn(data)) {
            const boxes = entitySrc(data, 'mailboxes');
            facts.push([i18n.t('Mailboxes'), entityOk(boxes)
                ? i18n.th('{0}, {1} active, {2}', uiCountLabel(boxes.mailboxes, 'mailbox', 'mailboxes'), entityNum(boxes.active_mailboxes), uiCountLabel(boxes.aliases, 'alias', 'aliases'))
                : entityStateText(boxes)]);
        }
        if (entityShows(data, 'dmarc')) {
            const dmarc = entitySrc(data, 'dmarc');
            const judged = dmarc.evaluated ?? dmarc.messages;
            const shown = dmarc.messages && judged
                ? i18n.th('{0}% of {1} passed', Math.round((Number(dmarc.dmarc_pass) || 0) * 100 / judged), uiCountLabel(judged, 'message', 'messages'))
                : dmarc.messages ? i18n.th('{0}, all from excluded senders', uiCountLabel(dmarc.messages, 'message', 'messages'))
                : i18n.th('{0}, no messages', uiCountLabel(dmarc.reports, 'report', 'reports'));
            facts.push(['DMARC', entityOk(dmarc) ? `<button type="button" class="ui-link-row ui-link" onclick="entityCardTab('dmarc')">${shown}</button>` : entityStateText(dmarc)]);
        }
        const dns = entitySrc(data, 'dns');
        if (entityOwn(data) && !entityOk(dns)) facts.push(['DNS', entityStateText(dns)]);
        else if (entityOwn(data) && !dns.checked) facts.push(['DNS', `<span class="ui-muted">${i18n.th('Not checked')}</span>`]);
        else if (entityOwn(data) && !Object.values(entityDnsProblems(dns)).some(Boolean)) {
            facts.push(['DNS', `${i18n.th('No errors or warnings')}${dns.checked_at ? `. <span class="ui-muted">${i18n.th('Checked {0}', i18n.markup(uiTime(dns.checked_at, formatAgo(dns.checked_at), { title: formatTime(dns.checked_at) })))}</span>` : ''}`]);
        }
    }
    return facts;
}

function entityDomainSuppressed(data) {
    const suppression = entitySrc(data, 'suppression');
    return entityOk(suppression) && !!suppression.entry && !!suppression.entry.active;
}

function entityOwn(data) {
    if (data.kind === 'ip') return true;
    if (data.kind === 'domain') return data.hosted !== false;
    const box = entitySrc(data, 'mailbox');
    return entityOk(box) ? !!box.mailbox : data.hosted_domain !== false;
}

function entityShows(data, name) {
    const src = entitySrc(data, name);
    const count = name === 'security' ? src.events : name === 'dmarc' ? (data.kind === 'ip' ? src.messages : src.reports) : src.count;
    const protection = entitySrc(data, 'protection');
    const some = (entityOk(src) && Number(count) > 0) || (name === 'security' && entityOk(protection) && Number(protection.count) > 0);
    if (data.kind === 'ip') return name === 'security' || some || (name === 'dmarc' && !entityOk(src));
    if (name === 'dmarc' && data.kind === 'domain') return some || src.state === 'error';
    if (name === 'dmarc') return false;
    return entityOwn(data) || some;
}

function entityCardVerdict(data) {
    if (data.kind === 'ip') {
        const lists = entitySrc(data, 'lists');
        const security = entitySrc(data, 'security');
        const fails = entityOk(security) ? Number(security.rule_matches) || 0 : 0;
        const failNote = fails ? i18n.tn(fails, '{0} failed login in {1}.', '{0} failed logins in {1}.', entityNum(fails), entityRangeText(data)) : '';
        if (entityOk(lists)) {
            if (lists.ban) return { tone: 'fail', text: i18n.t('Banned by Fail2ban'), note: [i18n.t('The ban holds {0}.', lists.ban.network), failNote].filter(Boolean).join(' ') };
            if (lists.denylisted_as) return { tone: 'fail', text: i18n.t('On the denylist'), note: i18n.t('Listed as {0}.', lists.denylisted_as) };
            if (lists.allowlisted_as) return { tone: 'ok', text: i18n.t('On the allowlist'), note: i18n.t('Listed as {0}. Fail2ban never bans it.', lists.allowlisted_as) };
        }
        const listsNote = lists.reason || (lists.state === 'disabled' ? i18n.t('The Fail2ban lists are turned off.') : i18n.t('The Fail2ban lists could not be read.'));
        if (fails && !entityOk(lists)) return { tone: 'warn', text: i18n.t('To review: ban state not known'), note: `${failNote} ${listsNote}` };
        if (fails) return { tone: 'warn', text: i18n.t('To review: not banned'), note: failNote };
        if (security.state === 'disabled') return { tone: 'info', text: i18n.t('Failed logins not known'), note: security.reason || i18n.t('The Security feature is turned off.') };
        if (security.state !== 'ok') return { tone: 'info', text: i18n.t('Failed logins not known'), note: security.reason || i18n.t('The security events could not be read.') };
        if (!entityOk(lists)) return { tone: 'info', text: i18n.t('No failed logins, ban state not known'), note: `${i18n.t('None in {0}.', entityRangeText(data))} ${listsNote}` };
        return { tone: 'ok', text: i18n.t('No failed logins'), note: i18n.t('None in {0}.', entityRangeText(data)) };
    }
    if (data.kind === 'address') {
        const suppression = entitySrc(data, 'suppression');
        const suppressed = entityOk(suppression) && ((suppression.entry && suppression.entry.active) || (suppression.domain_entry && suppression.domain_entry.active));
        const supNote = !entityOk(suppression) ? '' : suppressed
            ? (suppression.entry && suppression.entry.active ? i18n.t('On the suppression list.') : i18n.t('Its domain is on the suppression list.'))
            : i18n.t('Not on the suppression list.');
        if (data.excluded) return { tone: 'info', text: i18n.t('Excluded address'), note: i18n.t('Messages does not keep or show its mail.') };
        const mailbox = entitySrc(data, 'mailbox');
        if (entityOk(mailbox) && mailbox.mailbox) {
            const box = mailbox.mailbox;
            const active = box.active !== false;
            if (active && box.login_disabled) {
                return { tone: 'warn', text: box.shared ? i18n.t('Shared mailbox, login disabled') : i18n.t('Mailbox, login disabled'), note: [i18n.t('mailcow does not let it sign in. Mail is still delivered.'), supNote].filter(Boolean).join(' ') };
            }
            const text = !active ? (box.shared ? i18n.t('Inactive shared mailbox') : i18n.t('Inactive mailbox')) : box.shared ? i18n.t('Shared mailbox') : i18n.t('Active mailbox');
            return { tone: suppressed ? 'warn' : active ? 'ok' : 'warn', text, note: supNote };
        }
        if (entityOk(mailbox) && mailbox.alias) {
            return { tone: suppressed ? 'warn' : 'info', text: mailbox.alias.active === false ? i18n.t('Inactive alias') : i18n.t('Alias on this server'), note: supNote };
        }
        if (!entityOk(mailbox) && data.hosted_domain !== false) return { tone: 'info', text: i18n.t('Mailbox not known'), note: [mailbox.reason, supNote].filter(Boolean).join(' ') };
        const text = data.hosted_domain === true ? i18n.t('Not a mailbox here') : data.hosted_domain === false ? i18n.t('External address') : i18n.t('Address');
        return { tone: suppressed ? 'warn' : 'info', text, note: supNote };
    }
    if (entityDomainSuppressed(data)) return { tone: 'warn', text: i18n.t('Domain on the suppression list'), note: i18n.t('Mail to its addresses is not sent.') };
    if (data.hosted === true) return { tone: 'ok', text: i18n.t('Hosted on this server'), note: '' };
    return { tone: 'info', text: data.hosted === false ? i18n.t('External domain') : i18n.t('Domain'), note: '' };
}

let entityRwAsked = false;
let entityRblCheck = null;
let entityRblRuns = 0;
let entityRblBusy = null;
const ENTITY_RBL_POLL = { every: 1000, max: 3 * 60000, request: 5000 };

function entityRblStop() {
    if (entityRblCheck) clearInterval(entityRblCheck.poll);
    entityRblCheck = null;
    entityRblBusy = null;
}

const ENTITY_ACTIONS = {
    ip: { buttons: [['messages'], ['security'], ['ban', true], ['allow']] },
    address: { buttons: [['mailbox', true], ['messages'], ['suppress'], ['security']] },
    domain: { buttons: [['messages', true], ['security']] },
};

const entityRw = () => typeof mailcowRwConfigured !== 'undefined' && !!mailcowRwConfigured;

function entityActionLabel(data, act) {
    return {
        messages: i18n.t('Show messages'), security: i18n.t('Show security events'), ban: i18n.t('Ban'), allow: i18n.t('Allow'), rbl: i18n.t('Check blocklists now'),
        mailbox: i18n.t('Open mailbox'), suppress: i18n.t('Add to Suppressions'),
    }[act] || act;
}

function entityMailboxOf(data) {
    const m = entitySrc(data, 'mailbox');
    if (!entityOk(m)) return '';
    if (m.local === true && m.mailbox && m.mailbox.username) return m.mailbox.username;
    return (m.alias && m.alias.local_mailbox) || '';
}

function entityCanAct(data, act) {
    const src = name => entitySrc(data, name);
    const on = name => src(name).state !== 'disabled';
    const lists = src('lists');
    switch (act) {
        case 'messages': return on('messages');
        case 'security': return on('security') && (entityOwn(data) || (entityOk(src('security')) && src('security').events > 0));
        case 'dns': return data.kind === 'domain' && typeof showAlertDomain === 'function';
        case 'dmarc': return data.kind === 'domain';
        case 'ban': return data.kind === 'ip' && on('lists') && entityRw() && userCan('security', 'write') && !(entityOk(lists) && lists.denylisted_as);
        case 'allow': return data.kind === 'ip' && on('lists') && entityRw() && userCan('security', 'write') && !(entityOk(lists) && lists.allowlisted_as);
        case 'rbl': return data.kind === 'ip' && entityOk(src('rbl')) && userCan('status', 'write');
        case 'suppress': return data.kind === 'address' && entityOk(src('suppression')) && !src('suppression').entry && userCan('outbound', 'write');
        case 'mailbox': return data.kind === 'address' && !!entityMailboxOf(data);
        default: return false;
    }
}

function entityCardActionsHtml(data) {
    const plan = ENTITY_ACTIONS[data.kind];
    if (!plan) return '';
    const buttons = plan.buttons.filter(([act]) => entityCanAct(data, act)).map(([act, stays]) => ({ act, stays: !!stays }));
    if (buttons.length && !buttons.some(b => b.stays)) buttons[0].stays = true;
    if (buttons.filter(b => !b.stays).length < 2) buttons.forEach(b => { b.stays = true; });
    const entry = typeof fail2banEntry === 'function' ? fail2banEntry(data.value) : data.value;
    const titles = {
        ban: i18n.t('Put {0} on the Fail2ban denylist; it stays until removed', entry),
        allow: i18n.t('Never ban {0}', entry),
        mailbox: entitySrc(data, 'mailbox').local !== true && entityMailboxOf(data) ? i18n.t('Open {0}, the mailbox this alias delivers to', entityMailboxOf(data)) : '',
    };
    const title = act => (titles[act] ? ` title="${escapeHtml(titles[act])}"` : '');
    const button = ({ act, stays }) => `<button type="button" class="ui-btn${act === 'ban' ? ' ui-btn-danger' : ''}${stays ? '' : ' ui-ent-fold'}" data-ent-act="${act}"${title(act)} onclick="entityCardAct('${act}', this)">${escapeHtml(entityActionLabel(data, act))}</button>`;
    const item = (act, phoneOnly) => `<button type="button" role="menuitem"${phoneOnly ? ' class="ui-ent-phone"' : ''} data-ent-act="${act}-menu" onclick="entityCardAct('${act}', this)">${escapeHtml(entityActionLabel(data, act))}</button>`;
    const items = buttons.filter(b => !b.stays).map(b => item(b.act, true)).join('');
    const more = items ? `<span class="ui-ent-more-phone">${uiMenu(i18n.t('More'), items, { small: false })}</span>` : '';
    const locked = data.kind === 'ip' && entitySrc(data, 'lists').state !== 'disabled' && !entityRw() && userCan('security', 'write')
        ? `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Ban and Allow are locked'), i18n.th('Banning or allowing this address from here requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()),
            `<button type="button" class="ui-btn ui-btn-sm" onclick="entityCardSettings()" data-acts="admin">${i18n.th('Open Settings')}</button>`)}</div>` : '';
    return `<div class="ui-ent-acts" id="entity-card-actions"><span id="entity-card-watch" hidden></span>${buttons.map(button).join('')}${more}</div>${locked}`;
}

function entityCardPeriod(data) {
    const r = (data && data.range) || {};
    const start = Date.parse(r.start);
    const end = Date.parse(r.end);
    const days = isNaN(start) || isNaN(end) ? 0 : (end - start) / 86400000;
    const preset = [7, 30, 90].find(n => Math.abs(days - n) < 0.001);
    return {
        preset: preset ? `${preset}days` : '', start: r.start || '', end: r.end || '', text: entityRangeText(data),
        startDay: isNaN(start) ? '' : zonedDateString(new Date(start)), endDay: isNaN(end) ? '' : zonedDateString(new Date(end)),
    };
}

async function entityCardLeave(moving) {
    if (!(await moving)) return;
    closeEntityCard();
    entityCardCloseViews();
}

function entityCardRefreshFor(kind, value) {
    const state = entityCardState;
    if (state && state.data && state.kind === kind && state.data.value === value) entityCardRefresh();
}

async function entityCardAct(act, button) {
    const data = entityCardState && entityCardState.data;
    if (!data || !entityCanAct(data, act)) return;
    const { kind, value } = data;
    const shown = data.display || value;
    const period = entityCardPeriod(data);
    switch (act) {
        case 'messages': {
            const filter = kind === 'ip' ? { ip: shown, exact: true } : kind === 'address' ? { address: shown } : { domain: shown };
            const range = period.preset ? { datePreset: period.preset } : { start: period.start, end: period.end };
            return entityCardLeave(navigateToMessagesWithFilter({ ...filter, ...range }));
        }
        case 'security': {
            const filter = kind === 'ip' ? { ip: shown } : kind === 'address' ? { username: shown } : { domain: shown };
            return entityCardLeave(openSecurityEventsFor({ ...filter, start: period.start, end: period.preset ? '' : period.end, period: period.text }));
        }
        case 'ban':
            if (await banIP(value, button)) entityCardRefreshFor(kind, value);
            return;
        case 'allow':
            if (await allowIP(value, button)) entityCardRefreshFor(kind, value);
            return;
        case 'suppress':
            showAddSuppressionModal(shown, null, { notes: '', onAdded: () => entityCardRefreshFor(kind, value) });
            return;
        case 'rbl':
            return entityCardCheckRbl();
        case 'dmarc':
            return entityCardLeave(navigateTo('dmarc', { domain: shown }));
        case 'dns':
            if (!(await navigateTo('domains'))) return;
            closeEntityCard();
            entityCardCloseViews();
            return showAlertDomain(value);
        case 'mailbox': {
            const range = period.preset ? { preset: period.preset } : { startDay: period.startDay, endDay: period.endDay };
            return openMailboxFor(entityMailboxOf(data), { ...range, onMoved: () => { closeEntityCard(); entityCardCloseViews(); } });
        }
        default:
            return;
    }
}

function entityRblListed(data) {
    const r = entitySrc(data, 'rbl');
    return entityOk(r) && !!r.checked && r.status === 'listed';
}

function entityRblTile(data) {
    const can = entityCanAct(data, 'rbl');
    const run = entityRblCheck && entityRblCheck.value === data.value ? entityRblCheck : null;
    const button = can ? `<button type="button" class="ui-btn ui-btn-sm" data-ent-act="rbl-tile"${run ? ' aria-disabled="true"' : ''} onclick="entityCardAct('rbl', this)">${run ? i18n.th('Checking...') : i18n.th('Check now')}</button>` : '';
    const meter = run ? `<span class="ui-meter ui-meter-info ui-ent-meter" role="progressbar" aria-label="${i18n.th('Blocklist check')}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${run.percent}"><i style="width: ${run.percent}%"></i></span>` : '';
    const r = entitySrc(data, 'rbl');
    let title;
    let note;
    if (run) {
        title = `<span class="ui-muted">${i18n.th('Checking...')}</span>`;
        note = escapeHtml(run.text);
    } else if (!entityOk(r)) {
        title = entityStateText(r);
        note = escapeHtml(r.reason || '');
    } else if (!r.checked) {
        title = `<span class="ui-muted">${i18n.th('Not checked')}</span>`;
        note = r.monitored ? i18n.th('Waiting for its first check') : i18n.th('This address was never checked');
    } else {
        const when = r.checked_at ? i18n.th('Checked {0}', i18n.markup(uiTime(r.checked_at, formatAgo(r.checked_at), { title: formatTime(r.checked_at) }))) : '';
        if (r.status === 'listed') {
            title = i18n.th('Listed on {0} of {1} blocklists', entityNum(r.listed_count), entityNum(r.total_blacklists));
            note = [escapeHtml((r.listed || []).slice(0, 3).join(', ')), when].filter(Boolean).join('. ');
        } else if (r.status === 'error') {
            title = `<span class="ui-text-warn">${i18n.th('Check failed')}</span>`;
            note = when;
        } else {
            title = i18n.th('Not listed');
            note = [i18n.th('On none of {0}', entityNum(r.total_blacklists)), when].filter(Boolean).join('. ');
        }
    }
    if (!run && entityRblBusy === data.value) note = `${note}. <span class="ui-text-warn">${i18n.th('A blocklist check is already running.')}</span> ${i18n.th('Try again when it is done.')}`;
    if (entityRblListed(data)) {
        const tag = run ? '' : `<span class="ui-tag ui-tag-fail">${i18n.th('CRITICAL')}</span>`;
        return `<div class="ui-alert ui-alert-fail" id="entity-rbl-tile"><div class="ui-alert-text"><div class="ui-alert-title">${tag}<b>${title}</b></div>${meter}<p><small>${note}</small></p></div>${button}</div>`;
    }
    return `<div id="entity-rbl-tile" class="ui-ent-rbl"><span>${title}</span>${meter}${note ? `<small>${note}</small>` : ''}${button}</div>`;
}

function entityRblRedraw(whole = false) {
    const tile = document.getElementById('entity-rbl-tile');
    const data = entityCardState && entityCardState.data;
    if (!tile || !data) return;
    if (whole) {
        const focused = entityCardFocusKey();
        tile.outerHTML = entityRblTile(data);
        entityCardRefocus(focused);
        return;
    }
    const run = entityRblCheck;
    const meter = tile.querySelector('.ui-ent-meter');
    const line = tile.querySelector('small');
    if (!run || !meter) return;
    meter.setAttribute('aria-valuenow', String(run.percent));
    meter.firstElementChild.style.width = `${run.percent}%`;
    if (line) line.textContent = run.text;
}

async function entityCardCheckRbl() {
    if (!uiMayAct('status')) return;
    const data = entityCardState && entityCardState.data;
    if (!data || data.kind !== 'ip' || entityRblCheck) return;
    if (entityCardState.tab !== 'overview') entityCardShowTab('overview');
    const value = data.value;
    entityRblBusy = null;
    const check = { run: ++entityRblRuns, value, percent: 0, text: i18n.t('Starting the check...'), started: Date.now(), poll: null, asking: false };
    entityRblCheck = check;
    entityRblRedraw(true);
    check.poll = setInterval(async () => {
        if (entityRblCheck !== check) { clearInterval(check.poll); return; }
        if (Date.now() - check.started > ENTITY_RBL_POLL.max) {
            clearInterval(check.poll);
            check.text = i18n.t('Still checking. The result shows here when it is done.');
            entityRblRedraw();
            return;
        }
        if (check.asking) return;
        check.asking = true;
        try {
            const response = await authenticatedFetch('/api/blacklist/progress', { timeout: ENTITY_RBL_POLL.request });
            const progress = response.ok ? await response.json() : null;
            if (entityRblCheck !== check || !progress || !progress.total) return;
            check.percent = Math.max(0, Math.min(100, Number(progress.percent) || 0));
            check.text = i18n.t('{0} of {1} lists checked', Number(progress.current) || 0, Number(progress.total));
            entityRblRedraw();
        } catch (e) {
        } finally {
            check.asking = false;
        }
    }, ENTITY_RBL_POLL.every);
    let result = null;
    let problem = '';
    try {
        const response = await authenticatedFetch(`/api/blacklist/check?host=${encodeURIComponent(value)}&force=true`, { method: 'POST' });
        const body = await response.json().catch(() => null);
        if (!response.ok) problem = uiSentence(uiHttpErrorText(response.status, body));
        else result = body;
    } catch (e) {
        problem = i18n.t('The server could not be reached.');
    } finally {
        clearInterval(check.poll);
    }
    if (entityRblCheck !== check) return;
    entityRblCheck = null;
    if (result && result.status === 'busy') {
        entityRblBusy = value;
        showToast(result.message || i18n.t('A blocklist check is already running. Try again when it is done.'), 'warning');
        entityRblRedraw(true);
        return;
    }
    if (!result || result.status === 'error') {
        showToast(`${i18n.t('Could not check {0} against the blocklists.', value)} ${problem || (result && result.error) || ''}`.trim(), 'error');
    } else {
        showToast(i18n.t('Blocklist check done for {0}', value), 'success');
    }
    entityCardRefresh();
}

function entityCardTabList(data) {
    const s = name => entitySrc(data, name);
    const timeline = data.timeline && Array.isArray(data.timeline.items) ? data.timeline : null;
    const tabs = [['overview', i18n.t('Overview'), null]];
    if (data.kind !== 'domain' && timeline) tabs.push(['timeline', i18n.t('Timeline'), { state: 'ok', n: timeline.items.length, more: timeline.truncated }]);
    tabs.push(['messages', i18n.t('Messages'), { ...s('messages'), n: s('messages').count }]);
    if (entityShows(data, 'security')) tabs.push(['security', i18n.t('Security'), { ...s('security'), n: s('security').events }]);
    if (entityShows(data, 'devices')) tabs.push(['devices', i18n.t('Devices'), { ...s('devices'), n: s('devices').count }]);
    if (entityShows(data, 'dmarc')) tabs.push(['dmarc', 'DMARC', { ...s('dmarc'), n: data.kind === 'ip' ? s('dmarc').messages : s('dmarc').reports }]);
    return tabs;
}

function entityTabCount(info) {
    if (!info) return '';
    if (info.state === 'disabled') return ` <span class="ui-tab-n" title="${i18n.th('Turned off')}">${i18n.th('Off')}</span>`;
    if (info.state === 'error') return ` <span class="ui-tab-n is-fail" title="${i18n.th('Could not be read')}">${i18n.th('Error')}</span>`;
    const n = Number(info.n) || 0;
    return n ? ` <span class="ui-tab-n">${n.toLocaleString()}${info.more ? '+' : ''}</span>` : '';
}

function entityCardDrawTabs() {
    const tabs = document.getElementById('entity-card-tabs');
    const state = entityCardState;
    if (!tabs || !state || !state.data) return;
    tabs.innerHTML = entityCardTabList(state.data).map(([id, label, info]) =>
        `<button type="button" id="entity-tab-${id}" class="modal-tab" role="tab" aria-selected="false" aria-controls="entity-card-content" onclick="entityCardTab('${id}')"><span>${escapeHtml(label)}</span>${entityTabCount(info)}</button>`).join('');
}

function entityCardTab(tab) {
    if (!entityCardState || !entityCardState.data) return;
    entityCardShowTab(tab);
    const body = document.getElementById('entity-card-body');
    const header = document.getElementById('entity-card-header');
    if (body && header && body.scrollTop > header.offsetHeight) body.scrollTop = header.offsetHeight;
}

function entityCardShowTab(tab) {
    const state = entityCardState;
    if (!state || !state.data) return;
    state.tab = tab;
    document.querySelectorAll('#entity-card-tabs .modal-tab').forEach(btn => {
        const on = btn.id === `entity-tab-${tab}`;
        btn.classList.toggle('active', on);
        btn.setAttribute('aria-selected', String(on));
    });
    const content = document.getElementById('entity-card-content');
    if (!content) return;
    const draw = {
        overview: entityOverview, timeline: entityTimeline, messages: entityMessages,
        security: entitySecurity, devices: entityDevices, dmarc: entityDmarc,
    }[tab] || entityOverview;
    content.innerHTML = draw(state.data);
}

function entitySourceState(src, offText, failText) {
    if (src && src.state === 'disabled') {
        const inSettings = src.disabled === true;
        return uiLocked(inSettings ? i18n.t('Disabled in Settings') : i18n.t('Not shown'), escapeHtml(src.reason || offText),
            inSettings ? `<button type="button" class="ui-btn ui-btn-sm" onclick="entityCardSettings()">${i18n.th('Open Settings')}</button>` : '');
    }
    return `<div class="ui-empty" role="status"><b class="ui-text-fail">${escapeHtml(failText)}</b>${escapeHtml(src && src.reason ? src.reason : i18n.t('The details are in the container log.'))}</div>`;
}

function entityStateText(src) {
    if (src && src.state === 'disabled') return `<span class="ui-muted">${src.disabled === true ? i18n.th('Disabled in Settings') : i18n.th('Not shown')}</span>`;
    return `<span class="ui-text-fail">${i18n.th('Could not be read')}</span>`;
}

function entityDnsProblems(dns) {
    const checks = Object.values(dns.checks || {}).filter(Boolean);
    return { errors: checks.filter(c => c === 'error').length, warnings: checks.filter(c => c === 'warning').length };
}

function entityAlertRow(tone, title, note, [label, onclick]) {
    return `<div class="ui-alert ui-alert-${tone}"><div class="ui-alert-text"><div class="ui-alert-title"><span class="ui-tag ui-tag-${tone}">${tone === 'fail' ? i18n.th('CRITICAL') : i18n.th('WARNING')}</span><b>${escapeHtml(title)}</b></div>${note ? `<p>${note}</p>` : ''}</div><button type="button" class="ui-btn ui-btn-sm" onclick="${onclick}">${escapeHtml(label)}</button></div>`;
}

function entityAttention(data) {
    const security = entitySrc(data, 'security');
    const protection = entitySrc(data, 'protection');
    const dns = entitySrc(data, 'dns');
    const rows = [];
    if (data.kind !== 'ip' && entityOk(security) && security.rule_matches > 0) {
        rows.push(entityAlertRow('warn', i18n.t('{0} in {1}', uiCountLabel(security.rule_matches, 'failed login', 'failed logins'), entityRangeText(data)),
            security.ips ? i18n.th('From {0}.', uiCountLabel(security.ips, 'address', 'addresses')) : '', [i18n.t('Show events'), "entityCardTab('security')"]));
    }
    if (entityOk(protection) && protection.open > 0) {
        rows.push(entityAlertRow('warn', uiCountLabel(protection.open, 'open protection catch', 'open protection catches'), '',
            [i18n.t('Show events'), "entityCardTab('security')"]));
    }
    if (data.kind === 'domain' && entityOk(dns) && dns.checked) {
        const { errors, warnings } = entityDnsProblems(dns);
        if (errors || warnings) {
            const title = errors && warnings ? i18n.t('{0} and {1}', uiCountLabel(errors, 'DNS error', 'DNS errors'), uiCountLabel(warnings, 'warning', 'warnings'))
                : errors ? uiCountLabel(errors, 'DNS error', 'DNS errors') : uiCountLabel(warnings, 'DNS warning', 'DNS warnings');
            const when = dns.checked_at ? i18n.th('Checked {0}.', i18n.markup(uiTime(dns.checked_at, formatAgo(dns.checked_at), { title: formatTime(dns.checked_at) }))) : '';
            rows.push(entityAlertRow(errors ? 'fail' : 'warn', title, when, [i18n.t('Open domain'), "entityCardAct('dns', this)"]));
        }
    }
    if (entityRblListed(data)) rows.push(entityRblTile(data));
    if (!rows.length) return '';
    return `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Needs attention')}</h4></div><div class="ui-panel ui-ent-attn">${rows.join('')}</div></section>`;
}

function entitySlotText(unit, at, short) {
    if (unit === 'hour') return short ? writeClock(zonedOrNull(at)) : formatTime(at, { seconds: false });
    return formatDay(at, { year: !short });
}

function entityActivity(data) {
    const messages = entitySrc(data, 'messages');
    const security = entitySrc(data, 'security');
    const series = data.kind === 'ip'
        ? [{ label: i18n.t('Messages'), tone: 'ink', src: messages, name: 'count' }, { label: i18n.t('Failed logins'), tone: 'fail', src: security, name: 'rule_matches' }]
        : [{ label: i18n.t('Received'), tone: 'ink', src: messages, name: 'received' }, { label: i18n.t('Sent'), tone: 'info', src: messages, name: 'sent' }];
    const range = entityRangeText(data);
    const days = entityRangeDays(data);
    const head = `<div class="ui-md-card-head"><h4 class="ui-md-h">${escapeHtml(i18n.tn(days, 'Activity, last day', 'Activity, last {0} days', days))}</h4></div>`;
    const shown = series.filter(s => entityOk(s.src));
    const line = s => (s.src.trend && Array.isArray(s.src.trend[s.name]) ? s.src.trend[s.name] : []);
    const legend = series.map(s => `<span><i class="is-${s.tone}"></i><span class="ui-muted">${escapeHtml(s.label)}</span>${shown.includes(s) ? `<b>${entityNum(s.src[s.name])}</b>` : entityStateText(s.src)}</span>`).join('');
    const drawn = shown.filter(s => line(s).length > 1 && line(s).some(Boolean));
    if (!drawn.length && (shown.length < series.length || shown.some(s => Number(s.src[s.name]) > 0))) return `<section>${head}<div class="ui-ent-legend">${legend}</div></section>`;
    if (!drawn.length) {
        const nothing = data.kind === 'ip' ? i18n.t('No messages or failed logins in {0}.', range) : i18n.t('No mail in {0}.', range);
        return `<section>${head}<div class="ui-ent-legend">${legend}</div><p class="ui-muted ui-ent-note">${escapeHtml(nothing)}</p></section>`;
    }
    const trend = drawn[0].src.trend;
    const slots = line(drawn[0]).length;
    const size = trend.unit === 'hour' ? 3600000 : 86400000;
    const at = i => new Date(Date.parse(trend.start) + i * size).toISOString();
    const W = 600, H = 80, pad = 3;
    const hi = Math.max(1, ...drawn.flatMap(line));
    const x = i => pad + i * (W - 2 * pad) / (slots - 1);
    const y = v => H - pad - v / hi * (H - 2 * pad);
    const paths = drawn.map(s => `<path class="is-${s.tone}" d="${line(s).map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(' ')}"/>`).join('');
    entityChartSlots = Array.from({ length: slots }, (_, i) => ({
        x: x(i) / W * 100,
        title: entitySlotText(trend.unit, at(i), false),
        items: drawn.map(s => ({ tone: s.tone, label: s.label, value: line(s)[i], y: y(line(s)[i]) / H * 100 })),
    }));
    const peaks = drawn.map(s => {
        const top = Math.max(...line(s));
        const when = entitySlotText(trend.unit, at(line(s).indexOf(top)), false);
        return trend.unit === 'hour'
            ? i18n.t('{0} per hour, highest {1} on {2}', s.label, entityNum(top), when)
            : i18n.t('{0} per day, highest {1} on {2}', s.label, entityNum(top), when);
    }).join('; ');
    const ticks = [0, slots - 1].map(i => `<span>${escapeHtml(entitySlotText(trend.unit, at(i), true))}</span>`).join('');
    return `<section>${head}<div class="ui-ent-legend">${legend}</div>
        <div class="ui-ent-plot" onpointermove="entityChartTip(event)" onpointerdown="entityChartTip(event)" onpointerleave="entityChartTipHide(event)">
            <svg class="ui-ent-chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${escapeHtml(peaks)}"><line class="is-base" x1="0" y1="${H - pad}" x2="${W}" y2="${H - pad}"/>${paths}</svg>
            <div class="ui-ent-marks"></div><div class="ui-dm-flow-tip ui-ent-tip" role="tooltip" hidden></div>
        </div>
        <div class="ui-ent-axis">${ticks}</div></section>`;
}

let entityChartSlots = [];
let entityChartTipTimer = null;
function entityChartTip(event) {
    const plot = event.currentTarget;
    const tip = plot.querySelector('.ui-ent-tip');
    const marks = plot.querySelector('.ui-ent-marks');
    if (!tip || !marks || !entityChartSlots.length) return;
    const box = plot.getBoundingClientRect();
    const at = (event.clientX - box.left) / box.width * 100;
    const slot = entityChartSlots.reduce((best, s) => (Math.abs(s.x - at) < Math.abs(best.x - at) ? s : best));
    marks.innerHTML = `<span class="ui-ent-guide" style="left: ${slot.x}%"></span>`
        + slot.items.map(item => `<span class="ui-ent-dot is-${item.tone}" style="left: ${slot.x}%; top: ${item.y}%"></span>`).join('');
    tip.innerHTML = `<b>${escapeHtml(slot.title)}</b>`
        + slot.items.map(item => `<span><i class="is-${item.tone}"></i>${escapeHtml(item.label)} ${entityNum(item.value)}</span>`).join('');
    tip.hidden = false;
    const half = tip.offsetWidth / 2;
    tip.style.left = `${Math.min(Math.max(slot.x / 100 * box.width, half), box.width - half)}px`;
    tip.style.top = `${Math.min(...slot.items.map(item => item.y)) / 100 * box.height - 10}px`;
    clearTimeout(entityChartTipTimer);
    if (event.pointerType !== 'mouse') entityChartTipTimer = setTimeout(() => entityChartTipHide({ currentTarget: plot }), 2500);
}

function entityChartTipHide(event) {
    if (event.pointerType && event.pointerType !== 'mouse') return;
    const plot = event.currentTarget;
    const tip = plot && plot.querySelector('.ui-ent-tip');
    const marks = plot && plot.querySelector('.ui-ent-marks');
    if (tip) tip.hidden = true;
    if (marks) marks.innerHTML = '';
}

function entityOverview(data) {
    return `<div class="ui-md-stack">${entityAttention(data)}${entityActivity(data)}${entityRecent(data)}</div>`;
}

function entityRecent(data) {
    if (data.kind === 'domain') {
        const m = entitySrc(data, 'messages');
        if (!entityOk(m) || !Array.isArray(m.items) || !m.items.length) return '';
        const rows = m.items.slice(0, ENTITY_RECENT).map(msg => entityRecentRow(msg.first_seen, entityEvent({
            kind: 'message', sender: msg.sender, recipient: msg.recipient, subject: msg.subject, status: msg.final_status,
        }, data)));
        return `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Recent messages')}</h4><button type="button" class="ui-link-row ui-link ui-ent-link" onclick="entityCardTab('messages')">${i18n.th('Open messages')}</button></div><div class="ui-ent-recent">${rows.join('')}</div></section>`;
    }
    const items = data.timeline && Array.isArray(data.timeline.items) ? data.timeline.items : [];
    if (!items.length) return `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Recent')}</h4></div><p class="ui-muted ui-ent-note">${escapeHtml(entityNothingText(data))}</p></section>`;
    const rows = items.slice(0, ENTITY_RECENT).map(item => entityRecentRow(item.time, entityEvent(item, data)));
    const left = entityLeftOut(data);
    const missing = left.length ? `<p class="ui-muted ui-ent-note">${i18n.th('Not included, because they are turned off or could not be read: {0}.', i18n.markup(escapeHtml(left.join(', '))))}</p>` : '';
    return `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Recent')}</h4><button type="button" class="ui-link-row ui-link ui-ent-link" onclick="entityCardTab('timeline')">${i18n.th('Open timeline')}</button></div><div class="ui-ent-recent">${rows.join('')}</div>${missing}</section>`;
}

function entityRecentRow(time, ev) {
    return `<div class="ui-sec-ev">${uiTime(time, formatAgo(time), { title: formatTime(time) })}<span>${ev.title}${ev.short ? `<span class="ui-muted">: ${ev.short}</span>` : ''}</span>${ev.tag}</div>`;
}

const ENTITY_STATUS_WORDS = { delivered: i18n.t('Delivered'), sent: i18n.t('Sent'), deferred: i18n.t('Deferred'), bounced: i18n.t('Bounced'), rejected: i18n.t('Rejected'), spam: i18n.t('Spam'), expired: i18n.t('Expired') };
const ENTITY_CATCH_WORDS = {
    watching: i18n.t('The rule is watching, so nothing was banned.'), pending: i18n.t('Waiting for a ban.'), alert: i18n.t('An alert was sent.'),
    banned: i18n.t('Banned by the rule.'), dismissed: i18n.t('Dismissed.'), ended: i18n.t('Ended.'),
};

function entityEvent(item, data) {
    const kind = data.kind;
    const v = (k, value) => entityCardValue(k, value);
    switch (item.kind) {
        case 'message': {
            const word = ENTITY_STATUS_WORDS[item.status] || i18n.t('Message');
            return {
                title: i18n.th('{0}: {1} to {2}', i18n.markup(escapeHtml(word)), i18n.markup(v('address', item.sender)), i18n.markup(v('address', item.recipient))),
                detail: escapeHtml(item.subject || i18n.t('No subject')), detailDir: true, short: '',
                tone: UI_STATUS_TONE[item.status] || '', tag: item.status ? uiStatusTag(item.status) : uiTag(i18n.t('Message'), ''),
            };
        }
        case 'security':
            return {
                title: kind === 'ip' ? (item.username ? i18n.th('Failed login as {0}', i18n.markup(v('address', item.username))) : i18n.th('Failed login')) : i18n.th('Failed login from {0}', i18n.markup(v('ip', item.ip))),
                detail: escapeHtml(item.service || ''), short: escapeHtml(item.service || ''), tone: 'warn', tag: uiTag(i18n.t('Security'), 'warn'),
            };
        case 'ban':
            return { title: kind === 'ip' ? i18n.th('Banned by Fail2ban') : i18n.th('{0} banned by Fail2ban', i18n.markup(v('ip', item.ip))), detail: escapeHtml(item.service || ''), short: '', tone: 'fail', tag: uiTag(i18n.t('Banned'), 'fail') };
        case 'unban':
            return { title: kind === 'ip' ? i18n.th('Unbanned') : i18n.th('{0} unbanned', i18n.markup(v('ip', item.ip))), detail: '', short: '', tone: 'ok', tag: uiTag(i18n.t('Unbanned'), 'ok') };
        case 'protection': {
            const rule = typeof securityRuleName === 'function' ? securityRuleName(item.rule) : (item.rule || i18n.t('a rule'));
            return {
                title: kind === 'ip' ? i18n.th('Caught by {0}', i18n.markup(escapeHtml(rule))) : i18n.th('{0} caught by {1}', i18n.markup(v('ip', item.ip)), i18n.markup(escapeHtml(rule))),
                detail: escapeHtml(ENTITY_CATCH_WORDS[item.status] || item.status || ''), short: '',
                tone: item.status === 'banned' ? 'fail' : 'warn', tag: entityCatchTag(item) || uiTag(i18n.t('Protection'), 'info'),
            };
        }
        case 'device_first_seen':
        case 'device_last_seen': {
            const first = item.kind === 'device_first_seen';
            const device = i18n.markup(`<bdi>${escapeHtml(item.device_type || i18n.t('Unknown device'))}</bdi>`);
            const title = kind === 'ip'
                ? (first ? i18n.th('Device first seen: {0} of {1}', device, i18n.markup(v('address', item.username))) : i18n.th('Device last seen: {0} of {1}', device, i18n.markup(v('address', item.username))))
                : item.ip
                    ? (first ? i18n.th('Device first seen: {0} from {1}', device, i18n.markup(v('ip', item.ip))) : i18n.th('Device last seen: {0} from {1}', device, i18n.markup(v('ip', item.ip))))
                    : (first ? i18n.th('Device first seen: {0}', device) : i18n.th('Device last seen: {0}', device));
            return {
                title,
                detail: item.device_id ? i18n.th('Device ID {0}', i18n.markup(escapeHtml(item.device_id))) : '', short: '',
                tone: first ? 'info' : '', tag: first ? uiTag(i18n.t('New device'), 'info') : uiTag(i18n.t('Device'), ''),
            };
        }
        default:
            return { title: escapeHtml(item.label || item.kind || i18n.t('Event')), detail: '', short: '', tone: '', tag: '' };
    }
}

function entityCardFilter(group) {
    if (!entityCardState || !entityCardState.data) return;
    entityCardState.filter = group;
    const content = document.getElementById('entity-card-content');
    if (content) content.innerHTML = entityTimeline(entityCardState.data);
}

function entityDayLabel(dayKey) {
    const today = zonedDateString();
    if (dayKey === today) return i18n.t('Today');
    if (dayKey === addDaysToDateString(today, -1)) return i18n.t('Yesterday, {0}', formatDayKey(dayKey));
    return formatDayKey(dayKey, { weekday: 'long' });
}

function entityTimeline(data) {
    const timeline = data.timeline;
    if (!timeline || !Array.isArray(timeline.items)) return `<p class="ui-empty">${i18n.th('No timeline for this card.')}</p>`;
    const items = timeline.items.filter(i => i && i.time);
    const filter = (entityCardState && entityCardState.filter) || 'all';
    const counts = { all: items.length };
    items.forEach(i => { const g = ENTITY_TIMELINE_GROUP[i.kind]; if (g) counts[g] = (counts[g] || 0) + 1; });
    const chips = ENTITY_TIMELINE_GROUPS.filter(([id]) => id === 'all' || counts[id])
        .map(([id, label]) => `<button type="button" class="ui-chip" aria-pressed="${id === filter}" onclick="entityCardFilter('${id}')">${escapeHtml(label)} <small>${(counts[id] || 0).toLocaleString()}</small></button>`).join('');
    const shown = filter === 'all' ? items : items.filter(i => ENTITY_TIMELINE_GROUP[i.kind] === filter);
    const days = [];
    shown.forEach(item => {
        const key = zonedDateString(new Date(item.time));
        const last = days[days.length - 1];
        if (last && last.key === key) last.items.push(item);
        else days.push({ key, items: [item] });
    });
    const notes = [];
    if (timeline.truncated) notes.push(i18n.t('Only the newest {0} events are shown; more happened in {1}.', items.length, entityRangeText(data)));
    const left = entityLeftOut(data);
    const missing = left.length ? `<p class="ui-muted ui-ent-note" role="note">${i18n.th('Not included, because they are turned off or could not be read: {0}.', i18n.markup(escapeHtml(left.join(', '))))}</p>` : '';
    notes.push(i18n.t('Shows what is stored for {0}: messages, security events and bans, protection catches and when a device was seen.', entityRangeText(data)));
    const body = days.length ? days.map(day => `
        <section class="ui-ent-day"><h4 class="ui-md-h">${escapeHtml(entityDayLabel(day.key))}</h4><ol class="ui-steps">${day.items.map(item => {
            const ev = entityEvent(item, data);
            const kindTag = `<span class="ui-tag ui-tag-line ui-ent-kind">${escapeHtml(item.label || ENTITY_TIMELINE_GROUP[item.kind] || item.kind)}</span>`;
            return `
            <li class="${ev.tone ? `ui-step-${ev.tone}` : ''}">
                ${uiTime(item.time, formatClock(item.time), { title: formatTime(item.time), cls: 'ui-step-time' })}
                <b>${ev.title} ${kindTag}</b>
                ${ev.detail ? `<span${ev.detailDir ? ' dir="auto"' : ''}>${ev.detail}</span>` : ''}
            </li>`;
        }).join('')}</ol></section>`).join('')
        : `<p class="ui-empty">${escapeHtml(left.length ? i18n.t('Nothing found in the sources that could be read.') : i18n.t('Nothing stored in {0}.', entityRangeText(data)))}</p>`;
    return `<div class="ui-md-stack">
        ${items.length ? `<div class="ui-chip-row" role="group" aria-label="${i18n.th('Show')}">${chips}</div>` : ''}
        ${missing}
        ${body}
        ${notes.map(n => `<p class="ui-muted ui-ent-note">${escapeHtml(n)}</p>`).join('')}
    </div>`;
}

function entitySummary(html, act = '') {
    if (act) {
        const label = { messages: i18n.th('Open in Messages'), security: i18n.th('Open in Security') }[act];
        return `<button type="button" class="ui-gs-more ui-ent-go" data-ent-act="${act}-bar" onclick="entityCardAct('${act}', this)"><span>${html}</span><span class="ui-link">${label}</span></button>`;
    }
    return `<div class="ui-gs-more ui-ent-sum"><span>${html}</span></div>`;
}

function entityMessages(data) {
    const src = entitySrc(data, 'messages');
    if (!entityOk(src)) return `<div class="ui-md-stack">${entitySourceState(src, i18n.t('Messages is turned off.'), i18n.t('Could not read messages'))}</div>`;
    const items = Array.isArray(src.items) ? src.items : [];
    const count = Number(src.count) || 0;
    const range = entityRangeText(data);
    const split = data.kind !== 'ip' && (src.sent !== undefined || src.received !== undefined) ? ` ${i18n.th('({0} sent, {1} received)', entityNum(src.sent), entityNum(src.received))}` : '';
    if (!count) {
        const none = data.kind === 'ip' ? i18n.th('No messages from this address in {0}', range)
            : data.kind === 'address' ? i18n.th('No messages from or to this address in {0}', range)
                : i18n.th('No messages from or to this domain in {0}', range);
        return `<div class="ui-md-stack">${entitySummary(none)}</div>`;
    }
    const found = data.kind === 'ip' ? i18n.tn(count, '{0} message from this address in {1}', '{0} messages from this address in {1}')
        : data.kind === 'address' ? i18n.tn(count, '{0} message from or to this address in {1}', '{0} messages from or to this address in {1}')
            : i18n.tn(count, '{0} message from or to this domain in {1}', '{0} messages from or to this domain in {1}');
    return `<div class="ui-md-stack">
        ${entitySummary(`${i18n.th(found, i18n.markup(`<b>${entityNum(count)}</b>`), range)}${split}`, entityCanAct(data, 'messages') ? 'messages' : '')}
        <div class="ui-panel ui-ent-flush">${items.map(renderMessageRow).join('')}</div>
        ${items.length < count ? `<p class="ui-muted ui-ent-note">${i18n.th('The newest {0} are shown.', items.length)}</p>` : ''}
    </div>`;
}

function entitySecurityRow(item, data) {
    const who = data.kind === 'ip'
        ? (item.username ? entityCardValue('address', item.username) : '<span class="ui-muted">-</span>')
        : entityCardValue('ip', item.ip, { mono: true });
    const action = item.rule_id !== null && item.rule_id !== undefined ? uiTag(i18n.t('Failed login'), 'warn') : uiActionTag(item.action || 'info');
    const tone = item.rule_id !== null && item.rule_id !== undefined ? 'warn' : uiActionTone(item.action);
    return `
        <div class="ui-ev-row ui-msg-${tone} ui-ent-ev">
            ${uiTime(item.time, formatListTime(item.time), { title: formatTime(item.time), cls: 'ui-muted' })}
            <span class="ui-ev-account">${who}</span>
            <span>${action}</span>
            <span class="ui-ev-msg ui-mono" title="${escapeHtml(item.message || '')}">${escapeHtml(item.message || item.service || '-')}</span>
        </div>`;
}

function entityCatchTag(hit) {
    if (!hit.status) return '';
    return typeof protectionStatus === 'function' ? protectionStatus(hit) : uiTag(hit.status, '');
}

function entityCatchRows(src, data) {
    if (!entityOk(src) || !Array.isArray(src.items) || !src.items.length) return '';
    const rows = src.items.map(c => {
        const rule = typeof securityRuleName === 'function' ? securityRuleName(c.rule) : c.rule;
        const who = data.kind === 'ip' ? `<bdi>${escapeHtml(c.reason || '')}</bdi>` : `${entityCardValue('ip', c.ip, { mono: true })}${c.reason ? ` <span class="ui-muted"><bdi>${escapeHtml(c.reason)}</bdi></span>` : ''}`;
        return `<div class="ui-sec-ev">${uiTime(c.last_seen || c.first_seen, formatAgo(c.last_seen || c.first_seen), { title: formatTime(c.last_seen || c.first_seen) })}<span><b>${escapeHtml(rule)}</b> ${who}</span>${entityCatchTag(c)}</div>`;
    }).join('');
    return `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Protection catches')} <span class="ui-muted">${entityNum(src.count)}</span></h4></div><div class="ui-ent-recent">${rows}</div></section>`;
}

function entitySecurity(data) {
    const src = entitySrc(data, 'security');
    const catches = entityCatchRows(entitySrc(data, 'protection'), data);
    if (!entityOk(src)) return `<div class="ui-md-stack">${entitySourceState(src, i18n.t('Security events is turned off.'), i18n.t('Could not read security events'))}${catches}</div>`;
    const items = Array.isArray(src.items) ? src.items : [];
    const count = Number(src.events) || 0;
    const logins = uiCountLabel(src.rule_matches, 'failed login', 'failed logins');
    const bans = uiCountLabel(src.bans, 'ban', 'bans');
    const parts = data.kind !== 'ip' && src.ips
        ? i18n.tn(src.ips, '{0}, {1}, from {2} address', '{0}, {1}, from {2} addresses', logins, bans, entityNum(src.ips))
        : `${logins}, ${bans}`;
    if (!count) return `<div class="ui-md-stack">${entitySummary(i18n.th('No security events in {0}', entityRangeText(data)))}${catches}</div>`;
    const found = i18n.tn(count, '{0} security event in {1} ({2})', '{0} security events in {1} ({2})');
    return `<div class="ui-md-stack">
        ${entitySummary(i18n.th(found, i18n.markup(`<b>${entityNum(count)}</b>`), entityRangeText(data), parts), entityCanAct(data, 'security') ? 'security' : '')}
        <div class="ui-panel ui-ent-flush"><div class="ui-ev-list">
            <div class="ui-ev-row ui-ev-head ui-ent-ev"><span>${i18n.th('When')}</span><span>${data.kind === 'ip' ? i18n.th('Account') : i18n.th('Address')}</span><span>${i18n.th('Action')}</span><span>${i18n.th('Log line')}</span></div>
            ${items.map(item => entitySecurityRow(item, data)).join('')}
        </div></div>
        ${items.length < count ? `<p class="ui-muted ui-ent-note">${i18n.th('The newest {0} are shown.', items.length)}</p>` : ''}
        ${catches}
    </div>`;
}

function entityDevices(data) {
    const src = entitySrc(data, 'devices');
    if (!entityOk(src)) return `<div class="ui-md-stack">${entitySourceState(src, i18n.t('Devices is turned off.'), i18n.t('Could not read devices'))}</div>`;
    const items = Array.isArray(src.items) ? src.items : [];
    const note = data.kind === 'ip' ? i18n.t('ActiveSync devices whose last request came from this address.')
        : data.kind === 'address' ? i18n.t('ActiveSync devices of this mailbox.') : i18n.t('ActiveSync devices of the mailboxes on this domain.');
    if (!items.length) return `<div class="ui-md-stack"><p class="ui-muted ui-ent-note">${escapeHtml(note)}</p>${entitySummary(i18n.th('No devices seen in {0}', entityRangeText(data)))}</div>`;
    const newAfter = Date.now() - ENTITY_DAYS_NEW * 86400000;
    const staleBefore = Date.now() - ENTITY_DAYS_STALE * 86400000;
    return `<div class="ui-md-stack"><p class="ui-muted ui-ent-note">${escapeHtml(note)}</p>
        <div class="ui-panel ui-ent-flush"><div class="ui-table ui-stack ui-ent-dev" data-sort-icon="off" style="--ui-cols: minmax(200px, 1.6fr) minmax(170px, 1.4fr) minmax(120px, 1fr) minmax(120px, 1fr) 100px 100px; --ui-table-min: 880px">
            <div class="ui-tr ui-tr-head"><span>${i18n.th('User')}</span><span>${i18n.th('Device')}</span><span>${i18n.th('Last IP')}</span><span>${i18n.th('Last request')}</span><span>${i18n.th('First seen')}</span><span>${i18n.th('Last seen')}</span></div>
            ${items.map(d => renderDeviceRow(d, newAfter, staleBefore)).join('')}
        </div></div>
        ${items.length < (Number(src.count) || 0) ? `<p class="ui-muted ui-ent-note">${i18n.th('The {0} seen most recently are shown.', items.length)}</p>` : ''}
    </div>`;
}

const entityPct = (part, whole) => (whole ? `${Math.round((Number(part) || 0) * 100 / whole)}%` : '-');

async function entityDmarcDays(data) {
    if (!data.dmarcDays) {
        const days = Math.max(1, Math.round((Date.parse(data.range.end) - Date.parse(data.range.start)) / 86400000));
        data.dmarcDays = authenticatedFetch(`/api/dmarc/domains/${encodeURIComponent(data.value)}/overview?days=${days}`)
            .then(response => (response.ok ? response.json() : null)).catch(() => null);
    }
    const overview = await data.dmarcDays;
    const box = document.getElementById('entity-dmarc-days');
    if (!box || !entityCardState || entityCardState.data !== data || entityCardState.tab !== 'dmarc') return;
    const src = entitySrc(data, 'dmarc');
    const daily = overview && Array.isArray(overview.daily_stats) ? overview.daily_stats : null;
    const chart = !daily ? `<div class="ui-empty" role="status"><b class="ui-text-fail">${i18n.th('Could not read the reports per day')}</b>${i18n.th('The details are in the container log.')}</div>`
        : daily.length ? dmarcChart(daily, { open: null, h: 140 }) : `<p class="ui-muted ui-ent-note">${i18n.th('No reports in {0}.', entityRangeText(data))}</p>`;
    const judged = src.evaluated ?? src.messages;
    const passed = judged ? `<p class="ui-muted ui-ent-note">${i18n.th('SPF passed for {0} and DKIM for {1} of {2}.', entityPct(src.spf_pass, judged), entityPct(src.dkim_pass, judged), uiCountLabel(judged, 'message', 'messages'))}</p>` : '';
    box.innerHTML = `<section class="ui-ent-dmarc"><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Messages per day')}</h4><button type="button" class="ui-link-row ui-link ui-ent-link" data-ent-act="dmarc" onclick="entityCardAct('dmarc', this)">${i18n.th('Open in DMARC')}</button></div>${chart}${passed}</section>`;
}

function entityDmarc(data) {
    const src = entitySrc(data, 'dmarc');
    if (!entityOk(src)) return `<div class="ui-md-stack">${entitySourceState(src, i18n.t('DMARC reports is turned off.'), i18n.t('Could not read dmarc reports'))}</div>`;
    if (data.kind === 'domain') {
        entityDmarcDays(data);
        return `<div class="ui-md-stack" id="entity-dmarc-days"><div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div></div>`;
    }
    const byDomain = Array.isArray(src.by_domain) ? src.by_domain : [];
    const records = Array.isArray(src.records) ? src.records : [];
    if (!byDomain.length) return `<div class="ui-md-stack">${entitySummary(i18n.th('No DMARC report names this address in {0}', entityRangeText(data)))}</div>`;
    const domainRows = byDomain.map(d => `
        <div class="ui-tr">
            <span class="ui-td">${entityCardValue('domain', d.domain)}</span>
            <span class="ui-td"><small class="ui-sec-unit">${i18n.th('Messages')} </small>${entityNum(d.messages)}</span>
            <span class="ui-td"><small class="ui-sec-unit">DMARC </small>${entityPct(d.dmarc_pass, d.messages)}</span>
            <span class="ui-td"><small class="ui-sec-unit">SPF </small>${entityPct(d.spf_pass, d.messages)}</span>
            <span class="ui-td"><small class="ui-sec-unit">DKIM </small>${entityPct(d.dkim_pass, d.messages)}</span>
            <span class="ui-td"><small class="ui-sec-unit">${i18n.th('Last report')} </small>${d.last_period_end ? uiTime(d.last_period_end, formatDay(d.last_period_end), { title: formatTime(d.last_period_end) }) : '-'}</span>
        </div>`).join('');
    const recordRows = records.slice(0, 20).map(r => `
        <div class="ui-sec-ev">${uiTime(r.period_end, formatDay(r.period_end), { title: i18n.t('Period {0} to {1}', formatTime(r.period_begin), formatTime(r.period_end)) })}<span>${i18n.th('{0} for {1}', entityNum(r.count), i18n.markup(entityCardValue('domain', r.domain)))} <span class="ui-muted">${i18n.th('reported by {0}, SPF {1}, DKIM {2}', i18n.markup(`<bdi>${escapeHtml(r.org_name || '-')}</bdi>`), i18n.markup(escapeHtml(r.spf_result || '-')), i18n.markup(escapeHtml(r.dkim_result || '-')))}</span></span>${r.disposition ? uiTag(r.disposition, r.disposition === 'none' ? '' : 'warn') : ''}</div>`).join('');
    const found = i18n.tn(src.domains, '{0} messages from this address in {1} for {2} domain', '{0} messages from this address in {1} for {2} domains');
    return `<div class="ui-md-stack">
        ${entitySummary(i18n.th(found, i18n.markup(`<b>${entityNum(src.messages)}</b>`), uiCountLabel(src.reports, 'DMARC report', 'DMARC reports'), entityNum(src.domains)))}
        <div class="ui-panel ui-ent-flush"><div class="ui-table ui-stack ui-ent-dm" data-sort-icon="off">
            <div class="ui-tr ui-tr-head"><span>${i18n.th('Domain')}</span><span>${i18n.th('Messages')}</span><span>${i18n.th('DMARC pass')}</span><span>${i18n.th('SPF pass')}</span><span>${i18n.th('DKIM pass')}</span><span>${i18n.th('Last report')}</span></div>
            ${domainRows}
        </div></div>
        ${recordRows ? `<section><div class="ui-md-card-head"><h4 class="ui-md-h">${i18n.th('Newest records')}</h4></div><div class="ui-ent-recent">${recordRows}</div></section>` : ''}
        <p class="ui-muted ui-ent-note">${i18n.th('By report period; a report names the period it covers and arrives later.')}</p>
    </div>`;
}

document.addEventListener('DOMContentLoaded', function () {
    const card = document.getElementById('entity-card');
    if (!card) return;
    card.addEventListener('click', function (e) {
        if (uiBackdropClick(e)) closeEntityCard();
    });
});
