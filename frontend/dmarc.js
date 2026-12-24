let dmarcState = {
    currentView: 'domains',
    currentDomain: null,
    currentId: null,
    breadcrumb: [],
    domains: null,
    daily: [],
    insights: null,
    exclusions: [],
    domain: null
};

function dmarcOpenTab() {
    navigateTo('dmarc');
}

function dmarcTone(pct) {
    return pct >= 95 ? 'ok' : pct >= 80 ? 'warn' : 'fail';
}

function dmarcPct(value) {
    return `${Math.round((Number(value) || 0) * 100) / 100}%`;
}

function dmarcRate(pct, count) {
    return count ? `<span class="ui-text-${dmarcTone(pct)}">${dmarcPct(pct)}</span>` : '<span class="ui-muted">-</span>';
}

function dmarcNotOnServer(d) {
    if (!d || d.on_mailcow !== false) return '';
    return `<sup class="ui-dm-sup" title="${i18n.th('This domain is not on this server.')}">${i18n.th('Not on server')}</sup>`;
}

function dmarcNum(value) {
    return (Number(value) || 0).toLocaleString();
}

function dmarcDay(date, long = false) {
    return long ? formatDayKey(date, { weekday: 'long' }) : formatDayKey(date, { year: false });
}

function dmarcTag(tone, label, solid = false) {
    return `<span class="ui-dm-pill ui-dm-${tone}${solid ? ' is-solid' : ''}">${escapeHtml(label)}</span>`;
}

async function dmarcGet(url, timeout = 0) {
    const response = await authenticatedFetch(url, timeout ? { timeout } : {});
    if (!response.ok) throw await responseError(response);
    return response.json();
}

function dmarcView() {
    return document.getElementById('dmarc-view');
}

function dmarcLoading(text) {
    const view = dmarcView();
    dmarcShownHtml = null;
    if (view) view.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${escapeHtml(text)}</p></div>`;
}

function dmarcFailed(error) {
    const view = dmarcView();
    dmarcShownHtml = null;
    if (view) view.innerHTML = `<div class="ui-dm-card"><p class="ui-dm-empty">${i18n.th('Could not load this: {0}', uiSentence(uiErrorText(error)))} <button type="button" class="ui-dm-link" onclick="dmarcReload()">${i18n.th('Try again')}</button></p></div>`;
    if (typeof pageRefreshRetry === 'function') pageRefreshRetry('dmarc');
}

let dmarcShownHtml = null;

let dmarcLoadSeq = 0;

function dmarcQuietRead(quiet) {
    return quiet ? { timeout: PAGE_REFRESH_TIMEOUT, strict: true } : { timeout: 0, strict: false };
}

function dmarcShow(html, quiet = false) {
    const view = dmarcView();
    if (!view) return false;
    if (quiet && html === dmarcShownHtml) return false;
    const scroller = quiet ? uiScrollParent(view) : null;
    const top = scroller ? scroller.scrollTop : 0;
    const cal = quiet ? view.querySelector('.ui-dm-cal-scroll') : null;
    const calLeft = cal ? cal.scrollLeft : null;
    const side = quiet ? view.querySelector('.ui-dm-lay > aside') : null;
    const sideTop = side ? side.scrollTop : null;
    const focused = quiet && document.activeElement && document.activeElement.closest && document.activeElement.closest('.ui-dm-cal-day');
    const stop = quiet ? view.querySelector('.ui-dm-cal-day[tabindex="0"]') : null;
    view.innerHTML = html;
    dmarcShownHtml = html;
    if (!quiet) return true;
    if (scroller) scroller.scrollTop = top;
    const calAgain = view.querySelector('.ui-dm-cal-scroll');
    if (calAgain && calLeft !== null) calAgain.scrollLeft = calLeft;
    const sideAgain = view.querySelector('.ui-dm-lay > aside');
    if (sideAgain && sideTop !== null) sideAgain.scrollTop = sideTop;
    const day = date => date ? view.querySelector(`.ui-dm-cal-day[data-date="${date}"]`) : null;
    const stopAgain = day(stop && stop.dataset.date);
    if (stopAgain) view.querySelectorAll('.ui-dm-cal-day').forEach(d => { d.tabIndex = d === stopAgain ? 0 : -1; });
    const focusAgain = day(focused && focused.dataset.date);
    if (focusAgain) focusAgain.focus({ preventScroll: true });
    return true;
}

function dmarcBusy() {
    const open = id => { const el = document.getElementById(id); return el && !el.classList.contains('hidden'); };
    if (['dmarc-record-modal', 'dmarc-reports-management-modal', 'dmarc-sync-history-modal'].some(open)) return true;
    const view = dmarcView();
    if (!view) return true;
    const active = document.activeElement;
    return uiTextHeld(view) || Boolean(active && view.contains(active) && !active.closest('.ui-dm-cal-day'));
}

async function dmarcReload(quiet = false) {
    if (quiet && dmarcBusy()) return;
    const s = dmarcState;
    s.domain = null;
    switch (s.currentView) {
        case 'domain': return loadDomainOverview(s.currentDomain, false, quiet);
        case 'source': return loadSourceDetails(s.currentDomain, s.currentId, false, quiet);
        case 'report': return loadReportDetails(s.currentDomain, s.currentId, false, quiet);
        case 'tls': return loadTLSReportDetails(s.currentDomain, s.currentId, false, quiet);
        default:
            if (!quiet) return loadDmarc();
            dmarcLoadControls();
            return loadDmarcDomains({ quiet });
    }
}

function dmarcPush(params) {
    if (typeof buildPath !== 'function') return;
    const path = buildPath('dmarc', params);
    if (window.location.pathname !== path) routerPush({ route: 'dmarc', params }, path);
}

function dmarcReplace(params) {
    if (typeof buildPath !== 'function') return;
    routerReplace({ route: 'dmarc', params }, buildPath('dmarc', params));
}

function updateDmarcBreadcrumb() {
    if (typeof setPageCrumbs === 'function') setPageCrumbs('dmarc', '', 'dmarcOpenTab()', dmarcState.breadcrumb);
    const container = document.getElementById('dmarc-breadcrumb');
    if (!container) return;
    if (!dmarcState.breadcrumb.length) {
        container.innerHTML = '';
        container.classList.add('hidden');
        return;
    }
    container.classList.remove('hidden');
    const separator = '<span class="ui-crumb-sep" aria-hidden="true">/</span>';
    container.innerHTML = `<button type="button" class="ui-crumb" onclick="dmarcOpenTab()">${i18n.th('DMARC & TLS')}</button>${dmarcState.breadcrumb.map((item, idx) =>
        idx === dmarcState.breadcrumb.length - 1 || !item.action
            ? `${separator}<span class="ui-crumb-current">${escapeHtml(item.label)}</span>`
            : `${separator}<button type="button" class="ui-crumb" onclick="${item.action}">${escapeHtml(item.label)}</button>`).join('')}`;
}

function setDmarcBreadcrumb(type, data = {}) {
    const domain = data.domain ? { label: data.domain, action: `loadDomainOverview('${escapeJsArg(data.domain)}')` } : null;
    switch (type) {
        case 'domain':
            dmarcState.breadcrumb = [{ label: data.domain, action: null }];
            break;
        case 'reportDetails':
            dmarcState.breadcrumb = [domain, { label: dmarcDay(data.date), action: null }];
            break;
        case 'sourceDetails':
            dmarcState.breadcrumb = [domain, { label: data.name || data.ip, action: null }];
            break;
        case 'tlsDetails':
            dmarcState.breadcrumb = [domain, { label: i18n.t('TLS, {0}', dmarcDay(data.date)), action: null }];
            break;
        default:
            dmarcState.breadcrumb = [];
    }
    updateDmarcBreadcrumb();
}

async function loadDmarcSettings() {
    try {
        const response = await authenticatedFetch('/api/dmarc/reports/config');
        if (!response.ok) {
            dmarcConfiguration = null;
            return;
        }
        const data = await response.json();
        dmarcConfiguration = { manual_upload_enabled: data.manual_upload_enabled === true };
    } catch (error) {
        console.error('Error loading DMARC settings:', error);
        dmarcConfiguration = null;
    }
}

function dmarcLoadControls() {
    const loads = [loadDmarcImapStatus(), loadDmarcSettings()];
    if (!dmarcState.domains && dmarcState.currentView !== 'domains') {
        const seq = dmarcLoadSeq;
        dmarcGet('/api/dmarc/domains').then(list => { if (seq === dmarcLoadSeq) dmarcUpdateManageButton(list.domains || []); }).catch(() => {});
    }
    return Promise.all(loads).then(updateDmarcControls);
}

async function loadDmarc() {
    dmarcState.currentView = 'domains';
    dmarcState.currentDomain = null;
    dmarcState.currentId = null;
    setDmarcBreadcrumb('domains');
    if (!dmarcState.domains) dmarcLoading(i18n.t('Loading DMARC reports...'));
    else renderDmarcHome();
    dmarcLoadControls();
    await loadDmarcDomains();
}

async function handleDmarcRoute(params = {}) {
    dmarcState.domain = null;
    if (params.tab === 'tls') {
        if (params.domain && params.id && params.id !== 'providers') return loadTLSReportDetails(params.domain, params.id, false);
        dmarcReplace(params.domain ? { domain: params.domain } : {});
        return params.domain ? loadDomainOverview(params.domain, false) : loadDmarc();
    }
    if (!params.domain) return loadDmarc();
    if (params.type === 'report' && params.id) return loadReportDetails(params.domain, params.id, false);
    if (params.type === 'source' && params.id) return loadSourceDetails(params.domain, params.id, false);
    if (params.type) dmarcReplace({ domain: params.domain });
    return loadDomainOverview(params.domain, false);
}

async function loadDmarcDomains({ quiet = false } = {}) {
    const seq = ++dmarcLoadSeq;
    const read = dmarcQuietRead(quiet);
    try {
        const insightsRead = dmarcGet('/api/dmarc/insights', read.timeout);
        const listRead = dmarcGet('/api/dmarc/domains', read.timeout);
        const exclusionsRead = dmarcGet('/api/dmarc/exclusions', read.timeout);
        listRead.then(list => { if (seq === dmarcLoadSeq) dmarcUpdateManageButton(list.domains || []); }).catch(() => {});
        const [list, insights, excluded] = await Promise.all([listRead, read.strict ? insightsRead : insightsRead.catch(() => null),
            read.strict ? exclusionsRead : exclusionsRead.catch(() => null)]);
        if (seq !== dmarcLoadSeq) return;
        dmarcState.domains = list.domains || [];
        dmarcState.daily = list.daily || [];
        dmarcState.insights = insights;
        if (excluded) dmarcState.exclusions = excluded.exclusions || [];
        dmarcState.domain = null;
        if (dmarcState.currentView === 'domains' && !(quiet && dmarcBusy())) renderDmarcHome(quiet);
    } catch (error) {
        if (quiet || seq !== dmarcLoadSeq) return;
        console.error('Error loading DMARC domains:', error);
        if (dmarcState.currentView === 'domains') dmarcFailed(error);
    }
}

function dmarcInsightFor(domain) {
    return ((dmarcState.insights || {}).insights || []).find(i => i.domain === domain) || null;
}

function dmarcHomeTasks(domains) {
    const tasks = [];
    domains.forEach(d => {
        const rec = d.dmarc_record || {}, tls = d.tls_rpt_record || {};
        const volume = (d.stats_30d || {}).total_messages || 0;
        const judged = (d.stats_30d || {}).evaluated ?? volume;
        const name = escapeJsArg(d.domain);
        if (rec.checked && !rec.found) tasks.push({ w: 1000 + judged, tone: 'fail', domain: d.domain, title: i18n.t('Publish a DMARC record'),
            text: i18n.tn(volume, '{0} message in 30 days, and receivers have no policy to refuse fakes.', '{0} messages in 30 days, and receivers have no policy to refuse fakes.', dmarcNum(volume)), label: i18n.t('Show the record'), action: `openDmarcRecord('dmarc', '${name}')` });
        if (d.failing_sources) tasks.push({ w: 600 + d.failing_sources, tone: 'fail', domain: d.domain, title: i18n.tn(d.failing_sources, '{0} sender fails DMARC', '{0} senders fail DMARC', dmarcNum(d.failing_sources)),
            text: i18n.t('Mail in your name that failed SPF and DKIM. Open the domain to see who sent it.'), label: i18n.t('Look at it'), action: `loadDomainOverview('${name}')` });
        if (rec.found && rec.policy === 'none') {
            const advice = ((dmarcInsightFor(d.domain) || {}).recommendations || [])[0];
            tasks.push({ w: judged >= 100 ? 500 : 50, tone: 'warn', domain: d.domain, title: i18n.t('The policy only monitors (p=none)'),
                text: advice ? advice.message : i18n.t('Mail that fails is still delivered.'), label: i18n.t('See the policy'), action: `openDmarcRecord('dmarc', '${name}')` });
        }
        if (tls.checked && !tls.found) tasks.push({ w: 100, tone: 'warn', domain: d.domain, title: i18n.t('Publish a TLS-RPT record'),
            text: i18n.t('Receivers then tell you when mail to you could not be encrypted.'), label: i18n.t('Show the record'), action: `openDmarcRecord('tls', '${name}')` });
    });
    return tasks.sort((a, b) => b.w - a.w);
}

function dmarcDomainPolicyTag(d) {
    const rec = d.dmarc_record || {};
    if (!rec.checked) return dmarcTag('mut', i18n.t('Not checked'));
    if (!rec.found) return dmarcTag('fail', i18n.t('No record'), true);
    return rec.policy === 'reject' ? dmarcTag('ok', i18n.t('Reject')) : rec.policy === 'quarantine' ? dmarcTag('warn', i18n.t('Quarantine')) : dmarcTag('warn', rec.policy ? rec.policy[0].toUpperCase() + rec.policy.slice(1) : i18n.t('Unknown'));
}

function renderDmarcHome(quiet = false) {
    const view = dmarcView();
    if (!view) return;
    const domains = dmarcState.domains || [];
    if (!domains.length) {
        const empty = userCan('dmarc', 'write') ? i18n.th('No reports yet. They arrive from the report mailbox, or upload one with Upload Report.') : i18n.th('No reports yet. They arrive from the report mailbox.');
        dmarcShow(`<div class="ui-dm-card"><p class="ui-dm-empty">${empty}</p></div>${dmarcExclusionsCard()}`, quiet);
        return;
    }
    const sum = key => domains.reduce((s, d) => s + ((d.stats_30d || {})[key] || 0), 0);
    const total = sum('total_messages'), evaluated = sum('evaluated');
    const pass = evaluated ? sum('dmarc_pass') / evaluated * 100 : 0;
    const enforced = domains.filter(d => ['reject', 'quarantine'].includes((d.dmarc_record || {}).policy)).length;
    dmarcShow(`
        <div class="ui-dm-card"><header>${i18n.th('Last 30 days')}</header><div class="ui-dm-strip">
            <div><small>${i18n.th('Domains with reports')}</small><b class="is-big">${domains.length}</b></div>
            <div><small>${i18n.th('Messages reported')}</small><b class="is-big">${dmarcNum(total)}</b></div>
            <div><small>${i18n.th('Passed DMARC')}</small><b class="is-big">${dmarcRate(pass.toFixed(1), evaluated)}</b></div>
            <div><small>${i18n.th('Enforced (quarantine or reject)')}</small><b class="is-big">${i18n.th('{0} of {1}', enforced, domains.length)}</b></div></div></div>
        <div class="ui-dm-lay"><div>
            <div class="ui-dm-card"><header>${i18n.th('Messages per day')}<small>${i18n.th('every domain')}</small></header><div class="ui-dm-body">${dmarcChart(dmarcState.daily, { h: 150, open: null })}</div></div>
            <div class="ui-dm-card"><header id="dmarc-domains-head">${i18n.th('Domains')} <span class="ui-count">${domains.length}</span></header>
            <table class="ui-dm-tbl ui-dm-cards" data-sort-at="dmarc-domains-head" data-sort-name="${i18n.th('domains')}"><thead><tr><th data-sort-kind="text">${i18n.th('Domain')}</th><th data-sort-kind="text">${i18n.th('DMARC policy')}</th><th class="r" data-sort-kind="number">${i18n.th('Messages')}</th><th class="r" data-sort-kind="number">${i18n.th('Passed DMARC')}</th><th class="ui-dm-hm" data-sort-kind="text">TLS-RPT</th><th class="r ui-dm-hm" data-sort-kind="number">${i18n.th('Encrypted')}</th><th class="r ui-dm-hm" data-sort-kind="number">${i18n.th('Failing senders')}</th></tr></thead><tbody>
            ${domains.map(d => {
                const s = d.stats_30d || {}, tls = d.tls_rpt_record || {};
                return `<tr class="is-go" onclick="if (!uiRowHeld(event)) loadDomainOverview('${escapeJsArg(d.domain)}')"><td data-sort="${escapeHtml(d.domain)}"><button type="button" class="ui-dm-link">${escapeHtml(d.domain)}</button>${dmarcNotOnServer(d)}</td>
                    <td data-label="${i18n.th('DMARC policy')}">${dmarcDomainPolicyTag(d)}</td><td class="r ui-num" data-label="${i18n.th('Messages')}">${d.has_dmarc ? dmarcNum(s.total_messages) : '<span class="ui-muted">-</span>'}</td>
                    <td class="r" data-label="${i18n.th('Passed DMARC')}">${dmarcRate(s.dmarc_pass_pct, d.has_dmarc && s.evaluated)}</td>
                    <td class="ui-dm-hm" data-label="TLS-RPT">${!tls.checked ? dmarcTag('mut', i18n.t('Not checked')) : tls.found ? dmarcTag('ok', i18n.t('Published')) : dmarcTag('warn', i18n.t('Missing'))}</td>
                    <td class="r ui-dm-hm" data-label="${i18n.th('Encrypted')}">${dmarcRate(s.tls_success_pct, d.has_tls && s.tls_sessions)}</td>
                    <td class="r ui-dm-hm" data-label="${i18n.th('Failing senders')}">${d.failing_sources ? `<span class="ui-text-fail">${escapeHtml(String(d.failing_sources))}</span>` : '<span class="ui-muted">0</span>'}</td></tr>`;
            }).join('')}</tbody></table></div>
        </div><aside>${dmarcTodoCard(dmarcHomeTasks(domains), true)}${dmarcExclusionsCard()}</aside></div>`, quiet);
}

function dmarcCalendarCard(x) {
    const cal = x.calendar;
    if (!cal || !cal.from) return '';
    const byDate = Object.fromEntries((cal.days || []).map(d => [d.date, d]));
    const ymd = s => s.split('-').map(Number);
    const dayNum = s => { const [y, m, d] = ymd(s); return Date.UTC(y, m - 1, d) / 86400000; };
    const dateOf = n => new Date(n * 86400000).toISOString().slice(0, 10);
    const first = dayNum(cal.from), last = dayNum(cal.to);
    const lead = (new Date(first * 86400000).getUTCDay() + 6) % 7;
    const max = Math.max(1, ...(cal.days || []).map(d => d.total));
    const old = cal.maybe_incomplete_before ? dayNum(cal.maybe_incomplete_before) : -Infinity;
    const domain = escapeJsArg(x.name);
    const dayWords = date => formatDayKey(date);
    const cells = [];
    for (let i = 0; i < lead; i++) cells.push('<span class="ui-dm-cal-pad" aria-hidden="true"></span>');
    for (let n = first; n <= last; n++) {
        const date = dateOf(n), d = byDate[date];
        const excluded = d ? d.excluded || 0 : 0;
        const judged = d ? d.total - excluded : 0;
        const pct = judged ? d.pass / judged * 100 : null;
        const tone = d && d.total && !judged ? 'is-excl' : pct === null ? 'is-empty' : pct >= 98 ? 'is-ok' : pct >= 90 ? 'is-warn' : 'is-fail';
        const strength = d && d.total ? (0.35 + 0.65 * Math.log(d.total + 1) / Math.log(max + 1)).toFixed(2) : '';
        const words = d && d.total && !judged
            ? (n < old ? i18n.t('{0}: {1} messages, all from excluded senders, reports of this day may have been cleaned up', dayWords(date), dmarcNum(d.total))
                : i18n.t('{0}: {1} messages, all from excluded senders', dayWords(date), dmarcNum(d.total)))
            : d && d.total && excluded
            ? (n < old ? i18n.t('{0}: {1} messages, {2} passed DMARC, {3} from excluded senders, reports of this day may have been cleaned up', dayWords(date), dmarcNum(d.total), dmarcPct(pct), dmarcNum(excluded))
                : i18n.t('{0}: {1} messages, {2} passed DMARC, {3} from excluded senders', dayWords(date), dmarcNum(d.total), dmarcPct(pct), dmarcNum(excluded)))
            : d && d.total
            ? (n < old ? i18n.t('{0}: {1} messages, {2} passed DMARC, reports of this day may have been cleaned up', dayWords(date), dmarcNum(d.total), dmarcPct(pct))
                : i18n.t('{0}: {1} messages, {2} passed DMARC', dayWords(date), dmarcNum(d.total), dmarcPct(pct)))
            : (n < old ? i18n.t('{0}: no reports, reports of this day may have been cleaned up', dayWords(date)) : i18n.t('{0}: no reports', dayWords(date)));
        cells.push(`<button type="button" class="ui-dm-cal-day ${tone}${n < old ? ' is-old' : ''}" data-date="${date}" tabindex="${n === last ? 0 : -1}"${strength ? ` style="--strength:${strength}"` : ''}
            aria-label="${escapeHtml(words)}" title="${escapeHtml(words)}"${d && d.total ? ` onclick="loadReportDetails('${domain}', '${date}')"` : ' aria-disabled="true"'}></button>`);
    }
    const span = last - first + 1;
    const weeks = Math.ceil((lead + span) / 7);
    const size = weeks <= 16 ? 28 : 24;
    return `<div class="ui-dm-card"><header>${i18n.th('Pass rate per day')} <span class="ui-muted">${i18n.th('last {0} days', span)}</span></header>
        <div class="ui-dm-body"><div class="ui-dm-cal-scroll"><div class="ui-dm-cal-wrap"><div class="ui-dm-cal" style="--cell:${size}px" role="group" aria-label="${i18n.th('DMARC pass rate per day, last {0} days. Arrow keys move by day and week, Enter opens a day', span)}" onkeydown="dmarcCalendarKey(event)" onfocusin="dmarcCalendarStop(event)">${cells.join('')}</div>
            <div class="ui-dm-x ui-dm-cal-x" aria-hidden="true"><span>${escapeHtml(dayWords(cal.from))}</span><span>${escapeHtml(dayWords(cal.to))}</span></div></div></div>
        <div class="ui-dm-legend ui-dm-cal-legend"><span><i class="is-ok"></i>${i18n.th('98% or more')}</span><span><i class="is-warn"></i>${i18n.th('90% to 98%')}</span><span><i class="is-fail"></i>${i18n.th('Under 90%')}</span><span><i class="is-empty"></i>${i18n.th('No reports')}</span>${(cal.days || []).some(d => d.total && d.total === (d.excluded || 0)) ? `<span><i class="is-excl"></i>${i18n.th('Only excluded senders')}</span>` : ''}${old > first ? `<span><i class="is-old"></i>${i18n.th('Before the retention')}</span>` : ''}</div></div></div>`;
}

function dmarcCalendarStop(event) {
    const day = event.target.closest && event.target.closest('.ui-dm-cal-day');
    if (!day) return;
    event.currentTarget.querySelectorAll('.ui-dm-cal-day').forEach(d => { d.tabIndex = d === day ? 0 : -1; });
}

function dmarcCalendarKey(event) {
    const days = [...event.currentTarget.querySelectorAll('.ui-dm-cal-day')];
    const at = days.indexOf(document.activeElement);
    if (at < 0) return;
    const step = { ArrowUp: -1, ArrowDown: 1, ArrowLeft: -7, ArrowRight: 7 }[event.key];
    let next = null;
    if (step) next = Math.max(0, Math.min(days.length - 1, at + step));
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = days.length - 1;
    else if ((event.key === 'Enter' || event.key === ' ') && days[at].getAttribute('aria-disabled') !== 'true') { event.preventDefault(); days[at].click(); return; }
    if (next === null) return;
    event.preventDefault();
    days.forEach(d => { d.tabIndex = d === days[next] ? 0 : -1; });
    days[next].focus();
}

function dmarcCalendarToEnd() {
    document.querySelectorAll('.ui-dm-cal-scroll').forEach(box => { box.scrollLeft = box.scrollWidth; });
}

function dmarcChart(daily, opts = {}) {
    if (!daily.length) return `<p class="ui-dm-empty">${i18n.th('No reports in the last 30 days.')}</p>`;
    const h = opts.h || 190;
    const ok = x => opts.tls ? x.total_success : x.dmarc_pass;
    const bad = x => opts.tls ? x.total_fail : x.dmarc_fail;
    const out = x => opts.tls ? 0 : x.excluded || 0;
    const anyOut = daily.some(x => out(x) > 0);
    const max = Math.max(1, ...daily.map(x => ok(x) + bad(x) + out(x)));
    const step = Math.pow(10, Math.floor(Math.log10(max)));
    const top = Math.ceil(max / step) * step;
    const short = v => v >= 10000 ? `${(v / 1000).toFixed(1).replace(/\.0$/, '')}k` : dmarcNum(v);
    const domain = dmarcState.currentDomain ? escapeJsArg(dmarcState.currentDomain) : '';
    return `<div class="ui-dm-legend"><span><i class="is-ok"></i>${opts.tls ? i18n.th('Encrypted') : i18n.th('Passed DMARC')}</span><span><i class="is-fail"></i>${i18n.th('Failed')}</span>${anyOut ? `<span><i class="is-excl"></i>${i18n.th('Excluded senders')}</span>` : ''}</div>
        <div class="ui-dm-chart"><div class="ui-dm-grid" style="height:${h}px">${[top, top * .75, top * .5, top * .25, 0].map(t => `<i><span>${short(Math.round(t))}</span></i>`).join('')}</div>
        <div class="ui-dm-cols" style="height:${h}px">${daily.map(x => {
            const tip = opts.tls ? i18n.t('{0}: {1} encrypted, {2} failed', dmarcDay(x.date), dmarcNum(ok(x)), dmarcNum(bad(x)))
                : out(x) ? i18n.t('{0}: {1} passed, {2} failed, {3} from excluded senders', dmarcDay(x.date), dmarcNum(ok(x)), dmarcNum(bad(x)), dmarcNum(out(x)))
                : i18n.t('{0}: {1} passed, {2} failed', dmarcDay(x.date), dmarcNum(ok(x)), dmarcNum(bad(x)));
            const day = escapeJsArg(x.date);
            const open = opts.open === null || !domain ? 'disabled'
                : opts.tls ? `onclick="loadTLSReportDetails('${domain}', '${day}')"` : `onclick="loadReportDetails('${domain}', '${day}')"`;
            return `<button type="button" class="ui-dm-col" data-tip="${escapeHtml(tip)}" aria-label="${escapeHtml(tip)}" ${open}><i style="height:${ok(x) / top * h}px"></i><i class="is-fail" style="height:${bad(x) / top * h}px"></i>${out(x) ? `<i class="is-excl" style="height:${out(x) / top * h}px"></i>` : ''}</button>`;
        }).join('')}</div>
        <div class="ui-dm-x"><span>${dmarcDay(daily[0].date)}</span><span>${dmarcDay(daily[daily.length - 1].date)}</span></div></div>`;
}

function dmarcTodoCard(tasks, withDomain = false) {
    if (!tasks.length) return `<div class="ui-dm-card"><header>${i18n.th('To do')}</header><p class="ui-dm-empty">${i18n.th('Nothing to do. The records are in place and no sender needs attention.')}</p></div>`;
    return `<div class="ui-dm-card ui-alerts-stack"><header>${i18n.th('To do')} <span class="ui-count">${tasks.length}</span></header>${tasks.slice(0, 8).map(t => `
        <div class="ui-alert ui-alert-${t.tone === 'mut' ? 'info' : t.tone}">
            <div class="ui-alert-text"><div class="ui-alert-title"><b>${escapeHtml(t.title)}</b></div>${withDomain ? `<small class="ui-dm-task-domain">${escapeHtml(t.domain)}</small>` : ''}<p>${escapeHtml(t.text)}</p></div>
            <button type="button" class="ui-btn ui-btn-sm" onclick="${t.action}">${escapeHtml(t.label)}</button>
        </div>`).join('')}
        ${tasks.length > 8 ? `<p class="ui-dm-more">${i18n.th('and {0} more', tasks.length - 8)}</p>` : ''}</div>`;
}

function dmarcFlow(x) {
    const groups = [...x.groups, ...x.excludedGroups].slice(0, 8);
    const receivers = Object.create(null);
    groups.forEach(g => g.reporters.forEach(r => {
        const e = receivers[r.org_name] || (receivers[r.org_name] = { name: r.org_name, count: 0, judged: 0, pass: 0, from: Object.create(null), passFrom: Object.create(null) });
        e.count += r.count; e.from[g.key] = (e.from[g.key] || 0) + r.count;
        if (g.exclusion) return;
        e.judged += r.count; e.pass += r.dmarc_pass;
        e.passFrom[g.key] = (e.passFrom[g.key] || 0) + r.dmarc_pass;
    }));
    const recv = Object.values(receivers).sort((a, b) => b.count - a.count).slice(0, 8);
    dmarcState.flow = { groups, recv };
    if (!groups.length) return `<p class="ui-dm-empty">${i18n.th('No senders in the last 30 days.')}</p>`;
    const total = groups.reduce((s, g) => s + g.total, 0) || 1, rtotal = recv.reduce((s, r) => s + r.count, 0) || 1;
    const links = [];
    recv.forEach((r, ri) => Object.entries(r.from).forEach(([key, count]) => {
        const gi = groups.findIndex(g => g.key === key);
        links.push([gi, ri, Math.max(2, count / rtotal * 24), dmarcFlowTone(groups[gi].passPct, !groups[gi].exclusion)]);
    }));
    const node = (col, i, title, sub, tone, action) => `<${action ? 'button type="button"' : 'div'} class="ui-dm-node ui-dm-${tone === 'muted' ? 'mut' : tone}" data-col="${col}" data-i="${i}" ${action ? `onclick="${action}"` : ''}><b>${escapeHtml(title)}</b><small>${escapeHtml(sub)}</small></${action ? 'button' : 'div'}>`;
    const domain = escapeJsArg(x.name);
    return `<div class="ui-dm-flow" id="dmarc-flow" data-g='${escapeHtml(JSON.stringify(groups.map(g => [Math.max(3, g.total / total * 24), dmarcFlowTone(g.passPct, !g.exclusion)])))}' data-l='${escapeHtml(JSON.stringify(links))}'>
        <svg role="group" aria-label="${i18n.th('Lines of the mail flow')}" onpointermove="dmarcFlowTip(event)" onpointerdown="dmarcFlowTip(event)" onpointerleave="dmarcFlowTipHide(event)"></svg><div class="ui-dm-flow-tip" role="tooltip" hidden></div><span class="ui-dm-colh" data-col="0">${i18n.th('Your domain')}</span><span class="ui-dm-colh" data-col="1">${i18n.th('Sent by')}</span><span class="ui-dm-colh" data-col="2">${i18n.th('Reported by')}</span>
        ${node(0, 0, x.name, x.totals.evaluated ? i18n.t('{0} messages · {1} pass', dmarcNum(x.totals.total_messages), dmarcPct(x.totals.dmarc_pass_pct)) : i18n.t('{0} messages · excluded', dmarcNum(x.totals.total_messages)), dmarcFlowTone(x.totals.dmarc_pass_pct, x.totals.evaluated))}
        ${groups.map((g, i) => node(1, i, g.name, g.exclusion ? i18n.t('{0} · excluded', dmarcNum(g.total)) : i18n.t('{0} · {1} pass', dmarcNum(g.total), dmarcPct(g.passPct)), dmarcFlowTone(g.passPct, !g.exclusion), `loadSourceDetails('${domain}', '${escapeJsArg(g.ips[0].source_ip)}')`)).join('')}
        ${recv.map((r, i) => node(2, i, r.name, r.judged ? i18n.t('{0} · {1} pass', dmarcNum(r.count), dmarcPct(r.pass / r.judged * 100)) : i18n.t('{0} · excluded', dmarcNum(r.count)), dmarcFlowTone(r.judged ? r.pass / r.judged * 100 : 0, r.judged))).join('')}
    </div><div class="ui-dm-legend ui-dm-flow-legend"><span><i class="is-ok"></i>${i18n.th('95% or more pass')}</span><span><i class="is-warn"></i>${i18n.th('80% or more')}</span><span><i class="is-fail"></i>${i18n.th('Less')}</span>${groups.some(g => g.exclusion) ? `<span><i class="is-excl"></i>${i18n.th('Excluded senders')}</span>` : ''}<span>${i18n.th('Line width is the volume')}</span></div>`;
}

function dmarcFlowTone(pct, judged) {
    return judged ? dmarcTone(pct) : 'muted';
}

function drawDmarcFlow() {
    const el = document.getElementById('dmarc-flow');
    if (el) watchDmarcFlowSize();
    if (!el || !el.offsetWidth) return;
    const svg = el.querySelector('svg');
    const w = el.clientWidth;
    const G = JSON.parse(el.dataset.g), L = JSON.parse(el.dataset.l);
    const cols = [[], [], []];
    el.querySelectorAll('.ui-dm-node').forEach(nd => { cols[+nd.dataset.col][+nd.dataset.i] = nd; });
    const color = tone => `var(--ui-${tone})`;
    const pos = [[], [], []];
    const narrow = w < 600;
    el.querySelectorAll('.ui-dm-colh').forEach(h => { h.style.display = narrow ? 'none' : ''; });
    if (narrow) {
        let y = 0;
        cols.forEach((list, c) => {
            const cw = (w - (list.length - 1) * 8) / Math.max(1, list.length);
            let rowH = 0;
            list.forEach((nd, i) => {
                Object.assign(nd.style, { width: `${cw}px`, left: `${i * (cw + 8)}px`, top: `${y}px` });
                rowH = Math.max(rowH, nd.offsetHeight);
            });
            list.forEach((nd, i) => { pos[c][i] = { x: i * (cw + 8) + cw / 2, top: y, bottom: y + rowH }; });
            y += rowH + 44;
        });
        el.style.height = `${y - 44}px`;
    } else {
        const nw = Math.min(210, (w - 80) / 3), xs = [0, w / 2 - nw / 2, w - nw], gap = 10;
        const heights = cols.map(list => list.reduce((s, nd) => { nd.style.width = `${nw}px`; return s + nd.offsetHeight + gap; }, -gap));
        const H = Math.max(...heights) + 26;
        cols.forEach((list, c) => {
            let y = 26 + (H - 26 - heights[c]) / 2;
            el.querySelectorAll(`.ui-dm-colh[data-col="${c}"]`).forEach(h => { h.style.left = `${xs[c]}px`; });
            list.forEach((nd, i) => {
                Object.assign(nd.style, { left: `${xs[c]}px`, top: `${y}px` });
                pos[c][i] = { left: xs[c], right: xs[c] + nw, mid: y + nd.offsetHeight / 2 };
                y += nd.offsetHeight + gap;
            });
        });
        el.style.height = `${H}px`;
    }
    const lines = [];
    G.forEach(([width, tone], i) => {
        if (pos[1][i]) lines.push({ a: pos[0][0], b: pos[1][i], width, tone, label: dmarcFlowLabel(i) });
    });
    L.forEach(([gi, ri, width, tone]) => {
        if (pos[1][gi] && pos[2][ri]) lines.push({ a: pos[1][gi], b: pos[2][ri], width, tone, label: dmarcFlowLabel(gi, ri) });
    });
    dmarcState.flowLabels = lines.map(line => line.label);
    const path = ({ a, b }) => (narrow ? `M${a.x},${a.bottom} C${a.x},${(a.bottom + b.top) / 2} ${b.x},${(a.bottom + b.top) / 2} ${b.x},${b.top}`
        : `M${a.right},${a.mid} C${(a.right + b.left) / 2},${a.mid} ${(a.right + b.left) / 2},${b.mid} ${b.left},${b.mid}`);
    svg.innerHTML = lines.map((line, i) => ({ line, i })).sort((p, q) => q.line.width - p.line.width)
        .map(({ line, i }) => `<path class="ui-dm-flow-near" data-line="${i}" d="${path(line)}" stroke="transparent" stroke-width="${Math.max(12, line.width + 8)}" fill="none" aria-hidden="true"/>`).join('')
        + lines.map((line, i) => `<g class="ui-dm-flow-line" data-line="${i}" role="img" aria-label="${escapeHtml(line.label)}">`
            + `<path d="${path(line)}" stroke="${color(line.tone)}" stroke-width="${line.width}" fill="none" stroke-opacity=".45" stroke-linecap="round"/></g>`).join('');
}

function dmarcFlowLabel(gi, ri) {
    const flow = dmarcState.flow, g = flow && flow.groups[gi];
    if (!g) return '';
    if (ri === undefined) return g.exclusion ? i18n.t('{0}: {1} messages from an excluded sender', g.name, dmarcNum(g.total))
        : i18n.t('{0}: {1} messages, {2} passed DMARC', g.name, dmarcNum(g.total), dmarcPct(g.passPct));
    const r = flow.recv[ri];
    if (!r) return '';
    const count = r.from[g.key] || 0;
    if (g.exclusion) return i18n.t('{0}, reported by {1}: {2} messages from an excluded sender', g.name, r.name, dmarcNum(count));
    return i18n.t('{0}, reported by {1}: {2} messages, {3} passed DMARC', g.name, r.name, dmarcNum(count), dmarcPct(count ? (r.passFrom[g.key] || 0) / count * 100 : 0));
}

let dmarcFlowTipTimer = null;
function dmarcFlowTip(event) {
    const el = document.getElementById('dmarc-flow');
    const tip = el && el.querySelector('.ui-dm-flow-tip');
    if (!tip) return;
    const hit = event.target.closest && event.target.closest('[data-line]');
    const label = hit ? (dmarcState.flowLabels || [])[+hit.dataset.line] : '';
    el.querySelectorAll('.ui-dm-flow-line.is-on').forEach(g => { if (!hit || g.dataset.line !== hit.dataset.line) g.classList.remove('is-on'); });
    if (!label) { tip.hidden = true; return; }
    el.querySelector(`.ui-dm-flow-line[data-line="${hit.dataset.line}"]`)?.classList.add('is-on');
    tip.textContent = label;
    tip.hidden = false;
    const box = el.getBoundingClientRect();
    const half = tip.offsetWidth / 2;
    tip.style.left = `${Math.min(Math.max(event.clientX - box.left, half), el.clientWidth - half)}px`;
    tip.style.top = `${event.clientY - box.top - 12}px`;
    clearTimeout(dmarcFlowTipTimer);
    if (event.pointerType !== 'mouse') dmarcFlowTipTimer = setTimeout(() => dmarcFlowTipHide(), 2500);
}

function dmarcFlowTipHide(event) {
    if (event && event.pointerType !== 'mouse') return;
    const el = document.getElementById('dmarc-flow');
    if (!el) return;
    el.querySelectorAll('.ui-dm-flow-line.is-on').forEach(g => g.classList.remove('is-on'));
    const tip = el.querySelector('.ui-dm-flow-tip');
    if (tip) tip.hidden = true;
}

let dmarcFlowResize = null;
let dmarcFlowWatching = false;
function watchDmarcFlowSize() {
    if (dmarcFlowWatching) return;
    dmarcFlowWatching = true;
    window.addEventListener('resize', () => {
        clearTimeout(dmarcFlowResize);
        dmarcFlowResize = setTimeout(drawDmarcFlow, 150);
    });
}

function dmarcExclusion(range, domain) {
    const scope = String(domain).toLowerCase().replace(/\.$/, '');
    return (dmarcState.exclusions || []).find(e => e.range === range && (!e.domain || e.domain === scope))
        || { range, shown: range, domain, note: '' };
}

function dmarcExcludedBy(e) {
    const when = e.added_at ? formatTime(e.added_at, { seconds: false }) : '';
    return e.added_by ? i18n.t('Excluded by {0} on {1}', e.added_by, when) : i18n.t('Excluded on {0}', when);
}

function dmarcStopExcludingButton(e) {
    return `<button type="button" class="ui-btn ui-btn-sm" data-acts="dmarc" onclick="stopDmarcExclusion('${escapeJsArg(e.range)}', '${escapeJsArg(e.domain || '')}', this)">${i18n.th('Stop excluding')}</button>`;
}

function dmarcExclusionsCard() {
    const list = dmarcState.exclusions || [];
    if (!list.length) return '';
    return `<div class="ui-dm-card"><header>${i18n.th('Excluded senders')} <span class="ui-count">${list.length}</span></header>
        <p class="ui-dm-excl-lead">${i18n.th('Their mail still counts in message totals, but not in pass rates, failing senders or the to-do list.')}</p>
        <div>${list.map(e => dmarcMRow({
            title: `<b class="ui-mono">${escapeHtml(e.shown)}</b>`,
            count: dmarcStopExcludingButton(e),
            sub: escapeHtml([e.domain || i18n.t('All domains'), e.note].filter(Boolean).join(' · ')),
            note: escapeHtml(dmarcExcludedBy(e)) })).join('')}</div></div>`;
}

function dmarcExcludedTag(e) {
    const scope = e.domain ? i18n.t('{0} is excluded for {1}.', e.shown, e.domain) : i18n.t('{0} is excluded for every domain.', e.shown);
    const tip = `${scope}\n${dmarcExcludedBy(e)}`;
    return `<span class="ui-dm-pill ui-dm-mut is-solid ui-dm-tip" tabindex="0" data-tip="${escapeHtml(tip)}">${i18n.th('Excluded')}<span class="ui-sr-only">. ${escapeHtml(tip)}</span></span>`;
}

function dmarcExcludeRowButton(domain, ip) {
    return `<button type="button" class="ui-btn ui-btn-sm" data-acts="dmarc" aria-label="${i18n.th('Exclude {0}', ip)}" onclick="openDmarcExclude('${escapeJsArg(domain)}', '${escapeJsArg(ip)}', true)">${i18n.th('Exclude')}</button>`;
}

function openDmarcExclude(domain, sourceIp, onlyThis = false) {
    if (!uiMayAct('dmarc')) return;
    const x = dmarcState.domain;
    const g = !onlyThis && x && x.groups.find(gr => gr.ips.some(ip => ip.source_ip === sourceIp));
    const ips = g ? g.ips.map(ip => ip.source_ip) : [sourceIp];
    document.getElementById('dmarc-exclude-modal')?.remove();
    uiDialog({
        id: 'dmarc-exclude-modal', title: i18n.t('Exclude a sender'), size: 'sm', close: closeDmarcExclude, bodyClass: 'ui-form',
        body: `<p class="ui-muted">${i18n.th('Its mail is left out of pass rates, failing senders and the to-do list. It still counts in message totals.')}</p>
            <label><span class="ui-label">${i18n.th('Address or range')}</span>
                <input type="text" id="dmarc-exclude-range" class="ui-input ui-mono" value="${ips.length === 1 ? escapeHtml(ips[0]) : ''}" placeholder="${i18n.th('192.0.2.1 or 192.0.2.0/24')}" autocomplete="off" spellcheck="false" translate="no">
                ${ips.length > 1 ? `<small class="ui-muted">${i18n.th('This sender uses {0} addresses. Enter a range that covers them, or use Exclude on one address in What receivers saw.', ips.length)}</small>` : ''}
            </label>
            <label><span class="ui-label">${i18n.th('Note (optional)')}</span>
                <input type="text" id="dmarc-exclude-note" class="ui-input" maxlength="200" placeholder="${i18n.th('Why it is excluded')}">
            </label>
            <label class="ui-check-label"><input type="checkbox" id="dmarc-exclude-all" class="ui-check"> ${i18n.th('For all domains, not only {0}', domain)}</label>`,
        foot: `<button type="button" onclick="closeDmarcExclude()" class="ui-btn">${i18n.th('Cancel')}</button>
            <button type="button" onclick="saveDmarcExcludeOnce(this)" class="ui-btn ui-btn-primary" data-acts="dmarc">${i18n.th('Exclude')}</button>`,
    });
    const overlay = document.getElementById('dmarc-exclude-modal');
    overlay.dataset.domain = domain;
    uiGuardDialog(overlay);
    document.getElementById(ips.length === 1 ? 'dmarc-exclude-note' : 'dmarc-exclude-range')?.focus();
}

function closeDmarcExclude(saved = false) {
    const overlay = document.getElementById('dmarc-exclude-modal');
    if (!overlay) return;
    if (saved) {
        uiDialogSaved(overlay);
        overlay.remove();
    } else uiCloseGuarded(overlay, () => overlay.remove());
}

function saveDmarcExcludeOnce(button) {
    return uiOnce('dmarc-exclude', saveDmarcExclude, button, i18n.t('Saving...'));
}

async function saveDmarcExclude() {
    if (!uiMayAct('dmarc')) return;
    const field = document.getElementById('dmarc-exclude-range');
    const range = (field?.value || '').trim();
    if (!range) { uiFieldProblem(field, i18n.t('Enter an IP address or a range.')); return; }
    const domain = document.getElementById('dmarc-exclude-all')?.checked ? null : document.getElementById('dmarc-exclude-modal')?.dataset.domain;
    try {
        const res = await authenticatedFetch('/api/dmarc/exclusions', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ range, domain, note: (document.getElementById('dmarc-exclude-note')?.value || '').trim() })
        });
        if (res.status === 422) { uiFieldProblem(field, uiApiErrorText(await uiReadJson(res), i18n.t('Enter an IP address or a range.'))); return; }
        if (!res.ok) throw await responseError(res);
        dmarcState.exclusions = (await res.json()).exclusions || [];
        closeDmarcExclude(true);
        showToast(i18n.t('{0} is excluded from DMARC checks.', range), 'success');
        dmarcAfterExclusionChange();
    } catch (e) {
        showToast(i18n.t('Could not exclude the sender: {0}', uiErrorText(e)), 'error');
    }
}

async function stopDmarcExclusion(range, domain, button) {
    if (!uiMayAct('dmarc')) return;
    const shown = (dmarcState.exclusions || []).find(e => e.range === range && (e.domain || '') === domain)?.shown || range;
    const query = new URLSearchParams(domain ? { range, domain } : { range });
    return uiOnce(`dmarc-unexclude-${domain} ${range}`, async () => {
        try {
            const res = await authenticatedFetch(`/api/dmarc/exclusions?${query}`, { method: 'DELETE' });
            if (!res.ok && res.status !== 404) throw await responseError(res);
            if (res.ok) dmarcState.exclusions = (await res.json()).exclusions || [];
            else dmarcState.exclusions = (dmarcState.exclusions || []).filter(e => !(e.range === range && (e.domain || '') === domain));
            showToast(i18n.t('DMARC checks count {0} again.', shown), 'success');
            dmarcAfterExclusionChange();
        } catch (e) {
            showToast(i18n.t('Could not stop excluding the sender: {0}', uiErrorText(e)), 'error');
        }
    }, button);
}

function dmarcAfterExclusionChange() {
    dmarcReload();
    if (typeof loadNavCounters === 'function') loadNavCounters();
}

function dmarcGroups(sources, domain) {
    const groups = Object.create(null);
    sources.forEach(s => {
        const exclusion = s.excluded_range ? dmarcExclusion(s.excluded_range, domain) : null;
        const key = exclusion ? `excluded:${exclusion.range}` : s.asn_org || s.source_ip;
        const name = exclusion ? exclusion.note || exclusion.shown : s.asn_org || s.source_ip;
        const g = groups[key] || (groups[key] = { key, name, exclusion, ips: [], total: 0, pass: 0, spf: 0, dkim: 0, reporters: Object.create(null) });
        g.ips.push(s);
        g.total += s.total_count || 0; g.pass += s.dmarc_pass || 0; g.spf += s.spf_pass || 0; g.dkim += s.dkim_pass || 0;
        (s.reporters || []).forEach(r => {
            const e = g.reporters[r.org_name] || (g.reporters[r.org_name] = { org_name: r.org_name, count: 0, dmarc_pass: 0 });
            e.count += r.count; e.dmarc_pass += r.dmarc_pass;
        });
    });
    return Object.values(groups).map(g => ({
        ...g, reporters: Object.values(g.reporters),
        passPct: g.total ? g.pass / g.total * 100 : 0, spfPct: g.total ? g.spf / g.total * 100 : 0, dkimPct: g.total ? g.dkim / g.total * 100 : 0,
        place: [g.ips[0].asn, g.ips[0].country_name].filter(Boolean).join(' · ')
    })).sort((a, b) => (a.passPct >= 50) - (b.passPct >= 50) || b.total - a.total);
}

async function dmarcLoadDomain(domain, read = dmarcQuietRead(false)) {
    if (dmarcState.domain && dmarcState.domain.name === domain) return dmarcState.domain;
    const enc = encodeURIComponent(domain);
    const part = (url, fallback) => {
        const asked = dmarcGet(url, read.timeout);
        return read.strict ? asked : asked.catch(() => fallback);
    };
    const seq = dmarcLoadSeq;
    const [overview, sources, tls, insight, days, calendar, excluded] = await Promise.all([
        dmarcGet(`/api/dmarc/domains/${enc}/overview?days=30`, read.timeout),
        dmarcGet(`/api/dmarc/domains/${enc}/sources?days=30&limit=500`, read.timeout),
        part(`/api/dmarc/domains/${enc}/tls-reports/daily?days=30&limit=31`, { data: [] }),
        part(`/api/dmarc/insights?domain=${enc}`, null),
        part(`/api/dmarc/domains/${enc}/reports?days=30&limit=31`, { data: [] }),
        part(`/api/dmarc/domains/${enc}/calendar`, null),
        dmarcGet('/api/dmarc/exclusions', read.timeout)
    ]);
    const fresh = seq === dmarcLoadSeq;
    if (fresh) dmarcState.exclusions = excluded.exclusions || [];
    const all = dmarcGroups(sources.data || [], domain);
    const groups = all.filter(g => !g.exclusion);
    const sent = groups.reduce((s, g) => s + g.total, 0);
    const loaded = {
        name: domain, overview, groups, excludedGroups: all.filter(g => g.exclusion), tls: tls || { data: [] }, insight, days: (days || {}).data || [], calendar,
        totals: overview.totals || {}, record: overview.dmarc_record || {}, tlsRecord: overview.tls_rpt_record || {},
        spfPct: sent ? groups.reduce((s, g) => s + g.spf, 0) / sent * 100 : 0,
        dkimSeen: groups.some(g => g.dkim > 0)
    };
    if (fresh) dmarcState.domain = loaded;
    return loaded;
}

function dmarcDomainTasks(x) {
    const tasks = [];
    const name = escapeJsArg(x.name);
    const policy = x.record.record ? String(x.record.policy || (x.record.settings || {}).policy || '').toLowerCase() : '';
    const volume = x.totals.total_messages || 0;
    if (!x.record.record) tasks.push({ w: 1000, tone: 'fail', title: i18n.t('Publish a DMARC record'), label: i18n.t('Show the record'), action: `openDmarcRecord('dmarc', '${name}')`,
        text: i18n.tn(volume, '{0} message in 30 days, and receivers have no policy to refuse fakes.', '{0} messages in 30 days, and receivers have no policy to refuse fakes.', dmarcNum(volume)) });
    x.groups.filter(g => g.passPct < 50).forEach(g => tasks.push({ w: 600 + g.total, tone: 'fail', title: i18n.t('{0} fails DMARC', g.name), label: i18n.t('Look at it'),
        action: `loadSourceDetails('${name}', '${escapeJsArg(g.ips[0].source_ip)}')`,
        text: policy === 'reject'
            ? i18n.tn(g.total, '{0} message: SPF {1}, DKIM {2}. If it is yours, set up SPF or DKIM for it; if not, your policy refuses it.', '{0} messages: SPF {1}, DKIM {2}. If it is yours, set up SPF or DKIM for it; if not, your policy refuses it.', dmarcNum(g.total), dmarcPct(g.spfPct), dmarcPct(g.dkimPct))
            : i18n.tn(g.total, '{0} message: SPF {1}, DKIM {2}. If it is yours, set up SPF or DKIM for it; if not, a stricter policy stops it.', '{0} messages: SPF {1}, DKIM {2}. If it is yours, set up SPF or DKIM for it; if not, a stricter policy stops it.', dmarcNum(g.total), dmarcPct(g.spfPct), dmarcPct(g.dkimPct)) }));
    if (policy === 'none') {
        const advice = ((x.insight || {}).recommendations || [])[0];
        tasks.push({ w: (x.totals.evaluated || 0) >= 100 ? 500 : 50, tone: 'warn', title: i18n.t('The policy only monitors (p=none)'), label: i18n.t('See the policy'), action: `openDmarcRecord('dmarc', '${name}')`,
            text: advice ? advice.message : i18n.t('Mail that fails is still delivered.') });
    }
    x.groups.filter(g => g.passPct >= 95 && g.spfPct < 50).forEach(g => tasks.push({ w: 200, tone: 'warn', title: i18n.t('{0} passes on DKIM only', g.name), label: i18n.t('Look at it'),
        action: `loadSourceDetails('${name}', '${escapeJsArg(g.ips[0].source_ip)}')`, text: i18n.t('Its mail does not pass SPF for your domain. Fine for a newsletter service that uses its own bounce address; otherwise add it to your SPF record.') }));
    if (!x.tlsRecord.record) tasks.push({ w: 100, tone: 'warn', title: i18n.t('Publish a TLS-RPT record'), label: i18n.t('Show the record'), action: `openDmarcRecord('tls', '${name}')`,
        text: i18n.t('Receivers then tell you when mail to you could not be encrypted.') });
    return tasks.sort((a, b) => b.w - a.w);
}

function dmarcRecordsCard(x) {
    const name = escapeJsArg(x.name);
    const policy = x.record.record ? String(x.record.policy || (x.record.settings || {}).policy || '').toLowerCase() : '';
    const sent = x.groups.reduce((s, g) => s + g.total, 0);
    const noMail = [x.excludedGroups.length ? i18n.t('All mail in the last 30 days is from excluded senders') : i18n.t('No mail in the last 30 days'), dmarcTag('mut', i18n.t('No data'))];
    const rows = [
        ['DMARC', x.record.record ? `p=${policy || '?'}` : i18n.t('No record at _dmarc'), dmarcPolicyTag(policy), 'dmarc'],
        sent ? ['SPF', i18n.t('{0} of mail aligned', dmarcPct(x.spfPct)), x.spfPct >= 95 ? dmarcTag('ok', i18n.t('OK')) : dmarcTag('warn', i18n.t('Gaps')), 'spf'] : ['SPF', ...noMail, 'spf'],
        sent ? ['DKIM', x.dkimSeen ? i18n.t('Your mail is signed') : i18n.t('No signed mail in the reports'), x.dkimSeen ? dmarcTag('ok', i18n.t('OK')) : dmarcTag('fail', i18n.t('Missing'), true), 'dkim'] : ['DKIM', ...noMail, 'dkim'],
        ['TLS-RPT', x.tlsRecord.record ? i18n.t('Receivers report encryption') : i18n.t('No record at _smtp._tls'), x.tlsRecord.record ? dmarcTag('ok', i18n.t('OK')) : dmarcTag('warn', i18n.t('Missing')), 'tls']];
    return `<div class="ui-dm-card"><header>${i18n.th('Records')}</header>${rows.map(([label, sub, tag, kind]) =>
        `<button type="button" class="ui-dm-rec" onclick="openDmarcRecord('${kind}', '${name}')"><span><b>${label}</b><small>${escapeHtml(sub)}</small></span>${tag}<span class="ui-muted" aria-hidden="true">›</span></button>`).join('')}</div>`;
}

function dmarcSendersCard(x) {
    const all = [...x.groups, ...x.excludedGroups];
    if (!all.length) return '';
    const name = escapeJsArg(x.name);
    const muted = pct => `<span class="ui-muted">${dmarcPct(pct)}</span>`;
    return `<div class="ui-dm-card"><header>${i18n.th('Senders')} <span class="ui-count">${all.length}</span></header>
        <table class="ui-dm-tbl"><thead><tr><th>${i18n.th('Sender')}</th><th class="r">${i18n.th('Messages')}</th><th class="r">${i18n.th('Passed DMARC')}</th><th class="r ui-dm-hm">${i18n.th('SPF aligned')}</th><th class="r ui-dm-hm">${i18n.th('DKIM aligned')}</th><th class="r ui-dm-hm">${i18n.th('Addresses')}</th></tr></thead><tbody>
        ${all.map(g => `<tr class="is-go" onclick="if (!uiRowHeld(event)) loadSourceDetails('${name}', '${escapeJsArg(g.ips[0].source_ip)}')"><td><button type="button" class="ui-dm-link">${escapeHtml(g.name)}</button>${g.exclusion ? `<small class="ui-dm-sub">${escapeHtml(g.exclusion.shown)}</small>` : g.place ? `<small class="ui-dm-sub">${escapeHtml(g.place)}</small>` : ''}</td>
            <td class="r ui-num">${dmarcNum(g.total)}</td><td class="r">${g.exclusion ? dmarcTag('mut', i18n.t('Excluded')) : dmarcRate(g.passPct, g.total)}</td>
            <td class="r ui-dm-hm">${g.exclusion ? muted(g.spfPct) : dmarcRate(g.spfPct, g.total)}</td><td class="r ui-dm-hm">${g.exclusion ? muted(g.dkimPct) : dmarcRate(g.dkimPct, g.total)}</td><td class="r ui-dm-hm">${g.ips.length}</td></tr>`).join('')}</tbody></table></div>`;
}

function dmarcDaysCard(x) {
    if (!x.days.length) return '';
    const name = escapeJsArg(x.name);
    const open = dmarcState.daysOpen ?? !window.matchMedia('(max-width: 760px)').matches;
    return `<details class="ui-dm-card ui-dm-fold"${open ? ' open' : ''} ontoggle="dmarcState.daysOpen = this.open"><summary>${i18n.th('Daily reports')} <span class="ui-count">${x.days.length}</span></summary>
        <table class="ui-dm-tbl"><thead><tr><th>${i18n.th('Day')}</th><th class="r">${i18n.th('Messages')}</th><th class="r ui-dm-hm">${i18n.th('Senders')}</th><th class="ui-dm-hm">${i18n.th('Reported by')}</th><th class="r">${i18n.th('Passed DMARC')}</th></tr></thead><tbody>
        ${x.days.map(r => `<tr class="is-go" onclick="if (!uiRowHeld(event)) loadReportDetails('${name}', '${escapeJsArg(r.date)}')"><td data-sort="${Date.parse(r.date) || ''}"><button type="button" class="ui-dm-link">${dmarcDay(r.date)}</button></td>
            <td class="r ui-num">${dmarcNum(r.total_messages)}</td><td class="r ui-dm-hm">${dmarcNum(r.unique_ips)}</td><td class="ui-dm-hm ui-muted">${escapeHtml((r.reporters || []).join(', '))}</td>
            <td class="r">${dmarcRate(r.dmarc_pass_pct, r.evaluated)}</td></tr>`).join('')}</tbody></table></details>`;
}

function dmarcTlsCard(x) {
    const days = (x.tls.data || []).slice().reverse();
    const name = escapeJsArg(x.name);
    if (!days.length) return `<div class="ui-dm-card"><header>${i18n.th('Encryption of mail to you (TLS)')}</header><p class="ui-dm-empty">${i18n.th('No TLS reports for {0} in the last 30 days.', x.name)}
        <button type="button" class="ui-dm-link" onclick="openDmarcRecord('tls', '${name}')">${i18n.th('See the TLS-RPT record')}</button></p></div>`;
    const totals = x.tls.totals || {};
    const reporters = Object.create(null);
    days.forEach(d => (d.reports || []).forEach(r => {
        const e = reporters[r.organization_name] || (reporters[r.organization_name] = { name: r.organization_name, ok: 0, fail: 0 });
        e.ok += r.successful_sessions || 0; e.fail += r.failed_sessions || 0;
    }));
    return `<div class="ui-dm-card"><header>${i18n.th('Encryption of mail to you (TLS)')}</header>
        <div class="ui-dm-strip ui-dm-strip-line"><div><small>${i18n.th('Sessions')}</small><b>${dmarcNum((totals.total_successful_sessions || 0) + (totals.total_failed_sessions || 0))}</b></div>
            <div><small>${i18n.th('Encrypted')}</small><b>${dmarcRate(totals.overall_success_rate, (totals.total_successful_sessions || 0) + (totals.total_failed_sessions || 0))}</b></div>
            <div><small>${i18n.th('Failed')}</small><b class="${totals.total_failed_sessions ? 'ui-text-fail' : ''}">${dmarcNum(totals.total_failed_sessions)}</b></div>
            <div><small>${i18n.th('Reports')}</small><b>${dmarcNum(totals.total_reports)}</b></div></div>
        <div class="ui-dm-body">${dmarcChart(days, { tls: true, h: 120 })}</div>
        <table class="ui-dm-tbl"><thead><tr><th>${i18n.th('Reported by')}</th><th class="r">${i18n.th('Sessions')}</th><th class="r">${i18n.th('Failed')}</th><th class="r">${i18n.th('Encrypted')}</th></tr></thead><tbody>
        ${Object.values(reporters).sort((a, b) => (b.ok + b.fail) - (a.ok + a.fail)).map(r => `<tr><td>${escapeHtml(r.name)}</td><td class="r ui-num">${dmarcNum(r.ok + r.fail)}</td>
            <td class="r ${r.fail ? 'ui-text-fail' : ''}">${dmarcNum(r.fail)}</td><td class="r">${dmarcRate(r.ok + r.fail ? r.ok / (r.ok + r.fail) * 100 : 0, r.ok + r.fail)}</td></tr>`).join('')}</tbody></table></div>`;
}

async function loadDomainOverview(domain, updateUrl = true, quiet = false) {
    const seq = ++dmarcLoadSeq;
    dmarcState.currentView = 'domain';
    dmarcState.currentDomain = domain;
    dmarcState.currentId = null;
    if (updateUrl) dmarcPush({ domain });
    if (!quiet) setDmarcBreadcrumb('domain', { domain });
    if (!quiet && (!dmarcState.domain || dmarcState.domain.name !== domain)) dmarcLoading(i18n.t('Loading the domain...'));
    dmarcLoadControls();
    try {
        const x = await dmarcLoadDomain(domain, dmarcQuietRead(quiet));
        if (seq !== dmarcLoadSeq || dmarcState.currentView !== 'domain' || dmarcState.currentDomain !== domain) return;
        if (quiet && dmarcBusy()) return;
        const shown = dmarcShow(`
            <div class="ui-dm-lay"><div>
                <div class="ui-dm-ttl"><div><small>${i18n.th('Last 30 days')}</small><h2>${escapeHtml(domain)}${dmarcNotOnServer(x.overview)}</h2></div></div>
                <div class="ui-dm-card"><header>${i18n.th('Messages per day')}</header><div class="ui-dm-body">${dmarcChart(x.overview.daily_stats || [])}</div></div>
                ${x.groups.length || x.excludedGroups.length ? `<div class="ui-dm-card ui-dm-flow-card"><header>${i18n.th('Mail flow')}</header><div class="ui-dm-body">${dmarcFlow(x)}</div></div>` : ''}
                ${dmarcSendersCard(x)}
                ${dmarcDaysCard(x)}
                ${dmarcTlsCard(x)}
            </div><aside>${dmarcTodoCard(dmarcDomainTasks(x))}${dmarcCalendarCard(x)}${dmarcRecordsCard(x)}</aside></div>`, quiet);
        if (!shown) return;
        drawDmarcFlow();
        if (!quiet) dmarcCalendarToEnd();
    } catch (error) {
        if (quiet || seq !== dmarcLoadSeq) return;
        console.error('Error loading the DMARC domain:', error);
        dmarcFailed(error);
    }
}

async function openDmarcRecord(kind, domain) {
    const modal = document.getElementById('dmarc-record-modal');
    const content = document.getElementById('dmarc-record-content');
    const titles = { dmarc: i18n.t('DMARC record'), tls: i18n.t('TLS-RPT record'), spf: 'SPF', dkim: 'DKIM' };
    document.getElementById('dmarc-record-title').textContent = `${titles[kind]} · ${domain}`;
    content.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`;
    modal.classList.remove('hidden');
    try {
        const x = await dmarcLoadDomain(domain);
        dmarcRecordDomain = x;
        content.innerHTML = kind === 'tls' ? dmarcTlsRecord(x) : kind === 'spf' || kind === 'dkim' ? dmarcAuthRecord(x, kind) : dmarcDmarcRecord(x);
    } catch (error) {
        content.innerHTML = `<p class="ui-dm-empty">${i18n.th('Could not read the record: {0}', uiSentence(uiErrorText(error)))}</p>`;
    }
}

function closeDmarcRecordModal() {
    document.getElementById('dmarc-record-modal').classList.add('hidden');
}

function dmarcCopyBlock(text) {
    return `<div class="ui-dm-code"><span>${escapeHtml(text)}</span><button type="button" class="ui-btn ui-btn-sm" onclick="copyToClipboard('${escapeJsArg(text)}', event)">${i18n.th('Copy')}</button></div>`;
}

let dmarcRecordDomain = null;
const DMARC_POLICY_LEVEL = { none: ['fail', i18n.t('Monitoring')], quarantine: ['warn', i18n.t('Partial')], reject: ['ok', i18n.t('Enforced')] };

function dmarcPolicyTag(policy) {
    const level = DMARC_POLICY_LEVEL[policy];
    return level ? dmarcTag(level[0], level[1]) : dmarcTag('fail', i18n.t('Missing'), true);
}

const DMARC_POLICIES = [
    ['none', i18n.t('None'), i18n.t('Mail that fails is still delivered. Reports only.')],
    ['quarantine', i18n.t('Quarantine'), i18n.t('Mail that fails goes to spam.')],
    ['reject', i18n.t('Reject'), i18n.t('Mail that fails is refused.')],
];

function dmarcCurrentPolicy(x) {
    const settings = x.record.settings || {};
    return x.record.record ? String(x.record.policy || settings.policy || '').toLowerCase() : '';
}

function dmarcRecordWithPolicy(x, pick) {
    const record = String(x.record.record || '').trim();
    if (!record) return `v=DMARC1; p=${pick}; rua=mailto:dmarc@${x.name}`;
    const tag = /(^|;)(\s*)p(\s*=\s*)[^;]*/i;
    return tag.test(record) ? record.replace(tag, `$1$2p$3${pick}`) : record.replace(/^v\s*=\s*DMARC1\s*;?/i, `v=DMARC1; p=${pick};`);
}

function dmarcPolicyPlan(x, pick) {
    const current = dmarcCurrentPolicy(x);
    if (pick === current) return `<p class="ui-dm-note">${pick === 'reject' ? i18n.th('The strictest policy is in place.') : i18n.th('This is the policy in place.')}</p>`;
    const record = dmarcCopyBlock(`_dmarc.${x.name}  TXT  "${dmarcRecordWithPolicy(x, pick)}"`);
    if (pick === 'none') return `<p class="ui-dm-note">${i18n.th('With p=none, mail that fails is delivered and only reported.')}</p>${record}`;
    if (!x.groups.length && !x.excludedGroups.length) return `<p class="ui-dm-note"><b class="ui-text-warn">${i18n.th('No data.')}</b> ${i18n.th('No mail in the last 30 days, so the reports cannot tell yet.')}</p>${record}`;
    const failing = [...x.groups, ...x.excludedGroups].reduce((s, g) => s + g.total - g.pass, 0);
    const yours = x.groups.filter(g => g.passPct >= 50);
    const verdict = !x.groups.length ? i18n.th('All mail in the last 30 days is from excluded senders.')
        : !yours.length ? `<b class="ui-text-warn">${i18n.th('Not yet.')}</b> ${i18n.th('No sender passes on most of its mail: set up SPF or DKIM first.')}`
        : yours.every(g => g.passPct >= 95) ? `<b class="ui-text-ok">${i18n.th('Ready.')}</b> ${i18n.th('Every sender that passes, passes on 95% or more.')}`
        : `<b class="ui-text-warn">${i18n.th('Not yet.')}</b> ${i18n.th('A sender passes on under 95%: fix it first.')}`;
    const failed = i18n.markup(`<b>${dmarcNum(failing)}</b>`);
    return `<p class="ui-dm-note">${verdict}
        ${pick === 'reject' ? i18n.th('With p={0}, receivers would have refused {1} messages in the last 30 days: the ones that failed DMARC.', pick, failed) : i18n.th('With p={0}, receivers would have sent to spam {1} messages in the last 30 days: the ones that failed DMARC.', pick, failed)}</p>${record}`;
}

function dmarcPolicyChoice(x, pick) {
    const current = dmarcCurrentPolicy(x);
    return `<div class="ui-dm-pol" role="radiogroup" aria-label="${i18n.th('Policy')}" onkeydown="dmarcPolicyKey(event)">${DMARC_POLICIES.map(([id, title, text]) => `
        <button type="button" role="radio" class="ui-dm-${DMARC_POLICY_LEVEL[id][0]}${pick === id ? ' is-on' : ''}" aria-checked="${pick === id}" tabindex="${pick === id ? 0 : -1}" data-policy="${id}" onclick="dmarcPickPolicy('${id}')">
            <span class="ui-dm-pol-t"><span>${escapeHtml(title)} ${dmarcPolicyTag(id)}</span>${current === id ? dmarcTag('mut', i18n.t('Now')) : ''}</span><span class="ui-dm-pol-d">${escapeHtml(text)}</span></button>`).join('')}</div>
        <div id="dmarc-policy-plan" aria-live="polite">${dmarcPolicyPlan(x, pick)}</div>`;
}

function dmarcPickPolicy(pick) {
    const x = dmarcRecordDomain;
    const box = document.querySelector('#dmarc-record-content .ui-dm-pol');
    if (!x || !box) return;
    box.querySelectorAll('[role="radio"]').forEach(b => {
        const on = b.dataset.policy === pick;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-checked', String(on));
        b.tabIndex = on ? 0 : -1;
        if (on) b.focus();
    });
    document.getElementById('dmarc-policy-plan').innerHTML = dmarcPolicyPlan(x, pick);
}

function dmarcPolicyKey(event) {
    const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const ids = DMARC_POLICIES.map(p => p[0]);
    const at = ids.indexOf(event.target.closest('[role="radio"]')?.dataset.policy);
    dmarcPickPolicy(ids[(at + step + ids.length) % ids.length]);
}

function dmarcDmarcRecord(x) {
    const settings = x.record.settings || {};
    const current = dmarcCurrentPolicy(x);
    const next = current === 'reject' ? 'reject' : current === 'quarantine' ? 'reject' : 'quarantine';
    const alignment = value => ({ r: i18n.t('relaxed'), s: i18n.t('strict') })[value] || value || i18n.t('relaxed');
    const formatUriAsEmail = (uri) => {
        const text = String(uri).trim();
        if (!/^mailto:/i.test(text)) return escapeHtml(text);
        return `<a href="${escapeHtml(text)}" class="ui-link">${escapeHtml(text.replace(/^mailto:/i, ''))}</a>`;
    };
    return `${x.record.record ? `<h4 class="ui-dm-h4 ui-dm-h4-first">${i18n.th('Current record')}</h4>${dmarcCopyBlock(x.record.record)}
            <dl class="ui-dm-kv"><dt>${i18n.th('Policy')}</dt><dd>${DMARC_POLICY_LEVEL[current] ? `${escapeHtml(current)} ${dmarcPolicyTag(current)}` : escapeHtml(settings.policy || current || '-')}</dd>
            <dt>${i18n.th('Subdomains')}</dt><dd>${escapeHtml(settings.subdomain_policy || i18n.t('same as the domain'))}</dd>
            <dt>${i18n.th('Applied to')}</dt><dd>${i18n.th('{0}% of mail', settings.percentage ?? 100)}</dd>
            <dt>${i18n.th('Reports go to')}</dt><dd>${(settings.aggregate_report_uris || []).map(formatUriAsEmail).join(', ') || '-'}</dd>
            ${settings.forensic_report_uris && settings.forensic_report_uris.length ? `<dt>${i18n.th('Failure reports go to')}</dt><dd>${settings.forensic_report_uris.map(formatUriAsEmail).join(', ')}</dd>` : ''}
            <dt>${i18n.th('Alignment')}</dt><dd>${i18n.th('SPF {0}, DKIM {1}', alignment(settings.spf_alignment), alignment(settings.dkim_alignment))}</dd></dl>
            ${(x.record.warnings || []).map(w => `<p class="ui-dm-callout ui-dm-warn">${escapeHtml(w)}</p>`).join('')}`
        : `<p class="ui-dm-lead"><b class="ui-text-fail">${i18n.th('No DMARC record at _dmarc.{0}.', x.name)}</b> ${i18n.th('Receivers have no policy to refuse mail that pretends to be you.')}</p>`}
        <dl class="ui-dm-kv"><dt>SPF</dt><dd>${i18n.th('{0} of your mail is aligned with SPF', dmarcPct(x.spfPct))}</dd><dt>DKIM</dt><dd>${x.dkimSeen ? i18n.th('Your mail is signed') : i18n.th('No signed mail in the reports')}</dd></dl>
        <h4 class="ui-dm-h4">${i18n.th('Policy')} <small class="ui-muted">${i18n.th('choose one to see what it would change and the record to publish')}</small></h4>
        ${dmarcPolicyChoice(x, next)}`;
}

function dmarcAuthRecord(x, kind) {
    const label = kind === 'spf' ? 'SPF' : 'DKIM';
    const sent = x.groups.reduce((s, g) => s + g.total, 0);
    if (!sent && x.excludedGroups.length) return `<p class="ui-dm-empty">${i18n.th('All mail in the last 30 days is from excluded senders, so the reports say nothing about {0} yet.', label)}</p>`;
    if (!sent) return `<p class="ui-dm-empty">${i18n.th('No mail in the last 30 days, so the reports say nothing about {0} yet.', label)}</p>`;
    const field = kind === 'spf' ? 'spfPct' : 'dkimPct';
    const pct = x.groups.reduce((s, g) => s + g[kind], 0) / sent * 100;
    const name = escapeJsArg(x.name);
    const lead = kind === 'spf' ? i18n.th('{0} of your mail passed SPF', dmarcPct(pct)) : i18n.th('{0} of your mail was signed with DKIM', dmarcPct(pct));
    const note = kind === 'spf'
        ? i18n.th('SPF lists the servers allowed to send as {0}. A sender of yours under 95% is missing from the SPF record or sends with its own bounce address; a sender that is not yours should fail.', x.name)
        : i18n.th('DKIM signs mail with a key published in DNS. A sender of yours under 95% does not sign as {0}: turn DKIM on in that service; a sender that is not yours should fail.', x.name);
    const groups = [...x.groups].sort((a, b) => a[field] - b[field] || b.total - a.total);
    return `<p class="ui-dm-lead">${i18n.th('{0} in the last 30 days.', i18n.markup(`<b class="ui-text-${dmarcTone(pct)}">${lead}</b>`))}</p>
        <p class="ui-dm-note">${note}</p>
        <table class="ui-dm-tbl"><thead><tr><th>${i18n.th('Sender')}</th><th class="r">${i18n.th('Messages')}</th><th class="r">${kind === 'spf' ? i18n.th('SPF aligned') : i18n.th('DKIM aligned')}</th></tr></thead><tbody>
        ${groups.map(g => `<tr class="is-go" onclick="if (!uiRowHeld(event)) { closeDmarcRecordModal(); loadSourceDetails('${name}', '${escapeJsArg(g.ips[0].source_ip)}'); }"><td><button type="button" class="ui-dm-link">${escapeHtml(g.name)}</button>${g.place ? `<small class="ui-dm-sub">${escapeHtml(g.place)}</small>` : ''}</td>
            <td class="r ui-num">${dmarcNum(g.total)}</td><td class="r">${dmarcRate(g[field], g.total)}</td></tr>`).join('')}</tbody></table>`;
}

function dmarcTlsRecord(x) {
    const tls = x.tlsRecord || {};
    const user = (dmarcImapStatus && (dmarcImapStatus.configuration || {}).user) || '';
    if (tls.record) return `${dmarcCopyBlock(tls.record)}<dl class="ui-dm-kv"><dt>${i18n.th('Reports go to')}</dt><dd>${escapeHtml((tls.report_uris || []).join(', ') || '-')}</dd></dl>
        ${(tls.warnings || []).map(w => `<p class="ui-text-warn ui-dm-note">${escapeHtml(w)}</p>`).join('')}`;
    return `<p class="ui-dm-lead"><b class="ui-text-warn">${i18n.th('No TLS-RPT record.')}</b> ${i18n.th('Sending servers report failed encrypted deliveries only to domains that publish one. Publish:')}</p>
        ${dmarcCopyBlock(`_smtp._tls.${x.name}  TXT  "v=TLSRPTv1; rua=mailto:${user || `tls-reports@${x.name}`}"`)}
        ${user ? `<p class="ui-dm-note">${i18n.th('The address is the mailbox this page reads, so the reports show up here.')}</p>` : `<p class="ui-dm-note">${i18n.th('Send the reports to the mailbox this page reads, so they show up here.')}</p>`}`;
}

function dmarcMRow({ title, count, sub = '', tags = '', note = '', action = '' }) {
    return `<div class="ui-dm-mrow${action ? ' is-go' : ''}"${action ? ` onclick="if (!uiRowHeld(event)) { ${action} }"` : ''}>
        <div class="ui-dm-mrow-top">${title}<span class="ui-dm-mrow-n">${count}</span></div>
        ${sub ? `<div class="ui-dm-mrow-sub">${sub}</div>` : ''}
        ${tags ? `<div class="ui-dm-mrow-tags">${tags}</div>` : ''}${note ? `<small class="ui-dm-mrow-note">${note}</small>` : ''}
    </div>`;
}

function dmarcTlsFailureText(f) {
    const kind = f.result_type || i18n.t('Failure');
    return f.receiving_mx_hostname
        ? i18n.th('{0}: {1} sessions to {2}', kind, dmarcNum(f.failed_session_count), f.receiving_mx_hostname)
        : i18n.th('{0}: {1} sessions', kind, dmarcNum(f.failed_session_count));
}

function dmarcRateTag(label, pct, count) {
    return count ? dmarcTag(dmarcTone(pct), `${label} ${dmarcPct(pct)}`) : '';
}

function dmarcFailedOutcome(details) {
    if (!details.every(Boolean)) return '';
    const facts = [['failed_refused', i18n.th('Rejected')], ['failed_quarantined', i18n.th('Treated as spam')], ['failed_let_through', i18n.th('No DMARC action')]]
        .map(([key, label]) => [details.reduce((sum, d) => sum + (Number((d.totals || {})[key]) || 0), 0), label])
        .filter(([count]) => count);
    return facts.length ? `<div class="ui-dm-card"><header>${i18n.th('What receivers did with messages that failed DMARC')}</header><div class="ui-dm-strip ui-dm-strip-facts">
                ${facts.map(([count, label]) => `<div><small>${label}</small><b class="is-big">${dmarcNum(count)}</b></div>`).join('')}</div></div>` : '';
}

async function loadSourceDetails(domain, sourceIp, updateUrl = true, quiet = false) {
    const seq = ++dmarcLoadSeq;
    const read = dmarcQuietRead(quiet);
    dmarcState.currentView = 'source';
    dmarcState.currentDomain = domain;
    dmarcState.currentId = sourceIp;
    if (updateUrl) dmarcPush({ domain, type: 'source', id: sourceIp });
    if (!quiet) setDmarcBreadcrumb('sourceDetails', { domain, ip: sourceIp });
    if (!quiet) dmarcLoading(i18n.t('Loading the sender...'));
    dmarcLoadControls();
    try {
        const x = await dmarcLoadDomain(domain, read);
        const g = [...x.groups, ...x.excludedGroups].find(gr => gr.ips.some(ip => ip.source_ip === sourceIp));
        const ips = g ? g.ips : [{ source_ip: sourceIp }];
        const details = await Promise.all(ips.map(ip => {
            const asked = dmarcGet(`/api/dmarc/domains/${encodeURIComponent(domain)}/sources/${encodeURIComponent(ip.source_ip)}/details?days=30`, read.timeout);
            return read.strict ? asked : asked.catch(() => null);
        }));
        if (seq !== dmarcLoadSeq || dmarcState.currentView !== 'source' || dmarcState.currentDomain !== domain || dmarcState.currentId !== sourceIp) return;
        if (quiet && dmarcBusy()) return;
        const first = details.find(Boolean) || {};
        const exclusion = g ? g.exclusion : first.excluded_range ? dmarcExclusion(first.excluded_range, domain) : null;
        const name = g ? g.name : (first.asn_org || sourceIp);
        if (!quiet || !dmarcState.breadcrumb.some(item => item && item.label === name)) setDmarcBreadcrumb('sourceDetails', { domain, ip: sourceIp, name });
        const sum = g || { total: (first.totals || {}).total_messages || 0, passPct: (first.totals || {}).dmarc_pass_pct || 0, spfPct: (first.totals || {}).spf_pass_pct || 0, dkimPct: (first.totals || {}).dkim_pass_pct || 0, pass: (first.totals || {}).dmarc_pass || 0, ips };
        const policy = x.record.record ? String(x.record.policy || (x.record.settings || {}).policy || '').toLowerCase() : '';
        const rows = details.flatMap((d, i) => ((d || {}).envelope_from_groups || []).map(e => ({ ...e, ip: ips[i].source_ip })));
        const place = [first.city, first.country_name].filter(Boolean).join(', ');
        const failing = !exclusion && sum.passPct < 50;
        const policyAdvice = policy === 'reject' ? i18n.th('Your DMARC policy already asks receivers to reject these messages.')
            : x.record.record ? i18n.th('A stricter DMARC policy can help block these messages.')
                : i18n.th('Add a DMARC record for {0}.', domain);
        dmarcShow(`
            <div class="ui-dm-ttl"><div><small>${i18n.th('Sender')}</small><h2>${escapeHtml(name)}</h2><p class="ui-muted">${escapeHtml([place, first.asn].filter(Boolean).join(' · ') || i18n.t('No location or network known'))}</p></div>
                <div class="ui-dm-ttl-acts">${exclusion ? `${dmarcStopExcludingButton(exclusion)}${dmarcExcludedTag(exclusion)}`
                    : `<button type="button" class="ui-btn ui-btn-sm" data-acts="dmarc" onclick="openDmarcExclude('${escapeJsArg(domain)}', '${escapeJsArg(sourceIp)}')">${i18n.th('Exclude')}</button>${sum.passPct < 50 ? dmarcTag('fail', i18n.t('Fails DMARC'), true) : sum.spfPct < 50 ? dmarcTag('warn', i18n.t('Passes on DKIM only')) : dmarcTag('ok', i18n.t('Passes'))}`}</div></div>
            ${failing ? `<div class="ui-dm-card ui-dm-alert"><div class="ui-dm-body"><b class="ui-text-fail">${i18n.th('Should this sender be sending mail for {0}?', domain)}</b>
                <p>${i18n.th('If so, set up SPF or DKIM for this sender.')}</p>
                <p>${i18n.th('If not, someone may be impersonating your domain.')} ${policyAdvice}</p></div></div>` : ''}
            <div class="ui-dm-card"><header>${i18n.th('Last 30 days')}</header><div class="ui-dm-strip ui-dm-strip-facts">
                <div><small>${i18n.th('Messages')}</small><b class="is-big">${dmarcNum(sum.total)}</b></div>
                <div><small>${i18n.th('Passed DMARC')}</small><b class="is-big">${dmarcRate(sum.passPct, sum.total)}</b></div>
                <div><small>${i18n.th('SPF aligned')}</small><b class="is-big">${dmarcRate(sum.spfPct, sum.total)}</b></div>
                <div><small>${i18n.th('DKIM aligned')}</small><b class="is-big">${dmarcRate(sum.dkimPct, sum.total)}</b></div>
                <div><small>${i18n.th('Addresses')}</small><b class="is-big">${ips.length}</b></div></div></div>
            ${failing ? dmarcFailedOutcome(details) : ''}
            <div class="ui-dm-card"><header>${i18n.th('What receivers saw')} <span class="ui-count">${rows.length}</span></header>
            ${rows.length ? `<div class="ui-dm-mlist">${rows.map(e => dmarcMRow({
                title: `<b class="ui-mono">${uiEntity('ip', e.ip, { mono: true, plain: true })}</b>`,
                count: escapeHtml(uiCountLabel(e.volume || 0, 'message', 'messages')),
                sub: e.envelope_from
                    ? i18n.th('From {0} · envelope {1}', i18n.markup(`<b>${uiEntity('domain', e.header_from || '-', { plain: true })}</b>`), i18n.markup(uiEntity('domain', e.envelope_from, { plain: true })))
                    : i18n.th('From {0}', i18n.markup(`<b>${uiEntity('domain', e.header_from || '-', { plain: true })}</b>`)),
                tags: `${e.spf_aligned ? dmarcTag('ok', i18n.t('SPF aligned')) : dmarcTag('fail', `SPF ${e.spf_result || 'fail'}`)}${e.dkim_aligned ? dmarcTag('ok', i18n.t('DKIM aligned')) : dmarcTag('fail', `DKIM ${e.dkim_result || 'fail'}`)}${exclusion ? '' : dmarcExcludeRowButton(domain, e.ip)}`,
                note: e.reporter ? i18n.th('Reported by {0}', e.reporter) : '' })).join('')}</div>
            <table class="ui-dm-tbl ui-dm-tbl-wide"><thead><tr><th>${i18n.th('Address')}</th><th>${i18n.th('From')}</th><th class="ui-dm-hm">${i18n.th('Envelope from')}</th><th class="r">${i18n.th('Messages')}</th><th>SPF</th><th>DKIM</th><th class="ui-dm-hm">${i18n.th('Reported by')}</th>${exclusion ? '' : `<th><span class="ui-sr-only">${i18n.th('Actions')}</span></th>`}</tr></thead><tbody>
            ${rows.map(e => `<tr><td class="ui-mono">${uiEntity('ip', e.ip, { mono: true, plain: true })}</td><td>${uiEntity('domain', e.header_from || '-', { plain: true })}</td><td class="ui-dm-hm">${uiEntity('domain', e.envelope_from || '-', { plain: true })}</td><td class="r ui-num">${dmarcNum(e.volume)}</td>
                <td>${e.spf_aligned ? dmarcTag('ok', i18n.t('Aligned')) : dmarcTag('fail', e.spf_result || i18n.t('Fail'))}</td><td>${e.dkim_aligned ? dmarcTag('ok', i18n.t('Aligned')) : dmarcTag('fail', e.dkim_result || i18n.t('Fail'))}</td>
                <td class="ui-dm-hm ui-muted">${escapeHtml(e.reporter || '-')}</td>${exclusion ? '' : `<td class="r">${dmarcExcludeRowButton(domain, e.ip)}</td>`}</tr>`).join('')}</tbody></table>` : `<p class="ui-dm-empty">${i18n.th('No details for this sender.')}</p>`}</div>`, quiet);
    } catch (error) {
        if (quiet || seq !== dmarcLoadSeq) return;
        console.error('Error loading the DMARC sender:', error);
        dmarcFailed(error);
    }
}

async function loadReportDetails(domain, reportDate, updateUrl = true, quiet = false) {
    const seq = ++dmarcLoadSeq;
    const read = dmarcQuietRead(quiet);
    dmarcState.currentView = 'report';
    dmarcState.currentDomain = domain;
    dmarcState.currentId = reportDate;
    if (updateUrl) dmarcPush({ domain, type: 'report', id: reportDate });
    if (!quiet) setDmarcBreadcrumb('reportDetails', { domain, date: reportDate });
    if (!quiet) dmarcLoading(i18n.t('Loading the reports...'));
    dmarcLoadControls();
    try {
        const [r, x] = await Promise.all([dmarcGet(`/api/dmarc/domains/${encodeURIComponent(domain)}/reports/${encodeURIComponent(reportDate)}/details`, read.timeout), dmarcLoadDomain(domain, read)]);
        if (seq !== dmarcLoadSeq || dmarcState.currentView !== 'report' || dmarcState.currentDomain !== domain || dmarcState.currentId !== reportDate) return;
        if (quiet && dmarcBusy()) return;
        const t = r.totals || {};
        const name = escapeJsArg(domain);
        const sender = s => s.asn_org || s.source_ip;
        dmarcShow(`
            <div class="ui-dm-ttl"><div><small>${i18n.th('DMARC reports')}</small><h2>${dmarcDay(reportDate, true)}</h2><p class="ui-muted">${escapeHtml(domain)}</p></div></div>
            <div class="ui-dm-card"><header>${i18n.th('That day')}</header><div class="ui-dm-strip ui-dm-strip-facts">
                <div><small>${i18n.th('Messages')}</small><b class="is-big">${dmarcNum(t.total_messages)}</b></div>
                <div><small>${i18n.th('Passed DMARC')}</small><b class="is-big">${dmarcRate(t.dmarc_pass_pct, t.evaluated)}</b></div>
                <div><small>${i18n.th('SPF aligned')}</small><b class="is-big">${dmarcRate(t.spf_pass_pct, t.evaluated)}</b></div>
                <div><small>${i18n.th('DKIM aligned')}</small><b class="is-big">${dmarcRate(t.dkim_pass_pct, t.evaluated)}</b></div>
                <div><small>${i18n.th('Reported by')}</small><b>${escapeHtml((t.reporters || []).join(', ') || '-')}</b></div></div></div>
            <div class="ui-dm-card"><header>${i18n.th('Who sent that day')} <span class="ui-count">${(r.sources || []).length}</span></header>
            <div class="ui-dm-mlist">${(r.sources || []).map(s => dmarcMRow({
                title: `<button type="button" class="ui-dm-link">${escapeHtml(sender(s))}</button>`,
                count: escapeHtml(uiCountLabel(s.volume || 0, 'message', 'messages')),
                sub: s.envelope_from
                    ? i18n.th('{0} · envelope {1}', i18n.markup(`<span class="ui-mono">${uiEntity('ip', s.source_ip, { mono: true, plain: true })}</span>`), i18n.markup(uiEntity('domain', s.envelope_from, { plain: true })))
                    : `<span class="ui-mono">${uiEntity('ip', s.source_ip, { mono: true, plain: true })}</span>`,
                tags: s.excluded_range ? dmarcTag('mut', i18n.t('Excluded')) : `${dmarcRateTag('DMARC', s.dmarc_pass_pct, s.volume)}${dmarcRateTag('SPF', s.spf_pass_pct, s.volume)}${dmarcRateTag('DKIM', s.dkim_pass_pct, s.volume)}`,
                note: s.reporter ? i18n.th('Reported by {0}', s.reporter) : '',
                action: `loadSourceDetails('${name}', '${escapeJsArg(s.source_ip)}')` })).join('')}</div>
            <table class="ui-dm-tbl ui-dm-tbl-wide"><thead><tr><th>${i18n.th('Sender')}</th><th class="ui-dm-hm">${i18n.th('Address')}</th><th class="ui-dm-hm">${i18n.th('Envelope from')}</th><th class="r">${i18n.th('Messages')}</th><th class="r">${i18n.th('Passed DMARC')}</th><th class="r ui-dm-hm">SPF</th><th class="r ui-dm-hm">DKIM</th><th class="ui-dm-hm">${i18n.th('Reported by')}</th></tr></thead><tbody>
            ${(r.sources || []).map(s => `<tr class="is-go" onclick="if (!uiRowHeld(event)) loadSourceDetails('${name}', '${escapeJsArg(s.source_ip)}')"><td><button type="button" class="ui-dm-link">${escapeHtml(sender(s))}</button></td>
                <td class="ui-dm-hm ui-mono">${uiEntity('ip', s.source_ip, { mono: true, plain: true })}</td><td class="ui-dm-hm">${uiEntity('domain', s.envelope_from || '-', { plain: true })}</td><td class="r ui-num">${dmarcNum(s.volume)}</td>
                <td class="r">${s.excluded_range ? dmarcTag('mut', i18n.t('Excluded')) : dmarcRate(s.dmarc_pass_pct, s.volume)}</td><td class="r ui-dm-hm">${dmarcRate(s.spf_pass_pct, s.volume)}</td>
                <td class="r ui-dm-hm">${dmarcRate(s.dkim_pass_pct, s.volume)}</td><td class="ui-dm-hm ui-muted">${escapeHtml(s.reporter || '-')}</td></tr>`).join('')}</tbody></table></div>
            <div class="ui-dm-card"><header>${i18n.th('Other days')}</header><div class="ui-dm-body">${dmarcChart(x.overview.daily_stats || [], { h: 90 })}</div></div>`, quiet);
    } catch (error) {
        if (quiet || seq !== dmarcLoadSeq) return;
        console.error('Error loading the DMARC day:', error);
        dmarcFailed(error);
    }
}

async function loadTLSReportDetails(domain, reportDate, updateUrl = true, quiet = false) {
    const seq = ++dmarcLoadSeq;
    dmarcState.currentView = 'tls';
    dmarcState.currentDomain = domain;
    dmarcState.currentId = reportDate;
    if (updateUrl) dmarcPush({ tab: 'tls', domain, id: reportDate });
    if (!quiet) setDmarcBreadcrumb('tlsDetails', { domain, date: reportDate });
    if (!quiet) dmarcLoading(i18n.t('Loading the TLS reports...'));
    dmarcLoadControls();
    try {
        const r = await dmarcGet(`/api/dmarc/domains/${encodeURIComponent(domain)}/tls-reports/${encodeURIComponent(reportDate)}/details`, dmarcQuietRead(quiet).timeout);
        if (seq !== dmarcLoadSeq || dmarcState.currentView !== 'tls' || dmarcState.currentDomain !== domain || dmarcState.currentId !== reportDate) return;
        if (quiet && dmarcBusy()) return;
        const s = r.stats || {};
        dmarcShow(`
            <div class="ui-dm-ttl"><div><small>${i18n.th('TLS reports')}</small><h2>${dmarcDay(reportDate, true)}</h2><p class="ui-muted">${escapeHtml(domain)}</p></div></div>
            <div class="ui-dm-card"><header>${i18n.th('That day')}</header><div class="ui-dm-strip ui-dm-strip-facts">
                <div><small>${i18n.th('Sessions')}</small><b class="is-big">${dmarcNum(s.total_sessions)}</b></div>
                <div><small>${i18n.th('Encrypted')}</small><b class="is-big">${dmarcRate(s.success_rate, s.total_sessions)}</b></div>
                <div><small>${i18n.th('Failed')}</small><b class="is-big ${s.total_fail ? 'ui-text-fail' : ''}">${dmarcNum(s.total_fail)}</b></div>
                <div><small>${i18n.th('Receivers reporting')}</small><b class="is-big">${dmarcNum(s.total_providers)}</b></div></div></div>
            <div class="ui-dm-card"><header>${i18n.th('Who reported')} <span class="ui-count">${(r.providers || []).length}</span></header>
            <div class="ui-dm-mlist">${(r.providers || []).map(p => dmarcMRow({
                title: `<b>${escapeHtml(p.organization_name)}</b>`,
                count: escapeHtml(uiCountLabel(p.total_sessions || 0, 'session', 'sessions')),
                sub: [p.contact_info ? escapeHtml(p.contact_info) : '', escapeHtml((p.policies || []).flatMap(q => q.mx_host || []).join(', '))].filter(Boolean).join(' · '),
                tags: `${(p.policies || []).map(q => dmarcTag('mut', String(q.policy_type || '').toUpperCase())).join('')}${dmarcRateTag(i18n.t('Encrypted'), p.success_rate, p.total_sessions)}${p.failed_sessions ? dmarcTag('fail', i18n.t('{0} failed', dmarcNum(p.failed_sessions))) : ''}`,
                note: (p.policies || []).flatMap(q => q.failure_details || []).map(dmarcTlsFailureText).join('; ') })).join('')}</div>
            <table class="ui-dm-tbl ui-dm-tbl-wide"><thead><tr><th>${i18n.th('Reported by')}</th><th class="ui-dm-hm">${i18n.th('Policy')}</th><th class="ui-dm-hm">MX</th><th class="r">${i18n.th('Sessions')}</th><th class="r">${i18n.th('Failed')}</th><th class="r">${i18n.th('Encrypted')}</th></tr></thead><tbody>
            ${(r.providers || []).map(p => `<tr><td><b>${escapeHtml(p.organization_name)}</b>${p.contact_info ? `<small class="ui-dm-sub">${escapeHtml(p.contact_info)}</small>` : ''}</td>
                <td class="ui-dm-hm">${(p.policies || []).map(q => dmarcTag('mut', String(q.policy_type || '').toUpperCase())).join(' ')}</td>
                <td class="ui-dm-hm ui-mono">${escapeHtml((p.policies || []).flatMap(q => q.mx_host || []).join(', '))}</td><td class="r ui-num">${dmarcNum(p.total_sessions)}</td>
                <td class="r ${p.failed_sessions ? 'ui-text-fail' : ''}">${dmarcNum(p.failed_sessions)}</td><td class="r">${dmarcRate(p.success_rate, p.total_sessions)}</td></tr>
                ${(p.policies || []).flatMap(q => q.failure_details || []).map(f => `<tr><td colspan="6" class="ui-text-fail ui-dm-note">${dmarcTlsFailureText(f)}</td></tr>`).join('')}`).join('')}</tbody></table></div>`, quiet);
    } catch (error) {
        if (quiet || seq !== dmarcLoadSeq) return;
        console.error('Error loading the TLS day:', error);
        dmarcFailed(error);
    }
}

function dmarcUpdateManageButton(domains) {
    const manageBtn = document.getElementById('dmarc-manage-btn');
    if (!manageBtn) return;
    const totalReports = domains.reduce((sum, d) => sum + (d.report_count || 0) + (d.tls_report_count || 0), 0);
    manageBtn.textContent = i18n.t('Manage Reports ({0})', totalReports);
    manageBtn.classList.toggle('hidden', totalReports === 0);
}

async function uploadDmarcReport(event) {
    if (!uiMayAct('dmarc')) return;
    const file = event.target.files[0];
    if (!file) return;

    try {
        const formData = new FormData();
        formData.append('file', file);

        const response = await authenticatedFetch('/api/dmarc/upload', {
            method: 'POST',
            body: formData
        });

        if (response.status === 403) {
            showToast(i18n.t('Manual upload is disabled'), 'error');
            event.target.value = '';
            return;
        }

        if (!response.ok) throw await responseError(response);

        const result = await response.json();
        const reportType = result.report_type === 'tls-rpt' ? 'TLS-RPT' : 'DMARC';

        if (result.status === 'success') {
            const count = result.records_count || result.policies_count || 0;
            showToast(result.report_type === 'tls-rpt' ? i18n.t('{0} report uploaded: {1} policies', reportType, count) : i18n.t('{0} report uploaded: {1} records', reportType, count), 'success');

            handleDmarcRoute(parseRoute().params);
        } else if (result.status === 'duplicate') {
            showToast(i18n.t('{0} report already exists', reportType), 'warning');
        }

    } catch (error) {
        console.error('Upload error:', error);
        showToast(i18n.t('Failed to upload report: {0}', uiErrorText(error)), 'error');
    }

    event.target.value = '';
}

async function loadDmarcImapStatus() {
    try {
        const response = await authenticatedFetch('/api/dmarc/imap/status');
        if (!response.ok) {
            dmarcImapStatus = null;
            return;
        }

        dmarcImapStatus = await response.json();
        updateDmarcControls();

    } catch (error) {
        console.error('Error loading DMARC IMAP status:', error);
        dmarcImapStatus = null;
    }
}

function updateDmarcControls() {
    const uploadBtn = document.getElementById('dmarc-upload-btn');
    const syncContainer = document.getElementById('dmarc-sync-container');
    const lastSyncInfo = document.getElementById('dmarc-last-sync-info');

    if (uploadBtn) {
        const allowed = dmarcConfiguration?.manual_upload_enabled === true;
        uploadBtn.classList.toggle('hidden', !allowed);
        const input = document.getElementById('dmarc-file-input');
        if (input) input.disabled = !allowed;
    }

    const syncBtn = document.getElementById('dmarc-sync-btn');
    if (dmarcImapStatus && !dmarcImapStatus.enabled) {
        syncContainer.classList.remove('hidden');
        if (syncBtn) {
            syncBtn.disabled = true;
            syncBtn.dataset.needsImap = '';
            syncBtn.title = i18n.t('Fetching reports needs IMAP set up in Settings');
        }
        lastSyncInfo.innerHTML = `<span class="ui-muted">${i18n.th('Not set up')}</span>
            <button data-acts="admin" type="button" onclick="navigateTo('settings', { sub: 'dmarc_imap' })" class="ui-link-row ui-link">${i18n.th('Set up IMAP')}</button>`;
    } else if (dmarcImapStatus && dmarcImapStatus.enabled) {
        syncContainer.classList.remove('hidden');
        if (syncBtn && 'needsImap' in syncBtn.dataset) {
            delete syncBtn.dataset.needsImap;
            syncBtn.disabled = false;
            syncBtn.title = '';
        }

        if (dmarcImapStatus.latest_sync) {
            const sync = dmarcImapStatus.latest_sync;
            const failed = sync.status === 'error' || sync.status === 'failed';
            const tone = failed ? 'ui-text-fail' : sync.status === 'running' ? 'ui-text-info' : 'ui-text-ok';
            const ago = formatAgo(sync.started_at);
            const state = failed ? i18n.th('Last fetch failed: {0}', ago) : sync.status === 'running' ? i18n.th('Last fetch running: {0}', ago) : i18n.th('Last fetch done: {0}', ago);
            lastSyncInfo.innerHTML = `
                <span class="${tone}" title="${escapeHtml(formatTime(sync.started_at))}">${state}</span>
                <button type="button" onclick="showDmarcSyncHistory()" class="ui-link-row ui-link">${i18n.th('View History')}</button>
            `;
        } else {
            lastSyncInfo.innerHTML = `<span class="ui-muted">${i18n.th('Never fetched')}</span>`;
        }
    } else {
        syncContainer.classList.add('hidden');
    }
    const syncOff = syncContainer.classList.contains('hidden');
    if (syncBtn) syncBtn.classList.toggle('hidden', syncOff);
    lastSyncInfo.classList.toggle('hidden', syncOff);
}

async function triggerDmarcSync() {
    if (!uiMayAct('dmarc')) return;
    const btn = document.getElementById('dmarc-sync-btn');
    const btnText = document.getElementById('dmarc-sync-btn-text');

    if (!dmarcImapStatus || !dmarcImapStatus.enabled) {
        showToast(i18n.t('Fetching reports needs IMAP set up in Settings'), 'error');
        return;
    }

    btn.disabled = true;
    btnText.textContent = i18n.t('Fetching...');

    try {
        const response = await authenticatedFetch('/api/dmarc/imap/sync', {
            method: 'POST'
        });
        if (!response.ok) throw await responseError(response);

        const result = await response.json();

        if (result.status === 'already_running') {
            showToast(i18n.t('Reports are already being fetched'), 'info');
        } else if (result.status === 'started') {
            showToast(i18n.t('Fetching reports from the mailbox'), 'success');

            await loadDmarcImapStatus();

            setTimeout(async () => {
                await loadDmarcImapStatus();
                await loadDmarcDomains();
            }, 5000);
        } else {
            throw new Error(uiApiErrorText(result, (result && result.message) || i18n.t('The server did not start it')));
        }

    } catch (error) {
        console.error('Error triggering sync:', error);
        showToast(i18n.t('Could not start fetching reports: {0}', uiErrorText(error)), 'error');
    } finally {
        btn.disabled = false;
        btnText.textContent = i18n.t('Fetch reports');
    }
}


async function showDmarcSyncHistory() {
    const modal = document.getElementById('dmarc-sync-history-modal');
    const content = document.getElementById('dmarc-sync-history-content');

    modal.classList.remove('hidden');

    const closeOnBackdrop = (e) => {
        if (uiBackdropClick(e)) {
            closeDmarcSyncHistoryModal();
            modal.removeEventListener('click', closeOnBackdrop);
        }
    };
    modal.addEventListener('click', closeOnBackdrop);

    try {
        const response = await authenticatedFetch('/api/dmarc/imap/history?limit=20');
        if (!response.ok) throw await responseError(response);
        const data = await response.json();

        if (data.data.length === 0) {
            content.innerHTML = `<p class="ui-empty">${i18n.th('No fetches yet')}</p>`;
            return;
        }

        const STATUS_TONE = { success: 'ok', error: 'fail', failed: 'fail', running: 'info' };
        const STATUS_LABELS = { success: i18n.t('success'), error: i18n.t('error'), failed: i18n.t('failed'), running: i18n.t('running') };
        const TYPE_LABELS = { auto: i18n.t('Automatic'), manual: i18n.t('Manual') };
        content.innerHTML = `
            <div class="ui-table ui-stack" data-sort-at="dmarc-sync-history-sort" data-sort-name="${i18n.th('fetches')}" style="--ui-cols: minmax(150px, 1.4fr) 110px 130px 70px 70px 80px 70px 80px; --ui-table-min: 820px">
                <div class="ui-tr ui-tr-head"><span data-sort-kind="date">${i18n.th('Date')}</span><span data-sort-kind="text">${i18n.th('Type')}</span><span data-sort-kind="text">${i18n.th('Status')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('Emails')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('Created')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('Duplicate')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('Failed')}</span><span data-sort-kind="number">${i18n.th('Duration')}</span></div>
                ${data.data.map(sync => `
                <div class="ui-tr">
                    <span class="ui-td">${uiTime(sync.started_at, formatTime(sync.started_at))}</span>
                    <span class="ui-td">${uiTag(TYPE_LABELS[sync.sync_type] || sync.sync_type, sync.sync_type === 'manual' ? 'info' : '')}</span>
                    <span class="ui-td">${uiTag(STATUS_LABELS[sync.status] || sync.status, STATUS_TONE[sync.status] || '')}</span>
                    <span class="ui-tr-break" aria-hidden="true"></span>
                    <span class="ui-td ui-td-end ui-td-count"><small class="ui-sec-unit">${i18n.th('Emails')} </small>${escapeHtml(String(sync.emails_found || 0))}</span>
                    <span class="ui-td ui-td-end ui-td-count ui-text-ok"><small class="ui-sec-unit">${i18n.th('Created')} </small>${escapeHtml(String(sync.reports_created || 0))}</span>
                    <span class="ui-td ui-td-end ui-td-count ui-muted"><small class="ui-sec-unit">${i18n.th('Duplicate')} </small>${escapeHtml(String(sync.reports_duplicate || 0))}</span>
                    <span class="ui-td ui-td-end ui-td-count${sync.reports_failed > 0 ? ' ui-text-fail' : ''}"><small class="ui-sec-unit">${i18n.th('Failed')} </small>${escapeHtml(String(sync.reports_failed || 0))}</span>
                    <span class="ui-td${sync.duration_seconds ? '' : ' ui-td-blank'}">${sync.duration_seconds ? `<small class="ui-sec-unit">${i18n.th('Took')} </small>${Math.round(sync.duration_seconds)}s` : '-'}</span>
                </div>`).join('')}
            </div>
        `;

    } catch (error) {
        console.error('Error loading the fetch history:', error);
        content.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Could not load the fetch history: {0}', uiErrorText(error))}</p>`;
    }
}

function closeDmarcSyncHistoryModal() {
    document.getElementById('dmarc-sync-history-modal').classList.add('hidden');
}

const REPORTS_DEFAULT_SORT = { by: 'created_at', dir: 'desc' };
const reportsManagementState = { page: 1, limit: 50, request: 0, search: '', searchTimer: null, busyTimer: null, sort: { ...REPORTS_DEFAULT_SORT }, domains: [], allowDelete: false, domainsRequest: 0 };

function reportsSortAttr(key) {
    const { sort } = reportsManagementState;
    return ` data-sort-key="${key}" aria-sort="${sort.by === key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}"`;
}

function sortReportsManagement(key, dir) {
    reportsManagementState.sort = { by: key, dir };
    loadReportsManagementPage(1);
}

async function showReportsManagementModal() {
    const modal = document.getElementById('dmarc-reports-management-modal');
    modal.classList.remove('hidden');
    clearTimeout(reportsManagementState.searchTimer);
    reportsManagementState.search = '';
    reportsManagementState.sort = { ...REPORTS_DEFAULT_SORT };
    document.getElementById('dmarc-reports-search').value = '';
    document.getElementById('dmarc-reports-management-content').innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading reports...')}</p></div>`;
    document.getElementById('dmarc-reports-total').innerHTML = '';
    loadReportsDomains();
    await loadReportsManagementPage(1);
}

function searchReportsManagement() {
    clearTimeout(reportsManagementState.searchTimer);
    reportsManagementState.searchTimer = setTimeout(() => {
        const search = document.getElementById('dmarc-reports-search').value.trim();
        if (search === reportsManagementState.search) return;
        reportsManagementState.search = search;
        loadReportsManagementPage(1);
    }, 300);
}

async function loadReportsDomains() {
    const request = ++reportsManagementState.domainsRequest;
    const content = document.getElementById('dmarc-reports-domains');
    if (!reportsManagementState.domains.length) {
        content.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading domains...')}</p></div>`;
    }
    try {
        const response = await authenticatedFetch('/api/dmarc/reports/domains');
        if (!response.ok) throw await responseError(response);
        const data = await response.json();
        if (request !== reportsManagementState.domainsRequest) return;
        reportsManagementState.domains = data.domains || [];
        reportsManagementState.allowDelete = !!data.allow_delete && userCan('dmarc', 'write');
        renderReportsDomains();
    } catch (error) {
        if (request !== reportsManagementState.domainsRequest) return;
        console.error('Error loading reports by domain:', error);
        content.innerHTML = `<div class="ui-empty"><p class="ui-text-fail">${i18n.th('Failed to load the domains: {0}', uiErrorText(error))}</p>
            <button type="button" onclick="loadReportsDomains()" class="ui-btn ui-btn-sm">${i18n.th('Try again')}</button></div>`;
    }
}

function renderReportsDomains() {
    const content = document.getElementById('dmarc-reports-domains');
    const { domains, allowDelete } = reportsManagementState;
    if (!domains.length) {
        content.innerHTML = '';
        return;
    }
    const day = ts => ts ? formatDay(ts * 1000) : '-';
    content.innerHTML = `
        <h4 class="ui-md-h">${i18n.th('Reports by domain')}</h4>
        ${allowDelete || !userCan('dmarc', 'write') ? '' : `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Deleting reports is off'), i18n.th('Turn on report deletion in Settings, DMARC.'),
            `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="closeReportsManagementModal(); navigateTo('settings', { sub: 'dmarc' })">${i18n.th('Open Settings')}</button>`)}</div>`}
        <div id="dmarc-reports-domains-table" class="ui-table ui-stack" data-sort-icon="off" style="--ui-cols: minmax(180px, 2fr) 110px 110px minmax(110px, 1fr)${allowDelete ? ' 100px' : ''}; --ui-table-min: ${allowDelete ? 640 : 540}px">
            <div class="ui-tr ui-tr-head"><span data-sort-kind="text">${i18n.th('Domain')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('DMARC reports')}</span><span class="ui-td-end" data-sort-kind="number">${i18n.th('TLS reports')}</span><span data-sort-kind="date">${i18n.th('Last report')}</span>${allowDelete ? `<span class="ui-td-end">${i18n.th('Actions')}</span>` : ''}</div>
            ${domains.map(d => `
            <div class="ui-tr">
                <b class="ui-td">${escapeHtml(d.domain)}</b>
                <span class="ui-td ui-td-end" data-sort="${Number(d.dmarc_reports)}"><small class="ui-sec-unit">DMARC </small>${escapeHtml(String(d.dmarc_reports))}</span>
                <span class="ui-td ui-td-end" data-sort="${Number(d.tls_reports)}"><small class="ui-sec-unit">TLS </small>${escapeHtml(String(d.tls_reports))}</span>
                <span class="ui-td" data-sort="${Number(d.last_report) || ''}"><small class="ui-sec-unit">${i18n.th('Last report')} </small>${day(d.last_report)}</span>
                ${allowDelete ? `<span class="ui-td ui-td-end ui-row-actions"><button data-acts="dmarc" onclick="deleteDomainReports('${escapeJsArg(d.domain)}')" class="ui-btn ui-btn-sm ui-btn-danger" title="${i18n.th('Delete all reports of this domain')}">${i18n.th('Delete all')}</button></span>` : ''}
            </div>`).join('')}
        </div>
    `;
}

const reportsCount = (n, type) => (type === 'TLS'
    ? i18n.tn(Number(n), '{0} TLS report', '{0} TLS reports', Number(n))
    : i18n.tn(Number(n), '{0} DMARC report', '{0} DMARC reports', Number(n)));

async function deleteDomainReports(domain) {
    if (!uiMayAct('dmarc')) return;
    const row = reportsManagementState.domains.find(d => d.domain === domain);
    if (!row) return;
    if (!await showConfirmModal({
        title: i18n.t('Delete all reports'),
        message: `${i18n.t('Delete all reports for {0}?', domain)}\n\n${i18n.t('This deletes {0} and {1}. This cannot be undone.', reportsCount(row.dmarc_reports, 'DMARC'), reportsCount(row.tls_reports, 'TLS'))}`,
        confirmText: i18n.t('Delete all'), isDangerous: true
    })) {
        return;
    }

    try {
        const response = await authenticatedFetch(`/api/dmarc/reports/domains/${encodeURIComponent(domain)}`, { method: 'DELETE' });
        if (response.status === 403) {
            showToast(i18n.t('Report deletion is disabled'), 'error');
            return;
        }
        if (!response.ok && response.status !== 404) throw await responseError(response);
        if (response.ok) {
            const result = await response.json();
            showToast(i18n.t('Deleted {0} and {1} for {2}', reportsCount(result.dmarc_reports, 'DMARC'), reportsCount(result.tls_reports, 'TLS'), domain), 'success');
        } else {
            showToast(i18n.t('{0} has no reports left', domain), 'info');
        }
        await refreshAfterReportDelete();
    } catch (error) {
        console.error('Error deleting the reports of a domain:', error);
        showToast(i18n.t('Failed to delete the reports: {0}', uiErrorText(error)), 'error');
    }
}

async function refreshAfterReportDelete() {
    const loads = [];
    if (!document.getElementById('dmarc-reports-management-modal').classList.contains('hidden')) {
        loads.push(loadReportsDomains(), loadReportsManagementPage(reportsManagementState.page));
    }
    if (dmarcState.currentView === 'domains') loads.push(loadDmarcDomains());
    else loads.push(dmarcGet('/api/dmarc/domains').then(list => dmarcUpdateManageButton(list.domains || [])).catch(() => {}));
    await Promise.all(loads);
}

async function loadReportsManagementPage(page) {
    if (!Number.isInteger(page) || page < 1) return;
    const request = ++reportsManagementState.request;
    const content = document.getElementById('dmarc-reports-management-content');

    content.setAttribute('aria-busy', 'true');
    clearTimeout(reportsManagementState.busyTimer);
    reportsManagementState.busyTimer = setTimeout(() => { content.style.opacity = '.6'; }, 200);
    const settled = () => {
        clearTimeout(reportsManagementState.busyTimer);
        content.removeAttribute('aria-busy');
        content.style.opacity = '';
    };

    try {
        const { limit, search, sort } = reportsManagementState;
        const sorted = sort.by === REPORTS_DEFAULT_SORT.by && sort.dir === REPORTS_DEFAULT_SORT.dir
            ? '' : `&sort_by=${encodeURIComponent(sort.by)}&sort_dir=${encodeURIComponent(sort.dir)}`;
        const response = await authenticatedFetch(`/api/dmarc/reports/all?page=${page}&limit=${limit}${search ? `&search=${encodeURIComponent(search)}` : ''}${sorted}`);
        if (!response.ok) throw await responseError(response);
        const data = await response.json();
        if (request !== reportsManagementState.request) return;
        settled();
        reportsManagementState.page = data.page;
        renderReportsManagementTable(data.reports || [], data.allow_delete && userCan('dmarc', 'write'), data);

    } catch (error) {
        if (request !== reportsManagementState.request) return;
        settled();
        console.error('Error loading reports:', error);
        content.innerHTML = `<div class="ui-empty"><p class="ui-text-fail">${i18n.th('Failed to load reports: {0}', uiErrorText(error))}</p>
            <button type="button" onclick="loadReportsManagementPage(${page})" class="ui-btn ui-btn-sm">${i18n.th('Try again')}</button></div>`;
    }
}

function closeReportsManagementModal() {
    clearTimeout(reportsManagementState.searchTimer);
    clearTimeout(reportsManagementState.busyTimer);
    const content = document.getElementById('dmarc-reports-management-content');
    content.removeAttribute('aria-busy');
    content.style.opacity = '';
    reportsManagementState.request++;
    reportsManagementState.domainsRequest++;
    document.getElementById('dmarc-reports-management-modal').classList.add('hidden');
}

function renderReportsManagementTable(reports, allowDelete, { total, page, total_pages: totalPages }) {
    const content = document.getElementById('dmarc-reports-management-content');
    const { search } = reportsManagementState;
    const shownTotal = i18n.markup(`<span class="ui-strong">${escapeHtml(String(total))}</span>`);
    document.getElementById('dmarc-reports-total').innerHTML = search
        ? i18n.th(i18n.tn(Number(total), '{0} matching report', '{0} matching reports'), shownTotal)
        : i18n.th('Total: {0} reports', shownTotal);

    if (reports.length === 0) {
        content.innerHTML = search
            ? `<p class="ui-empty">${i18n.th('No reports match "{0}"', search)}</p>`
            : `<p class="ui-empty">${i18n.th('No reports found')}</p>`;
        return;
    }

    const pageButton = (label, target, disabled) => `<button onclick="loadReportsManagementPage(${Number(target)})" ${disabled ? 'disabled' : ''} class="ui-btn ui-btn-sm">${label}</button>`;
    const pagination = totalPages > 1 ? `<nav aria-label="${i18n.th('Report pages')}" class="ui-pager">
        ${pageButton(i18n.th('First'), 1, page === 1)}
        ${pageButton(i18n.th('Previous'), page - 1, page === 1)}
        <span class="ui-muted">${i18n.th('Page {0} of {1}', Number(page), Number(totalPages))}</span>
        ${pageButton(i18n.th('Next'), page + 1, page === totalPages)}
        ${pageButton(i18n.th('Last'), totalPages, page === totalPages)}
    </nav>` : '';
    const dateTime = value => value ? formatTime(value, { seconds: false }) : '-';
    const day = ts => ts ? formatDay(ts * 1000) : '-';
    const cols = allowDelete
        ? '--ui-cols: minmax(150px, 1.2fr) 70px minmax(140px, 1.2fr) minmax(120px, 1fr) 70px minmax(110px, .9fr) 80px'
        : '--ui-cols: minmax(150px, 1.2fr) 70px minmax(140px, 1.2fr) minmax(120px, 1fr) 70px minmax(110px, .9fr)';

    content.innerHTML = `
        <div class="ui-table ui-stack" data-sort-handler="sortReportsManagement" data-sort-icon="off" style="${cols}; --ui-table-min: 780px">
            <div class="ui-tr ui-tr-head"><span data-sort-kind="date"${reportsSortAttr('created_at')}>${i18n.th('Import Date')}</span><span data-sort-kind="text"${reportsSortAttr('type')}>${i18n.th('Type')}</span><span data-sort-kind="text"${reportsSortAttr('domain')}>${i18n.th('Domain')}</span><span data-sort-kind="text"${reportsSortAttr('reporter')}>${i18n.th('Reporter')}</span><span class="ui-td-end" data-sort-kind="number"${reportsSortAttr('records')}>${i18n.th('Records')}</span><span data-sort-kind="date"${reportsSortAttr('period')}>${i18n.th('Period')}</span>${allowDelete ? `<span class="ui-td-end">${i18n.th('Actions')}</span>` : ''}</div>
            ${reports.map(report => `
            <div class="ui-tr">
                <span class="ui-td">${dateTime(report.created_at)}</span>
                <span class="ui-td"><span class="ui-tag${report.type === 'dmarc' ? ' ui-tag-info' : ' ui-tag-ok'}">${escapeHtml(String(report.type).toUpperCase())}</span></span>
                <b class="ui-td">${escapeHtml(report.domain)}</b>
                <span class="ui-td${report.shared_report_id ? ' ui-td-wrap' : ''}">${escapeHtml(report.org_name || '-')}${report.shared_report_id ? ` <span class="ui-tag ui-tag-warn" title="${i18n.th('Another report has the same report ID and different content.')}">${i18n.th('Shared report ID')}</span>` : ''}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Records')} </small>${escapeHtml(String(report.record_count))}</span>
                <span class="ui-td">${day(report.begin_date)} - ${day(report.end_date)}</span>
                ${allowDelete ? `<span class="ui-td ui-td-end ui-row-actions"><button data-acts="dmarc" onclick="deleteReport('${escapeJsArg(report.type)}', ${Number(report.id)}, '${escapeJsArg(report.domain)}')" class="ui-btn ui-btn-sm ui-btn-danger" title="${i18n.th('Delete report')}">${i18n.th('Delete')}</button></span>` : ''}
            </div>`).join('')}
        </div>
        ${pagination}
    `;
}

async function deleteReport(reportType, reportId, domain) {
    if (!uiMayAct('dmarc')) return;
    if (!await showConfirmModal({ title: i18n.t('Delete report'), message: `${i18n.t('Delete this {0} report for {1}?', reportType.toUpperCase(), domain)}\n\n${i18n.t('This cannot be undone.')}`, confirmText: i18n.t('Delete'), isDangerous: true })) {
        return;
    }

    try {
        const response = await authenticatedFetch(`/api/dmarc/reports/${reportType}/${reportId}`, {
            method: 'DELETE'
        });

        if (response.status === 403) {
            showToast(i18n.t('Report deletion is disabled'), 'error');
            return;
        }

        if (!response.ok) {
            throw await responseError(response);
        }

        showToast(i18n.t('{0} report deleted', reportType.toUpperCase()), 'success');
        await refreshAfterReportDelete();

    } catch (error) {
        console.error('Error deleting report:', error);
        showToast(i18n.t('Failed to delete report: {0}', uiErrorText(error)), 'error');
    }
}
