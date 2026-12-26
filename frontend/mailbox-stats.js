let mailboxStatsCache = {
    summary: null,
    mailboxes: null,
    domains: null,
    lastLoad: null,
    expandedMailboxes: new Set(),
    openAliases: new Set()
};

let mailboxStatsView = 'statistics';

const MAILBOX_STATS_VIEW_TITLES = {
    'statistics': i18n.t('Mailbox Statistics'),
    'rate-limits': i18n.t('Rate Limits'),
    'forwarding': i18n.t('Forwarding')
};


function initMailboxStatsPage() {
    mailboxStatsSwitchView(mailboxStatsView);
}


function mailboxStatsSwitchView(view) {
    if (mailboxStatsView === 'rate-limits' && view !== 'rate-limits'
        && uiUnsavedCount({ route: 'mailbox-stats', params: { sub: view }, reload: true })) {
        uiConfirmLeave({ route: 'mailbox-stats', params: { sub: view }, reload: true }).then(ok => { if (ok) mailboxStatsSwitchView(view); });
        return;
    }
    const requested = view;
    if ((view === 'rate-limits' && rateLimitsUnavailable()) || (view === 'forwarding' && forwardingUnavailable())) {
        view = 'statistics';
    }
    if (view === 'statistics' && isFeatureDisabled('mailbox-stats') && !rateLimitsUnavailable()) {
        view = 'rate-limits';
    }
    mailboxStatsView = view;
    routerSyncSubpage('mailbox-stats', view, view !== requested);

    document.querySelectorAll('[id^="mailbox-stats-view-"]').forEach(btn => {
        btn.classList.remove('active');
        btn.setAttribute('aria-selected', 'false');
    });
    const activeBtn = document.getElementById(`mailbox-stats-view-${view}`);
    if (activeBtn) {
        activeBtn.classList.add('active');
        activeBtn.setAttribute('aria-selected', 'true');
    }

    const title = document.getElementById('mailbox-stats-page-title');
    if (title) title.textContent = MAILBOX_STATS_VIEW_TITLES[view] || MAILBOX_STATS_VIEW_TITLES['statistics'];

    const helpBtn = document.getElementById('mailbox-stats-help-btn');
    if (helpBtn) {
        const isRateLimits = view === 'rate-limits';
        helpBtn.style.display = '';
        helpBtn.setAttribute('onclick', `showHelpModal('${isRateLimits ? 'Rate_Limits' : 'Mailbox_Stats'}')`);
        helpBtn.title = isRateLimits ? i18n.t('Help - Rate Limits') : i18n.t('Help - Mailbox Statistics');
    }
    const headerInfo = document.getElementById('mailbox-stats-header-info');
    if (headerInfo) headerInfo.style.display = view === 'statistics' ? '' : 'none';

    for (const name of Object.keys(MAILBOX_STATS_VIEW_TITLES)) {
        document.getElementById(`mailbox-stats-${name}-view`)?.classList.toggle('hidden', name !== view);
    }
    if (view === 'rate-limits') loadRateLimits();
    else if (view === 'forwarding') loadForwarding();
    else loadMailboxStats();
}


let forwardingData = null;

async function loadForwarding() {
    const loading = document.getElementById('forwarding-loading');
    const content = document.getElementById('forwarding-content');
    uiLoadingShow(loading);
    content.classList.add('hidden');
    try {
        const response = await authenticatedFetch('/api/mailbox-stats/forwarding');
        if (!response.ok) throw await responseError(response);
        forwardingData = await response.json();
        renderForwarding();
        loading.classList.add('hidden');
        content.classList.remove('hidden');
    } catch (error) {
        console.error('Failed to load forwarding:', error);
        loading.innerHTML = `
            <div class="ui-empty">
                <p class="ui-text-fail">${i18n.th('Failed to load forwarding')}</p>
                <p>${escapeHtml(uiErrorText(error))}</p>
                <button type="button" onclick="loadForwarding()" class="ui-btn ui-btn-sm">${i18n.th('Try again')}</button>
            </div>`;
    }
}

async function refreshForwarding() {
    const content = document.getElementById('forwarding-content');
    if (content.classList.contains('hidden') || !forwardingData) return loadForwarding();
    if (uiTextHeld(content)) return;
    try {
        const response = await authenticatedFetch('/api/mailbox-stats/forwarding', { timeout: PAGE_REFRESH_TIMEOUT });
        if (!response.ok) return;
        const data = await response.json();
        if (JSON.stringify(data) === JSON.stringify(forwardingData) || uiTextHeld(content)) return;
        forwardingData = data;
        uiKeepFocus(content, 'data-forward', renderForwarding);
    } catch (error) {
        console.error('Forwarding refresh failed:', error);
    }
}

function renderForwarding() {
    const forwards = forwardingData.forwards;
    const content = document.getElementById('forwarding-content');
    content.innerHTML = forwards.length ? `
        <div class="ui-table ui-stack" data-nosort style="--ui-cols: minmax(200px, 1.4fr) 120px minmax(200px, 1.6fr) 130px; --ui-table-min: 700px">
            <div class="ui-tr ui-tr-head"><span>${i18n.th('From')}</span><span>${i18n.th('Type')}</span><span>${i18n.th('To')}</span><span>${i18n.th('Last forwarded')}</span></div>
            ${forwards.map(forward => `
            <div class="ui-tr" data-forward="${escapeHtml(`${forward.type} ${forward.source}`)}">
                <div class="ui-td ui-td-wrap">${uiEntity('address', forward.source)} ${forward.source.startsWith('@') ? uiTag(i18n.t('catch-all'), 'warn') : ''}</div>
                <span class="ui-td">${uiTag(forward.type === 'alias' ? i18n.t('Alias') : i18n.t('Mailbox rule'), '')}</span>
                <div class="ui-td ui-td-wrap">${forward.targets.map(target => `<div>${copyableText(target)}</div>`).join('')}</div>
                <span class="ui-td"><small class="ui-sec-unit">${i18n.th('Last forwarded')} </small>${forward.last_forwarded ? uiTime(forward.last_forwarded, '') : '-'}</span>
            </div>`).join('')}
        </div>` : `<p class="ui-empty ui-panel">${i18n.th('No mail is forwarded outside the server.')}</p>`;
    content.querySelectorAll('time').forEach(el => uiAgo(el, el.dateTime));
}


async function loadMailboxStats() {
    console.log('Loading mailbox statistics...');

    const loading = document.getElementById('mailbox-stats-loading');
    const content = document.getElementById('mailbox-stats-content');

    uiLoadingShow(loading);
    if (content) content.classList.add('hidden');

    try {
        const [summaryRes, domainsRes] = await Promise.all([
            authenticatedFetch(mailboxStatsSummaryUrl()),
            authenticatedFetch('/api/mailbox-stats/domains')
        ]);

        if (!summaryRes.ok) throw await responseError(summaryRes);
        if (!domainsRes.ok) throw await responseError(domainsRes);

        const summary = await summaryRes.json();
        const domains = await domainsRes.json();
        const failed = summary.error || domains.error;
        if (failed) throw new Error(failed);

        mailboxStatsCache.summary = summary;
        mailboxStatsCache.domains = domains.domains || [];

        renderMailboxStatsSummary(summary);

        populateMailboxStatsDomainFilter(mailboxStatsCache.domains);

        await loadMailboxStatsList();

        const lastUpdateEl = document.getElementById('mailbox-stats-last-update');
        if (lastUpdateEl && summary.last_update) {
            uiAgo(lastUpdateEl, summary.last_update, i18n.mark('Updated {0}'));
        }

        if (loading) loading.classList.add('hidden');
        if (content) content.classList.remove('hidden');

        mailboxStatsCache.lastLoad = new Date();

    } catch (error) {
        console.error('Error loading mailbox stats:', error);
        if (loading) {
            loading.innerHTML = mailboxStatsFailed(error);
        }
    }
}

function mailboxStatsFailed(error) {
    return `
        <div class="ui-empty">
            <p class="ui-text-fail">${i18n.th('Failed to load mailbox statistics')}</p>
            <p>${escapeHtml(uiErrorText(error))}</p>
            <button type="button" onclick="loadMailboxStats()" class="ui-btn ui-btn-sm">${i18n.th('Try again')}</button>
        </div>`;
}

function mailboxStatsRefreshEvery() {
    return mailboxStatsView === 'rate-limits' ? 60000 : 5 * 60 * 1000;
}

function refreshMailboxStatsPage() {
    if (mailboxStatsView === 'rate-limits') return refreshRateLimits();
    return mailboxStatsView === 'forwarding' ? refreshForwarding() : refreshMailboxStats();
}

async function refreshMailboxStats() {
    const content = document.getElementById('mailbox-stats-content');
    const list = document.getElementById('mailbox-stats-list');
    if (!content || !list) return;
    if (content.classList.contains('hidden') || !mailboxStatsCache.mailboxes) return loadMailboxStats();
    if (mailboxStatsLoading || uiTextHeld(list)) return;
    const seq = ++mailboxStatsSeq;
    mailboxStatsLoading = true;
    let drawn = false;
    try {
        const pages = Math.max(1, mailboxStatsPage);
        const quiet = { timeout: PAGE_REFRESH_TIMEOUT };
        const [summaryRes, domainsRes, ...pageRes] = await Promise.all([
            authenticatedFetch(mailboxStatsSummaryUrl(), quiet),
            authenticatedFetch('/api/mailbox-stats/domains', quiet),
            ...Array.from({ length: pages }, (_, i) => authenticatedFetch(mailboxStatsListUrl(i + 1), quiet))
        ]);
        if (!summaryRes.ok || !domainsRes.ok || pageRes.some(r => !r.ok)) return;
        const summary = await summaryRes.json();
        const domainsAnswer = await domainsRes.json();
        const answers = await Promise.all(pageRes.map(r => r.json()));
        if ([summary, domainsAnswer, ...answers].some(a => a.error)) return;
        const domains = domainsAnswer.domains || [];
        if (seq !== mailboxStatsSeq) return;
        const seen = new Set();
        const mailboxes = answers.flatMap(a => a.mailboxes || []).filter(m => !seen.has(mailboxKey(m)) && seen.add(mailboxKey(m)));
        const last = answers[answers.length - 1];
        renderMailboxStatsSummary(summary);
        const lastUpdateEl = document.getElementById('mailbox-stats-last-update');
        if (lastUpdateEl && summary.last_update) uiAgo(lastUpdateEl, summary.last_update, i18n.mark('Updated {0}'));
        if (JSON.stringify(domains) !== JSON.stringify(mailboxStatsCache.domains)) populateMailboxStatsDomainFilter(domains);
        mailboxStatsCache.summary = summary;
        mailboxStatsCache.domains = domains;
        const same = JSON.stringify(mailboxes) === JSON.stringify(mailboxStatsCache.mailboxes)
            && last.total_pages === mailboxStatsTotalPages && JSON.stringify(last.activity_buckets || []) === JSON.stringify(mailboxStatsCache.activityBuckets || []);
        if (same || uiTextHeld(list)) return;
        mailboxStatsCache.mailboxes = mailboxes;
        mailboxStatsTotalPages = last.total_pages || 1;
        mailboxStatsCache.activityUnit = last.activity_unit || 'day';
        mailboxStatsCache.activityBuckets = last.activity_buckets || [];
        const countEl = document.getElementById('mailbox-stats-count');
        if (countEl) countEl.textContent = mailboxCountLabel(last.total || 0);
        uiKeepRowInView(list, '.ui-ms-row', 'data-ms-user', () => uiKeepFocus(list, 'data-ms-user', () =>
            renderMailboxStatsAccordion(mailboxes, pages, mailboxStatsTotalPages, last.total || 0)));
        drawn = true;
    } catch (error) {
        console.error('Mailbox statistics refresh failed:', error);
    } finally {
        if (seq === mailboxStatsSeq) {
            mailboxStatsLoading = false;
            if (!drawn) mailboxStatsWatchMore(mailboxStatsPage < mailboxStatsTotalPages);
        }
    }
}

function mailboxStatsSummaryUrl() {
    const dateRange = document.getElementById('mailbox-stats-date-range')?.value || '30days';
    const customStartDate = document.getElementById('mailbox-stats-start-date')?.value || '';
    const customEndDate = document.getElementById('mailbox-stats-end-date')?.value || '';
    let url = `/api/mailbox-stats/summary?date_range=${dateRange}`;
    if (dateRange === 'custom' && customStartDate && customEndDate) {
        url += `&start_date=${encodeURIComponent(customStartDate)}&end_date=${encodeURIComponent(customEndDate)}`;
    }
    return url;
}

function renderMailboxStatsSummary(summary) {
    const sentEl = document.getElementById('mailbox-stats-sent');
    const receivedEl = document.getElementById('mailbox-stats-received');
    const failedEl = document.getElementById('mailbox-stats-failed');
    const failureRateEl = document.getElementById('mailbox-stats-failure-rate');

    if (sentEl) sentEl.textContent = (summary.total_sent || 0).toLocaleString();
    if (receivedEl) receivedEl.textContent = (summary.total_received || 0).toLocaleString();
    if (failedEl) failedEl.textContent = (summary.sent_failed || 0).toLocaleString();
    if (failureRateEl) failureRateEl.textContent = `${summary.failure_rate || 0}%`;

    const dateRange = document.getElementById('mailbox-stats-date-range')?.value || '30days';
    let dateLabel;

    if (dateRange === 'custom') {
        const startDate = document.getElementById('mailbox-stats-start-date')?.value;
        const endDate = document.getElementById('mailbox-stats-end-date')?.value;
        if (startDate && endDate) {
            dateLabel = `${formatDayKey(startDate)} - ${formatDayKey(endDate)}`;
        } else {
            dateLabel = i18n.t('Custom Range');
        }
    } else {
        dateLabel = dateRange === 'today' ? i18n.t('Today') :
            dateRange === '7days' ? i18n.t('Last 7 days') :
                dateRange === '90days' ? i18n.t('Last 90 days') : i18n.t('Last 30 days');
    }

    ['sent', 'recv', 'failed', 'rate'].forEach(s => {
        const el = document.getElementById(`mailbox-stats-date-label-${s}`);
        if (el) el.textContent = dateLabel;
    });
}

function populateMailboxStatsDomainFilter(domains) {
    const select = document.getElementById('mailbox-stats-domain-filter');
    if (!select) return;
    const picked = select.value;

    select.innerHTML = `<option value="" data-short="${i18n.th('All')}">${i18n.th('All Domains')}</option>`;

    domains.forEach(d => {
        const option = document.createElement('option');
        option.value = d.domain;
        option.textContent = d.alias_of
            ? i18n.t('{0} (alias of {1})', d.domain, d.alias_of)
            : `${d.domain} (${d.mailbox_count})`;
        select.appendChild(option);
    });
    if (picked && domains.some(d => d.domain === picked)) select.value = picked;
    uiFilterBarSync();
}

let mailboxStatsPage = 1;
let mailboxStatsTotalPages = 1;
let mailboxStatsLoading = false;
let mailboxStatsSeq = 0;
let mailboxStatsMoreObserver = null;

function mailboxStatsListUrl(page) {
    const dateRange = document.getElementById('mailbox-stats-date-range')?.value || '30days';
    const customStartDate = document.getElementById('mailbox-stats-start-date')?.value || '';
    const customEndDate = document.getElementById('mailbox-stats-end-date')?.value || '';
    const domainFilter = document.getElementById('mailbox-stats-domain-filter')?.value || '';
    const sortValue = document.getElementById('mailbox-stats-sort')?.value || 'sent_total-desc';
    const activeOnly = document.getElementById('mailbox-stats-active-only')?.checked ?? true;
    const hideZero = document.getElementById('mailbox-stats-hide-zero')?.checked ?? false;
    const almostFull = document.getElementById('mailbox-stats-almost-full')?.checked ?? false;
    const search = document.getElementById('mailbox-stats-search')?.value || '';

    const [sortBy, sortOrder] = sortValue.split('-');

    let url = `/api/mailbox-stats/all?date_range=${dateRange}&sort_by=${sortBy}&sort_order=${sortOrder}&page=${page}&page_size=50`;

    if (dateRange === 'custom' && customStartDate && customEndDate) {
        url += `&start_date=${encodeURIComponent(customStartDate)}&end_date=${encodeURIComponent(customEndDate)}`;
    }

    if (domainFilter) url += `&domain=${encodeURIComponent(domainFilter)}`;
    if (activeOnly) url += '&active_only=true';
    else url += '&active_only=false';
    if (hideZero) url += '&hide_zero=true';
    if (almostFull) url += '&almost_full=true';
    if (search) url += `&search=${encodeURIComponent(search)}`;
    return url;
}

async function loadMailboxStatsList(page = 1) {
    uiFilterBarSync();
    if (page > 1 && (mailboxStatsLoading || page > mailboxStatsTotalPages)) return;
    const seq = ++mailboxStatsSeq;
    mailboxStatsLoading = true;
    const url = mailboxStatsListUrl(page);

    try {
        const response = await authenticatedFetch(url);
        if (!response.ok) throw await responseError(response);

        const data = await response.json();
        if (data.error) throw new Error(data.error);
        if (seq !== mailboxStatsSeq) return;
        const loaded = data.mailboxes || [];
        if (page > 1) {
            const have = new Set(mailboxStatsCache.mailboxes.map(mailboxKey));
            mailboxStatsCache.mailboxes = mailboxStatsCache.mailboxes.concat(loaded.filter(m => !have.has(mailboxKey(m))));
        } else {
            mailboxStatsCache.mailboxes = loaded;
        }
        mailboxStatsPage = page;
        mailboxStatsTotalPages = data.total_pages || 1;
        mailboxStatsCache.activityUnit = data.activity_unit || 'day';
        mailboxStatsCache.activityBuckets = data.activity_buckets || [];

        const countEl = document.getElementById('mailbox-stats-count');
        if (countEl) countEl.textContent = mailboxCountLabel(data.total || 0);

        renderMailboxStatsAccordion(mailboxStatsCache.mailboxes, data.page, data.total_pages, data.total || 0);

    } catch (error) {
        console.error('Error loading mailbox list:', error);
        if (seq !== mailboxStatsSeq) return;
        if (page > 1) {
            document.getElementById('mailbox-stats-next-page').innerHTML = `${i18n.th('Could not load more.')} <button type="button" class="ui-link-row ui-link" onclick="loadMailboxStatsList(${page})">${i18n.th('Try again')}</button>`;
            return;
        }
        mailboxStatsCache.mailboxes = [];
        mailboxStatsPage = 1;
        mailboxStatsTotalPages = null;
        mailboxStatsWatchMore(false);
        document.getElementById('mailbox-stats-count').textContent = '';
        document.getElementById('mailbox-stats-list').innerHTML = mailboxStatsFailed(error);
    } finally {
        if (seq === mailboxStatsSeq) mailboxStatsLoading = false;
    }
}

function mailboxStatsWatchMore(more) {
    if (mailboxStatsMoreObserver) mailboxStatsMoreObserver.disconnect();
    mailboxStatsMoreObserver = null;
    const sentinel = document.getElementById('mailbox-stats-next-page');
    if (!more || !sentinel || typeof IntersectionObserver === 'undefined') return;
    mailboxStatsMoreObserver = new IntersectionObserver(entries => {
        if (!entries.some(e => e.isIntersecting)) return;
        mailboxStatsMoreObserver.disconnect();
        loadMailboxStatsList(mailboxStatsPage + 1);
    }, { rootMargin: '0px 0px 400px 0px' });
    mailboxStatsMoreObserver.observe(sentinel);
}

function mailboxStatLink(email, filter, value, label, tone) {
    const args = `{ email: '${escapeJsArg(email)}', filterType: 'search', ${filter} }`;
    return `<button type="button" class="ui-kpi ui-kpi-btn" onclick="event.stopPropagation(); navigateToMessagesWithFilter(${args})" title="${i18n.th('Open these messages')}">
        <b class="${!value ? 'ui-zero' : tone ? `ui-${tone}` : ''}">${(value || 0).toLocaleString()}</b>${label}</button>`;
}

function mailboxCountGroups(email, c) {
    return `<div class="ui-kpis ui-ms-counts">
        <div class="ui-ms-group"><h5 class="ui-ms-group-h">${i18n.th('Traffic')}</h5>
            ${mailboxStatLink(email, "direction: 'outbound'", c.sent, i18n.th('Sent'), 'dir-out')}
            ${mailboxStatLink(email, "direction: 'inbound'", c.received, i18n.th('Received'), 'dir-in')}
            ${mailboxStatLink(email, "direction: 'internal'", c.internal, i18n.th('Internal'), 'dir-int')}</div>
        <div class="ui-ms-group"><h5 class="ui-ms-group-h">${i18n.th('Sent mail')}</h5>
            ${mailboxStatLink(email, "status: 'delivered'", c.delivered, i18n.th('Delivered'), 'ok')}
            ${mailboxStatLink(email, "status: 'deferred'", c.deferred, i18n.th('Deferred'), 'warn')}
            ${mailboxStatLink(email, "status: 'bounced'", c.bounced, i18n.th('Bounced'), 'fail')}
            ${mailboxStatLink(email, "status: 'rejected'", c.rejected, i18n.th('Rejected'), 'fail')}</div>
    </div>`;
}

function toggleMailboxAlias(row, address) {
    const open = !row.classList.contains('is-open');
    row.classList.toggle('is-open', open);
    row.querySelector('.ui-ms-alias-chev')?.setAttribute('aria-expanded', String(open));
    if (open) mailboxStatsCache.openAliases.add(address);
    else mailboxStatsCache.openAliases.delete(address);
}

function mailboxIsShared(mb) {
    return String((mb.attributes || {}).shared ?? '0').trim() === '1';
}

function mailboxStateTags(mb) {
    return (!mb.active ? uiTag(i18n.t('Inactive'), 'fail')
        : mb.login_disabled ? `<span class="ui-tag ui-tag-warn" title="${i18n.th('mailcow does not let it sign in. Mail is still delivered to it.')}">${i18n.th('Login disabled')}</span>` : '')
        + (mailboxIsShared(mb) ? ` <span class="ui-tag ui-tag-info" title="${i18n.th('A shared mailbox: people open it from their own mailbox, it has no login of its own')}">${i18n.th('Shared')}</span>` : '');
}

function mailboxServices(mb) {
    const at = mb.attributes || {};
    const shared = mailboxIsShared(mb);
    const services = [
        ['IMAP', at.imap_access === '1', shared ? undefined : mb.last_imap_login],
        ['POP3', at.pop3_access === '1', shared ? undefined : mb.last_pop3_login],
        ['SMTP', at.smtp_access === '1', shared ? undefined : mb.last_smtp_login],
        ['Sieve', at.sieve_access === '1'],
        ['TLS', at.tls_enforce_in === '1' || at.tls_enforce_out === '1'],
    ];
    return `<span class="ui-ms-svcs">${services.map(([label, on, last]) => {
        const name = label === 'TLS' ? i18n.t('TLS enforced') : label;
        const tip = last === undefined ? (on ? i18n.t('{0}: on', name) : i18n.t('{0}: off', name))
            : last ? (on ? i18n.t('{0}: on, last login {1}', name, formatTime(last)) : i18n.t('{0}: off, last login {1}', name, formatTime(last)))
                : (on ? i18n.t('{0}: on, last login never', name) : i18n.t('{0}: off, last login never', name));
        return `<span class="ui-ms-svc${on ? ' is-on' : ''}" title="${escapeHtml(tip)}"><i></i>${label}</span>`;
    }).join('')}</span>`;
}

function mailboxSparkline(mb) {
    const act = mb.activity || { sent: [], received: [] };
    const totals = act.sent.map((s, i) => s + (act.received[i] || 0));
    const sum = totals.reduce((a, b) => a + b, 0);
    const w = 96, h = 24, n = totals.length;
    const max = Math.max(1, ...totals);
    const pts = totals.map((v, i) => `${n > 1 ? (i / (n - 1) * w).toFixed(1) : w / 2},${(h - 2 - v / max * (h - 4)).toFixed(1)}`).join(' ');
    const label = i18n.t('Activity of {0}: {1} messages. Open the chart', mailboxKey(mb), sum.toLocaleString());
    return `<button type="button" class="ui-ms-spark${sum ? '' : ' is-empty'}" onclick="event.stopPropagation(); openMailboxActivity('${escapeJsArg(mailboxKey(mb))}')" aria-label="${escapeHtml(label)}" title="${escapeHtml(label)}">
        <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">${n ? `<polygon points="0,${h} ${pts} ${w},${h}"></polygon><polyline points="${pts}"></polyline>` : ''}</svg></button>`;
}

function mailboxActivityParts(bucket, unit) {
    if (unit !== 'hour') return [formatDayKey(bucket, { year: false })];
    return [formatDayMonth(bucket), formatClock(bucket)];
}

function mailboxActivityLabel(bucket, unit) {
    return mailboxActivityParts(bucket, unit).join(', ');
}

function mailboxBusiestHtml(bucket, unit) {
    return mailboxActivityParts(bucket, unit).map(part => `<span>${escapeHtml(part)}</span>`).join(', ');
}

function openMailboxActivity(username) {
    const mb = (mailboxStatsCache.mailboxes || []).find(m => mailboxKey(m) === username);
    if (!mb) return;
    const unit = mailboxStatsCache.activityUnit || 'day';
    const buckets = mailboxStatsCache.activityBuckets || [];
    const act = mb.activity || { sent: [], received: [] };
    const totals = buckets.map((_, i) => (act.sent[i] || 0) + (act.received[i] || 0));
    const top = Math.ceil(Math.max(4, ...totals) / 4) * 4;
    let busiest = null;
    totals.forEach((v, i) => { if (v > 0 && (busiest === null || v > totals[busiest])) busiest = i; });
    const range = document.getElementById('date-range-label')?.textContent || '';
    const limited = userIsLimited();
    document.getElementById('mailbox-activity-title').textContent = mailboxKey(mb);
    document.getElementById('mailbox-activity-content').innerHTML = `
        <p class="ui-muted ui-aa-sub">${mb.name ? `${escapeHtml(mb.name)} · ` : ''}${limited ? escapeHtml(range) : i18n.th('{0}, aliases included', range)}</p>
        <div class="ui-aa-strip">
            <div><small>${i18n.th('Sent')}</small><b>${(limited ? mb.sent || 0 : mb.combined_sent).toLocaleString()}</b></div>
            <div><small>${i18n.th('Received')}</small><b>${(limited ? mb.received || 0 : mb.combined_received).toLocaleString()}</b></div>
            ${limited ? '' : `<div><small>${i18n.th('Failed')}</small><b${mb.combined_failure_rate >= 10 ? ' class="ui-text-fail"' : ''}>${mb.combined_failure_rate}%</b></div>`}
            <div class="ui-aa-when"><small>${unit === 'hour' ? i18n.th('Busiest hour') : i18n.th('Busiest day')}</small><b>${busiest === null ? '-' : mailboxBusiestHtml(buckets[busiest], unit)}</b></div>
        </div>
        <section>
            <div class="ui-aa-head"><b>${unit === 'hour' ? i18n.th('Messages per hour') : i18n.th('Messages per day')}</b><span class="ui-muted">${i18n.th('sent and received')}</span></div>
            ${buckets.length ? `<div class="ui-aa-chart">
                <div class="ui-aa-grid">${[top, top * .75, top * .5, top * .25, 0].map(v => `<i><span>${Math.round(v)}</span></i>`).join('')}</div>
                <div class="ui-aa-cols ui-ma-cols">${buckets.map((b, i) => {
                    const sent = act.sent[i] || 0, recv = act.received[i] || 0;
                    const tip = i18n.t('{0}: {1} sent, {2} received', mailboxActivityLabel(b, unit), sent, recv);
                    return `<span class="ui-aa-col" title="${escapeHtml(tip)}"><i class="is-sent" style="height:${sent / top * 100}%"></i><i class="is-recv" style="height:${recv / top * 100}%"></i></span>`;
                }).join('')}</div>
            </div>
            <div class="ui-aa-x"><span>${escapeHtml(mailboxActivityLabel(buckets[0], unit))}</span><span>${escapeHtml(mailboxActivityLabel(buckets[buckets.length - 1], unit))}</span></div>
            <p class="ui-aa-legend"><span><i class="is-sent"></i>${i18n.th('Sent')}</span><span><i class="is-recv"></i>${i18n.th('Received')}</span></p>` : `<p class="ui-empty">${i18n.th('No activity in this range.')}</p>`}
        </section>
        <div class="ui-aa-acts"><button type="button" class="ui-btn" onclick="closeMailboxActivity(); navigateToMessagesWithFilter({ email: '${escapeJsArg(mailboxKey(mb))}', filterType: 'search' })">${i18n.th('Open its messages')}</button></div>`;
    document.getElementById('mailbox-activity-modal').classList.remove('hidden');
}

function closeMailboxActivity() {
    document.getElementById('mailbox-activity-modal').classList.add('hidden');
}

function openAlmostFullMailboxes() {
    document.getElementById('mailbox-stats-search').value = '';
    document.getElementById('mailbox-stats-domain-filter').value = '';
    document.getElementById('mailbox-stats-active-only').checked = true;
    document.getElementById('mailbox-stats-hide-zero').checked = false;
    document.getElementById('mailbox-stats-almost-full').checked = true;
    return navigateTo('mailbox-stats', { sub: 'statistics' });
}

let openMailboxSeq = 0;
async function openMailboxFor(address, { preset = '', startDay = '', endDay = '', onMoved = null } = {}) {
    const wanted = String(address || '').trim().toLowerCase();
    if (!wanted) return false;
    const seq = ++openMailboxSeq;
    if (preset) mailboxStatsShowPreset(preset);
    else if (startDay && endDay) {
        document.getElementById('mailbox-stats-date-range').value = 'custom';
        document.getElementById('mailbox-stats-start-date').value = startDay;
        document.getElementById('mailbox-stats-end-date').value = endDay;
        const label = document.getElementById('date-range-label');
        if (label) label.textContent = `${formatDayKey(startDay)} - ${formatDayKey(endDay)}`;
        updateDatePresetButtons('custom');
    }
    const search = document.getElementById('mailbox-stats-search');
    if (search) search.value = wanted;
    const domain = document.getElementById('mailbox-stats-domain-filter');
    if (domain) domain.value = '';
    const activeOnly = document.getElementById('mailbox-stats-active-only');
    if (activeOnly) activeOnly.checked = false;
    const hideZero = document.getElementById('mailbox-stats-hide-zero');
    if (hideZero) hideZero.checked = false;
    const almostFull = document.getElementById('mailbox-stats-almost-full');
    if (almostFull) almostFull.checked = false;
    if (!(await navigateTo('mailbox-stats', { sub: 'statistics' }))) return false;
    if (typeof onMoved === 'function') onMoved();
    let data = null;
    const asked = mailboxStatsListUrl(1);
    try {
        const response = await authenticatedFetch(`${asked}&username=${encodeURIComponent(wanted)}`);
        if (response.ok) data = await response.json();
    } catch (e) {
        data = null;
    }
    const page = document.getElementById('content-mailbox-stats');
    if (seq !== openMailboxSeq || (typeof currentTab !== 'undefined' && currentTab !== 'mailbox-stats')
        || (page && page.classList.contains('hidden')) || mailboxStatsView !== 'statistics'
        || mailboxStatsListUrl(1) !== asked) return true;
    if (!data) {
        showToast(i18n.t('The mailbox could not be loaded. Try again in a moment.'), 'error');
        return true;
    }
    const mailboxes = Array.isArray(data.mailboxes) ? data.mailboxes : [];
    const mb = mailboxes.find(m => String(mailboxKey(m) || '').toLowerCase() === wanted);
    if (!mb) {
        showToast(i18n.t('This mailbox is not in Mailbox Stats yet. Its statistics are fetched from mailcow every few minutes.'), 'warning');
        return true;
    }
    const cached = mailboxStatsCache.mailboxes || [];
    const at = cached.findIndex(m => mailboxKey(m) === mailboxKey(mb));
    mailboxStatsCache.mailboxes = at < 0 ? [...cached, mb] : cached.map((m, i) => (i === at ? mb : m));
    mailboxStatsCache.activityUnit = data.activity_unit || 'day';
    mailboxStatsCache.activityBuckets = data.activity_buckets || [];
    openMailboxActivity(mailboxKey(mb));
    return true;
}

function mailboxRateLimitLabel(mb) {
    if (!mb.rl_value) return i18n.t('None');
    const frame = mb.rl_frame || 'm';
    const shown = { s: i18n.t('{0}/sec', mb.rl_value), m: i18n.t('{0}/min', mb.rl_value), h: i18n.t('{0}/hour', mb.rl_value), d: i18n.t('{0}/day', mb.rl_value) }[frame];
    return shown || `${mb.rl_value}/${frame}`;
}

function mailboxUsedPercent(mb) {
    if (!mb.quota) return '';
    const percent = mb.percent_in_use || 0;
    const tone = percent >= 95 ? 'ui-text-fail' : percent >= 80 ? 'ui-text-warn' : 'ui-muted';
    return `<span class="${tone}">${percent}%</span>`;
}

function mailboxKey(mb) {
    return mb.username || mb.address;
}

function mailboxCountLabel(n) {
    return userIsLimited() ? uiCountLabel(n, 'address', 'addresses') : uiCountLabel(n, 'mailbox', 'mailboxes');
}

function limitedMailboxRows(mailboxes) {
    const lastLogin = (label, last) => `<div class="ui-md-fact"><span>${i18n.th('Last {0} login', label)}</span><div>${last ? formatTime(last) : i18n.th('Never')}</div></div>`;
    return mailboxes.map((mb, index) => {
        const address = mb.address;
        const alias = mb.kind === 'alias';
        const isExpanded = mailboxStatsCache.expandedMailboxes.has(address);
        const used = alias ? '-' : `${escapeHtml(mb.quota_used_formatted || '-')} ${mailboxUsedPercent(mb)}`;
        return `
            <div class="ui-tr ui-ms-row" data-ms-user="${escapeHtml(address)}" onclick="if (!uiRowHeld(event)) toggleMailboxAccordion('${escapeJsArg(address)}')">
                <div class="ui-td ui-q-who">
                    <div><button type="button" class="ui-row-chev" aria-expanded="${isExpanded}" aria-controls="accordion-content-${index}" aria-label="${i18n.th('Details of {0}', address)}" onclick="event.stopPropagation(); toggleMailboxAccordion('${escapeJsArg(address)}')"><svg id="accordion-icon-${index}" class="ui-domain-chevron" width="14" height="14" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"${isExpanded ? ' style="transform: rotate(90deg)"' : ''}><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path></svg></button>${uiEntity('address', address)} ${alias ? `${uiTag(i18n.t('Alias'), 'info')}${mb.is_catch_all ? ` ${uiTag(i18n.t('catch-all'), 'warn')}` : ''}${mb.active === false ? ` ${uiTag(i18n.t('Inactive'), 'fail')}` : ''}` : mailboxStateTags(mb)}</div>
                    ${mb.name ? `<small class="ui-ms-name">${escapeHtml(mb.name)}</small>` : ''}
                    ${alias ? '' : `<small class="ui-ms-sub">${used}</small>`}
                </div>
                <span class="ui-td ui-ms-spark-cell"><small class="ui-sec-unit">${i18n.th('Activity')} </small>${mailboxSparkline(mb)}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Sent')} </small>${(mb.sent || 0).toLocaleString()}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Received')} </small>${(mb.received || 0).toLocaleString()}</span>
                <span class="ui-td ui-td-end ui-ms-wide"><small class="ui-sec-unit">${i18n.th('Storage')} </small>${used}</span>

                <div id="accordion-content-${index}" class="ui-domain-details${isExpanded ? '' : ' hidden'}" onclick="event.stopPropagation()">
                    ${alias ? '' : `<div class="ui-md-ids">
                        <div class="ui-md-fact ui-md-fact-inline"><span>${i18n.th('Quota')}<span class="ui-ms-wide-only"> ${i18n.th('Used')}</span></span><div>${escapeHtml(mb.quota_used_formatted || '-')} / ${escapeHtml(mb.quota_formatted || '-')}</div><small class="ui-muted">${mb.percent_in_use || 0}%<span class="ui-ms-wide-only"> ${i18n.th('used')}</span></small><small class="ui-muted ui-ms-msgs">${i18n.th('{0} messages', (mb.messages_in_mailbox || 0).toLocaleString())}</small></div>
                        <div class="ui-md-fact ui-ms-msgs-fact"><span>${i18n.th('Messages in Mailbox')}</span><div>${(mb.messages_in_mailbox || 0).toLocaleString()}</div></div>
                        <div class="ui-md-fact"><span>${i18n.th('Rate Limit')}</span><div>${escapeHtml(mailboxRateLimitLabel(mb))}</div></div>
                        ${lastLogin('IMAP', mb.last_imap_login)}${lastLogin('POP3', mb.last_pop3_login)}${lastLogin('SMTP', mb.last_smtp_login)}${mb.last_sogo_login ? lastLogin('SOGo', mb.last_sogo_login) : ''}
                    </div>`}
                    <div class="ui-aa-acts"><button type="button" class="ui-btn ui-btn-sm" onclick="navigateToMessagesWithFilter({ address: '${escapeJsArg(address)}' })">${i18n.th('Open its messages')}</button></div>
                </div>
            </div>`;
    }).join('');
}

function renderMailboxStatsAccordion(mailboxes, page = 1, totalPages = 1, total = 0) {
    const container = document.getElementById('mailbox-stats-list');
    if (!container) return;

    if (mailboxes.length === 0) {
        const bar = document.getElementById('mailbox-stats-search')?.closest('.ui-fbar');
        container.innerHTML = bar && uiFilterBarOn(bar) ? `
            <div class="ui-empty ui-panel">
                <p><b>${i18n.th('No mailboxes match these filters')}</b></p>
                <p><button onclick="resetMailboxStatsFilters()" class="ui-btn ui-btn-sm">${i18n.th('Clear filters')}</button></p>
            </div>` : `<p class="ui-empty ui-panel">${i18n.th('Mailboxes with mail in this period show up here.')}</p>`;
        mailboxStatsWatchMore(false);
        return;
    }

    const hideZero = document.getElementById('mailbox-stats-hide-zero')?.checked ?? true;
    const sum = (mb, key) => (mb.aliases || []).reduce((total, a) => total + (a[key] || 0), 0);
    const lastLogin = (label, last) => `<div class="ui-md-fact"><span>${i18n.th('Last {0} login', label)}</span><div>${last ? formatTime(last) : i18n.th('Never')}</div></div>`;

    let html = userIsLimited() ? `
        <div class="ui-table ui-stack ui-ms-table" style="--ui-cols: minmax(240px, 2.4fr) 112px repeat(2, 90px) 124px; --ui-table-min: 674px" data-sort-handler="mailboxStatsSortBy" data-sort-at="mailbox-stats-search" data-sort-name="${i18n.th('mailboxes')}" data-sort-default="sent_total:desc">
            <div class="ui-tr ui-tr-head"><span data-sort-key="username" data-sort-kind="text"${mailboxStatsSortAttr('username')}>${i18n.th('Mailbox')}</span><span>${i18n.th('Activity')}</span><span class="ui-td-end" data-sort-key="sent_total" data-sort-kind="number"${mailboxStatsSortAttr('sent_total')}>${i18n.th('Sent')}</span><span class="ui-td-end" data-sort-key="received_total" data-sort-kind="number"${mailboxStatsSortAttr('received_total')}>${i18n.th('Received')}</span><span class="ui-td-end" data-sort-key="quota_used" data-sort-kind="number"${mailboxStatsSortAttr('quota_used')}>${i18n.th('Storage')}</span></div>
            ${limitedMailboxRows(mailboxes)}
        </div>` : `
        <div class="ui-table ui-stack ui-ms-table" data-sort-handler="mailboxStatsSortBy" data-sort-at="mailbox-stats-search" data-sort-name="${i18n.th('mailboxes')}" data-sort-default="sent_total:desc">
            <div class="ui-tr ui-tr-head"><span data-sort-key="username" data-sort-kind="text"${mailboxStatsSortAttr('username')}>${i18n.th('Mailbox')}</span><span>${i18n.th('Activity')}</span><span class="ui-td-end" data-sort-key="sent_total" data-sort-kind="number"${mailboxStatsSortAttr('sent_total')}>${i18n.th('Sent')}</span><span class="ui-td-end" data-sort-key="received_total" data-sort-kind="number"${mailboxStatsSortAttr('received_total')}>${i18n.th('Received')}</span><span class="ui-td-end">${i18n.th('Delivered')}</span><span class="ui-td-end" data-sort-key="failure_rate" data-sort-kind="number"${mailboxStatsSortAttr('failure_rate')}>${i18n.th('Failed')}</span><span class="ui-td-end">${i18n.th('Aliases')}</span><span class="ui-td-end" data-sort-key="quota_used" data-sort-kind="number"${mailboxStatsSortAttr('quota_used')}>${i18n.th('Storage')}</span></div>
            ${mailboxes.map((mb, index) => {
        const isExpanded = mailboxStatsCache.expandedMailboxes.has(mb.username);
        const failTone = mb.combined_failure_rate >= 10 ? 'fail' : mb.combined_failure_rate >= 5 ? 'warn' : '';
        const aliases = (mb.aliases || []).filter(a => !hideZero || (a.sent_total || 0) + (a.received_total || 0) > 0);
        const email = mb.username;
        return `
            <div class="ui-tr ui-ms-row" data-ms-user="${escapeHtml(mb.username)}" onclick="if (!uiRowHeld(event)) toggleMailboxAccordion('${escapeJsArg(mb.username)}')">
                <div class="ui-td ui-q-who">
                    <div><button type="button" class="ui-row-chev" aria-expanded="${isExpanded}" aria-controls="accordion-content-${index}" aria-label="${i18n.th('Details of {0}', email)}" onclick="event.stopPropagation(); toggleMailboxAccordion('${escapeJsArg(mb.username)}')"><svg id="accordion-icon-${index}" class="ui-domain-chevron" width="14" height="14" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"${isExpanded ? ' style="transform: rotate(90deg)"' : ''}><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path></svg></button>${uiEntity('address', mb.username)} ${mailboxStateTags(mb)}</div>
                    ${mb.name ? `<small class="ui-ms-name">${escapeHtml(mb.name)}</small>` : ''}
                    <small class="ui-ms-sub">${escapeHtml(mb.quota_used_formatted)} ${mailboxUsedPercent(mb)} · ${escapeHtml(uiCountLabel(mb.alias_count || 0, 'alias', 'aliases'))}</small>
                    ${mailboxServices(mb)}
                </div>
                <span class="ui-td ui-ms-spark-cell"><small class="ui-sec-unit">${i18n.th('Activity')} </small>${mailboxSparkline(mb)}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Sent')} </small>${mb.combined_sent.toLocaleString()}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Received')} </small>${mb.combined_received.toLocaleString()}</span>
                <span class="ui-td ui-td-end"><small class="ui-sec-unit">${i18n.th('Delivered')} </small>${(mb.combined_delivered || 0).toLocaleString()}</span>
                <span class="ui-td ui-td-end${failTone ? ` ui-text-${failTone}` : ''}"><small class="ui-sec-unit">${i18n.th('Failed')} </small>${mb.combined_failure_rate}%</span>
                <span class="ui-td ui-td-end ui-ms-wide"><small class="ui-sec-unit">${i18n.th('Aliases')} </small>${mb.alias_count || 0}</span>
                <span class="ui-td ui-td-end ui-ms-wide"><small class="ui-sec-unit">${i18n.th('Storage')} </small>${mb.quota_used_formatted} ${mailboxUsedPercent(mb)}</span>

                <div id="accordion-content-${index}" class="ui-domain-details${isExpanded ? '' : ' hidden'}" onclick="event.stopPropagation()">
                    <div class="ui-md-ids">
                        <div class="ui-md-fact ui-md-fact-inline"><span>${i18n.th('Quota')}<span class="ui-ms-wide-only"> ${i18n.th('Used')}</span></span><div>${mb.quota_used_formatted} / ${mb.quota_formatted}</div><small class="ui-muted">${mb.percent_in_use || 0}%<span class="ui-ms-wide-only"> ${i18n.th('used')}</span></small><small class="ui-muted ui-ms-msgs">${i18n.th('{0} messages', (mb.messages_in_mailbox || 0).toLocaleString())}</small></div>
                        <div class="ui-md-fact ui-ms-msgs-fact"><span>${i18n.th('Messages in Mailbox')}</span><div>${(mb.messages_in_mailbox || 0).toLocaleString()}</div></div>
                        <div class="ui-md-fact"><span>${i18n.th('First seen / Last synced')}</span><div title="${i18n.th('When this app first read the mailbox from mailcow')}">${mb.created ? formatTime(mb.created) : i18n.th('N/A')}</div><small class="ui-muted" title="${i18n.th('When this app last read the mailbox from mailcow')}">${mb.modified ? formatTime(mb.modified) : i18n.th('N/A')}</small></div>
                        <div class="ui-md-fact"><span>${i18n.th('Rate Limit')}</span><div>${escapeHtml(mailboxRateLimitLabel(mb))}</div></div>
                        ${mailboxIsShared(mb) ? `<div class="ui-md-fact"><span>${i18n.th('Login')}</span><div>${i18n.th('Shared mailbox, no login of its own')}</div></div>`
                            : lastLogin('IMAP', mb.last_imap_login) + lastLogin('POP3', mb.last_pop3_login) + lastLogin('SMTP', mb.last_smtp_login)
                                + (mb.last_sogo_login ? lastLogin('SOGo', mb.last_sogo_login) : '')}
                    </div>

                    <h4 class="ui-md-h">${i18n.th('Message Statistics')}</h4>
                    ${mailboxCountGroups(email, {
                        sent: mb.combined_sent,
                        received: mb.combined_received,
                        internal: mb.combined_internal,
                        delivered: mb.combined_delivered,
                        deferred: (mb.mailbox_counts?.sent_deferred || 0) + sum(mb, 'sent_deferred'),
                        bounced: (mb.mailbox_counts?.sent_bounced || 0) + sum(mb, 'sent_bounced'),
                        rejected: (mb.mailbox_counts?.sent_rejected || 0) + sum(mb, 'sent_rejected'),
                    })}

                    ${mb.aliases && mb.aliases.length > 0 ? `
                        <h4 class="ui-md-h">${i18n.th('Aliases ({0})', mb.aliases.length)}</h4>
                        <div class="ui-table ui-stack ui-ms-aliases" data-sort-icon="off">
                            <div class="ui-tr ui-tr-head"><span>${i18n.th('Alias')}</span><span class="ui-td-end">${i18n.th('Sent')}</span><span class="ui-td-end">${i18n.th('Received')}</span><span class="ui-td-end">${i18n.th('Internal')}</span><span class="ui-td-end">${i18n.th('Delivered')}</span><span class="ui-td-end">${i18n.th('Deferred')}</span><span class="ui-td-end">${i18n.th('Bounced')}</span><span class="ui-td-end">${i18n.th('Rejected')}</span><span class="ui-td-end">${i18n.th('Fail %')}</span></div>
                            ${aliases.map(alias => {
            const go = (filter, value, label, tone) => `<button type="button" class="ui-td ui-td-end ui-link-cell ui-ms-count${!value ? ' is-zero ui-zero' : tone ? ` ui-text-${tone}` : ''}" onclick="event.stopPropagation(); navigateToMessagesWithFilter({ email: '${escapeJsArg(alias.alias_address)}', filterType: 'search', ${filter} })"><small class="ui-sec-unit">${label} </small>${value || 0}</button>`;
            const open = mailboxStatsCache.openAliases.has(alias.alias_address);
            return `
                            <div class="ui-tr ui-ms-alias${open ? ' is-open' : ''}" onclick="if (!uiRowHeld(event)) toggleMailboxAlias(this, '${escapeJsArg(alias.alias_address)}')">
                                <span class="ui-td ui-ms-alias-name"><button type="button" class="ui-ms-alias-chev" aria-expanded="${open}" aria-label="${i18n.th('All counts of {0}', alias.alias_address)}"><svg class="ui-domain-chevron" width="14" height="14" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"></path></svg></button>${uiEntity('address', alias.alias_address)}
                                    ${alias.is_catch_all ? uiTag(i18n.t('catch-all'), 'warn') : ''}
                                    ${alias.is_domain_alias ? `<span class="ui-tag ui-tag-info" title="${i18n.th('Address on a mailcow alias domain that points at this mailbox')}">${i18n.th('domain alias')}</span>` : ''}
                                    ${!alias.active ? uiTag(i18n.t('inactive'), '') : ''}</span>
                                ${go("direction: 'outbound'", alias.sent_total, i18n.th('Sent'), 'dir-out')}
                                ${go("direction: 'inbound'", alias.received_total, i18n.th('Received'), 'dir-in')}
                                ${go("direction: 'internal'", alias.direction_internal, i18n.th('Internal'), 'dir-int')}
                                ${go("status: 'delivered'", alias.sent_delivered, i18n.th('Delivered'), 'ok')}
                                ${go("status: 'deferred'", alias.sent_deferred, i18n.th('Deferred'), 'warn')}
                                ${go("status: 'bounced'", alias.sent_bounced, i18n.th('Bounced'), 'fail')}
                                ${go("status: 'rejected'", alias.sent_rejected, i18n.th('Rejected'), 'fail')}
                                <span class="ui-td ui-td-end ui-ms-alias-fail${alias.failure_rate >= 5 ? ' ui-text-fail' : ' ui-muted'}"><small class="ui-sec-unit">${i18n.th('Fail')} </small>${alias.failure_rate || 0}%</span>
                                <div class="ui-ms-alias-more" onclick="event.stopPropagation()">${mailboxCountGroups(alias.alias_address, {
                                    sent: alias.sent_total, received: alias.received_total, internal: alias.direction_internal,
                                    delivered: alias.sent_delivered, deferred: alias.sent_deferred, bounced: alias.sent_bounced, rejected: alias.sent_rejected,
                                })}</div>
                            </div>`;
        }).join('')}
                        </div>
                    ` : ''}
                </div>
            </div>`;
    }).join('')}
        </div>`;

    if (page < totalPages) html += `<p id="mailbox-stats-next-page" class="ui-msg-more" aria-live="polite">${i18n.th('Loading more...')}</p>`;
    else if (totalPages > 1) html += `<p class="ui-msg-more">${i18n.th('All {0} shown', mailboxCountLabel(total || mailboxes.length))}</p>`;

    container.innerHTML = html;
    mailboxStatsWatchMore(page < totalPages);
}

function toggleMailboxAccordion(username) {
    const mailboxes = mailboxStatsCache.mailboxes || [];
    const index = mailboxes.findIndex(m => mailboxKey(m) === username);
    if (index === -1) return;

    const content = document.getElementById(`accordion-content-${index}`);
    const icon = document.getElementById(`accordion-icon-${index}`);

    if (content) {
        const isHidden = content.classList.contains('hidden');
        content.classList.toggle('hidden');

        if (isHidden) {
            mailboxStatsCache.expandedMailboxes.add(username);
        } else {
            mailboxStatsCache.expandedMailboxes.delete(username);
        }
        if (icon) icon.style.transform = isHidden ? 'rotate(90deg)' : '';
        icon?.closest('.ui-row-chev')?.setAttribute('aria-expanded', String(isHidden));
    }
}

function mailboxStatsPeriodOpened(now = new Date()) {
    const today = zonedDateString(now);
    const startInput = document.getElementById('date-range-start');
    const endInput = document.getElementById('date-range-end');
    if (startInput && !startInput.value) startInput.value = addDaysToDateString(today, -30);
    if (endInput && !endInput.value) endInput.value = today;
}

function closeDateRangePicker() {
    if (uiPickerIsOpen('mailbox-stats-period')) uiPickerClose('mailbox-stats-period', { returnFocus: true });
}

function selectDatePreset(preset) {
    mailboxStatsShowPreset(preset);
    closeDateRangePicker();
    loadMailboxStats();
}

function mailboxStatsShowPreset(preset) {
    const hiddenInput = document.getElementById('mailbox-stats-date-range');
    if (hiddenInput) hiddenInput.value = preset;

    document.getElementById('mailbox-stats-start-date').value = '';
    document.getElementById('mailbox-stats-end-date').value = '';

    const labelMap = {
        'today': i18n.t('Today'),
        '7days': i18n.t('Last 7 Days'),
        '30days': i18n.t('Last 30 Days'),
        '90days': i18n.t('Last 90 Days')
    };
    const label = document.getElementById('date-range-label');
    if (label) label.textContent = labelMap[preset] || preset;

    updateDatePresetButtons(preset);
}

function updateDatePresetButtons(activePreset) {
    const buttons = document.querySelectorAll('.date-preset-btn');
    buttons.forEach(btn => {
        btn.setAttribute('aria-pressed', btn.getAttribute('data-preset') === activePreset ? 'true' : 'false');
    });
}

function applyCustomDateRange() {
    const startInput = document.getElementById('date-range-start');
    const endInput = document.getElementById('date-range-end');

    if (!startInput?.value || !endInput?.value) {
        showToast(i18n.t('Please select both start and end dates'), 'error');
        return;
    }

    const startDate = new Date(startInput.value);
    const endDate = new Date(endInput.value);

    if (startDate > endDate) {
        showToast(i18n.t('Start date must be before end date'), 'error');
        return;
    }

    const hiddenInput = document.getElementById('mailbox-stats-date-range');
    if (hiddenInput) hiddenInput.value = 'custom';

    document.getElementById('mailbox-stats-start-date').value = startInput.value;
    document.getElementById('mailbox-stats-end-date').value = endInput.value;

    const label = document.getElementById('date-range-label');
    if (label) {
        const startFormatted = formatDayKey(startInput.value);
        const endFormatted = formatDayKey(endInput.value);
        label.textContent = `${startFormatted} - ${endFormatted}`;
    }

    updateDatePresetButtons('custom');

    closeDateRangePicker();
    loadMailboxStats();
}

function applyMailboxStatsFilters() {
    loadMailboxStatsList(1);
}

function resetMailboxStatsFilters() {
    const searchEl = document.getElementById('mailbox-stats-search');
    if (searchEl) searchEl.value = '';

    const dateRangeEl = document.getElementById('mailbox-stats-date-range');
    if (dateRangeEl) dateRangeEl.value = '30days';

    const startDateEl = document.getElementById('mailbox-stats-start-date');
    if (startDateEl) startDateEl.value = '';
    const endDateEl = document.getElementById('mailbox-stats-end-date');
    if (endDateEl) endDateEl.value = '';

    const labelEl = document.getElementById('date-range-label');
    if (labelEl) labelEl.textContent = i18n.t('Last 30 Days');

    updateDatePresetButtons('30days');

    const startInput = document.getElementById('date-range-start');
    const endInput = document.getElementById('date-range-end');
    if (startInput) startInput.value = '';
    if (endInput) endInput.value = '';

    const domainEl = document.getElementById('mailbox-stats-domain-filter');
    if (domainEl) domainEl.value = '';

    const sortEl = document.getElementById('mailbox-stats-sort');
    if (sortEl) sortEl.value = 'sent_total-desc';

    const activeOnlyEl = document.getElementById('mailbox-stats-active-only');
    if (activeOnlyEl) activeOnlyEl.checked = true;

    const hideZeroEl = document.getElementById('mailbox-stats-hide-zero');
    if (hideZeroEl) hideZeroEl.checked = true;

    const almostFullEl = document.getElementById('mailbox-stats-almost-full');
    if (almostFullEl) almostFullEl.checked = false;

    loadMailboxStats();
}

function mailboxStatsSortAttr(key) {
    const [by, order] = (document.getElementById('mailbox-stats-sort')?.value || 'sent_total-desc').split('-');
    return ` aria-sort="${by === key ? (order === 'asc' ? 'ascending' : 'descending') : 'none'}"`;
}

function mailboxStatsSortBy(key, order) {
    const field = document.getElementById('mailbox-stats-sort');
    if (!field) return;
    field.value = `${key}-${order}`;
    applyMailboxStatsFilters();
}
