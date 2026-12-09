const RATE_LIMIT_FRAME_LABELS = {
    s: i18n.t('per second'),
    m: i18n.t('per minute'),
    h: i18n.t('per hour'),
    d: i18n.t('per day')
};

function rateLimitFrameText(frame) {
    return RATE_LIMIT_FRAME_LABELS[frame] || i18n.t('per {0}', frame);
}


const RATE_LIMIT_ACTION_BUTTON = 'ui-btn ui-btn-sm';
const RATE_LIMIT_SAVE_BUTTON = 'ui-btn ui-btn-sm ui-btn-primary';

let rateLimitWindowHours = 720;
let rateLimitSenderSearch = '';
let rateLimitConfigSearch = '';
let rateLimitConfigFilter = 'all';
let rateLimitHideUnlimited = false;
let rateLimitEventsData = null;
let rateLimitConfigData = null;
let rateLimitEditing = null;
let rateLimitBulkOpen = false;
let rateLimitBulkValue = '';
let rateLimitBulkFrame = 'h';
let rateLimitSelectedSender = null;
let rateLimitSenderEvents = {};
let rateLimitSenderEventsInFlight = null;
let rateLimitChart = null;


async function loadRateLimits() {
    const loading = document.getElementById('rate-limits-loading');
    const content = document.getElementById('rate-limits-content');

    if (!loading || !content) {
        console.error('Rate Limits elements not found');
        return;
    }

    uiLoadingShow(loading);
    content.classList.add('hidden');
    rateLimitsGen++;
    rateLimitEditing = null;
    rateLimitBulkOpen = false;
    rateLimitSenderEvents = {};
    rateLimitSenderEventsInFlight = null;
    destroyRateLimitChart();

    try {
        const [eventsResponse, limitsResponse] = await Promise.all([
            authenticatedFetch(`/api/rate-limits/events?hours=${rateLimitWindowHours}`),
            authenticatedFetch('/api/rate-limits/limits')
        ]);

        if (!eventsResponse.ok) {
            throw await responseError(eventsResponse);
        }
        if (!limitsResponse.ok) {
            throw await responseError(limitsResponse);
        }

        rateLimitEventsData = await eventsResponse.json();
        if (rateLimitEventsData.hours) rateLimitWindowHours = rateLimitEventsData.hours;
        rateLimitConfigData = await limitsResponse.json();

        loading.classList.add('hidden');
        content.classList.remove('hidden');

        renderRateLimitActivityCard();
        renderRateLimitSendersCard();
        renderRateLimitConfigCard();

    } catch (error) {
        console.error('Failed to load rate limits:', error);
        loading.innerHTML = `
            <div class="ui-empty">
                <p class="ui-text-fail">${i18n.th('Failed to load rate limits')}</p>
                <p>${escapeHtml(uiErrorText(error))}</p>
                <button type="button" onclick="loadRateLimits()" class="ui-btn ui-btn-sm">${i18n.th('Try again')}</button>
            </div>
        `;
    }
}


let rateLimitsGen = 0;

async function refreshRateLimits() {
    const content = document.getElementById('rate-limits-content');
    if (!content) return;
    if (content.classList.contains('hidden') || !rateLimitEventsData) return loadRateLimits();
    const working = () => {
        const active = document.activeElement;
        return rateLimitEditing || rateLimitBulkOpen || uiTextHeld(content)
            || Boolean(active && content.contains(active) && active.matches('input, select, textarea'));
    };
    if (working()) return;
    const gen = rateLimitsGen;
    try {
        const hours = rateLimitWindowHours;
        const [eventsResponse, limitsResponse] = await Promise.all([
            authenticatedFetch(`/api/rate-limits/events?hours=${hours}`, { timeout: PAGE_REFRESH_TIMEOUT }),
            authenticatedFetch('/api/rate-limits/limits', { timeout: PAGE_REFRESH_TIMEOUT })
        ]);
        if (!eventsResponse.ok || !limitsResponse.ok) return;
        const events = await eventsResponse.json();
        const limits = await limitsResponse.json();
        if (gen !== rateLimitsGen || hours !== rateLimitWindowHours || working()) return;
        const eventsChanged = JSON.stringify(events) !== JSON.stringify(rateLimitEventsData);
        const limitsChanged = JSON.stringify(limits) !== JSON.stringify(rateLimitConfigData);
        if (!eventsChanged && !limitsChanged) return;
        rateLimitEventsData = events;
        rateLimitConfigData = limits;
        if (eventsChanged) {
            rateLimitSenderEvents = {};
            rateLimitSenderEventsInFlight = null;
            destroyRateLimitChart();
            renderRateLimitActivityCard();
            renderRateLimitSendersCard();
        }
        if (limitsChanged) renderRateLimitConfigCard();
    } catch (error) {
        console.error('Rate limits refresh failed:', error);
    }
}

async function changeRateLimitWindow(value) {
    const hours = parseInt(value, 10);
    if (!Number.isFinite(hours)) return;
    if (!(await rateLimitsConfirmDrop())) {
        const select = document.getElementById('rate-limit-window');
        if (select) {
            select.value = String(rateLimitWindowHours);
            if (typeof uiFilterBarSync === 'function') uiFilterBarSync();
        }
        return;
    }
    rateLimitWindowHours = hours;
    loadRateLimits();
}


function renderRateLimitBadge(limit) {
    if (!limit || !limit.value) return uiTag(i18n.t('No limit'), '');
    return uiTag(`${limit.value}${limit.frame ? `/${limit.frame}` : ''}`, 'info');
}


function rateLimitCardHead(title, subtitle, tools = '') {
    return `
        <div class="ui-panel-head ui-rl-head">
            <div><h3 class="ui-h2">${escapeHtml(title)}</h3><p class="ui-muted">${escapeHtml(subtitle)}</p></div>
            ${tools ? `<div class="ui-rl-tools">${tools}</div>` : ''}
        </div>`;
}


const RATE_LIMIT_RESET_LOCKED = `<button type="button" class="ui-btn ui-btn-sm" disabled onclick="event.stopPropagation()"
    title="${i18n.th('Resetting a counter needs the Read-Write API key (MAILCOW_API_KEY_RW)')}">${i18n.th('Reset counter')}</button>`;

function renderRateLimitReadOnlyNotice() {
    const data = rateLimitConfigData || {};
    if (data.rw_key_configured !== false || !userCan('mailboxes', 'write')) return '';
    return `<div class="ui-list-note">${uiLocked(i18n.t('Editing rate limits is locked'),i18n.th('Editing requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()))}</div>`;
}


function renderRateLimitActivityCard() {
    const container = document.getElementById('rate-limits-activity-card');
    if (!container) return;

    const data = rateLimitEventsData || {};
    const hits = data.total_events || 0;
    const senders = data.window_senders || 0;
    const subtitle = hits === 0
        ? i18n.t('No blocked sends in this window')
        : i18n.tn(hits, '{0} blocked send from {1}', '{0} blocked sends from {1}', hits.toLocaleString(),
            i18n.tn(senders, '{0} sender', '{0} senders', senders));

    const offered = data.windows || [24, 168, 720, 2160, 8760];
    const options = [
        { hours: 24, label: i18n.t('Last 24 hours') },
        { hours: 168, label: i18n.t('Last 7 days') },
        { hours: 720, label: i18n.t('Last 30 days') },
        { hours: 2160, label: i18n.t('Last 90 days') },
        { hours: 8760, label: i18n.t('Last year') }
    ].filter(option => offered.includes(option.hours)).map(option => `
        <option value="${option.hours}" ${option.hours === rateLimitWindowHours ? 'selected' : ''}>${escapeHtml(option.label)}</option>
    `).join('');

    const buckets = data.by_bucket || [];
    const hasHits = buckets.some(bucket => (bucket.count || 0) > 0);

    container.innerHTML = `
        <section class="ui-panel">
            ${rateLimitCardHead(i18n.t('Rate limit activity'), subtitle, `
                <select id="rate-limit-window" onchange="changeRateLimitWindow(this.value)" class="ui-select ui-select-auto" aria-label="${i18n.th('Window')}" data-picker-label="${i18n.th('Window')}" data-picker-host="ui-picker-end">
                    ${options}
                </select>`)}
            ${hasHits
            ? '<div class="ui-chart-body"><div class="ui-rl-chart"><canvas id="rate-limits-chart"></canvas></div></div>'
            : `
                <div class="ui-empty">
                    <p><b>${i18n.th('Nobody hit a rate limit in this window')}</b></p>
                    <p>${i18n.th('Widen the window to look further back.')}</p>
                </div>
            `}
        </section>
    `;

    if (hasHits) renderRateLimitChart(buckets, data.bucket === 'hour' ? 'hour' : 'day');
    uiFilterBarSync();
}


function rateLimitBucketLabel(bucket, granularity) {
    if (!bucket) return '';

    if (granularity === 'hour') {
        return formatClock(new Date(bucket), { compact: true });
    }

    return formatDayKey(bucket, { year: false });
}


function rateLimitShortTime(isoString) {
    if (!isoString) return '-';
    return `${formatDayMonth(isoString)}, ${formatClock(isoString)}`;
}


function destroyRateLimitChart() {
    if (rateLimitChart) {
        rateLimitChart.destroy();
        rateLimitChart = null;
    }
}


function renderRateLimitChart(buckets, granularity) {
    const canvas = document.getElementById('rate-limits-chart');
    if (!canvas || typeof Chart === 'undefined') return;

    destroyRateLimitChart();

    const token = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
    const gridColor = token('--ui-line', 'rgba(0,0,0,0.1)');
    const textColor = token('--ui-muted', '#6B736E');
    const barColor = token('--ui-fail', '#C42B1C');

    rateLimitChart = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: buckets.map(bucket => rateLimitBucketLabel(bucket.bucket, granularity)),
            datasets: [{
                label: i18n.t('Blocked sends'),
                data: buckets.map(bucket => bucket.count || 0),
                backgroundColor: barColor,
                borderRadius: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: textColor, maxRotation: 0, autoSkipPadding: 12 }
                },
                y: {
                    beginAtZero: true,
                    grid: { color: gridColor },
                    ticks: { color: textColor, precision: 0 }
                }
            }
        }
    });
}


function rateLimitSenders() {
    const data = rateLimitEventsData || {};
    return (data.by_sender || []).slice()
        .sort((a, b) => (b.last_seen || '').localeCompare(a.last_seen || ''));
}


function renderRateLimitSendersCard() {
    const container = document.getElementById('rate-limits-senders-card');
    if (!container) return;

    const senders = rateLimitSenders();
    if (rateLimitSelectedSender && !senders.some(group => group.user === rateLimitSelectedSender)) {
        rateLimitSelectedSender = null;
    }
    const detailMode = !!rateLimitSelectedSender;

    const header = rateLimitCardHead(i18n.t('Blocked senders'), i18n.t('Mail that mailcow refused because the sender ran out of allowance'),
        senders.length === 0 || detailMode ? '' : `
            <input type="text" value="${escapeHtml(rateLimitSenderSearch)}" placeholder="${i18n.th('Search...')}" aria-label="${i18n.th('Search senders')}"
                oninput="filterRateLimitSenders(this.value)" class="ui-input ui-rl-search">
            <span class="ui-count" data-rl-sender-count>${escapeHtml(uiCountLabel(senders.length, 'sender', 'senders'))}</span>`);

    let body;
    if (senders.length === 0) {
        body = `
            <div class="ui-empty">
                <p><b>${i18n.th('No rate limit hits have been collected')}</b></p>
                <p>${i18n.th('Senders that run out of allowance will show up here.')}</p>
            </div>
        `;
    } else if (detailMode) {
        body = renderRateLimitSenderDetail(senders.find(group => group.user === rateLimitSelectedSender));
    } else {
        body = renderRateLimitSendersTable(senders);
    }

    container.innerHTML = `<section class="ui-panel">${header}${body}</section>`;

    if (!detailMode && senders.length && rateLimitSenderSearch) {
        filterRateLimitSenders(rateLimitSenderSearch);
    }
    if (detailMode) loadRateLimitSenderHistory(rateLimitSelectedSender);
}


function renderRateLimitSendersTable(senders) {
    const canWrite = (!rateLimitConfigData || rateLimitConfigData.rw_key_configured !== false) && userCan('mailboxes', 'write');

    const rows = senders.map(group => {
        const resetButton = !group.last_rl_hash ? ''
            : canWrite ? `
                <button data-acts="mailboxes" type="button"
                    onclick="event.stopPropagation(); resetRateLimitCounterOnce('${escapeJsArg(group.user)}', '${escapeJsArg(group.last_rl_hash)}', this)"
                    class="ui-btn ui-btn-sm ui-btn-primary">
                    ${i18n.th('Reset counter')}
                </button>
            `
            : userCan('mailboxes', 'write') ? RATE_LIMIT_RESET_LOCKED : '';
        return `
            <tr data-rl-sender="${escapeHtml((group.user || '').toLowerCase())}" class="ui-dtable-link" tabindex="0" data-row-open
                onclick="if (!uiRowHeld(event)) selectRateLimitSender('${escapeJsArg(group.user)}')">
                <td class="ui-dtable-wrap">${uiEntity('address', group.user)}</td>
                <td>${uiTag(group.events, 'fail')}</td>
                <td class="ui-nowrap">${uiTime(group.last_seen, formatAgo(group.last_seen), { title: formatTime(group.last_seen) })}</td>
                <td class="hide-mobile">${renderRateLimitBadge(group.current_limit)}</td>
                <td class="hide-mobile" data-sort="${Date.parse(group.last_reset) || ''}">${group.last_reset ? uiTag(i18n.t('Reset {0}', formatAgo(group.last_reset)), 'ok') : ''}</td>
                <td class="ui-td-end ui-nowrap hide-mobile">${resetButton}</td>
            </tr>
        `;
    }).join('');

    return `
        <div class="ui-dtable-scroll">
            <table class="ui-dtable">
                <thead>
                    <tr><th>${i18n.th('Sender')}</th><th>${i18n.th('Hits')}</th><th>${i18n.th('Last hit')}</th><th class="hide-mobile">${i18n.th('Limit')}</th><th class="hide-mobile">${i18n.th('Last reset')}</th><th class="hide-mobile"></th></tr>
                </thead>
                <tbody>
                    ${rows}
                    <tr data-rl-sender-noresults class="hidden">
                        <td colspan="6" class="ui-empty">${i18n.th('No matches')}</td>
                    </tr>
                </tbody>
            </table>
        </div>
    `;
}


function selectRateLimitSender(user) {
    rateLimitSelectedSender = user;
    const cached = rateLimitSenderEvents[user];
    if (cached && cached.failed) delete rateLimitSenderEvents[user];
    renderRateLimitSendersCard();
}


function backToRateLimitSenders() {
    rateLimitSelectedSender = null;
    renderRateLimitSendersCard();
}


function filterRateLimitSenders(query) {
    rateLimitSenderSearch = query || '';
    const card = document.getElementById('rate-limits-senders-card');
    if (!card) return;

    const q = rateLimitSenderSearch.trim().toLowerCase();
    let shown = 0;
    card.querySelectorAll('tbody tr[data-rl-sender]').forEach(tr => {
        const match = !q || (tr.dataset.rlSender || '').includes(q);
        tr.classList.toggle('hidden', !match);
        if (match) shown++;
    });

    const empty = card.querySelector('[data-rl-sender-noresults]');
    if (empty) empty.classList.toggle('hidden', shown !== 0);
    const count = card.querySelector('[data-rl-sender-count]');
    if (count) count.textContent = uiCountLabel(shown, 'sender', 'senders');
}


function renderRateLimitSenderDetail(group) {
    if (!group) return '';

    const canWrite = (!rateLimitConfigData || rateLimitConfigData.rw_key_configured !== false) && userCan('mailboxes', 'write');

    const resetButton = !group.last_rl_hash ? ''
        : canWrite ? `
            <button data-acts="mailboxes" type="button"
                onclick="resetRateLimitCounterOnce('${escapeJsArg(group.user)}', '${escapeJsArg(group.last_rl_hash)}', this)"
                class="ui-btn ui-btn-sm ui-btn-primary">
                ${i18n.th('Reset counter')}
            </button>
        `
        : userCan('mailboxes', 'write') ? RATE_LIMIT_RESET_LOCKED : '';

    const resetBadge = group.last_reset
        ? uiTag(i18n.t('Reset {0}', formatTime(group.last_reset)), 'ok')
        : '';

    return `
        <div class="ui-rl-sender">
            <div>
                <button type="button" onclick="backToRateLimitSenders()" class="ui-btn ui-btn-sm">${i18n.th('← All senders')}</button>
                <p class="ui-dtable-wrap"><b>${uiEntity('address', group.user)}</b></p>
                <p class="ui-muted">${i18n.th('Last hit {0}', formatTime(group.last_seen))}</p>
                <div class="ui-chip-row">
                    ${renderRateLimitBadge(group.current_limit)}
                    ${resetBadge}
                </div>
            </div>
            ${resetButton}
        </div>
        <div data-rl-sender-events>${renderRateLimitSenderEvents(group)}</div>
    `;
}


function renderRateLimitSenderEvents(group) {
    const cached = rateLimitSenderEvents[group.user];
    const loaded = !!(cached && cached.events);
    const rows = loaded ? cached.events : (group.recent || []);

    if (rows.length === 0) {
        return `<p class="ui-empty">${i18n.th('No details were recorded for these hits')}</p>`;
    }

    const total = loaded ? cached.total : (group.events || rows.length);
    const count = loaded && cached.total > rows.length
        ? i18n.t('Showing {0} of {1}', rows.length.toLocaleString(), cached.total.toLocaleString())
        : i18n.tn(total, '{0} refused message', '{0} refused messages', total.toLocaleString());

    let note = '';
    if (total > rows.length) {
        if (cached && cached.failed) {
            note = i18n.t('Showing the latest {0} only - full history failed to load', rows.length);
        } else if (!loaded) {
            note = i18n.t('Loading full history...');
        }
    }

    return `
        <p class="ui-muted ui-rl-note">${escapeHtml(count)}</p>
        <div class="ui-dtable-scroll">
            <table class="ui-dtable">
                <thead>
                    <tr><th>${i18n.th('Time')}</th><th>${i18n.th('Recipient')}</th><th>${i18n.th('Subject')}</th><th class="hide-mobile">${i18n.th('Queue id')}</th></tr>
                </thead>
                <tbody>
                    ${rows.map(renderRateLimitEventRow).join('')}
                </tbody>
            </table>
        </div>
        ${note ? `<p class="ui-muted ui-rl-note">${escapeHtml(note)}</p>` : ''}
    `;
}


async function loadRateLimitSenderHistory(user) {
    if (!user || rateLimitSenderEvents[user] || rateLimitSenderEventsInFlight === user) return;
    rateLimitSenderEventsInFlight = user;

    try {
        const response = await authenticatedFetch(
            `/api/rate-limits/sender-events?user=${encodeURIComponent(user)}`);
        if (!response.ok) {
            throw await responseError(response);
        }
        const data = await response.json();
        const events = data.events || [];
        rateLimitSenderEvents[user] = {
            events: events,
            total: Number.isFinite(data.total) ? data.total : events.length
        };
    } catch (error) {
        console.error('Failed to load the full history of a blocked sender:', error);
        rateLimitSenderEvents[user] = { failed: true };
    } finally {
        if (rateLimitSenderEventsInFlight === user) rateLimitSenderEventsInFlight = null;
    }

    if (rateLimitSelectedSender !== user) return;
    refreshRateLimitSenderEvents(user);
}


function refreshRateLimitSenderEvents(user) {
    const card = document.getElementById('rate-limits-senders-card');
    const area = card && card.querySelector('[data-rl-sender-events]');
    if (!area) return;

    const group = rateLimitSenders().find(entry => entry.user === user);
    if (!group) return;
    area.innerHTML = renderRateLimitSenderEvents(group);
}


function renderRateLimitEventRow(event) {
    const subject = event.subject || '';
    const shortened = subject.length > 70 ? `${subject.slice(0, 70)}...` : subject;

    return `
        <tr>
            <td class="ui-nowrap" data-sort="${Date.parse(event.time) || ''}"><span class="ui-phone-only">${escapeHtml(rateLimitShortTime(event.time))}</span><span class="ui-phone-hide">${escapeHtml(formatTime(event.time))}</span></td>
            <td class="ui-dtable-wrap">${uiEntity('address', event.rcpt)}</td>
            <td>${shortened ? `<span dir="auto">${escapeHtml(shortened)}</span>` : `<span class="ui-muted">${i18n.th('No subject')}</span>`}</td>
            <td class="ui-mono ui-muted ui-nowrap hide-mobile">${copyableText(event.qid)}</td>
        </tr>
    `;
}


function resetRateLimitCounterOnce(user, rlHash, button) {
    return uiOnce(`rate-limit-reset:${user}`, () => resetRateLimitCounter(user, rlHash), button, i18n.t('Resetting...'));
}
async function resetRateLimitCounter(user, rlHash) {
    if (!uiMayAct('mailboxes')) return;
    rateLimitsGen++;
    const confirmed = await showConfirmModal({
        title: i18n.t('Reset rate limit counter'),
        message: i18n.t('Let {0} send again straight away? This clears the counter they are stuck behind. Their limit stays as it is.', user),
        confirmText: i18n.t('Reset counter')
    });
    if (!confirmed) return;

    try {
        const response = await authenticatedFetch('/api/rate-limits/reset', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ rl_hash: rlHash, user: user })
        });

        if (!response.ok) {
            const detail = await response.json().catch(() => ({}));
            showToast(i18n.t('Could not reset the counter: {0}', uiHttpErrorText(response.status, detail)), 'error');
            return;
        }

        showToast(i18n.t('{0} can send again', user), 'success');
        const group = ((rateLimitEventsData || {}).by_sender || [])
            .find(entry => entry.user === user);
        if (group) group.last_reset = new Date().toISOString();
        renderRateLimitSendersCard();
    } catch (error) {
        console.error('Failed to reset rate limit counter:', error);
        showToast(i18n.t('Could not reset the counter: {0}', uiErrorText(error)), 'error');
    }
}


function renderRateLimitConfigCard() {
    const container = document.getElementById('rate-limits-config-card');
    if (!container) return;

    const data = rateLimitConfigData || {};
    const canWrite = data.rw_key_configured !== false && userCan('mailboxes', 'write');

    const rows = (data.domains || []).map(domain => renderRateLimitConfigRow(
        'domain', domain.domain, domain.rl_value, domain.rl_frame, canWrite))
        .concat((data.mailboxes || []).map(mailbox => renderRateLimitConfigRow(
            'mailbox', mailbox.username, mailbox.rl_value, mailbox.rl_frame, canWrite)))
        .join('');

    const chips = [
        { id: 'all', label: i18n.t('All') },
        { id: 'mailbox', label: i18n.t('Mailboxes') },
        { id: 'domain', label: i18n.t('Domains') }
    ].map(chip => `
        <button type="button" onclick="setRateLimitConfigFilter('${chip.id}')" data-rl-chip="${chip.id}"
            class="ui-chip" aria-pressed="${chip.id === rateLimitConfigFilter ? 'true' : 'false'}">${escapeHtml(chip.label)}</button>
    `).join('');

    const domainsError = data.domains_error
        ? `
            <p class="ui-rl-warning">${i18n.th('Domain limits could not be read from mailcow: {0}', data.domains_error)}</p>
        `
        : '';

    const table = `
        <div class="ui-dtable-scroll">
            <table class="ui-dtable">
                <thead>
                    <tr><th class="hide-mobile">${i18n.th('Type')}</th><th>${i18n.th('Name')}</th><th>${i18n.th('Limit')}</th><th></th></tr>
                </thead>
                <tbody>
                    ${rows}
                    <tr data-rl-noresults class="hidden">
                        <td colspan="4" class="ui-empty">${i18n.th('No matches')}</td>
                    </tr>
                </tbody>
            </table>
        </div>
    `;

    const empty = `
        <div class="ui-empty">
            <p><b>${i18n.th('Nothing is limited yet')}</b></p>
            <p>${i18n.th('Mailboxes and domains send without a cap until you set one.')}</p>
        </div>
    `;

    container.innerHTML = `
        <section class="ui-panel">
            ${rateLimitCardHead(i18n.t('Configured limits'), i18n.t('How much each mailbox and domain is allowed to send'), `
                ${chips}
                <label class="ui-check-label"><input type="checkbox" class="ui-check" ${rateLimitHideUnlimited ? 'checked' : ''} onchange="setRateLimitHideUnlimited(this.checked)"> ${i18n.th('Hide no limit')}</label>
                <input type="text" value="${escapeHtml(rateLimitConfigSearch)}" placeholder="${i18n.th('Search...')}" aria-label="${i18n.th('Search limits')}"
                    oninput="filterRateLimitConfigRows(this.value)" class="ui-input ui-rl-search">
                <span class="ui-count" data-rl-config-count></span>
                ${canWrite && rows ? `<button type="button" onclick="toggleRateLimitBulkPanel()" class="${RATE_LIMIT_ACTION_BUTTON}">${i18n.th('Apply to filtered')}</button>` : ''}`)}
            ${renderRateLimitBulkPanel()}
            ${renderRateLimitReadOnlyNotice()}
            ${domainsError}
            ${rows ? table : empty}
        </section>
    `;

    if (rows) applyRateLimitConfigFilters();
}


function setRateLimitConfigFilter(kind) {
    rateLimitConfigFilter = kind;
    const card = document.getElementById('rate-limits-config-card');
    if (!card) return;

    card.querySelectorAll('[data-rl-chip]').forEach(btn => {
        btn.setAttribute('aria-pressed', btn.dataset.rlChip === kind ? 'true' : 'false');
    });
    applyRateLimitConfigFilters();
}


function setRateLimitHideUnlimited(hide) {
    rateLimitHideUnlimited = !!hide;
    applyRateLimitConfigFilters();
}


function filterRateLimitConfigRows(query) {
    rateLimitConfigSearch = query || '';
    applyRateLimitConfigFilters();
}


function applyRateLimitConfigFilters() {
    const card = document.getElementById('rate-limits-config-card');
    if (!card) return;

    let shown = 0;
    card.querySelectorAll('tbody tr[data-rl-name]').forEach(tr => {
        const match = rateLimitConfigMatches(tr.dataset.rlKind, tr.dataset.rlName, tr.dataset.rlLimited === '1');
        tr.classList.toggle('hidden', !match);
        if (match && !tr.hasAttribute('data-rl-editrow')) shown++;
    });

    const empty = card.querySelector('[data-rl-noresults]');
    if (empty) empty.classList.toggle('hidden', shown !== 0);
    const count = card.querySelector('[data-rl-config-count]');
    if (count) count.textContent = uiCountLabel(shown, 'entry', 'entries');

    refreshRateLimitBulkPanel();
}


function rateLimitConfigMatches(kind, name, value) {
    const q = rateLimitConfigSearch.trim().toLowerCase();
    const matchesName = !q || (name || '').toLowerCase().includes(q);
    const matchesKind = rateLimitConfigFilter === 'all' || kind === rateLimitConfigFilter;
    const matchesLimit = !rateLimitHideUnlimited || !!value;
    return matchesName && matchesKind && matchesLimit;
}


function rateLimitFilteredTargets() {
    const data = rateLimitConfigData || {};
    return {
        mailboxes: (data.mailboxes || [])
            .filter(entry => rateLimitConfigMatches('mailbox', entry.username, entry.rl_value))
            .map(entry => entry.username),
        domains: (data.domains || [])
            .filter(entry => rateLimitConfigMatches('domain', entry.domain, entry.rl_value))
            .map(entry => entry.domain)
    };
}


function rateLimitMailboxCount(count) {
    return i18n.tn(count, '{0} mailbox', '{0} mailboxes', count);
}


function rateLimitDomainCount(count) {
    return i18n.tn(count, '{0} domain', '{0} domains', count);
}


function rateLimitBulkScope(mailboxes, domains) {
    if (mailboxes && domains) return i18n.t('{0} and {1}', rateLimitMailboxCount(mailboxes), rateLimitDomainCount(domains));
    if (mailboxes) return rateLimitMailboxCount(mailboxes);
    return domains ? rateLimitDomainCount(domains) : '';
}


function rateLimitBulkCaption(mailboxes, domains) {
    if (!mailboxes && !domains) return i18n.t('Nothing matches the current filter');
    return i18n.t('Set one limit for everything the filter currently shows: {0} and {1}',
        rateLimitMailboxCount(mailboxes), rateLimitDomainCount(domains));
}


function renderRateLimitBulkPanel() {
    const data = rateLimitConfigData || {};
    if (!rateLimitBulkOpen || data.rw_key_configured === false) return '';

    const targets = rateLimitFilteredTargets();
    const nothing = !targets.mailboxes.length && !targets.domains.length;

    const frames = Object.keys(RATE_LIMIT_FRAME_LABELS).map(key => `
        <option value="${key}" ${key === rateLimitBulkFrame ? 'selected' : ''}>${escapeHtml(RATE_LIMIT_FRAME_LABELS[key])}</option>
    `).join('');

    return `
        <div class="ui-rl-form">
            <p data-rl-bulk-caption class="ui-muted">${escapeHtml(rateLimitBulkCaption(targets.mailboxes.length, targets.domains.length))}</p>
            <div class="ui-rl-form-row">
                <label for="rate-limit-bulk-value" class="ui-muted">${i18n.th('Allow')}</label>
                <input id="rate-limit-bulk-value" type="number" min="0" step="1" value="${escapeHtml(rateLimitBulkValue)}"
                    placeholder="${i18n.th('messages')}" oninput="setRateLimitBulkValue(this.value)" class="ui-input ui-rl-number">
                <select id="rate-limit-bulk-frame" onchange="setRateLimitBulkFrame(this.value)" class="ui-select ui-select-auto">
                    ${frames}
                </select>
                <button data-acts="mailboxes" type="button" data-rl-bulk-apply onclick="applyRateLimitBulkOnce(this)" ${nothing ? 'disabled' : ''}
                    class="${RATE_LIMIT_SAVE_BUTTON}">
                    ${i18n.th('Apply')}
                </button>
                <button type="button" onclick="closeRateLimitBulkPanel()" class="${RATE_LIMIT_ACTION_BUTTON}">
                    ${i18n.th('Cancel')}
                </button>
            </div>
        </div>
    `;
}


function refreshRateLimitBulkPanel() {
    const card = document.getElementById('rate-limits-config-card');
    const caption = card && card.querySelector('[data-rl-bulk-caption]');
    if (!caption) return;

    const targets = rateLimitFilteredTargets();
    const nothing = !targets.mailboxes.length && !targets.domains.length;
    caption.textContent = rateLimitBulkCaption(targets.mailboxes.length, targets.domains.length);

    const apply = card.querySelector('[data-rl-bulk-apply]');
    if (apply) apply.disabled = nothing;
}


uiUnsavedRegister('rate-limits', {
    count: () => {
        let n = 0;
        const value = document.getElementById('rate-limit-value');
        const frame = document.getElementById('rate-limit-frame');
        if (rateLimitEditing && value && value.isConnected
            && (value.value !== value.defaultValue || (frame && frame.selectedIndex >= 0 && !frame.options[frame.selectedIndex].defaultSelected))) n++;
        const bulk = document.getElementById('rate-limit-bulk-value');
        if (rateLimitBulkOpen && bulk && bulk.isConnected && bulk.value.trim() !== '') n++;
        return n;
    },
    drop: () => {
        rateLimitEditing = null;
        rateLimitBulkOpen = false;
        rateLimitBulkValue = '';
        if (document.getElementById('rate-limit-value') || document.getElementById('rate-limit-bulk-value')) renderRateLimitConfigCard();
    },
});
function rateLimitsConfirmDrop() {
    return uiConfirmLeave({ route: 'mailbox-stats', params: { sub: 'rate-limits' }, reload: true });
}

function setRateLimitBulkValue(value) {
    rateLimitBulkValue = value || '';
}


function setRateLimitBulkFrame(frame) {
    rateLimitBulkFrame = frame || 'h';
}


async function toggleRateLimitBulkPanel() {
    rateLimitsGen++;
    if (!rateLimitBulkOpen && rateLimitEditing && !(await rateLimitsConfirmDrop())) return;
    rateLimitBulkOpen = !rateLimitBulkOpen;
    if (rateLimitBulkOpen) rateLimitEditing = null;
    renderRateLimitConfigCard();
}


function closeRateLimitBulkPanel() {
    rateLimitBulkOpen = false;
    renderRateLimitConfigCard();
}


function applyRateLimitBulkOnce(button) {
    return uiOnce('rate-limit-bulk', applyRateLimitBulk, button, i18n.t('Applying...'));
}
async function applyRateLimitBulk() {
    if (!uiMayAct('mailboxes')) return;
    rateLimitsGen++;
    const targets = rateLimitFilteredTargets();
    if (!targets.mailboxes.length && !targets.domains.length) return;

    const value = parseInt(rateLimitBulkValue, 10);
    if (!Number.isFinite(value) || value < 0) {
        const field = document.getElementById('rate-limit-bulk-value');
        if (field) uiFieldProblem(field, i18n.t('Enter how many messages to allow, as a whole number.'), field.closest('.ui-rl-form-row'));
        else showToast(i18n.t('Enter how many messages to allow, as a whole number'), 'error');
        return;
    }

    const frame = rateLimitBulkFrame;
    const scope = rateLimitBulkScope(targets.mailboxes.length, targets.domains.length);

    const confirmed = await showConfirmModal({
        title: value === 0 ? i18n.t('Remove rate limits') : i18n.t('Apply rate limit'),
        message: value === 0
            ? i18n.t('Remove the limit from {0}? They will be able to send without a cap.', scope)
            : i18n.t('Set {0} {1} on {2}?', value, rateLimitFrameText(frame), scope),
        confirmText: value === 0 ? i18n.t('Remove limits') : i18n.t('Apply'),
        isDangerous: value === 0
    });
    if (!confirmed) return;

    try {
        const response = await authenticatedFetch('/api/rate-limits/bulk', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                mailboxes: targets.mailboxes,
                domains: targets.domains,
                value: value,
                frame: frame
            })
        });

        if (!response.ok) {
            const detail = await response.json().catch(() => ({}));
            showToast(i18n.t('Could not apply the rate limit: {0}', uiHttpErrorText(response.status, detail)), 'error');
            return;
        }

        const result = await response.json().catch(() => ({}));
        const skipped = (result.skipped || []).map(name => String(name).toLowerCase());
        const untouched = new Set(skipped);
        const applied = names => new Set(names.filter(name => !untouched.has(name.toLowerCase())));
        const mailboxes = applied(targets.mailboxes);
        const domains = applied(targets.domains);

        const newValue = value === 0 ? null : value;
        const newFrame = value === 0 ? null : frame;
        const config = rateLimitConfigData || {};
        (config.mailboxes || []).forEach(entry => {
            if (!mailboxes.has(entry.username)) return;
            entry.rl_value = newValue;
            entry.rl_frame = newFrame;
        });
        (config.domains || []).forEach(entry => {
            if (!domains.has(entry.domain)) return;
            entry.rl_value = newValue;
            entry.rl_frame = newFrame;
        });

        rateLimitBulkOpen = false;
        renderRateLimitConfigCard();

        const senderNames = new Set(Array.from(mailboxes, name => name.toLowerCase()));
        let sendersChanged = false;
        ((rateLimitEventsData || {}).by_sender || []).forEach(group => {
            if (!senderNames.has(group.user)) return;
            group.current_limit = newValue ? { value: newValue, frame: newFrame } : null;
            sendersChanged = true;
        });
        if (sendersChanged) renderRateLimitSendersCard();

        const changed = rateLimitBulkScope(result.mailboxes_updated || 0, result.domains_updated || 0);
        const skippedCount = skipped.length;
        if (!changed) {
            showToast(skippedCount ? i18n.t('Nothing was changed, {0} skipped', skippedCount) : i18n.t('Nothing was changed'), 'warning');
            return;
        }
        showToast(value === 0
            ? (skippedCount ? i18n.t('Limit removed from {0}, {1} skipped', changed, skippedCount) : i18n.t('Limit removed from {0}', changed))
            : (skippedCount ? i18n.t('Limit set on {0}, {1} skipped', changed, skippedCount) : i18n.t('Limit set on {0}', changed)), 'success');
    } catch (error) {
        console.error('Failed to apply the rate limit in bulk:', error);
        showToast(i18n.t('Could not apply the rate limit: {0}', uiErrorText(error)), 'error');
    }
}


function renderRateLimitConfigRow(kind, name, value, frame, canWrite) {
    const editing = rateLimitEditing
        && rateLimitEditing.kind === kind
        && rateLimitEditing.name === name;

    const action = !canWrite
        ? ''
        : (editing
            ? `
                <button type="button" onclick="closeRateLimitEdit()" class="${RATE_LIMIT_ACTION_BUTTON}">
                    ${i18n.th('Cancel')}
                </button>
            `
            : `
                <button type="button" onclick="openRateLimitEdit('${kind}', '${escapeJsArg(name)}')" class="${RATE_LIMIT_ACTION_BUTTON}">
                    ${i18n.th('Edit')}
                </button>
            `);

    const row = `
        <tr data-rl-name="${escapeHtml(name.toLowerCase())}" data-rl-kind="${kind}" data-rl-limited="${value ? '1' : '0'}">
            <td class="hide-mobile">${uiTag(kind === 'domain' ? i18n.t('Domain') : i18n.t('Mailbox'), '')}</td>
            <td class="ui-dtable-wrap">${uiEntity(kind === 'domain' ? 'domain' : 'address', name)}</td>
            <td>${renderRateLimitBadge(value ? { value: value, frame: frame } : null)}</td>
            <td class="ui-td-end ui-nowrap">${action}</td>
        </tr>
    `;

    return editing ? row + renderRateLimitEditForm(kind, name, value, frame) : row;
}


function renderRateLimitEditForm(kind, name, value, frame) {
    const selected = frame || 'h';
    const frames = Object.keys(RATE_LIMIT_FRAME_LABELS).map(key => `
        <option value="${key}" ${key === selected ? 'selected' : ''}>${escapeHtml(RATE_LIMIT_FRAME_LABELS[key])}</option>
    `).join('');

    return `
        <tr data-rl-name="${escapeHtml(name.toLowerCase())}" data-rl-kind="${kind}" data-rl-limited="${value ? '1' : '0'}" data-rl-editrow class="ui-rl-editrow">
            <td colspan="4">
                <div class="ui-rl-form-row">
                    <label for="rate-limit-value" class="ui-muted">${i18n.th('Allow')}</label>
                    <input id="rate-limit-value" type="number" min="0" step="1" value="${value ? escapeHtml(String(value)) : ''}"
                        placeholder="${i18n.th('messages')}" class="ui-input ui-rl-number">
                    <select id="rate-limit-frame" class="ui-select ui-select-auto">
                        ${frames}
                    </select>
                    <button type="button" onclick="saveRateLimitOnce('${kind}', '${escapeJsArg(name)}', this)"
                        class="${RATE_LIMIT_SAVE_BUTTON}">
                        ${i18n.th('Save')}
                    </button>
                    <button type="button" onclick="removeRateLimit('${kind}', '${escapeJsArg(name)}')" class="ui-btn ui-btn-sm ui-btn-danger">
                        ${i18n.th('Remove limit')}
                    </button>
                </div>
            </td>
        </tr>
    `;
}


async function openRateLimitEdit(kind, name) {
    if (!(await rateLimitsConfirmDrop())) return;
    rateLimitsGen++;
    rateLimitEditing = { kind: kind, name: name };
    rateLimitBulkOpen = false;
    renderRateLimitConfigCard();
}


function closeRateLimitEdit() {
    rateLimitEditing = null;
    renderRateLimitConfigCard();
}


function saveRateLimitOnce(kind, name, button) {
    return uiOnce(button || `rate-limit:${kind}:${name}`, () => saveRateLimit(kind, name), button, i18n.t('Saving...'));
}
async function saveRateLimit(kind, name) {
    const valueInput = document.getElementById('rate-limit-value');
    const frameSelect = document.getElementById('rate-limit-frame');
    if (!valueInput || !frameSelect) return;

    const value = parseInt(valueInput.value, 10);
    if (!Number.isFinite(value) || value < 0) {
        uiFieldProblem(valueInput, i18n.t('Enter how many messages to allow, as a whole number.'), valueInput.closest('.ui-rl-form-row'));
        return;
    }

    await submitRateLimit(kind, name, value, frameSelect.value);
}


async function removeRateLimit(kind, name) {
    const confirmed = await showConfirmModal({
        title: i18n.t('Remove rate limit'),
        message: i18n.t('Remove the rate limit on {0}? It will be able to send without a cap.', name),
        confirmText: i18n.t('Remove limit'),
        isDangerous: true
    });
    if (!confirmed) return;

    const frameSelect = document.getElementById('rate-limit-frame');
    await submitRateLimit(kind, name, 0, frameSelect ? frameSelect.value : 'h');
}


async function submitRateLimit(kind, name, value, frame) {
    if (!uiMayAct('mailboxes')) return;
    rateLimitsGen++;
    const url = kind === 'mailbox' ? '/api/rate-limits/mailbox' : '/api/rate-limits/domain';
    const payload = kind === 'mailbox'
        ? { mailbox: name, value: value, frame: frame }
        : { domain: name, value: value, frame: frame };

    try {
        const response = await authenticatedFetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!response.ok) {
            const detail = await response.json().catch(() => ({}));
            showToast(i18n.t('Could not save the rate limit: {0}', uiHttpErrorText(response.status, detail)), 'error');
            return;
        }

        showToast(value === 0
            ? i18n.t('{0} now sends without a limit', name)
            : i18n.t('{0} is limited to {1} {2}', name, value, rateLimitFrameText(frame)), 'success');

        rateLimitEditing = null;

        const newValue = value === 0 ? null : value;
        const newFrame = value === 0 ? null : frame;
        const config = rateLimitConfigData || {};
        const row = kind === 'mailbox'
            ? (config.mailboxes || []).find(entry => entry.username === name)
            : (config.domains || []).find(entry => entry.domain === name);
        if (row) {
            row.rl_value = newValue;
            row.rl_frame = newFrame;
        }
        renderRateLimitConfigCard();

        if (kind === 'mailbox') {
            const group = ((rateLimitEventsData || {}).by_sender || [])
                .find(entry => entry.user === name.toLowerCase());
            if (group) {
                group.current_limit = newValue ? { value: newValue, frame: newFrame } : null;
                renderRateLimitSendersCard();
            }
        }
    } catch (error) {
        console.error('Failed to save rate limit:', error);
        showToast(i18n.t('Could not save the rate limit: {0}', uiErrorText(error)), 'error');
    }
}
