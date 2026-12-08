let alertActivity = null;
let alertActivityRange = '24h';
let alertActivityZoom = null;
let alertActivityPick = null;
let alertActivityGen = 0;
let alertActivityControl = null;
let alertActivityZoomer = null;
let alertActivityOverviewer = null;

async function openAlertActivity(alertId) {
    const modal = document.getElementById('alert-activity-modal');
    const content = document.getElementById('alert-activity-content');
    const gen = ++alertActivityGen;
    if (alertActivityControl) alertActivityControl.abort();
    const control = typeof AbortController === 'function' ? new AbortController() : null;
    alertActivityControl = control;
    alertActivity = null;
    alertActivityZoom = null;
    alertActivityPick = null;
    content.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`;
    document.getElementById('alert-activity-title').textContent = i18n.t('Activity');
    document.getElementById('alert-activity-dismiss')?.classList.add('hidden');
    const openSlot = document.getElementById('alert-activity-open');
    if (openSlot) openSlot.innerHTML = '';
    document.getElementById('alert-activity-foot')?.classList.add('hidden');
    modal.classList.remove('hidden');
    try {
        const response = await authenticatedFetch(`/api/security-alerts/${encodeURIComponent(alertId)}/activity`, control ? { signal: control.signal } : {});
        if (!response.ok) throw await responseError(response);
        const data = await response.json();
        if (gen !== alertActivityGen) return;
        alertActivity = data;
        alertActivityRange = alertActivityIsSentMail(data.alert) ? '7d' : '24h';
        renderAlertActivity();
    } catch (error) {
        if (gen !== alertActivityGen || (error && error.name === 'AbortError')) return;
        content.innerHTML = `<p class="ui-empty">${i18n.th('Could not load the activity: {0}', i18n.markup(escapeHtml(uiSentence(uiErrorText(error)))))}</p>`;
    }
}

function closeAlertActivity() {
    alertActivityGen++;
    if (alertActivityControl) alertActivityControl.abort();
    if (alertActivityZoomer) { alertActivityZoomer.destroy(); alertActivityZoomer = null; }
    if (alertActivityOverviewer) { alertActivityOverviewer.destroy(); alertActivityOverviewer = null; }
    document.getElementById('alert-activity-modal').classList.add('hidden');
}

function alertActivityIsSentMail(alert) {
    return alert.alert_type === 'volume_spike' || alert.alert_type === 'smtp_abuse_block';
}

function setAlertActivityRange(range) {
    alertActivityRange = range;
    alertActivityZoom = null;
    alertActivityPick = null;
    renderAlertActivity();
}

function pickAlertActivityColumn(t) {
    alertActivityPick = t === null || alertActivityPick === t ? null : t;
    renderAlertActivity();
}

function alertActivityQuarters(data) {
    const quarter = data.bucket_minutes * 60000;
    const end = data.data_end ? Date.parse(data.data_end) : null;
    return data.buckets.map(b => {
        const start = Date.parse(b.start);
        return { start, end: end !== null ? Math.min(start + quarter, end) : start + quarter, count: b.count };
    });
}

function alertActivityRangeSpan(data) {
    const q = alertActivityQuarters(data);
    if (!q.length) return null;
    const days = Math.max(1, Number(data.baseline_days) || 7);
    const hours = { '24h': 24, '48h': 48, '7d': 24 * days }[alertActivityRange];
    const to = q[q.length - 1].end;
    const from = Math.max(q[0].start, to - (hours + 2) * 3600000);
    const quarter = data.bucket_minutes * 60000;
    return { from: Math.min(to, q[0].start + Math.ceil((from - q[0].start) / quarter) * quarter), to };
}

function alertActivityColumns(data, span) {
    const keep = alertActivityQuarters(data).filter(q => q.start >= span.from && q.start < span.to);
    const quarterMinutes = data.bucket_minutes;
    if (span.to - span.from <= 48 * 3600000 || !keep.length) {
        return { cols: keep.map(q => ({ start: new Date(q.start), end: new Date(q.end), count: q.count })), minutes: quarterMinutes };
    }
    const days = Math.floor((span.to - span.from) / 86400000);
    const stepHours = Math.max(1, Math.ceil(days / 7));
    const cols = [];
    for (const q of keep) {
        const p = zonedParts(q.start);
        if (!cols.length || (p.minute === 0 && p.second === 0 && p.hour % stepHours === 0)) {
            if (cols.length) cols[cols.length - 1].end = new Date(q.start);
            cols.push({ start: new Date(q.start), count: 0 });
        }
        cols[cols.length - 1].count += q.count;
        cols[cols.length - 1].end = new Date(q.end);
    }
    return { cols, minutes: stepHours * 60 };
}

function alertActivitySpan(minutes) {
    return minutes % 60 ? uiCountLabel(minutes, 'minute', 'minutes') : uiCountLabel(minutes / 60, 'hour', 'hours');
}

function alertActivityChart(data, span) {
    const a = data.alert;
    const spike = a.alert_type === 'volume_spike';
    const sent = alertActivityIsSentMail(a);
    const { cols, minutes } = alertActivityColumns(data, span);
    if (!cols.length) return `<p class="ui-empty">${i18n.th('No counts kept for this time.')}</p>`;
    const at = new Date(a.created_at);
    const from = data.window_minutes ? new Date(at.getTime() - data.window_minutes * 60000) : null;
    const max = Math.max(4, ...cols.map(c => c.count));
    const top = Math.ceil(max / 4) * 4;
    const usualIn = c => (a.baseline_value || 0) * (c.end - c.start) / 3600000;
    const usual = spike ? (a.baseline_value || 0) * minutes / 60 : null;
    const fmt = d => formatTime(d, { seconds: false });
    const tipOf = (c, len) => {
        const when = fmt(c.start);
        if (len === minutes) return sent ? i18n.t('{0}: {1} sent', when, c.count) : i18n.t('{0}: {1} failed logins', when, c.count);
        const span = alertActivitySpan(len);
        return sent ? i18n.t('{0}: {1} sent in {2}', when, c.count, span) : i18n.t('{0}: {1} failed logins in {2}', when, c.count, span);
    };
    const markAt = cols.findIndex(c => at >= c.start && at < c.end);
    const ranges = [['24h', i18n.th('24 hours')], ['48h', i18n.th('2 days')], ['7d', i18n.th('{0} days', String(data.baseline_days))]];
    const per = (hour, hours, mins) => (minutes === 60 ? hour : minutes > 60 ? hours : mins);
    const perLabel = sent
        ? per(i18n.t('Sent per hour'), i18n.t('Sent per {0} hours', minutes / 60), i18n.t('Sent per {0} minutes', minutes))
        : per(i18n.t('Failed logins per hour'), i18n.t('Failed logins per {0} hours', minutes / 60), i18n.t('Failed logins per {0} minutes', minutes));
    const perLegend = sent
        ? per(i18n.t('Sent, per hour'), i18n.t('Sent, per {0} hours', minutes / 60), i18n.t('Sent, per {0} minutes', minutes))
        : per(i18n.t('Failed logins, per hour'), i18n.t('Failed logins, per {0} hours', minutes / 60), i18n.t('Failed logins, per {0} minutes', minutes));
    const zoomed = !!alertActivityZoom;
    const limits = alertActivityLimits(data);
    return `<div class="ui-aa-head"><b>${sent ? i18n.th('Sent messages') : i18n.th('Failed logins')}</b><span class="ui-muted">${sent ? i18n.th('This mailbox') : i18n.th('This username')}</span>
            <span class="ui-seg ui-head-actions" role="group" aria-label="${i18n.th('Period')}">${ranges.map(([k, l]) => `<button type="button" aria-pressed="${!zoomed && alertActivityRange === k}" onclick="setAlertActivityRange('${k}')">${l}</button>`).join('')}</span></div>
        <div class="ui-aa-chart">
            <div class="ui-aa-grid">${[top, top * .75, top * .5, top * .25, 0].map(v => `<i><span>${Math.round(v)}</span></i>`).join('')}</div>
            <div class="ui-aa-cols${alertActivityPick !== null ? ' has-pick' : ''}" role="group" aria-label="${escapeHtml(perLabel)}" data-zoom>${cols.map(c => {
                const inAlert = from && c.end > from && c.start <= at;
                const len = (c.end - c.start) / 60000;
                const tip = tipOf(c, len);
                const norm = usual !== null ? `<b class="ui-aa-norm" style="bottom:${Math.max(usualIn(c) / top * 100, .6)}%"></b>` : '';
                const s = c.start.getTime();
                return `<button type="button" class="ui-aa-col${inAlert ? ' is-alert' : ''}" data-start="${s}" data-end="${c.end.getTime()}" aria-pressed="${alertActivityPick === s}" aria-label="${escapeHtml(tip)}" title="${escapeHtml(tip)}" onclick="pickAlertActivityColumn(${s})"><i style="height:${c.count / top * 100}%"></i>${norm}</button>`;
            }).join('')}</div>
            ${usual !== null ? `<div class="ui-aa-usual" style="bottom:${Math.max(usual / top * 100, .6)}%"><span>${i18n.th('usual: {0} an hour', (a.baseline_value || 0).toFixed(2))}</span></div>` : ''}
            ${markAt >= 0 ? `<div class="ui-aa-mark" style="left:${(markAt + .5) / cols.length * 100}%"><span>${i18n.th('Alert {0}', formatClock(at))}</span></div>` : ''}
            <div class="ui-flow-band hidden" aria-hidden="true"></div>
        </div>
        <div class="ui-aa-x"><span>${escapeHtml(fmt(cols[0].start))}</span><span>${escapeHtml(fmt(cols[cols.length - 1].start))}</span></div>
        <div class="ui-ov" data-zoom role="group" aria-label="${i18n.th('Full timeline and selected period')}"></div>
        <div class="ui-flow-foot">
            <p class="ui-aa-legend"><span><i></i>${escapeHtml(perLegend)}</span>${from ? `<span><i class="is-alert"></i>${i18n.th('The alert\'s {0} minutes', String(data.window_minutes))}</span>` : ''}${usual !== null ? `<span><i class="is-usual"></i>${i18n.th('Usual sending over {0} days', String(data.baseline_days))}</span>` : ''}</p>
            <div class="ui-flow-zoom" role="group" aria-label="${i18n.th('Zoom the chart')}">
                <button type="button" class="ui-icon-btn ui-icon-btn-sm" onclick="alertActivityStep('earlier')" aria-label="${i18n.th('Earlier')}" title="${i18n.th('Earlier')}"${span.from > limits.from ? '' : ' disabled'}>&lsaquo;</button>
                <button type="button" class="ui-icon-btn ui-icon-btn-sm" onclick="alertActivityStep('out')" aria-label="${i18n.th('Zoom out')}" title="${i18n.th('Zoom out')}"${span.to - span.from < limits.to - limits.from ? '' : ' disabled'}>&minus;</button>
                <button type="button" class="ui-icon-btn ui-icon-btn-sm" onclick="alertActivityStep('in')" aria-label="${i18n.th('Zoom in')}" title="${i18n.th('Zoom in (or pinch, drag across columns, Ctrl+wheel)')}"${span.to - span.from > limits.min ? '' : ' disabled'}>+</button>
                <button type="button" class="ui-icon-btn ui-icon-btn-sm" onclick="alertActivityStep('later')" aria-label="${i18n.th('Later')}" title="${i18n.th('Later')}"${span.to < limits.to ? '' : ' disabled'}>&rsaquo;</button>
                <button type="button" class="ui-icon-btn ui-icon-btn-sm${zoomed ? '' : ' is-off'}" onclick="alertActivityStep('reset')" aria-label="${i18n.th('Reset zoom')}" title="${i18n.th('Reset zoom')}"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/></svg></button>
            </div>
        </div>`;
}

function alertActivityLimits(data) {
    const q = alertActivityQuarters(data);
    return q.length ? { from: q[0].start, to: q[q.length - 1].end, min: 3600000 } : { from: 0, to: 1, min: 1 };
}

function alertActivitySnap(data) {
    const l = alertActivityLimits(data);
    const quarter = data.bucket_minutes * 60000;
    return t => {
        const q = Math.max(l.from, Math.min(l.to, l.from + Math.round((t - l.from) / quarter) * quarter));
        return Math.abs(l.to - t) < Math.abs(q - t) ? l.to : q;
    };
}

function alertActivityShow(data, next) {
    const l = alertActivityLimits(data), snap = alertActivitySnap(data);
    let from = snap(next.from), to = snap(next.to);
    if (to - from < l.min) {
        to = Math.min(l.to, snap(from + l.min));
        if (to - from < l.min) {
            const quarter = data.bucket_minutes * 60000;
            from = Math.max(l.from, l.from + Math.floor((to - l.min - l.from) / quarter) * quarter);
        }
    }
    const range = alertActivityRangeSpan(data);
    alertActivityZoom = range && Math.abs(range.from - from) <= 1 && Math.abs(range.to - to) <= 1 ? null : { from, to };
    alertActivityPick = null;
    renderAlertActivity();
}

function alertActivityStep(step) {
    const data = alertActivity;
    if (!data) return;
    if (step === 'reset') { alertActivityZoom = null; alertActivityPick = null; renderAlertActivity(); return; }
    const span = alertActivityZoom || alertActivityRangeSpan(data);
    alertActivityShow(data, uiTimeZoomStep(span, alertActivityLimits(data), step));
}

function alertActivityOverview(data, span) {
    if (alertActivityOverviewer) { alertActivityOverviewer.destroy(); alertActivityOverviewer = null; }
    const strip = document.querySelector('#alert-activity-content .ui-ov');
    const l = alertActivityLimits(data);
    if (!strip || l.to - l.from < l.min) return;
    const cols = alertActivityColumns(data, l).cols;
    const max = Math.max(1, ...cols.map(c => c.count));
    strip.innerHTML = `<div class="ui-ov-bars" aria-hidden="true">${cols.map(c => `<i style="height:${Math.max(6, c.count / max * 100)}%"></i>`).join('')}</div>`;
    const edges = cols.map(c => c.start.getTime()).concat(l.to);
    const fmt = t => formatTime(t, { seconds: false });
    alertActivityOverviewer = uiTimeOverview(strip, {
        limits: () => l,
        span: () => span,
        snap: alertActivitySnap(data),
        step: (t, dir, big) => (big ? t + dir * 86400000
            : dir > 0 ? (edges.find(e => e > t + 1) ?? l.to) : ([...edges].reverse().find(e => e < t - 1) ?? l.from)),
        label: fmt,
        change: next => alertActivityShow(data, next),
    });
}

function alertActivityList(title, rows, total, tone) {
    if (!rows.length) return '';
    return `<div class="ui-aa-box"><h4>${escapeHtml(title)}</h4>${rows.map(r => `<div class="ui-aa-row"><span title="${escapeHtml(r.name)}">${uiEntity('auto', r.name, { plain: true })}</span>
        <span class="ui-aa-bar"><i style="width:${total ? r.count / total * 100 : 0}%;${tone ? `background:var(--ui-${tone(r.name)})` : ''}"></i></span><b>${Number(r.count).toLocaleString()}</b></div>`).join('')}</div>`;
}

function attentionAlertAdvice(a) {
    if (a.alert_type === 'volume_spike') return i18n.t('Review recent sent messages. If you do not recognize them, reset the mailbox password.');
    if (a.alert_type === 'auth_failure_burst') return i18n.t('Check mail apps for an old password. If the attempts are unfamiliar, reset the account password and consider blocking the source addresses.');
    if (a.alert_type === 'smtp_abuse_block') {
        const revoked = 'app_passwords_revoked' in a ? [null, a.app_passwords_revoked]
            : String(a.detail || '').match(/App passwords revoked: (\d+)/);
        return revoked && Number(revoked[1]) > 0
            ? i18n.t('Review recent messages and reset the mailbox password. Then re-enable sending in Security > Settings > Outgoing spam and reconnect mail apps with new app passwords.')
            : i18n.t('Review recent messages and reset the mailbox password. Then re-enable sending in Security > Settings > Outgoing spam.');
    }
    return '';
}

function renderAlertActivity() {
    const data = alertActivity;
    const content = document.getElementById('alert-activity-content');
    if (!data || !content) return;
    const a = data.alert;
    const spike = a.alert_type === 'volume_spike';
    const sent = alertActivityIsSentMail(a);
    const at = new Date(a.created_at);
    const around = data.around;
    const lead = data.window_minutes ?? Math.round((at - new Date(around.from)) / 60000);
    const from = new Date(at.getTime() - lead * 60000);
    const before = data.buckets.filter(b => new Date(b.start) < from).reduce((s, b) => s + b.count, 0);
    const critical = a.severity === 'critical';
    document.getElementById('alert-activity-title').innerHTML = `<span class="ui-tag ${critical ? 'ui-tag-fail' : 'ui-tag-warn'}">${escapeHtml((a.severity || 'warning').toUpperCase())}</span> ${escapeHtml(a.subject || '')}`;
    const dismiss = document.getElementById('alert-activity-dismiss');
    if (dismiss) {
        dismiss.classList.toggle('hidden', !!a.acknowledged);
        dismiss.onclick = () => { closeAlertActivity(); acknowledgeSecurityAlert(Number(a.id)); };
    }
    const results = { delivered: 'ok', sent: 'ok', deferred: 'warn', bounced: 'fail', rejected: 'fail', expired: 'fail', discarded: 'fail' };
    const unknown = data.window_minutes == null;
    const figures = sent && unknown ? [
        [spike ? i18n.t('Counted for the alert') : i18n.t('Counted for the block'), (a.metric_value || 0).toLocaleString(), true],
        [i18n.t('Counting period'), i18n.t('Unknown')],
        spike ? [i18n.t('Usual messages per hour ({0} days)', data.baseline_days), (a.baseline_value || 0).toFixed(2)]
            : [i18n.t('Message limit'), (a.baseline_value || 0).toLocaleString()],
        [i18n.t('Sent in the {0} days before', data.baseline_days), before.toLocaleString()]
    ] : unknown ? [
        [i18n.t('Counted for the alert'), (a.metric_value || 0).toLocaleString(), true],
        [i18n.t('Counting period'), i18n.t('Unknown')],
        [i18n.t('Failed login threshold'), (a.baseline_value || 0).toLocaleString()],
        [i18n.t('Failed in the {0} days before', data.baseline_days), before.toLocaleString()]
    ] : sent ? [
        [i18n.t('Sent in the alert\'s {0} minutes', data.window_minutes), (a.metric_value || 0).toLocaleString(), true],
        [i18n.t('Equivalent messages per hour'), Math.round((a.metric_value || 0) * 60 / data.window_minutes).toLocaleString(), true],
        spike ? [i18n.t('Usual messages per hour ({0} days)', data.baseline_days), (a.baseline_value || 0).toFixed(2)]
            : [i18n.t('Message limit per {0} minutes', data.window_minutes), (a.baseline_value || 0).toLocaleString()],
        [i18n.t('Sent in the {0} days before', data.baseline_days), before.toLocaleString()]
    ] : [
        [i18n.t('Failed logins in {0} minutes', data.window_minutes), (a.metric_value || 0).toLocaleString(), true],
        [i18n.t('Failed login threshold'), (a.baseline_value || 0).toLocaleString()],
        [i18n.t('Source IPs'), (around.address_count ?? (around.addresses || []).length).toLocaleString()],
        [i18n.t('Failed in the {0} days before', data.baseline_days), before.toLocaleString()]
    ];
    const span = alertActivityZoom || alertActivityRangeSpan(data) || { from: 0, to: 1 };
    const cols = alertActivityColumns(data, span).cols;
    const picked = alertActivityPick === null ? null : cols.find(c => c.start.getTime() === alertActivityPick);
    if (!picked) alertActivityPick = null;
    const pickedSpan = picked ? i18n.markup(escapeHtml(mailFlowSpan(picked.start.getTime(), picked.end.getTime()))) : null;
    const pickedCount = picked ? i18n.markup(`<b>${picked.count.toLocaleString()}</b>`) : null;
    const pickedLine = picked ? `<p class="ui-aa-picked">${sent ? i18n.th('{0}: {1} sent', pickedSpan, pickedCount) : i18n.th('{0}: {1} failed logins', pickedSpan, pickedCount)} <button type="button" class="ui-more" onclick="pickAlertActivityColumn(null)">${i18n.th('Clear')}</button></p>` : '';
    if (alertActivityZoomer) { alertActivityZoomer.destroy(); alertActivityZoomer = null; }
    uiRedrawKeepingFocus(content, () => { content.innerHTML = `
        <p class="ui-muted ui-aa-sub">${escapeHtml(a.title)} · ${escapeHtml(formatTime(a.created_at))}</p>
        ${attentionAlertAdvice(a) ? `<p class="ui-aa-advice">${escapeHtml(attentionAlertAdvice(a))}</p>` : ''}
        <div class="ui-aa-strip">${figures.map(([label, value, bad]) => `<div><small>${escapeHtml(label)}</small><b${bad ? ' class="ui-text-fail"' : ''}>${escapeHtml(value)}</b></div>`).join('')}</div>
        <section>${alertActivityChart(data, span)}${pickedLine}</section>
        <section><div class="ui-aa-head"><b>${i18n.th('Around the alert')}</b><span class="ui-muted">${i18n.th('{0}, from {1} minutes before it to an hour after', i18n.markup(sent ? escapeHtml(uiCountLabel(around.total, 'message', 'messages')) : escapeHtml(uiCountLabel(around.total, 'failed login', 'failed logins'))), i18n.markup(escapeHtml(String(lead))))}</span></div>
            ${around.total ? `<div class="ui-aa-two">${sent
                ? alertActivityList(i18n.t('Recipient domains'), around.recipient_domains, around.total) + alertActivityList(i18n.t('Delivery results'), around.results, around.total, n => results[n] || 'muted')
                    + `<div class="ui-aa-box ui-aa-wide"><h4>${i18n.th('Subjects')}</h4>${around.subjects.map(s => `<div class="ui-aa-subj"><span title="${escapeHtml(s.name)}" dir="auto">${escapeHtml(s.name)}</span><small>${escapeHtml(uiCountLabel(s.count, 'message', 'messages'))}</small></div>`).join('')}</div>`
                : alertActivityList(i18n.t('Source IPs'), around.addresses, around.total) + alertActivityList(i18n.t('Countries'), around.countries, around.total) + alertActivityList(i18n.t('Networks'), around.networks, around.total)}</div>`
            : `<p class="ui-empty">${i18n.th('No log entries around this alert; older logs may have been deleted.')}</p>`}</section>
        <p class="ui-muted ui-aa-note">${sent
            ? i18n.th('Spam from a compromised mailbox usually goes to many unrelated domains with the same few subjects.')
            : i18n.th('Many IPs trying one username point to a spread-out attack. One IP may be a single device with an old password.')}</p>
`;
        alertActivityOverview(data, span); });
    document.getElementById('alert-activity-foot')?.classList.remove('hidden');
    const open = document.getElementById('alert-activity-open');
    if (open) uiRedrawKeepingFocus(open, () => {
        open.innerHTML = sent ? `<button type="button" class="ui-btn ui-btn-primary" onclick="openAlertActivityMessages()">${picked ? i18n.th('Open selected period in Messages') : i18n.th('Open in Messages')}</button>`
            : `<button type="button" class="ui-btn ui-btn-primary" onclick="closeAlertActivity(); openAlertSecurityEvents('${escapeJsArg(a.subject)}')">${i18n.th('Open in Security')}</button>`;
    });
    const box = content.querySelector('.ui-aa-cols');
    const chart = content.querySelector('.ui-aa-chart');
    const band = content.querySelector('.ui-flow-band');
    if (box) {
        let previewing = false;
        alertActivityZoomer = uiTimeZoom(box, {
            bars: () => [...box.querySelectorAll('.ui-aa-col')],
            span: () => span,
            limits: () => alertActivityLimits(data),
            preview: (next, kind) => {
                previewing = true;
                if (kind === 'select') {
                    const r = chart.getBoundingClientRect();
                    band.classList.remove('hidden');
                    band.style.left = `${next.x1 - r.left}px`;
                    band.style.width = `${next.x2 - next.x1}px`;
                    return;
                }
                const len = span.to - span.from, k = len / (next.to - next.from);
                box.style.transformOrigin = '0 0';
                box.style.transform = `translateX(${-(next.from - span.from) / len * box.clientWidth * k}px) scaleX(${k})`;
            },
            change: next => {
                previewing = false;
                alertActivityShow(data, next);
            },
            cancel: () => { previewing = false; box.style.transform = ''; band.classList.add('hidden'); },
        });
    }
}

function openAlertActivityMessages() {
    const data = alertActivity;
    if (!data) return;
    const a = data.alert;
    const span = alertActivityZoom || alertActivityRangeSpan(data);
    const picked = alertActivityPick === null || !span ? null : alertActivityColumns(data, span).cols.find(c => c.start.getTime() === alertActivityPick);
    const start = picked ? picked.start.toISOString() : data.around.from;
    const lastBucket = data.buckets[data.buckets.length - 1];
    const atDataEnd = picked && data.data_end && lastBucket && lastBucket.partial
        && picked.end.getTime() === Date.parse(data.data_end);
    const endInclusive = !picked ? data.around.to
        : atDataEnd ? data.data_end : new Date(picked.end.getTime() - 1).toISOString().replace('Z', '999Z');
    closeAlertActivity();
    openMessagesRange({ start, endInclusive, user: a.subject || '' });
}

async function openAlertSecurityEvents(username) {
    ['netfilter-filter-ip', 'netfilter-filter-action', 'netfilter-filter-country'].forEach(id => {
        const field = document.getElementById(id);
        if (field) field.value = '';
    });
    const field = document.getElementById('netfilter-filter-username');
    if (field) field.value = username;
    setNetfilterFilters({ ip: '', username, action: '', country_code: '' });
    currentPage.netfilter = 1;
    const page = document.getElementById('content-netfilter');
    const already = !!page && !page.classList.contains('hidden');
    if (!(await navigateTo('netfilter', { sub: 'events' }))) return;
    if (already) loadNetfilterLogs(1);
}
