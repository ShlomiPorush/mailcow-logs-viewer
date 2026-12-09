const consentRequestId = new URLSearchParams(window.location.search).get('request') || '';
let consentDays = null;

function consentEl(id) {
    return document.getElementById(id);
}

function consentShowError(title, text) {
    consentEl('consent-loading').classList.add('hidden');
    consentEl('consent-form').classList.add('hidden');
    consentEl('consent-error-title').textContent = title;
    consentEl('consent-error-text').textContent = text;
    consentEl('consent-error').classList.remove('hidden');
}

async function consentErrorText(response, fallback) {
    try {
        const body = await response.json();
        if (body && typeof body.detail === 'string') return i18n.t(body.detail);
    } catch (e) {}
    return fallback;
}

function consentCheckbox(areaId, kind, label) {
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.className = 'ui-check';
    input.dataset.area = areaId;
    input.dataset.kind = kind;
    input.setAttribute('aria-label', `${kind === 'act' ? i18n.t("Take action") : i18n.t("View")}: ${label}`);
    return input;
}

function consentRenderAreas(areas, preselected) {
    const host = consentEl('consent-areas');
    host.textContent = '';
    const head = document.createElement('div');
    head.className = 'ui-consent-row ui-consent-row-head';
    head.setAttribute('aria-hidden', 'true');
    [i18n.t("Area"), i18n.t("View"), i18n.t("Take action")].forEach(text => {
        const cell = document.createElement('span');
        cell.textContent = text;
        head.appendChild(cell);
    });
    host.appendChild(head);
    areas.forEach(area => {
        const row = document.createElement('div');
        row.className = 'ui-consent-row';
        const text = document.createElement('div');
        text.className = 'ui-consent-area';
        const name = document.createElement('b');
        name.textContent = i18n.t(area.label);
        const what = document.createElement('small');
        what.textContent = i18n.t(area.view);
        text.append(name, what);
        if (area.act) {
            const act = document.createElement('small');
            act.className = 'ui-consent-act-text';
            act.textContent = i18n.t("Actions: ") + i18n.t(area.act);
            text.appendChild(act);
        }
        const view = consentCheckbox(area.id, 'view', i18n.t(area.label));
        view.checked = preselected.includes(area.id);
        const viewCell = document.createElement('label');
        viewCell.className = 'ui-consent-box';
        viewCell.appendChild(view);
        const actCell = document.createElement('label');
        actCell.className = 'ui-consent-box';
        if (area.act) {
            actCell.appendChild(consentCheckbox(area.id, 'act', i18n.t(area.label)));
        } else {
            const none = document.createElement('small');
            none.className = 'ui-muted';
            none.textContent = i18n.t("No actions");
            actCell.appendChild(none);
        }
        row.append(text, viewCell, actCell);
        host.appendChild(row);
    });
    host.addEventListener('change', consentBoxChanged);
}

function consentBoxChanged(event) {
    const box = event.target;
    if (!box.dataset || !box.dataset.area) return;
    const other = consentEl('consent-areas').querySelector(
        `input[data-area="${CSS.escape(box.dataset.area)}"][data-kind="${box.dataset.kind === 'act' ? 'view' : 'act'}"]`);
    if (box.dataset.kind === 'act' && box.checked && other) other.checked = true;
    if (box.dataset.kind === 'view' && !box.checked && other) other.checked = false;
    consentShowActWarning();
}

function consentChosen(kind) {
    return [...consentEl('consent-areas').querySelectorAll(`input[data-kind="${kind}"]:checked`)].map(i => i.dataset.area);
}

function consentShowActWarning() {
    consentEl('consent-act-warning').classList.toggle('hidden', consentChosen('act').length === 0);
}

function consentRenderPeriods(periods, defaultDays) {
    const host = consentEl('consent-periods');
    host.textContent = '';
    consentDays = defaultDays;
    periods.forEach(period => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'ui-chip';
        button.setAttribute('role', 'radio');
        button.textContent = period.days >= 1 && period.days !== 365 && i18n.language() !== 'en'
            ? i18n.count(period.days, 'day', 'days') : i18n.t(period.label);
        button.dataset.days = String(period.days);
        button.setAttribute('aria-checked', String(period.days === defaultDays));
        button.setAttribute('aria-pressed', String(period.days === defaultDays));
        button.tabIndex = period.days === defaultDays ? 0 : -1;
        button.addEventListener('click', () => consentPickPeriod(button));
        button.addEventListener('keydown', consentPeriodKeys);
        host.appendChild(button);
    });
}

function consentPickPeriod(button) {
    consentDays = Number(button.dataset.days);
    consentEl('consent-periods').querySelectorAll('button').forEach(b => {
        const on = b === button;
        b.setAttribute('aria-checked', String(on));
        b.setAttribute('aria-pressed', String(on));
        b.tabIndex = on ? 0 : -1;
    });
}

function consentPeriodKeys(event) {
    const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(event.key in keys)) return;
    event.preventDefault();
    const buttons = [...consentEl('consent-periods').querySelectorAll('button')];
    const next = buttons[(buttons.indexOf(event.currentTarget) + keys[event.key] + buttons.length) % buttons.length];
    consentPickPeriod(next);
    next.focus();
}

function consentRender(data) {
    const client = data.client || {};
    consentEl('consent-app').textContent = data.app_title || 'mailcow Logs Viewer';
    document.title = i18n.t("Connect an agent - {0}", data.app_title || 'mailcow Logs Viewer');
    consentEl('consent-declared').textContent = client.declared_name || i18n.t("Unnamed agent");
    const identity = consentEl('consent-identity');
    identity.textContent = '';
    const byCode = client.kind === 'device' && !!client.user_code;
    consentEl('consent-code').classList.toggle('hidden', !byCode);
    consentEl('consent-code-value').textContent = byCode ? client.user_code : '';
    if (byCode) {
        const tag = document.createElement('span');
        tag.className = 'ui-tag ui-tag-warn';
        tag.textContent = i18n.t("Name supplied by agent");
        const note = document.createElement('span');
        note.textContent = i18n.t(" Allow only if you just started this in your agent and it shows the same code.");
        identity.append(tag, note);
    } else if (client.publisher) {
        const tag = document.createElement('span');
        tag.className = 'ui-tag ui-tag-info';
        tag.textContent = i18n.t("Name from {0}", client.publisher);
        const note = document.createElement('span');
        note.textContent = i18n.t(" The app cannot check which program is asking. Allow only if you just started this connection.");
        identity.append(tag, note);
    } else {
        const tag = document.createElement('span');
        tag.className = 'ui-tag ui-tag-warn';
        tag.textContent = i18n.t("Name supplied by agent");
        const note = document.createElement('span');
        note.textContent = i18n.t(" Any program can use this name. Allow only if you just started this connection.");
        identity.append(tag, note);
    }
    consentEl('consent-redirect').textContent = client.redirect_uri || '';
    consentEl('consent-return').classList.toggle('hidden', !client.redirect_uri);
    consentEl('consent-name').value = client.declared_name || '';
    consentRenderAreas(data.areas || [], data.preselected_views || []);
    consentRenderPeriods(data.periods || [], data.default_days);
    consentEl('consent-footnote').textContent = (data.signed_in_as ? i18n.t("Signed in as {0}. ", data.signed_in_as) : '')
        + i18n.t("Disconnect this agent at any time in Settings → Agents.");
    consentEl('consent-loading').classList.add('hidden');
    consentEl('consent-form').classList.remove('hidden');
    consentShowActWarning();
    // Focus on Allow would let a stray Enter approve the agent
    window.scrollTo(0, 0);
}

async function consentToLogin(response) {
    const here = window.location.pathname + window.location.search;
    window.location.replace(sessionGuardLoginPath(await sessionGuardReasonOf(response), here));
}

async function consentAnswer(allow) {
    const buttons = [consentEl('consent-allow'), consentEl('consent-deny')];
    const error = consentEl('consent-form-error');
    error.classList.add('hidden');
    const payload = { allow };
    if (allow) {
        payload.views = consentChosen('view');
        payload.acts = consentChosen('act');
        payload.name = consentEl('consent-name').value;
        payload.days = consentDays;
        if (!payload.views.length) {
            consentEl('consent-form-error-text').textContent = i18n.t("Select View for at least one area, or choose Deny.");
            error.classList.remove('hidden');
            return;
        }
    }
    buttons.forEach(b => { b.disabled = true; });
    try {
        const response = await fetch(`/api/agents/consent/${encodeURIComponent(consentRequestId)}`, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (response.status === 401) {
            await consentToLogin(response);
            return;
        }
        if (!response.ok) {
            const text = await consentErrorText(response, i18n.t("Could not save your choice. Try again."));
            if (response.status === 400) {
                consentEl('consent-form-error-text').textContent = text;
                error.classList.remove('hidden');
                buttons.forEach(b => { b.disabled = false; });
                return;
            }
            consentShowError(i18n.t("Access request unavailable"), text);
            return;
        }
        const body = await response.json();
        consentEl('consent-form').classList.add('hidden');
        consentEl('consent-done-title').textContent = allow ? i18n.t("Access allowed") : i18n.t("Access denied");
        consentEl('consent-done').classList.remove('hidden');
        if (body.redirect) window.location.replace(body.redirect);
    } catch (e) {
        consentEl('consent-form-error-text').textContent = i18n.t("Could not save your choice. Check your connection and try again.");
        error.classList.remove('hidden');
        buttons.forEach(b => { b.disabled = false; });
    }
}

function consentSetAll(view) {
    consentEl('consent-areas').querySelectorAll('input[type="checkbox"]').forEach(box => {
        box.checked = view && box.dataset.kind === 'view';
    });
    consentShowActWarning();
}

async function consentLoad() {
    consentEl('consent-form').addEventListener('submit', event => { event.preventDefault(); consentAnswer(true); });
    consentEl('consent-deny').addEventListener('click', () => consentAnswer(false));
    consentEl('consent-view-all').addEventListener('click', () => consentSetAll(true));
    consentEl('consent-clear').addEventListener('click', () => consentSetAll(false));
    if (!consentRequestId) {
        consentShowError(i18n.t("No access request"), i18n.t("Start a connection from your agent to request access."));
        return;
    }
    try {
        const response = await fetch(`/api/agents/consent/${encodeURIComponent(consentRequestId)}`, { credentials: 'same-origin' });
        if (response.status === 401) {
            await consentToLogin(response);
            return;
        }
        if (!response.ok) {
            consentShowError(i18n.t("Access request unavailable"),
                await consentErrorText(response, i18n.t("Start a new access request from your agent.")));
            return;
        }
        consentRender(await response.json());
    } catch (e) {
        consentShowError(i18n.t("Could not load the access request"), i18n.t("Check your connection and reload this page."));
    }
}

document.addEventListener('DOMContentLoaded', consentLoad);
