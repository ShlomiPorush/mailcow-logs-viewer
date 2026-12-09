let agentsData = null;
const agentsOpenActivity = new Set();

function agentsProblemText(problem) {
    const form = !!document.querySelector('[data-tab-extra="agents"]');
    switch (problem) {
        case 'off': return form ? '' : i18n.th('Agent access is off. Set {0} in {1}.', i18n.markup('<code>AGENT_ACCESS_ENABLED=true</code>'), i18n.markup('<code>.env</code>'));
        case 'no_sign_in': return form ? '' : i18n.th('Agent access needs sign-in. Turn on Basic Auth or OAuth2 in Settings > Authentication.');
        case 'no_url': return form ? i18n.th('Fill in {0} above.', i18n.markup(`<strong>${i18n.th('App URL')}</strong>`))
            : i18n.th('The app URL is missing. Set {0} in {1} to the address agents use to reach this app.', i18n.markup('<code>AGENT_ACCESS_URL</code>'), i18n.markup('<code>.env</code>'));
        case 'bad_url': return i18n.th('Use an HTTPS app URL without a path, such as {0}. HTTP works only on {1}, for a local test.', i18n.markup('<code>https://logs.example.com</code>'), i18n.markup('<code>localhost</code>'));
        default: return i18n.th('Agent access is not available. Check Settings > Agents.');
    }
}

const AGENTS_END_REASONS = {
    disconnected: i18n.t('Disconnected'),
    sign_in_changed: i18n.t('Disconnected after sign-in settings changed'),
    code_reused: i18n.t('Disconnected after its sign-in code was used twice'),
    refresh_reused: i18n.t('Disconnected after an old token was used again'),
    revoked_by_agent: i18n.t('Disconnected by the agent'),
    expired: i18n.t('Access expired'),
};

async function loadAgentsPanel() {
    const panel = document.getElementById('agents-panel');
    if (!panel) return;
    try {
        const response = await authenticatedFetch('/api/agents');
        if (!response.ok) throw await responseError(response);
        agentsData = await response.json();
        renderAgentsPanel();
    } catch (e) {
        console.error('Agents error:', e);
        panel.innerHTML = `<section class="ui-panel ui-set-channels"><p class="ui-empty ui-text-fail">${i18n.th('Could not load agents: {0}', i18n.markup(escapeHtml(uiSentence(uiErrorText(e)))))}${uiRetryButton('loadAgentsPanel()')}</p></section>`;
    }
}

function agentsAreaChips(areas) {
    const labels = {};
    (agentsData.areas || []).forEach(a => { labels[a.id] = a.label; });
    const entries = Object.entries(areas || {});
    if (!entries.length) return `<span class="ui-muted">${i18n.th('No access')}</span>`;
    const acts = entries.filter(([, mode]) => mode === 'act');
    const views = entries.filter(([, mode]) => mode !== 'act');
    const chips = acts.map(([id]) => uiTag(i18n.t('{0}: Take action', labels[id] || id), 'warn'));
    if (views.length && entries.length === (agentsData.areas || []).length) {
        chips.push(uiTag(acts.length ? i18n.t('All other areas: View only') : i18n.t('All areas: View only'), ''));
    } else {
        views.forEach(([id]) => chips.push(uiTag(i18n.t('{0}: View only', labels[id] || id), '')));
    }
    return chips.join(' ');
}

function agentsWhen(iso) {
    return iso ? uiTime(iso, formatTime(iso, { seconds: false })) : `<span class="ui-muted">${i18n.th('never')}</span>`;
}

function agentsIdentity(agent) {
    const declared = agent.declared_name && agent.declared_name !== agent.name
        ? ` <span class="ui-muted">${i18n.th('(Agent name: {0})', i18n.markup(escapeHtml(agent.declared_name)))}</span>` : '';
    const who = agent.publisher
        ? `<span title="${escapeHtml(i18n.t('Details from {0}', agent.publisher))}">${uiTag(agent.publisher, 'info')}</span>`
        : '';
    return `${who}${declared}`;
}

function agentsRow(agent) {
    const connected = agent.state === 'connected';
    const kind = agent.kind === 'device' ? i18n.t('Skill') : 'MCP';
    const facts = connected
        ? (agent.approved_by
            ? i18n.th('{0} · Allowed {1} by {2} · expires {3} · last used {4}', kind, i18n.markup(agentsWhen(agent.created_at)), i18n.markup(escapeHtml(agent.approved_by)), i18n.markup(agentsWhen(agent.expires_at)), i18n.markup(agentsWhen(agent.last_used_at)))
            : i18n.th('{0} · Allowed {1} · expires {2} · last used {3}', kind, i18n.markup(agentsWhen(agent.created_at)), i18n.markup(agentsWhen(agent.expires_at)), i18n.markup(agentsWhen(agent.last_used_at))))
        : `${escapeHtml(AGENTS_END_REASONS[agent.end_reason] || i18n.t('Access ended'))} ${agentsWhen(agent.ended_at)}`;
    const open = agentsOpenActivity.has(agent.id);
    return `
        <div class="ui-channel ui-agent${connected ? '' : ' is-off'}">
            <svg class="ui-channel-icon" width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="8" width="14" height="11" rx="3" stroke-width="2"></rect><path stroke-linecap="round" stroke-width="2" d="M12 4v4M9 13h.01M15 13h.01M2 13v2M22 13v2"></path></svg>
            <div class="ui-q-who">
                <div class="ui-agent-title"><b>${escapeHtml(agent.name)}</b> ${agentsIdentity(agent)} ${agentsAreaChips(agent.areas)}</div>
                <small>${facts}</small>
            </div>
            <div class="ui-row-actions">
                <button type="button" onclick="toggleAgentActivity(${Number(agent.id)})" class="ui-btn ui-btn-sm" aria-expanded="${open}" aria-controls="agent-activity-${Number(agent.id)}">${i18n.th('Activity')}</button>
                ${connected ? `<button type="button" onclick="editAgentAccess(${Number(agent.id)})" class="ui-btn ui-btn-sm">${i18n.th('Edit')}</button>
                <button type="button" onclick="disconnectAgent(${Number(agent.id)})" class="ui-btn ui-btn-sm ui-btn-danger">${i18n.th('Disconnect')}</button>` : ''}
            </div>
            <div id="agent-activity-${Number(agent.id)}" class="ui-agent-activity${open ? '' : ' hidden'}"></div>
        </div>`;
}

let agentsTab = 'skill';

function agentsConnectHelp() {
    const url = agentsData.mcp_url;
    const line = (label, text) => `
        <div class="ui-md-fact"><span>${label}</span>
            <div class="ui-agent-cmd"><code class="ui-mono">${escapeHtml(text)}</code>
            <button type="button" class="ui-btn ui-btn-sm" onclick="copyToClipboard(${escapeHtml(JSON.stringify(text))}, event)">${i18n.th('Copy')}</button></div>
        </div>`;
    const tab = (id, label) => `<button type="button" id="agents-tab-${id}" class="modal-tab${agentsTab === id ? ' active' : ''}" role="tab"
        aria-selected="${agentsTab === id}" aria-controls="agents-connect-${id}" onclick="agentsShowTab('${id}')">${label}</button>`;
    const panel = (id, html) => `<div id="agents-connect-${id}" role="tabpanel" aria-labelledby="agents-tab-${id}"
        class="ui-agent-tabpanel${agentsTab === id ? '' : ' hidden'}">${html}</div>`;
    return `<div class="ui-agent-connect">
        <div class="ui-tabs ui-agent-tabs" role="tablist" aria-label="${i18n.th('Connection method')}">${tab('skill', i18n.th('Agent'))}${tab('mcp', 'MCP')}</div>
        ${panel('skill', `<p class="ui-set-desc">${i18n.th('Send this instruction to your AI agent and follow the instructions it gives you to connect.')}</p>
            <div class="ui-md-ids ui-set-facts ui-agent-help">${line(i18n.th('Instruction for the agent'), agentsData.skill_sentence || '')}</div>`)}
        ${panel('mcp', `<p class="ui-set-desc">${i18n.th('Send this instruction to your AI agent and follow the instructions it gives you to connect. Or add the server URL in your app\'s MCP settings and approve access in the browser that opens.')}</p>
            <div class="ui-md-ids ui-set-facts ui-agent-help">
                ${line(i18n.th('Instruction for the agent'), agentsData.mcp_sentence || '')}
                ${line(i18n.th('MCP server URL'), url)}
            </div>`)}
    </div>`;
}

function agentsShowTab(id) {
    agentsTab = id;
    ['skill', 'mcp'].forEach(other => {
        const button = document.getElementById(`agents-tab-${other}`);
        const panel = document.getElementById(`agents-connect-${other}`);
        if (button) {
            button.classList.toggle('active', other === id);
            button.setAttribute('aria-selected', String(other === id));
        }
        if (panel) panel.classList.toggle('hidden', other !== id);
    });
}

function renderAgentsPanel() {
    const panel = document.getElementById('agents-panel');
    if (!panel || !agentsData) return;
    const agents = agentsData.agents || [];
    const connected = agents.filter(a => a.state === 'connected');
    const problem = agentsData.live ? '' : agentsProblemText(agentsData.problem);
    const intro = agentsData.live ? agentsConnectHelp() : problem ? uiLocked(i18n.t('Agents cannot connect'), problem, '') : '';
    const connect = intro ? `
        <section class="ui-panel ui-set-channels" aria-labelledby="agents-connect-h">
            <div class="ui-list-head"><h4 class="ui-md-h" id="agents-connect-h">${i18n.th('Connect an agent')}</h4></div>
            ${intro}
        </section>` : '';
    panel.innerHTML = `${connect}
        <section class="ui-panel ui-set-channels" aria-labelledby="agents-connected-h">
            <div class="ui-list-head">
                <h4 class="ui-md-h" id="agents-connected-h">${i18n.th('Connected agents')}</h4>
                ${connected.length ? `<button type="button" onclick="disconnectAllAgents()" class="ui-btn ui-btn-sm ui-btn-danger ui-head-actions">${i18n.th('Disconnect all')}</button>` : ''}
            </div>
            <div class="ui-channels">${agents.map(agentsRow).join('') || `<p class="ui-empty">${i18n.th('No agents connected yet.')}</p>`}</div>
        </section>`;
    agentsOpenActivity.forEach(id => loadAgentActivity(id));
}

async function toggleAgentActivity(grantId) {
    if (agentsOpenActivity.has(grantId)) agentsOpenActivity.delete(grantId);
    else agentsOpenActivity.add(grantId);
    const box = document.getElementById(`agent-activity-${grantId}`);
    const button = box && box.parentElement.querySelector('[aria-controls]');
    if (box) box.classList.toggle('hidden', !agentsOpenActivity.has(grantId));
    if (button) button.setAttribute('aria-expanded', String(agentsOpenActivity.has(grantId)));
    if (agentsOpenActivity.has(grantId)) loadAgentActivity(grantId);
}

function agentsActivityRow(row) {
    const what = row.event === 'call' || row.event === 'denied'
        ? `<span class="ui-mono">${escapeHtml(row.method || '')} ${escapeHtml(row.path || '')}</span>`
        : escapeHtml(row.event === 'grant_created' ? i18n.t('Connected') : row.event === 'grant_revoked'
            ? (AGENTS_END_REASONS[row.detail] || i18n.t('Disconnected'))
            : row.event === 'grant_changed' ? ((/^by ([^:]+):/.exec(row.detail || '') || [])[1] ? i18n.t('Access changed by {0}', /^by ([^:]+):/.exec(row.detail)[1]) : i18n.t('Access changed'))
            : row.event);
    const tone = row.outcome === 'ok' ? 'ok' : row.outcome === 'accepted' ? 'info' : row.outcome ? 'fail' : '';
    const unknown = row.outcome === 'accepted' && row.http_status === 504;
    const result = row.outcome === 'ok' ? i18n.t('Succeeded') : unknown ? i18n.t('Outcome unknown') : row.outcome === 'accepted' ? i18n.t('Accepted') : i18n.t('Failed');
    const outcome = row.event === 'denied' ? uiTag(i18n.t('Denied'), 'fail')
        : row.http_status ? uiTag(unknown ? result : `${result} ${row.http_status}`, tone) : '';
    const action = row.tool === 'perform_action' ? uiTag(i18n.t('Action'), 'warn') : '';
    const detail = unknown
        ? `<small class="ui-muted">${i18n.th('No answer within 60 seconds. It may still be running.')}</small>`
        : row.detail && (row.event === 'denied' || row.outcome === 'error')
            ? `<small class="ui-muted" title="${escapeHtml(row.detail)}">${escapeHtml(row.detail)}</small>` : '';
    return `<li><span class="ui-agent-when">${uiTime(row.at, formatTime(row.at))}</span><span>${action} ${what} ${outcome}${detail ? '<br>' + detail : ''}</span></li>`;
}

async function loadAgentActivity(grantId) {
    const box = document.getElementById(`agent-activity-${grantId}`);
    if (!box) return;
    box.innerHTML = `<p class="ui-muted">${i18n.th('Loading activity...')}</p>`;
    try {
        const response = await authenticatedFetch(`/api/agents/${grantId}/activity`);
        if (!response.ok) throw await responseError(response);
        const rows = (await response.json()).activity || [];
        box.innerHTML = rows.length
            ? `<ul class="ui-agent-log">${rows.map(agentsActivityRow).join('')}</ul>${rows.length >= 50 ? `<p class="ui-set-desc">${i18n.th('Showing the latest 50 entries.')}</p>` : ''}`
            : `<p class="ui-muted">${i18n.th('No activity yet.')}</p>`;
    } catch (e) {
        box.innerHTML = `<p class="ui-text-fail">${i18n.th('Could not load activity: {0}', i18n.markup(escapeHtml(uiErrorText(e))))}</p>`;
    }
}

function editAgentAccess(grantId) {
    const agent = (agentsData?.agents || []).find(a => a.id === grantId && a.state === 'connected');
    if (!agent) return;
    document.getElementById('agent-edit-modal')?.remove();
    const current = agent.areas || {};
    const box = (area, kind, on) => `<label class="ui-consent-box"><input type="checkbox" class="ui-check" data-area="${escapeHtml(area.id)}"
        data-kind="${kind}" ${on ? 'checked' : ''} aria-label="${kind === 'act' ? i18n.th('Take action: {0}', i18n.markup(escapeHtml(area.label))) : i18n.th('View: {0}', i18n.markup(escapeHtml(area.label)))}"></label>`;
    const rows = (agentsData.areas || []).map(area => `
        <div class="ui-consent-row">
            <div class="ui-consent-area"><b>${escapeHtml(area.label)}</b><small>${escapeHtml(area.view || '')}</small>
                ${area.act ? `<small class="ui-consent-act-text">${i18n.th('Actions: {0}', i18n.markup(escapeHtml(area.act)))}</small>` : ''}</div>
            ${box(area, 'view', !!current[area.id])}
            ${area.act ? box(area, 'act', current[area.id] === 'act') : `<span class="ui-consent-box"><small class="ui-muted">${i18n.th('No actions')}</small></span>`}
        </div>`).join('');
    const ends = (agentsData.periods || []).map(p => `<option value="${Number(p.days)}">${i18n.th('In {0}', i18n.markup(escapeHtml(p.label)))}</option>`).join('');
    const { backdrop: modal } = uiDialog({
        id: 'agent-edit-modal', title: i18n.t('Edit access'), titleId: 'agent-edit-h', size: 'md', close: closeAgentEditModal,
        dataset: { version: agent.version || '' },
        bodyClass: 'ui-form ui-agent-edit',
        form: { id: 'agent-edit-form', onsubmit: `saveAgentAccessOnce(event, ${Number(agent.id)})` },
        body: `
                <p class="ui-set-desc">${i18n.th('Changes to {0} apply from its next request.', i18n.markup(`<b>${escapeHtml(agent.name)}</b>`))}</p>
                <div class="ui-consent-areas" role="group" aria-label="${i18n.th('What it may do')}">
                    <div class="ui-consent-row ui-consent-row-head" aria-hidden="true"><span>${i18n.th('Area')}</span><span>${i18n.th('View')}</span><span>${i18n.th('Take action')}</span></div>
                    ${rows}
                </div>
                <label for="agent-edit-end"><span class="ui-label">${i18n.th('Access ends')}</span>
                    <select id="agent-edit-end" class="ui-select">
                        <option value="">${i18n.th('Keep {0}', i18n.markup(escapeHtml(formatTime(agent.expires_at, { seconds: false }))))}</option>${ends}
                    </select>
                </label>`,
        footClass: 'ui-agent-edit-foot',
        foot: `<p id="agent-edit-error" class="ui-text-fail hidden" role="alert"></p>
            <button type="button" onclick="closeAgentEditModal()" class="ui-btn">${i18n.th('Cancel')}</button>
            <button type="submit" form="agent-edit-form" class="ui-btn ui-btn-primary">${i18n.th('Save')}</button>`,
    });
    modal.querySelector('.ui-consent-areas').addEventListener('change', event => {
        const changed = event.target;
        if (!changed.dataset || !changed.dataset.area) return;
        const other = modal.querySelector(`input[data-area="${CSS.escape(changed.dataset.area)}"][data-kind="${changed.dataset.kind === 'act' ? 'view' : 'act'}"]`);
        if (changed.dataset.kind === 'act' && changed.checked && other) other.checked = true;
        if (changed.dataset.kind === 'view' && !changed.checked && other) other.checked = false;
    });
    uiGuardDialog(modal);
}

function closeAgentEditModal(saved = false) {
    const modal = document.getElementById('agent-edit-modal');
    const close = () => modal?.remove();
    if (saved || !modal) {
        uiDialogSaved(modal);
        close();
    } else uiCloseGuarded(modal, close);
}

function saveAgentAccessOnce(event, grantId) {
    event.preventDefault();
    return uiOnce(event.submitter || 'agent-access', () => saveAgentAccess(event, grantId), event.submitter, i18n.t('Saving...'));
}
async function saveAgentAccess(event, grantId) {
    event.preventDefault();

    const modal = document.getElementById('agent-edit-modal');
    const version = modal.dataset.version || null;
    const error = document.getElementById('agent-edit-error');
    const chosen = kind => [...modal.querySelectorAll(`input[data-kind="${kind}"]:checked`)].map(i => i.dataset.area);
    const end = document.getElementById('agent-edit-end').value;
    const say = text => { error.textContent = text; error.classList.remove('hidden'); };
    if (!chosen('view').length) return say(i18n.t('Select View for at least one area. To end its access, use Disconnect.'));
    try {
        const response = await authenticatedFetch(`/api/agents/${grantId}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ views: chosen('view'), acts: chosen('act'), days: end === '' ? null : Number(end), version }),
        });
        if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            const text = uiHttpErrorText(response.status, body);
            if (response.status === 409 || response.status === 404) {
                closeAgentEditModal(true);
                showToast(i18n.t('Could not save the change: {0}', text), 'error');
                loadAgentsPanel();
                return;
            }
            return say(text);
        }
        closeAgentEditModal(true);
        showToast(i18n.t('Access changed'), 'success');
    } catch (e) {
        return say(i18n.t('Could not save the change: {0}', uiErrorText(e)));
    }
    loadAgentsPanel();
}

async function disconnectAgent(grantId) {
    const agent = (agentsData?.agents || []).find(a => a.id === grantId);
    const confirmed = await showConfirmModal({
        title: i18n.t('Disconnect agent'),
        message: i18n.t('Disconnect "{0}"? Its next request is refused. To restore access, reconnect from the agent.', agent ? agent.name : i18n.t('this agent')),
        confirmText: i18n.t('Disconnect'),
        isDangerous: true
    });
    if (!confirmed) return;
    try {
        const response = await authenticatedFetch(`/api/agents/${grantId}`, { method: 'DELETE' });
        if (!response.ok && response.status !== 404) throw await responseError(response);
        showToast(i18n.t('Agent disconnected'), 'success');
    } catch (e) {
        showToast(i18n.t('Could not disconnect the agent: {0}', uiErrorText(e)), 'error');
    }
    loadAgentsPanel();
}

async function disconnectAllAgents() {
    const count = (agentsData?.agents || []).filter(a => a.state === 'connected').length;
    const confirmed = await showConfirmModal({
        title: i18n.t('Disconnect all agents'),
        message: i18n.t('Disconnect {0}? Their next requests are refused. Reconnect each agent to restore access.', uiCountLabel(count, 'agent', 'agents')),
        confirmText: i18n.t('Disconnect all'),
        isDangerous: true
    });
    if (!confirmed) return;
    try {
        const response = await authenticatedFetch('/api/agents', { method: 'DELETE' });
        if (!response.ok) throw await responseError(response);
        showToast(i18n.t('All agents disconnected'), 'success');
    } catch (e) {
        showToast(i18n.t('Could not disconnect all agents: {0}', uiErrorText(e)), 'error');
    }
    loadAgentsPanel();
}
