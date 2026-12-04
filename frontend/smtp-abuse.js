let smtpAbuseStatus = null;
let smtpAbuseWhitelist = [];
let smtpAbuseWhitelistDraft = null;
let smtpAbusePage = 1;
const SMTP_ABUSE_PAGE_SIZE = 5;

let smtpAbuseLoadedAt = 0;

async function loadSmtpAbusePanel() {
    smtpAbuseLoadedAt = Date.now();
    try {
        const [statusResponse, whitelistResponse] = await Promise.all([
            authenticatedFetch('/api/smtp-abuse/status?limit=200'),
            authenticatedFetch('/api/smtp-abuse/whitelist')
        ]);
        if (!statusResponse.ok) throw await responseError(statusResponse);
        if (!whitelistResponse.ok) throw await responseError(whitelistResponse);
        smtpAbuseStatus = await statusResponse.json();
        smtpAbuseWhitelist = await whitelistResponse.json();
        renderSmtpAbusePanel();
        renderSecurityOverview();
    } catch (error) {
        console.error('SMTP abuse panel error:', error);
        const panel = document.getElementById('smtp-abuse-panel');
        if (panel) panel.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Could not load outgoing spam protection: {0}', uiErrorText(error))}</p>`;
    }
}

async function refreshSmtpAbusePanel() {
    smtpAbuseLoadedAt = Date.now();
    const panel = document.getElementById('smtp-abuse-panel');
    const working = () => panel && (uiTextHeld(panel) || panel.contains(document.activeElement));
    if (!smtpAbuseStatus) return loadSmtpAbusePanel();
    if (working()) return;
    try {
        const [statusResponse, whitelistResponse] = await Promise.all([
            authenticatedFetch('/api/smtp-abuse/status?limit=200', { timeout: PAGE_REFRESH_TIMEOUT }),
            authenticatedFetch('/api/smtp-abuse/whitelist', { timeout: PAGE_REFRESH_TIMEOUT })
        ]);
        if (!statusResponse.ok || !whitelistResponse.ok) return;
        const status = await statusResponse.json();
        const whitelist = await whitelistResponse.json();
        if (working() || (JSON.stringify(status) === JSON.stringify(smtpAbuseStatus) && JSON.stringify(whitelist) === JSON.stringify(smtpAbuseWhitelist))) return;
        smtpAbuseStatus = status;
        smtpAbuseWhitelist = whitelist;
        renderSmtpAbusePanel();
        renderSecurityOverview();
    } catch (error) {
        console.error('SMTP abuse refresh failed:', error);
    }
}

function renderSmtpAbusePanel() {
    const panel = document.getElementById('smtp-abuse-panel');
    if (!panel) return;
    if (!smtpAbuseStatus) { panel.innerHTML = `<div class="ui-loading" role="status"><div class="loading"></div><p>${i18n.th('Loading...')}</p></div>`; return; }

    const status = smtpAbuseStatus;
    const mayAct = userCan('security', 'write');
    const locked = !status.enabled || !status.rw_key_configured || !mayAct;
    const filter = (document.getElementById('smtp-abuse-whitelist-filter')?.value || '').toLowerCase();
    const filteredWhitelist = smtpAbuseWhitelist.filter(item => item.email.toLowerCase().includes(filter));

    const allRows = status.mailboxes || [];
    const blockedRows = allRows.filter(item => item.blocked_by_protection);
    const activityRows = allRows.filter(item => !item.blocked_by_protection);
    const pageCount = Math.max(1, Math.ceil(activityRows.length / SMTP_ABUSE_PAGE_SIZE));
    smtpAbusePage = Math.min(Math.max(1, smtpAbusePage), pageCount);
    const pageRows = activityRows.slice((smtpAbusePage - 1) * SMTP_ABUSE_PAGE_SIZE, smtpAbusePage * SMTP_ABUSE_PAGE_SIZE);

    const mailboxRow = item => `
        <tr>
            <td class="ui-mono ui-dtable-wrap">${uiEntity('address', item.email, { mono: true, plain: true })}</td>
            <td>${escapeHtml(String(item.message_count))}</td>
            <td>${
                item.blocked_by_protection
                    ? uiTag(i18n.t('SMTP disabled'), 'fail')
                    : item.whitelisted
                        ? uiTag(i18n.t('Allowlisted'), 'ok')
                        : item.over_threshold
                            ? uiTag(i18n.t('Over limit'), 'warn')
                            : `<span class="ui-muted">${i18n.th('Normal')}</span>`
            }</td>
            <td class="ui-td-end ui-nowrap">${
                locked ? '' : (item.blocked_by_protection || item.smtp_access === false
                    ? `<button data-acts="security" type="button" onclick="smtpAbuseActionOnce('${escapeJsArg(item.email)}', 'unblock', this)" class="ui-btn ui-btn-sm ui-btn-primary">${i18n.th('Re-enable SMTP')}</button>`
                    : `<button data-acts="security" type="button" onclick="smtpAbuseActionOnce('${escapeJsArg(item.email)}', 'block', this)" class="ui-btn ui-btn-sm ui-btn-danger">${i18n.th('Disable SMTP')}</button>`)
            }</td>
        </tr>`;

    const tableHead = `
        <thead><tr>
            <th>${i18n.th('Mailbox')}</th><th>${i18n.th('Sent in {0} minutes', String(status.window_minutes))}</th>
            <th>${i18n.th('Status')}</th><th></th>
        </tr></thead>`;

    panel.innerHTML = `
        <div class="ui-sa">
            <div class="ui-list-head">
                <p class="ui-set-desc ui-sa-intro">
                    ${status.enabled
                        ? status.revoke_app_passwords
                            ? i18n.th('Review blocked mailboxes and recent sending. Blocked mailboxes still receive mail, but mail apps using revoked app passwords lose access.')
                            : i18n.th('Review blocked mailboxes and recent sending. Blocked mailboxes still receive mail and allow IMAP access.')
                        : i18n.th('Automatic blocking is off. Recent sending appears below.')}
                </p>
            </div>

            ${blockedRows.length ? `
            <div class="ui-sa-block">
                <h4 class="ui-md-h ui-text-fail">${i18n.th('Blocked mailboxes ({0})', blockedRows.length)}</h4>
                <div class="ui-dtable-scroll ui-sa-table is-blocked">
                    <table class="ui-dtable">${tableHead}<tbody>${blockedRows.map(mailboxRow).join('')}</tbody></table>
                </div>
                ${status.unblock_grace_minutes > 0 ? `<p class="ui-set-desc">${i18n.th('Automatic blocking is paused for {0} minutes after you re-enable sending.', String(status.unblock_grace_minutes))}</p>` : ''}
            </div>` : ''}

            <div class="ui-sa-block">
                <h4 class="ui-md-h">${i18n.th('Outbound activity')}</h4>
                <div class="ui-dtable-scroll ui-sa-table">
                    <table class="ui-dtable">${tableHead}<tbody>${
                        pageRows.map(mailboxRow).join('') ||
                        `<tr><td colspan="4" class="ui-empty">${i18n.th('No outbound activity in the last {0} minutes', String(status.window_minutes))}</td></tr>`
                    }</tbody></table>
                </div>
                ${pageCount > 1 ? `
                <nav class="ui-pager" aria-label="${i18n.th('Activity pages')}">
                    <button type="button" onclick="smtpAbusePage--; renderSmtpAbusePanel()" ${smtpAbusePage === 1 ? 'disabled' : ''} class="ui-btn ui-btn-sm">${i18n.th('Previous')}</button>
                    <span class="ui-muted">${i18n.th('Page {0} of {1}', smtpAbusePage, pageCount)}</span>
                    <button type="button" onclick="smtpAbusePage++; renderSmtpAbusePanel()" ${smtpAbusePage === pageCount ? 'disabled' : ''} class="ui-btn ui-btn-sm">${i18n.th('Next')}</button>
                </nav>` : ''}
            </div>

            <div class="ui-sa-block ui-sa-whitelist">
                <form data-acts="security" onsubmit="event.preventDefault(); saveSmtpAbuseWhitelist()" class="ui-form">
                    <div class="ui-list-head">
                        <div>
                            <label for="smtp-abuse-whitelist-textarea" class="ui-md-h">${i18n.th('Allowlist')}</label>
                            <p class="ui-set-desc">${i18n.th('One mailbox address per line, or separated by commas. These mailboxes are excluded from automatic blocking.')}</p>
                        </div>
                    </div>
                    <textarea id="smtp-abuse-whitelist-textarea" rows="4" placeholder="newsletter@example.com&#10;monitoring@example.com" ${locked ? 'disabled' : ''} oninput="onSmtpAbuseWhitelistInput(this.value)" class="ui-textarea ui-mono">${escapeHtml(smtpAbuseWhitelistDraft ?? smtpAbuseWhitelistSavedText())}</textarea>
                </form>

                ${smtpAbuseWhitelist.length ? `
                <div class="ui-sa-list">
                    <div class="ui-list-head">
                        <span class="ui-muted">${i18n.th('Mailboxes on the allowlist: {0}', smtpAbuseWhitelist.length)}</span>
                        <input id="smtp-abuse-whitelist-filter" type="search" value="${escapeHtml(filter)}" oninput="renderSmtpAbusePanel()" placeholder="${i18n.th('Filter')}" aria-label="${i18n.th('Filter allowlist')}" class="ui-input ui-rl-search ui-head-actions">
                    </div>
                    <ul class="ui-sa-items">${
                        filteredWhitelist.map(item => `
                        <li>
                            <span class="ui-mono ui-dtable-wrap">${uiEntity('address', item.email, { mono: true, plain: true })}</span>
                            ${locked ? '' : `<button data-acts="security" type="button" onclick="removeSmtpAbuseWhitelistOnce('${escapeJsArg(item.email)}', this)" class="ui-btn ui-btn-sm ui-btn-danger">${i18n.th('Remove')}</button>`}
                        </li>`).join('') || `<li class="ui-muted">${i18n.th('No matching entries')}</li>`
                    }</ul>
                </div>` : ''}
            </div>
        </div>`;
    securityUpdateSaveBar();

    if (locked && mayAct) {
        const note = !status.rw_key_configured
            ? uiLocked(i18n.t('Outgoing spam controls are unavailable'), i18n.th('Stopping a mailbox and editing the allowlist requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()))
            : uiLocked(i18n.t('Outgoing spam controls are unavailable'), i18n.th('Turn on Outgoing spam above to block or re-enable sending and edit the allowlist.'), '');
        panel.insertAdjacentHTML('afterbegin', `<div class="ui-list-note ui-flush">${note}</div>`);
    }
}

function smtpAbuseActionOnce(email, action, button) {
    return uiOnce(`smtp-abuse:${email}`, () => smtpAbuseAction(email, action), button);
}
async function smtpAbuseAction(email, action) {
    if (!uiMayAct('security')) return;
    const block = action === 'block';
    const confirmed = await showConfirmModal({
        title: block ? i18n.t('Disable SMTP') : i18n.t('Re-enable SMTP'),
        message: !block ? i18n.t('Re-enable SMTP for {0}?', email)
            : smtpAbuseStatus && smtpAbuseStatus.revoke_app_passwords
                ? i18n.t('Disable SMTP for {0}? The mailbox still receives mail, but the app tries to revoke the app passwords used by mail apps. If SMTP is set up, its owner gets an email.', email)
                : i18n.t('Disable SMTP for {0}? The mailbox still receives mail. If SMTP is set up, its owner gets an email.', email),
        confirmText: block ? i18n.t('Disable SMTP') : i18n.t('Re-enable'),
        isDangerous: block
    });
    if (!confirmed) return;

    const failed = block ? i18n.mark('Could not block SMTP: {0}') : i18n.mark('Could not unblock SMTP: {0}');
    try {
        const response = await authenticatedFetch(
            `/api/smtp-abuse/mailboxes/${encodeURIComponent(email)}/${action}`, { method: 'POST' });
        if (!response.ok) {
            const detail = await response.json().catch(() => ({}));
            showToast(i18n.t(failed, uiHttpErrorText(response.status, detail)), 'error');
            return;
        }
        showToast(block ? i18n.t('SMTP disabled') : i18n.t('SMTP re-enabled'), 'success');
        loadSmtpAbusePanel();
    } catch (e) {
        showToast(i18n.t(failed, uiErrorText(e)), 'error');
    }
}

function smtpAbuseWhitelistSavedText() {
    return smtpAbuseWhitelist.map(i => i.email).join('\n');
}

function smtpAbuseWhitelistLines(text) {
    return text.match(/(?:"(?:[^"\\]|\\.)*"|[^\s,;"])+/g) || [];
}

function onSmtpAbuseWhitelistInput(text) {
    const changed = smtpAbuseWhitelistLines(text).join('\n') !== smtpAbuseWhitelistLines(smtpAbuseWhitelistSavedText()).join('\n');
    smtpAbuseWhitelistDraft = changed ? text : null;
    securityUpdateSaveBar();
}

async function saveSmtpAbuseWhitelist(quiet = false) {
    if (!uiMayAct('security')) return;
    const emails = smtpAbuseWhitelistLines(smtpAbuseWhitelistDraft ?? smtpAbuseWhitelistSavedText());
    try {
        const response = await authenticatedFetch('/api/smtp-abuse/whitelist', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ emails })
        });
        if (!response.ok) {
            const detail = await response.json().catch(() => ({}));
            showToast(i18n.t('Could not save the allowlist: {0}', uiHttpErrorText(response.status, detail)), 'error');
            return false;
        }
        smtpAbuseWhitelistDraft = null;
        if (!quiet) showToast(i18n.t('Allowlist saved'), 'success');
        await loadSmtpAbusePanel();
        return true;
    } catch (e) {
        showToast(i18n.t('Could not save the allowlist: {0}', uiErrorText(e)), 'error');
        return false;
    }
}

function removeSmtpAbuseWhitelistOnce(email, button) {
    return uiOnce(`smtp-abuse-whitelist:${email}`, () => removeSmtpAbuseWhitelist(email), button);
}
async function removeSmtpAbuseWhitelist(email) {
    if (!uiMayAct('security')) return;
    if (!await showConfirmModal({ title: i18n.t('Remove from the allowlist'), message: i18n.t('Remove {0} from the allowlist? It can then be blocked automatically again.', email), confirmText: i18n.t('Remove'), focusCancel: true })) return;
    try {
        const response = await authenticatedFetch(
            `/api/smtp-abuse/whitelist/${encodeURIComponent(email)}`, { method: 'DELETE' });
        if (!response.ok) throw await responseError(response);
        showToast(i18n.t('Allowlist entry removed'), 'success');
        loadSmtpAbusePanel();
    } catch (e) {
        showToast(i18n.t('Could not remove the allowlist entry: {0}', uiErrorText(e)), 'error');
    }
}
