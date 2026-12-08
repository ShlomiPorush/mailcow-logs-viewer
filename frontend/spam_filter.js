let rspamdMapsData = null;
let rspamdMapsConfigured = false;
let suppressionPage = 1;

function loadSuppressionsTab() {
    loadSuppressions();
    loadSuppressionStats();
}

async function smartRefreshSuppressions() {
    const modal = document.getElementById('add-suppression-modal');
    if (modal && !modal.classList.contains('hidden')) return;
    const editModal = document.getElementById('edit-suppression-modal');
    if (editModal && !editModal.classList.contains('hidden')) return;
    if (suppressionListLoading || suppressionLoadingMore) return;

    await loadSuppressions();
    await loadSuppressionStats();
}

let rspamdMapToOpen = null;

function openRspamdMap(filename) {
    rspamdMapToOpen = filename;
    navigateTo('rspamd');
}

async function loadRspamdMaps() {
    if (typeof setPageCrumbs === 'function') setPageCrumbs('rspamd', '', null, null);
    const container = document.getElementById('rspamd-maps-list');
    const open = rspamdMapToOpen;
    rspamdMapToOpen = null;
    
    try {
        const response = await authenticatedFetch('/api/rspamd/maps');
        if (!response.ok) throw await responseError(response);
        
        const data = await response.json();
        rspamdMapsConfigured = data.configured;
        rspamdMapsData = data.maps || [];
        
        if (!data.configured) {
            container.innerHTML = uiLocked(i18n.t('Rspamd Not Configured'),
                data.message ? escapeHtml(data.message) : i18n.th('Set RSPAMD_PASSWORD in Settings to enable Rspamd map management.'),
                `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings')">${i18n.th('Go to Settings')}</button>`);
            return;
        }
        
        if (data.error) {
            container.innerHTML = `<p class="ui-empty ui-panel ui-text-fail">${escapeHtml(data.error)}</p>`;
            return;
        }
        
        rspamdMapsCanSave = data.rw_key_configured !== false;
        renderRspamdMapsList(data.maps, data.rw_key_configured);
        if (open && rspamdMapsData.some(m => m.filename === open)) openMapEditor(open);
        
    } catch (error) {
        console.error('Failed to load Rspamd maps:', error);
        container.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Failed to load maps: {0}', uiSentence(uiErrorText(error)))} <button type="button" class="ui-link-row ui-link" onclick="loadRspamdMaps()">${i18n.th('Try again')}</button></p>`;
    }
}

async function refreshRspamdMaps() {
    const container = document.getElementById('rspamd-maps-list');
    if (!container) return;
    if (container.querySelector('#map-entry-count, textarea, [data-map-loading]')) return;
    if (!container.querySelector('.ui-map-table')) return loadRspamdMaps();
    const listShown = () => container.querySelector('.ui-map-table') && !uiTextHeld(container);
    if (!listShown()) return;
    try {
        const response = await authenticatedFetch('/api/rspamd/maps', { timeout: PAGE_REFRESH_TIMEOUT });
        if (!response.ok) return;
        const data = await response.json();
        if (!listShown() || !data.configured || data.error) return;
        if (JSON.stringify(data.maps || []) === JSON.stringify(rspamdMapsData) && (data.rw_key_configured !== false) === rspamdMapsCanSave) return;
        rspamdMapsData = data.maps || [];
        rspamdMapsCanSave = data.rw_key_configured !== false;
        renderRspamdMapsList(data.maps || [], data.rw_key_configured);
    } catch (error) {
        console.error('Rspamd maps refresh failed:', error);
    }
}

let rspamdMapsCanSave = true;
const RSPAMD_MAPS_READONLY_TEXT = i18n.th('{0} is not configured, so maps can be viewed but not saved. Add a read-write mailcow API key in Settings → Mailcow → Connection.', i18n.markup('<code>MAILCOW_API_KEY_RW</code>'));

function renderRspamdMapsList(maps, rwKeyConfigured) {
    const container = document.getElementById('rspamd-maps-list');

    const categories = {
        sender: { label: i18n.t('Sender Rules'), maps: [] },
        recipient: { label: i18n.t('Recipient Rules'), maps: [] },
        content: { label: i18n.t('Content Rules'), maps: [] },
        system: { label: i18n.t('System'), maps: [] }
    };

    maps.forEach(m => {
        const cat = categories[m.category] || categories.system;
        cat.maps.push(m);
    });

    let html = '';

    for (const cat of Object.values(categories)) {
        if (cat.maps.length === 0) continue;

        html += `
            <section class="ui-sec-block">
                <div class="ui-list-head"><h2 class="ui-h2">${escapeHtml(cat.label)}</h2> <span class="ui-count">${cat.maps.length}</span></div>
                <div class="ui-table ui-stack ui-map-table">
                    ${cat.maps.map(m => {
                        const displayDesc = m.description || '';
                        return `
                        <div class="ui-tr" role="button" tabindex="0" data-row-open onclick="if (!uiRowHeld(event)) openMapEditor('${escapeJsArg(m.filename)}')">
                            <div class="ui-td ui-q-who">
                                <div>${escapeHtml(m.name)} ${m.managed_by_suppression ? uiTag(i18n.t('Auto-managed'), 'info') : ''}</div>
                                <small title="${escapeHtml(displayDesc)}">${escapeHtml(displayDesc)}</small>
                            </div>
                            <span class="ui-td ui-mono ui-muted">${escapeHtml(m.filename)}</span>
                            <span class="ui-td">${m.loaded !== undefined
                                ? `<i class="ui-mdot ${m.loaded ? 'ui-mdot-ok' : ''}"></i> ${m.loaded ? i18n.th('Loaded') : i18n.th('Not loaded')}`
                                : ''}</span>
                            <span class="ui-td ui-td-end ui-muted" aria-hidden="true">›</span>
                        </div>
                    `}).join('')}
                </div>
            </section>
        `;
    }

    if (!rwKeyConfigured && userCan('rspamd', 'write')) {
        html = `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Read-Only Mode'), RSPAMD_MAPS_READONLY_TEXT)}</div>` + html;
    }

    container.innerHTML = html;
}

function rspamdMapCrumbs(name) {
    if (typeof setPageCrumbs === 'function') setPageCrumbs('rspamd', '', 'rspamdLeaveMap()', [name]);
    return `<nav class="ui-crumbs ui-crumbs-local" aria-label="${i18n.th('Breadcrumb')}">
        <button type="button" class="ui-crumb" onclick="rspamdLeaveMap()">Rspamd</button>
        <span class="ui-crumb-sep" aria-hidden="true">/</span>
        <span class="ui-crumb-current">${escapeHtml(name)}</span>
    </nav>`;
}

async function openMapEditor(filename) {
    mapEditorOpened += 1;
    const container = document.getElementById('rspamd-maps-list');

    container.innerHTML = `<div class="ui-loading" role="status" data-map-loading><div class="loading"></div><p>${i18n.th('Loading map content...')}</p></div>`;

    try {
        const response = await authenticatedFetch(`/api/rspamd/maps/${encodeURIComponent(filename)}`);
        if (!response.ok) throw await responseError(response);

        const data = await response.json();
        const meta = data.metadata || {};
        const mayEdit = userCan('rspamd', 'write');
        const canSave = rspamdMapsCanSave && mayEdit;
        mapEditorSaved = data.content || '';
        mapEditorHash = data.content_hash || null;

        container.innerHTML = `
            ${rspamdMapCrumbs(meta.name || filename)}

            <section class="ui-panel">
                <div class="ui-panel-head ui-rl-head">
                    <div>
                        <h3 class="ui-h2">${escapeHtml(meta.name || filename)}</h3>
                        <p class="ui-muted">${escapeHtml(meta.description || '')}</p>
                        <p class="ui-mono ui-muted">${escapeHtml(filename)}</p>
                    </div>
                    <div class="ui-rl-tools">
                        <span id="map-entry-count" class="ui-muted">${escapeHtml(uiCountLabel(data.entry_count, 'entry', 'entries'))}</span>
                        <span id="map-validation-status"></span>
                    </div>
                </div>
                <div class="ui-map-body">
                    ${meta.supports_regex && canSave ? `
                        <div>
                            <button onclick="toggleRegexWizard()" id="regex-wizard-toggle" class="ui-btn ui-btn-sm">${i18n.th('+ Regex Wizard')}</button>
                            <div id="regex-wizard-panel" class="hidden ui-wizard">
                                <div class="ui-list-head">
                                    <h4 class="ui-md-h">${i18n.th('Regex Pattern Generator')}</h4>
                                    <button onclick="toggleRegexWizard()" class="ui-icon-btn ui-head-actions" data-dialog-x title="${i18n.th('Close')}" aria-label="${i18n.th('Close')}">
                                        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                                    </button>
                                </div>
                                <div class="ui-wizard-row">
                                    <label class="ui-wizard-type"><span class="ui-label">${i18n.th('Type')}</span>
                                        <select id="regex-wizard-type" onchange="updateRegexWizardPreview()" class="ui-select">
                                            <option value="email">${i18n.th('Exact Email')}</option>
                                            <option value="domain">${i18n.th('Domain')}</option>
                                            <option value="tld">${i18n.th('TLD')}</option>
                                            <option value="keyword">${i18n.th('Keyword')}</option>
                                        </select>
                                    </label>
                                    <label class="ui-wizard-value"><span id="regex-wizard-input-label" class="ui-label">${i18n.th('Email address')}</span>
                                        <input type="text" id="regex-wizard-input" oninput="updateRegexWizardPreview()" placeholder="user@example.com" class="ui-input" />
                                    </label>
                                    <button onclick="regexWizardAdd()" id="regex-wizard-add-btn" class="ui-btn ui-btn-primary" disabled>${i18n.th('Add')}</button>
                                </div>
                                <div id="regex-wizard-preview" class="hidden">
                                    <span class="ui-label">${i18n.th('Generated pattern')}</span>
                                    <code id="regex-wizard-result" class="ui-wizard-result"></code>
                                    <p id="regex-wizard-explain" class="ui-muted"></p>
                                </div>
                            </div>
                        </div>
                    ` : ''}
                    <textarea id="map-editor-content" class="ui-textarea ui-map-editor"${canSave ? '' : ' readonly aria-readonly="true"'}
                        placeholder="${canSave ? i18n.th('Enter entries, one per line...') : i18n.th('This map is empty.')}"
                        oninput="onMapContentChange('${escapeJsArg(filename)}')">${escapeHtml(data.content || '')}</textarea>
                    <div id="map-validation-errors" class="hidden ui-map-errors"></div>
                    <div id="map-conflict" class="hidden"></div>
                    <div class="ui-map-foot">
                        <p class="ui-muted">${i18n.th('Lines starting with # are comments. Empty lines are ignored.')}</p>
                        ${canSave ? `
                        <div class="ui-row-actions">
                            <button onclick="validateMapContent('${escapeJsArg(filename)}')" class="ui-btn">${i18n.th('Validate')}</button>
                        </div>` : ''}
                    </div>
                    ${canSave ? uiSaveBar('map-savebar', { save: `saveMapContent('${escapeJsArg(filename)}')`, discard: `openMapEditor('${escapeJsArg(filename)}')` }) : ''}
                    ${canSave || !mayEdit ? '' : uiLocked(i18n.t('Read-Only Mode'), RSPAMD_MAPS_READONLY_TEXT)}
                </div>
            </section>
        `;

    } catch (error) {
        console.error('Failed to load map content:', error);
        container.innerHTML = `
            ${rspamdMapCrumbs(filename)}
            <p class="ui-empty ui-text-fail">${i18n.th('Failed to load map: {0}', uiErrorText(error))}</p>
        `;
    }
}

let mapEditorSaved = null;
let mapEditorHash = null;
let mapEditorOpened = 0;
let mapEditorSaving = false;

uiUnsavedRegister('rspamd-map', {
    count: () => {
        const textarea = document.getElementById('map-editor-content');
        return textarea && textarea.getClientRects().length && mapEditorSaved !== null && textarea.value !== mapEditorSaved ? 1 : 0;
    },
    drop: () => { mapEditorSaved = null; },
});

async function rspamdLeaveMap() {
    if (await uiConfirmLeave({ route: 'rspamd', reload: true })) loadRspamdMaps();
}

function onMapContentChange(filename) {
    const textarea = document.getElementById('map-editor-content');
    const changed = !!textarea && mapEditorSaved !== null && textarea.value !== mapEditorSaved;
    const statusEl = document.getElementById('map-validation-status');
    if (statusEl && changed) {
        statusEl.innerHTML = uiTag(i18n.t('Modified'), 'warn');
    }
    uiSaveBarUpdate('map-savebar', changed ? 1 : 0);
}

async function validateMapContent(filename) {
    const content = document.getElementById('map-editor-content').value;
    const statusEl = document.getElementById('map-validation-status');
    const errorsEl = document.getElementById('map-validation-errors');

    try {
        const response = await authenticatedFetch('/api/rspamd/validate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content, filename })
        });
        if (!response.ok) throw await responseError(response);

        const data = await response.json();

        document.getElementById('map-entry-count').textContent = uiCountLabel(data.entry_count, 'entry', 'entries');

        const line = (entry, tone) => `
            <div class="ui-map-error ui-text-${tone}">
                <span class="ui-mono ui-muted">${i18n.th('Line {0}:', String(entry.line))}</span>
                <span>${escapeHtml(entry.error)} - <code>${escapeHtml(entry.content)}</code></span>
            </div>
        `;
        const warnings = data.warnings || [];
        const warningHtml = warnings.map(w => line(w, 'warn')).join('');

        if (data.valid) {
            statusEl.innerHTML = warnings.length
                ? uiTag(i18n.t('Valid, {0} warning(s)', warnings.length), 'warn')
                : uiTag(i18n.t('Valid'), 'ok');
            errorsEl.classList.toggle('hidden', warnings.length === 0);
            errorsEl.innerHTML = warningHtml;
        } else {
            statusEl.innerHTML = uiTag(i18n.t('{0} error(s)', data.errors.length), 'fail');
            errorsEl.classList.remove('hidden');
            errorsEl.innerHTML = data.errors.map(e => line(e, 'fail')).join('') + warningHtml;
        }
    } catch (error) {
        statusEl.innerHTML = uiTag(i18n.t('Validation failed'), 'fail');
        showToast(i18n.t('Could not check the map: {0}', uiErrorText(error)), 'error');
    }
}

function showMapConflict(filename, show) {
    const el = document.getElementById('map-conflict');
    if (!el) return;
    el.classList.toggle('hidden', !show);
    el.innerHTML = show ? `<div class="ui-banner ui-banner-warn" role="alert">
            <div><b>${i18n.th('The map changed since you opened it')}</b>
                <p>${i18n.th('Your edits were not saved. Reload shows the map as it is now and drops your edits, so copy them first if you need them.')}</p></div>
            <button type="button" class="ui-btn ui-btn-sm" onclick="openMapEditor('${escapeJsArg(filename)}')">${i18n.th('Reload')}</button>
        </div>` : '';
}

async function saveMapContent(filename) {
    if (mapEditorSaving) return;
    mapEditorSaving = true;
    try {
        await saveMapContentOnce(filename);
    } finally {
        mapEditorSaving = false;
    }
}

async function saveMapContentOnce(filename) {
    if (!uiMayAct('rspamd')) return;
    const opened = mapEditorOpened;
    const content = document.getElementById('map-editor-content').value;
    const baseHash = mapEditorHash;

    try {
        const valRes = await authenticatedFetch('/api/rspamd/validate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content, filename })
        });
        if (!valRes.ok) throw await responseError(valRes);
        const valData = await valRes.json();

        if (!valData.valid) {
            showToast(i18n.t('Cannot save: {0} validation error(s). Fix them first.', valData.errors.length), 'error');
            validateMapContent(filename);
            return;
        }
    } catch (e) {
        showToast(i18n.t('Validation failed: {0}', uiErrorText(e)), 'error');
        return;
    }
    if (opened !== mapEditorOpened) return;

    uiSaveBarBusy('map-savebar', true);

    try {
        const response = await authenticatedFetch(`/api/rspamd/maps/${encodeURIComponent(filename)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content, base_hash: baseHash })
        });
        if (opened !== mapEditorOpened) {
            if (response.ok) showToast(i18n.t('Map saved'), 'success');
            return;
        }

        if (!response.ok) {
            const err = await uiReadJson(response);
            if (response.status === 409 && err?.detail?.code === 'map_changed') {
                showMapConflict(filename, true);
                return;
            }
            throw new Error(uiHttpErrorText(response.status, err));
        }

        const result = await response.json();
        showMapConflict(filename, false);
        const textarea = document.getElementById('map-editor-content');
        const typedMeanwhile = !!textarea && textarea.value !== content;
        const saved = typeof result.content === 'string' ? result.content : content;
        const entries = uiCountLabel(result.entry_count, 'entry', 'entries');
        if (!result.content_hash && !typedMeanwhile) {
            showToast(i18n.t('Map saved ({0}). It is opened again to show it as saved.', entries), 'success');
            mapEditorSaved = null;
            openMapEditor(filename);
            return;
        }
        mapEditorSaved = saved;
        if (typedMeanwhile) {
            mapEditorHash = '';
        } else {
            mapEditorHash = result.content_hash;
            if (textarea) textarea.value = saved;
        }
        if (result.normalized_entries > 0) {
            showToast(i18n.tn(result.normalized_entries, 'Map saved ({0}). {1} bare address entry was anchored automatically.',
                'Map saved ({0}). {1} bare address entries were anchored automatically.', entries, result.normalized_entries), 'success');
        } else {
            showToast(i18n.t('Map saved successfully ({0})', entries), 'success');
        }
        const statusEl = document.getElementById('map-validation-status');
        if (statusEl) statusEl.innerHTML = uiTag(i18n.t('Saved'), 'ok');
        uiSaveBarUpdate('map-savebar', typedMeanwhile ? 1 : 0);
        document.getElementById('map-entry-count').textContent = uiCountLabel(result.entry_count, 'entry', 'entries');
        
    } catch (error) {
        showToast(i18n.t('Failed to save map: {0}', uiErrorText(error)), 'error');
    } finally {
        uiSaveBarBusy('map-savebar', false);
    }
}

function suppressionSyncLocked() {
    return typeof mailcowRwConfigured !== 'undefined' && !mailcowRwConfigured;
}

function updateSuppressionSyncLock() {
    const locked = suppressionSyncLocked() && !(suppressionRspamdState && !suppressionRspamdState.sync_on) && userCan('outbound', 'write');
    const note = document.getElementById('suppression-rw-note');
    if (note) {
        note.innerHTML = locked ? `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Syncing to Rspamd is locked'),
            i18n.th('Suppressions are kept here, but sending them to Rspamd so it rejects the mail requires a {0}. Add it in Settings > mailcow > Connection.', uiRwKeyName()))}</div>` : '';
    }
}

let suppressionRspamdState = null;
let suppressionSyncOn = null;

async function suppressionFailure(response, what) {
    return new Error(i18n.t(what, uiHttpErrorText(response.status, await uiReadJson(response))));
}

let suppressionStateSeq = 0;

function suppressionReadOnly() {
    return suppressionSyncOn === false;
}

function suppressionShowOff(off) {
    suppressionSyncOn = !off;
    const offNote = document.getElementById('suppression-off-note');
    document.getElementById('suppression-stats')?.classList.toggle('hidden', off);
    document.getElementById('outbound-tab-suppressions')?.classList.toggle('ui-no-act-outbound', off);
    if (!offNote) return;
    offNote.classList.toggle('hidden', !off);
    offNote.innerHTML = off ? `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Not synced with Rspamd'),
        i18n.th('Sync with Rspamd is off, so this list cannot be changed and does not reach Rspamd. Blocks already in Rspamd stay.'),
        `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings', { sub: 'outbound' })">${i18n.th('Settings')}</button>`)}</div>` : '';
}

async function loadSuppressionSyncNote() {
    const note = document.getElementById('suppression-sync-note');
    if (!note) return;
    const seq = ++suppressionStateSeq;
    let state;
    try {
        const res = await authenticatedFetch('/api/suppressions/rspamd/state');
        if (!res.ok) throw new Error();
        state = await res.json();
    } catch (e) {
        if (seq === suppressionStateSeq) note.innerHTML = '';
        return;
    }
    if (seq !== suppressionStateSeq) return;
    const wasOn = suppressionRspamdState ? suppressionRspamdState.sync_on : null;
    suppressionRspamdState = state;
    updateSuppressionSyncLock();
    if (wasOn !== null && wasOn !== state.sync_on) loadSuppressions();
    const settingsButton = `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings', { sub: 'outbound' })">${i18n.th('Settings')}</button>`;
    if (!state.sync_on) {
        note.innerHTML = '';
        return;
    }
    if (state.reason === 'section_unclear') {
        note.innerHTML = `<div class="ui-list-note ui-flush">${uiLocked(i18n.t("This app's Rspamd section needs fixing"), escapeHtml(state.reason_text))}</div>`;
        return;
    }
    note.innerHTML = state.reason === 'no_password' || state.reason === 'no_rw_key_and_password'
        ? `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Rspamd cannot be reached'), i18n.th('Sync with Rspamd is on, but the Rspamd password is not set. Changes here stay in this app until it is.'), settingsButton)}</div>`
        : '';
}

let suppressionSort = { by: 'created_at', dir: 'desc' };
function suppressionSortAttr(key) {
    return ` aria-sort="${suppressionSort.by === key ? (suppressionSort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}"`;
}
function suppressionSortBy(key, dir) {
    suppressionSort = { by: key, dir };
    loadSuppressions(1);
}

const SUPPRESSION_PER_PAGE = 50;
let suppressionTotalPages = 1;
let suppressionSeq = 0;
let suppressionListLoading = false;
let suppressionLoadingMore = false;
let suppressionMoreObserver = null;
let suppressionQuery = null;

function suppressionQueryNow() {
    return {
        search: document.getElementById('suppression-search')?.value || '',
        reason: document.getElementById('suppression-filter-reason')?.value || '',
        active: document.getElementById('suppression-filter-active')?.value || '',
        sortBy: suppressionSort.by,
        sortDir: suppressionSort.dir,
    };
}

function fetchSuppressionPage(page, query) {
    const params = new URLSearchParams({
        page,
        per_page: SUPPRESSION_PER_PAGE,
    });
    if (query.search) params.append('search', query.search);
    if (query.reason) params.append('reason_filter', query.reason);
    if (query.active) params.append('active_filter', query.active);
    params.append('sort_by', query.sortBy);
    params.append('sort_dir', query.sortDir);

    return authenticatedFetch(`/api/suppressions?${params}`).then(async response => {
        if (!response.ok) throw await responseError(response);
        return response.json();
    });
}

async function loadSuppressions(page) {
    uiFilterBarSync();
    const seq = ++suppressionSeq;
    suppressionWatchMore(false);
    suppressionLoadingMore = false;
    suppressionListLoading = true;
    if (page || !suppressionQuery) {
        suppressionQuery = suppressionQueryNow();
        suppressionPage = 1;
    }
    const query = suppressionQuery;
    const pages = Math.max(1, suppressionPage || 1);
    const container = document.getElementById('suppression-list');
    if (typeof mailcowRwConfigured !== 'undefined' && !mailcowRwConfigured) await fetchRwStatus();
    updateSuppressionSyncLock();
    loadSuppressionSyncNote();

    try {
        const results = await Promise.all(Array.from({ length: pages }, (_, i) => fetchSuppressionPage(i + 1, query)));
        if (seq !== suppressionSeq) return;
        suppressionListLoading = false;
        const data = results[0];
        suppressionShowOff(!data.sync_on);
        const countEl = document.getElementById('suppression-count');
        if (countEl) countEl.textContent = uiCountLabel(data.total || 0, 'suppression', 'suppressions');

        suppressionItemsById.clear();
        const items = [];
        results.forEach(r => (r.items || []).forEach(s => {
            if (suppressionItemsById.has(s.id)) return;
            suppressionItemsById.set(s.id, s);
            items.push(s);
        }));
        suppressionTotalPages = data.total_pages || 1;
        suppressionPage = Math.min(pages, suppressionTotalPages);

        if (items.length === 0) {
            container.innerHTML = `
                <div class="ui-empty ui-panel">
                    <p><b>${i18n.th('No Suppressions')}</b></p>
                    <p>${i18n.th('Suppressed addresses will appear here when detected or added manually.')}</p>
                </div>
            `;
            return;
        }

        container.innerHTML = `
            <div class="ui-table ui-stack ui-supp-table" data-sort-handler="suppressionSortBy" data-sort-at="suppression-search" data-sort-name="${i18n.th('suppressions')}" data-sort-default="created_at:desc">
                <div class="ui-tr ui-tr-head"><span data-sort-key="email" data-sort-kind="text"${suppressionSortAttr('email')}>${i18n.th('Address')}</span><span data-sort-key="reason" data-sort-kind="text"${suppressionSortAttr('reason')}>${i18n.th('Reason')}</span><span data-sort-key="bounce_count" data-sort-kind="number"${suppressionSortAttr('bounce_count')}>${i18n.th('Bounces')}</span><span data-sort-key="expires_at" data-sort-kind="date"${suppressionSortAttr('expires_at')}>${i18n.th('Expiry')}</span><span>Rspamd</span><span data-sort-key="created_at" data-sort-kind="date"${suppressionSortAttr('created_at')}>${i18n.th('Added')}</span><span class="ui-td-end">${i18n.th('Actions')}</span></div>
                ${items.map(s => renderSuppressionItem(s)).join('')}
            </div>
            <p id="suppression-more" class="ui-msg-more" aria-live="polite"></p>
        `;
        suppressionShowMore();

    } catch (error) {
        if (seq !== suppressionSeq) return;
        suppressionListLoading = false;
        console.error('Failed to load suppressions:', error);
        container.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Failed to load: {0}', uiErrorText(error))}</p>`;
    }
}

async function loadMoreSuppressions() {
    if (suppressionListLoading || suppressionLoadingMore || suppressionPage >= suppressionTotalPages) return;
    const seq = suppressionSeq;
    const next = suppressionPage + 1;
    const more = document.getElementById('suppression-more');
    suppressionLoadingMore = true;
    if (more) more.textContent = i18n.t('Loading more...');
    try {
        const data = await fetchSuppressionPage(next, suppressionQuery);
        if (seq !== suppressionSeq) return;
        const fresh = (data.items || []).filter(s => !suppressionItemsById.has(s.id));
        fresh.forEach(s => suppressionItemsById.set(s.id, s));
        document.querySelector('#suppression-list .ui-supp-table')?.insertAdjacentHTML('beforeend', fresh.map(s => renderSuppressionItem(s)).join(''));
        suppressionPage = next;
        suppressionTotalPages = data.total_pages || suppressionTotalPages;
        const countEl = document.getElementById('suppression-count');
        if (countEl) countEl.textContent = uiCountLabel(data.total || 0, 'suppression', 'suppressions');
        suppressionLoadingMore = false;
        suppressionShowMore();
    } catch (error) {
        if (seq !== suppressionSeq) return;
        suppressionLoadingMore = false;
        if (more) more.innerHTML = `${i18n.th('Could not load more suppressions.')} <button type="button" class="ui-link-row ui-link" onclick="loadMoreSuppressions()">${i18n.th('Try again')}</button>`;
    }
}

function suppressionShowMore() {
    const more = document.getElementById('suppression-more');
    const left = suppressionPage < suppressionTotalPages;
    if (more) more.textContent = left ? i18n.t('Loading more...')
        : suppressionTotalPages > 1 ? i18n.t('All {0} shown', uiCountLabel(suppressionItemsById.size, 'suppression', 'suppressions')) : '';
    suppressionWatchMore(left);
}

function suppressionWatchMore(left) {
    if (suppressionMoreObserver) suppressionMoreObserver.disconnect();
    suppressionMoreObserver = null;
    const sentinel = document.getElementById('suppression-more');
    if (!left || !sentinel || typeof IntersectionObserver === 'undefined') return;
    suppressionMoreObserver = new IntersectionObserver(entries => {
        if (!entries.some(e => e.isIntersecting)) return;
        suppressionMoreObserver.disconnect();
        loadMoreSuppressions();
    }, { rootMargin: '0px 0px 400px 0px' });
    suppressionMoreObserver.observe(sentinel);
}

function renderSuppressionItem(s) {
    const REASON_TONE = { hard_bounce: 'fail', soft_bounce: 'warn', deferred_stuck: 'warn', rejected: 'warn', manual: '' };
    const SOURCE_TONE = { auto: 'info', manual: '', import: 'spam', rspamd: 'spam' };

    let syncBadge = '<span class="ui-muted">-</span>';
    if (suppressionReadOnly()) {
        syncBadge = `<span class="ui-muted" title="${i18n.th('Sync with Rspamd is off')}">${i18n.th('Off')}</span>`;
    } else if (s.active) {
        syncBadge = s.synced_to_rspamd
            ? `<span class="ui-text-ok" title="${i18n.th('Synced to Rspamd')}">${i18n.th('Synced')}</span>`
            : `<span class="ui-text-warn" title="${suppressionSyncLocked() ? i18n.th('Not synced: syncing to Rspamd needs the Read-Write API key') : i18n.th('Waiting to be written to Rspamd')}">${i18n.th('⟳ Pending')}</span>`;
    } else if (!s.synced_to_rspamd) {
        syncBadge = `<span class="ui-text-warn" title="${i18n.th('Waiting to be removed from Rspamd')}">${i18n.th('⟳ Pending')}</span>`;
    }

    const displayEmail = _cleanRegexDomain(s.email);
    const isRegexDomain = displayEmail !== s.email;
    const expiry = s.expires_in ? i18n.th('Expires in {0}', s.expires_in.human)
        : (!s.expires_at && s.active ? `<span class="ui-text-spam">${i18n.th('∞ Permanent')}</span>` : '-');

    return `
        <div class="ui-tr${!s.active ? ' ui-row-off' : ''}">
            <div class="ui-td ui-q-who">
                <div>${uiEntity(isRegexDomain ? 'domain' : 'address', displayEmail)}
                    ${isRegexDomain ? `<span class="ui-tag ui-tag-info" title="${escapeHtml(s.email)}">${i18n.th('Domain')}</span>` : ''}
                    ${!s.active ? uiTag(i18n.t('Inactive'), '') : ''}
                    ${s.is_expired ? uiTag(i18n.t('Expired'), 'fail') : ''}</div>
                ${s.notes ? `<small title="${escapeHtml(s.notes)}">${escapeHtml(s.notes)}</small>` : ''}
            </div>
            <span class="ui-td ui-td-wrap">${uiTag(suppressionReasonLabel(s.reason), REASON_TONE[s.reason] || '')} ${suppressionSourceTag(s.source, SOURCE_TONE)}</span>
            <span class="ui-td"><small class="ui-sec-unit">${i18n.th('Bounces')} </small>${s.bounce_count > 0 ? `${escapeHtml(String(s.bounce_count))} <small class="ui-muted">${i18n.th('(H:{0} S:{1})', String(s.hard_bounce_count), String(s.soft_bounce_count))}</small>` : '<span class="ui-muted">-</span>'}</span>
            <span class="ui-td">${expiry}</span>
            <span class="ui-td">${syncBadge}</span>
            <span class="ui-td"><small class="ui-sec-unit">${i18n.th('Added')} </small>${uiTime(s.created_at, formatAgo(s.created_at), { title: formatTime(s.created_at) })}</span>
            <span class="ui-td ui-td-end ui-row-actions">
                <button onclick="showBlockDetails(${Number(s.id)})" class="ui-btn ui-btn-sm">${i18n.th('Block details')}</button>
                <button onclick="showEditSuppressionModalById(${Number(s.id)})" class="ui-btn ui-btn-sm" title="${i18n.th('Edit suppression')}" data-acts="outbound">${i18n.th('Edit')}</button>
                <button onclick="toggleSuppressionOnce(${Number(s.id)}, ${!s.active}, this)" class="ui-btn ui-btn-sm" data-acts="outbound" title="${s.active ? i18n.th('Deactivate') : i18n.th('Reactivate')}">${s.active ? i18n.th('Disable') : i18n.th('Enable')}</button>
                <button onclick="deleteSuppression(${Number(s.id)}, '${escapeJsArg(s.email)}')" class="ui-btn ui-btn-sm ui-btn-danger" title="${i18n.th('Delete permanently')}" data-acts="outbound">${i18n.th('Delete')}</button>
            </span>
        </div>
    `;
}

async function loadSuppressionStats() {
    const container = document.getElementById('suppression-stats');
    if (!container) return;

    try {
        const response = await authenticatedFetch('/api/suppressions/stats');
        if (!response.ok) return;

        const stats = await response.json();
        const summary = document.getElementById('suppression-summary');
        if (summary) {
            const n = Number(stats.active) || 0;
            summary.textContent = stats.sync_on === false ? i18n.t('Suppressions are not synced with Rspamd.')
                : n ? i18n.tn(n, '{0} recipient blocked.', '{0} recipients blocked.', n.toLocaleString()) : i18n.t('No recipients blocked.');
        }

        container.innerHTML = `
            <div class="ui-kpi"><b>${escapeHtml(String(stats.active))}</b>${i18n.th('Active')}</div>
            <div class="ui-kpi"><b class="${stats.hard_bounce ? 'ui-fail' : ''}">${escapeHtml(String(stats.hard_bounce))}</b>${i18n.th('Hard Bounces')}</div>
            <div class="ui-kpi"><b class="${stats.soft_bounce ? 'ui-warn' : ''}">${escapeHtml(String(stats.soft_bounce))}</b>${i18n.th('Soft Bounces')}</div>
            <div class="ui-kpi"><b>${escapeHtml(String(stats.pending_sync))}</b>${i18n.th('Pending Sync')}</div>
        `;
    } catch (error) {
        console.error('Failed to load suppression stats:', error);
    }
}

const BLOCK_EVENT_TITLES = {
    hard_bounce: i18n.t('Delivery failed'), soft_bounce: i18n.t('Delivery delayed'), rejected: i18n.t('Delivery rejected'),
    deferred_stuck: i18n.t('Stuck in queue'), added: i18n.t('Added manually'), imported: i18n.t('Imported from CSV'),
    enabled: i18n.t('Enabled manually'), disabled: i18n.t('Disabled manually'), expiry_changed: i18n.t('Expiry changed'),
    notes_changed: i18n.t('Notes changed'), before_upgrade: i18n.t('Last saved reason'), loaded_from_rspamd: i18n.t('Loaded from Rspamd'),
    added_in_rspamd: i18n.t('Added in Rspamd')
};

const SUPPRESSION_SOURCE_LABELS = { rspamd: i18n.t('From Rspamd'), auto: i18n.t('Automatic'), manual: i18n.t('Manual'), import: i18n.t('Imported') };
const SUPPRESSION_SOURCE_TIPS = { rspamd: i18n.t("Added in mailcow to this app's Rspamd section, or loaded back from it. Permanent. Automatic processing does not change this entry; you can edit or delete it.") };

function suppressionSourceTag(source, tones) {
    const tag = uiTag(SUPPRESSION_SOURCE_LABELS[source || 'manual'] || source, tones[source] || '');
    const tip = SUPPRESSION_SOURCE_TIPS[source];
    return tip ? tag.replace('<span class="ui-tag', `<span title="${escapeHtml(tip)}" class="ui-tag`) : tag;
}
const BLOCK_OUTCOMES = { created: [i18n.t('Blocked'), 'fail'], activated: [i18n.t('Blocked again'), 'fail'], extended: [i18n.t('Block extended'), 'warn'],
    counted: [i18n.t('Counted, not blocked yet'), ''], kept: [i18n.t('Counted, block unchanged'), ''] };
let blockDetailsState = null;

function blockEventHtml(e) {
    const field = (label, value, mono) => value ? `<dt>${escapeHtml(label)}</dt><dd${mono ? ' class="ui-mono"' : ''}>${escapeHtml(String(value))}</dd>` : '';
    const entityField = (label, value) => value ? `<dt>${escapeHtml(label)}</dt><dd>${uiEntity('address', String(value), { plain: true })}</dd>` : '';
    const outcome = BLOCK_OUTCOMES[e.outcome];
    const message = e.correlation_key
        ? (e.message_available
            ? `<button type="button" class="ui-btn ui-btn-sm" onclick="viewMessageDetails('${escapeJsArg(e.correlation_key)}')">${i18n.th('Open message')}</button>`
            : `<small class="ui-muted">${i18n.th('No longer in Messages')}</small>`)
        : (['added', 'imported'].includes(e.kind) && !e.queue_id ? `<small class="ui-muted">${i18n.th('No message was linked to this entry.')}</small>` : '');
    const ids = field(i18n.t('Queue ID'), e.queue_id, true) + field(i18n.t('Message-ID'), e.message_id, true);
    const lines = (e.log_lines || []).map(l => `${escapeHtml(formatTime(l.time))}  ${escapeHtml(l.program || '')}: ${escapeHtml(l.message || '')}`).join('\n');
    const bounce = ['hard_bounce', 'soft_bounce', 'rejected', 'deferred_stuck'].includes(e.kind);
    const logs = bounce || e.queue_id
        ? `<details class="ui-block-logs"><summary>${i18n.th('Saved logs')}</summary>
            ${ids ? `<dl class="ui-block-fields">${ids}</dl>` : ''}
            ${lines ? `<pre class="ui-block-pre">${lines}</pre>` : `<p class="ui-muted">${i18n.th('No logs saved for this event.')}</p>`}
            ${e.logs_shortened ? `<p class="ui-muted">${i18n.th('Some log details were shortened.')}</p>` : ''}
          </details>` : '';
    return `<article class="ui-block-event">
        <header><b>${escapeHtml(BLOCK_EVENT_TITLES[e.kind] || e.kind)}</b>${outcome ? ' ' + uiTag(outcome[0], outcome[1]) : ''}
            <small class="ui-muted" title="${i18n.th('Recorded')}">${escapeHtml(formatTime(e.recorded_at))}</small></header>
        <dl class="ui-block-fields">
            ${field(i18n.t('Message time'), e.message_time ? formatTime(e.message_time) : null)}
            ${field(i18n.t('Reason'), (e.kind === 'before_upgrade' || !bounce) && e.reason ? suppressionReasonLabel(e.reason) : null)}
            ${field(i18n.t('Server reply'), e.server_reply)}
            ${entityField(i18n.t('From'), e.sender)}${entityField(i18n.t('To'), bounce ? e.recipient : null)}${field(i18n.t('Subject'), e.subject)}
            ${field(i18n.t('Notes'), e.notes)}
            ${['added', 'enabled', 'expiry_changed'].includes(e.kind) ? field(i18n.t('Expires'), e.expires_at ? formatTime(e.expires_at) : i18n.t('Never')) : ''}
        </dl>
        ${e.kind === 'before_upgrade' ? `<p class="ui-muted">${i18n.th('Older details were not saved.')}</p>` : ''}
        ${message}${logs}
    </article>`;
}

async function showBlockDetails(id, more) {
    const existing = document.getElementById('block-details-modal');
    if (!more) {
        if (existing) existing.remove();
        blockDetailsState = { id, page: 0, events: [], total: 0, email: '' };
        const closeDetails = () => document.getElementById('block-details-modal')?.remove();
        suppressionDialog('block-details-modal', i18n.t('Block details'), '<div id="block-details-body"><div class="ui-loading" role="status"><div class="loading"></div></div></div>',
            `<button type="button" class="ui-btn" data-cancel onclick="document.getElementById('block-details-modal').remove()">${i18n.th('Close')}</button>`,
            { size: 'md', close: closeDetails, backdropClose: closeDetails });
    }
    const body = document.getElementById('block-details-body');
    if (!body) return;
    const state = blockDetailsState;
    if (state.loading) return;
    state.loading = true;
    try {
        const res = await authenticatedFetch(`/api/suppressions/${Number(id)}/events?page=${state.page + 1}`);
        if (!res.ok) throw await responseError(res);
        const data = await res.json();
        state.page += 1;
        state.events = state.events.concat(data.events);
        state.total = data.total;
        state.email = _cleanRegexDomain(data.suppression.email);
    } catch (e) {
        body.innerHTML = `<p class="ui-text-fail">${i18n.th('Could not load block details: {0}', uiErrorText(e))}</p>`;
        return;
    } finally {
        state.loading = false;
    }
    const older = state.events.length < state.total
        ? `<button type="button" class="ui-btn ui-btn-sm" onclick="showBlockDetails(${Number(id)}, true)">${i18n.th('Show older')}</button>` : '';
    body.innerHTML = `<p class="ui-block-who">${escapeHtml(state.email)}</p>`
        + (state.events.length ? state.events.map(blockEventHtml).join('') : `<p class="ui-muted">${i18n.th('No block details saved.')}</p>`)
        + older;
}

function suppressionDialog(id, title, body, actions, { size = 'sm', close = () => uiCancelDialog(id), backdropClose = null } = {}) {
    return uiDialog({ id, title, size, close, backdropClose, bodyClass: 'ui-form', body, foot: actions }).backdrop;
}

let suppressionFromQueue = null;
let suppressionAfterAdd = null;

function showAddSuppressionModal(prefillEmail, queueId, { notes = 'Added from queue page', onAdded = null } = {}) {
    suppressionFromQueue = queueId && prefillEmail ? { email: String(prefillEmail).toLowerCase(), queueId } : null;
    suppressionAfterAdd = typeof onAdded === 'function' ? onAdded : null;
    suppressionDialog('add-suppression-modal', i18n.t('Add Suppression'), `
        <label><span class="ui-label">${i18n.th('Type')}</span>
            <select id="new-suppression-type" class="ui-select" onchange="updateSuppressionInputPlaceholder()">
                <option value="email">${i18n.th('Email Address')}</option>
                <option value="domain">${i18n.th('Domain')}</option>
            </select>
        </label>
        <label><span class="ui-label"><span id="new-suppression-label">${i18n.th('Email Address')}</span> <span class="ui-text-fail">*</span></span>
            <input type="text" id="new-suppression-email" class="ui-input" placeholder="user@example.com">
            <small id="new-suppression-hint" class="ui-muted hidden"></small>
        </label>
        <label><span class="ui-label">${i18n.th('Reason')}</span>
            <select id="new-suppression-reason" class="ui-select">
                <option value="manual">${i18n.th('Manual')}</option>
                <option value="hard_bounce">${i18n.th('Hard Bounce')}</option>
                <option value="soft_bounce">${i18n.th('Soft Bounce')}</option>
                <option value="deferred_stuck">${i18n.th('Deferred Stuck')}</option>
                <option value="rejected">${i18n.th('Rejected')}</option>
            </select>
        </label>
        <label><span class="ui-label">${i18n.th('Notes (optional)')}</span>
            <input type="text" id="new-suppression-notes" class="ui-input" placeholder="${i18n.th('Reason for suppression...')}">
        </label>
        <div>
            <label class="ui-check-label">
                <input type="checkbox" id="new-suppression-permanent" class="ui-check" checked onchange="toggleCreateExpiryField()">
                ${i18n.th('Permanent block')}
            </label>
            <label id="new-suppression-expiry-row" class="hidden ui-form-sub"><span class="ui-label">${i18n.th('Expires after (days)')}</span>
                <input type="number" id="new-suppression-expiry-days" min="1" max="365" value="7" class="ui-input">
            </label>
        </div>
    `, `
        <button onclick="uiCancelDialog('add-suppression-modal')" class="ui-btn" data-cancel>${i18n.th('Cancel')}</button>
        <button data-acts="outbound" onclick="createSuppressionOnce(this)" class="ui-btn ui-btn-primary">${i18n.th('Add Suppression')}</button>
    `);

    if (prefillEmail) {
        document.getElementById('new-suppression-email').value = prefillEmail;
        document.getElementById('new-suppression-notes').value = notes || '';
    }

    uiGuardDialog(document.getElementById('add-suppression-modal'));
    document.getElementById('new-suppression-email').focus();
}

function updateSuppressionInputPlaceholder() {
    const type = document.getElementById('new-suppression-type').value;
    const input = document.getElementById('new-suppression-email');
    const label = document.getElementById('new-suppression-label');
    const hint = document.getElementById('new-suppression-hint');
    if (!input) return;
    
    if (type === 'domain') {
        label.textContent = i18n.t('Domain Name');
        input.placeholder = 'example.com';
        hint.textContent = i18n.t('Enter the domain name only. It will be stored as a regex pattern: {0}', '/^.+@example\\.com$/i');
        hint.classList.remove('hidden');
    } else {
        label.textContent = i18n.t('Email Address');
        input.placeholder = 'user@example.com';
        hint.textContent = '';
        hint.classList.add('hidden');
    }
}

function toggleCreateExpiryField() {
    const permanent = document.getElementById('new-suppression-permanent').checked;
    const row = document.getElementById('new-suppression-expiry-row');
    if (row) {
        if (permanent) {
            row.classList.add('hidden');
        } else {
            row.classList.remove('hidden');
        }
    }
}

function createSuppressionOnce(button) {
    return uiOnce(button || 'suppression-add', createSuppression, button, i18n.t('Adding...'));
}
function suppressionDomainInput(value) {
    return String(value).trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '');
}

async function createSuppression() {
    if (!uiMayAct('outbound')) return;
    const field = document.getElementById('new-suppression-email');
    let email = field.value.trim();
    const type = document.getElementById('new-suppression-type').value;
    const reason = document.getElementById('new-suppression-reason').value;
    const notes = document.getElementById('new-suppression-notes').value.trim();

    if (!email) {
        uiFieldProblem(field, type === 'domain' ? i18n.t('Enter a domain name.') : i18n.t('Enter an email address.'));
        return;
    }

    if (type === 'domain') {
        if (!email.startsWith('/')) {
            const domain = suppressionDomainInput(email);
            if (domain.startsWith('*.')) {
                uiFieldProblem(field, i18n.t('Enter the domain without "*." - only that domain is blocked, not its subdomains.'));
                return;
            }
            if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(domain)) {
                uiFieldProblem(field, i18n.t('Enter a plain domain name, for example example.com'));
                return;
            }
            email = `/^.+@${escapeRegex(domain)}$/i`;
        }
    }
    
    const permanent = document.getElementById('new-suppression-permanent')?.checked ?? true;
    let expiresAt = null;
    if (!permanent) {
        const days = parseInt(document.getElementById('new-suppression-expiry-days')?.value) || 7;
        expiresAt = addDaysInZone(new Date(), days).toISOString();
    }
    
    try {
        const response = await authenticatedFetch('/api/suppressions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, type, reason, notes: notes || null, permanent, expires_at: expiresAt,
                queue_id: suppressionFromQueue && suppressionFromQueue.email === String(email).toLowerCase() ? suppressionFromQueue.queueId : null })
        });
        
        if (!response.ok) {
            const err = await response.json().catch(() => ({}));
            if (response.status === 409 && !(err.detail && err.detail.code)) {
                showToast(i18n.t('This address is already suppressed'), 'error');
                return;
            }
            throw new Error(i18n.t('Failed to create suppression: {0}', uiHttpErrorText(response.status, err)));
        }

        showToast(i18n.t('Suppression added: {0}', email), 'success');
        uiCloseSavedDialog('add-suppression-modal');
        loadSuppressions();
        loadSuppressionStats();
        autoSyncToRspamd();
        const after = suppressionAfterAdd;
        suppressionAfterAdd = null;
        if (after) after();
        
    } catch (error) {
        showToast(uiErrorText(error), 'error');
    }
}

const suppressionItemsById = new Map();

function showEditSuppressionModalById(id) {
    const s = suppressionItemsById.get(id);
    if (s) showEditSuppressionModal(s);
}

function showEditSuppressionModal(s) {
    const isPermanent = !s.expires_at;
    const currentExpiry = s.expires_at ? toZonedInputValue(s.expires_at) : '';

    suppressionDialog('edit-suppression-modal', i18n.t('Edit Suppression'), `
        <p class="ui-mono ui-muted">${escapeHtml(s.email)}</p>
        <div class="ui-md-ids ui-form-facts">
            <div class="ui-md-fact"><span>${i18n.th('Reason')}</span><div>${escapeHtml(suppressionReasonLabel(s.reason))}</div></div>
            <div class="ui-md-fact"><span>${i18n.th('Source')}</span><div>${escapeHtml(SUPPRESSION_SOURCE_LABELS[s.source || 'manual'] || s.source)}</div></div>
            ${s.bounce_count > 0 ? `<div class="ui-md-fact"><span>${i18n.th('Bounces')}</span><div>${escapeHtml(String(s.bounce_count))}</div></div>` : ''}
            <div class="ui-md-fact"><span>${i18n.th('Created')}</span><div>${formatTime(s.created_at)}</div></div>
        </div>
        <label><span class="ui-label">${i18n.th('Notes')}</span>
            <input type="text" id="edit-suppression-notes" value="${escapeHtml(s.notes || '')}" class="ui-input" placeholder="${i18n.th('Notes...')}">
        </label>
        <div>
            <label class="ui-check-label">
                <input type="checkbox" id="edit-suppression-permanent" class="ui-check" ${isPermanent ? 'checked' : ''} onchange="toggleEditExpiryField()">
                ${i18n.th('Permanent block')}
            </label>
            <div id="edit-suppression-expiry-row" class="ui-form-sub ${isPermanent ? 'hidden' : ''}">
                <label><span class="ui-label">${i18n.th('Expiry date & time')}</span>
                    <input type="datetime-local" id="edit-suppression-expiry" value="${currentExpiry}" data-shown="${currentExpiry}" class="ui-input">
                </label>
                <div class="ui-chip-row">
                    <button onclick="extendExpiryBy(7)" class="ui-chip">${i18n.th('+7 days')}</button>
                    <button onclick="extendExpiryBy(14)" class="ui-chip">${i18n.th('+14 days')}</button>
                    <button onclick="extendExpiryBy(30)" class="ui-chip">${i18n.th('+30 days')}</button>
                    <button onclick="extendExpiryBy(90)" class="ui-chip">${i18n.th('+90 days')}</button>
                </div>
            </div>
        </div>
    `, `
        <button onclick="uiCancelDialog('edit-suppression-modal')" class="ui-btn" data-cancel>${i18n.th('Cancel')}</button>
        <button data-acts="outbound" onclick="saveEditSuppressionOnce(${Number(s.id)}, this)" class="ui-btn ui-btn-primary">${i18n.th('Save Changes')}</button>
    `);
    uiGuardDialog(document.getElementById('edit-suppression-modal'));
}

function toggleEditExpiryField() {
    const permanent = document.getElementById('edit-suppression-permanent').checked;
    const row = document.getElementById('edit-suppression-expiry-row');
    if (row) {
        if (permanent) {
            row.classList.add('hidden');
        } else {
            row.classList.remove('hidden');
            const input = document.getElementById('edit-suppression-expiry');
            if (input && !input.value) input.value = toZonedInputValue(addDaysInZone(new Date(), 7));
        }
    }
}

function extendExpiryBy(days) {
    const input = document.getElementById('edit-suppression-expiry');
    if (!input) return;
    const base = fromZonedInputValue(input.value) || new Date();
    input.value = toZonedInputValue(addDaysInZone(base, days));
}

function saveEditSuppressionOnce(id, button) {
    return uiOnce(button || `suppression-edit:${id}`, () => saveEditSuppression(id), button, i18n.t('Saving...'));
}
async function saveEditSuppression(id) {
    if (!uiMayAct('outbound')) return;
    const notes = document.getElementById('edit-suppression-notes')?.value.trim() || null;
    const permanent = document.getElementById('edit-suppression-permanent')?.checked ?? true;
    
    let expiresAt;
    if (permanent) {
        expiresAt = 'null';
    } else {
        const input = document.getElementById('edit-suppression-expiry');
        const expiry = fromZonedInputValue(input?.value);
        if (!expiry) {
            showToast(i18n.t('Please set an expiry date'), 'error');
            return;
        }
        const wasPermanent = !(suppressionItemsById.get(id) || {}).expires_at;
        expiresAt = !wasPermanent && input.value === input.dataset.shown ? undefined : expiry.toISOString();
    }
    
    try {
        const response = await authenticatedFetch(`/api/suppressions/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ notes, expires_at: expiresAt })
        });
        
        if (!response.ok) throw await suppressionFailure(response, i18n.mark('Failed to update: {0}'));

        showToast(i18n.t('Suppression updated'), 'success');
        uiCloseSavedDialog('edit-suppression-modal');
        loadSuppressions();
        loadSuppressionStats();
        autoSyncToRspamd();
    } catch (error) {
        showToast(uiErrorText(error), 'error');
    }
}

function toggleSuppressionOnce(id, newActive, button) {
    return uiOnce(`suppression-toggle:${id}`, () => toggleSuppression(id, newActive), button);
}
async function toggleSuppression(id, newActive) {
    if (!uiMayAct('outbound')) return;
    try {
        const response = await authenticatedFetch(`/api/suppressions/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ active: newActive })
        });
        
        if (!response.ok) throw await suppressionFailure(response, i18n.mark('Failed to update: {0}'));

        showToast(newActive ? i18n.t('Suppression activated') : i18n.t('Suppression deactivated'), 'success');
        loadSuppressions();
        loadSuppressionStats();
        autoSyncToRspamd();
    } catch (error) {
        showToast(uiErrorText(error), 'error');
    }
}

async function deleteSuppression(id, email) {
    if (!uiMayAct('outbound')) return;
    if (!await showConfirmModal({ title: i18n.t('Delete suppression'), message: i18n.t('Delete suppression for {0}? This cannot be undone.', email), confirmText: i18n.t('Delete'), isDangerous: true })) return;

    try {
        const response = await authenticatedFetch(`/api/suppressions/${id}`, { method: 'DELETE' });
        if (!response.ok) throw await suppressionFailure(response, i18n.mark('Failed to delete: {0}'));

        showToast(i18n.t('Suppression deleted: {0}', email), 'success');
        loadSuppressions();
        loadSuppressionStats();
        autoSyncToRspamd();
    } catch (error) {
        showToast(uiErrorText(error), 'error');
    }
}

function suppressionListChangeText(changed) {
    if (!changed || !(changed.list_added || changed.list_removed)) return '';
    return i18n.t('List updated from Rspamd: {0} added, {1} deleted.', Number(changed.list_added || 0), Number(changed.list_removed || 0));
}

async function autoSyncToRspamd() {
    if (!uiMayAct('outbound')) return;
    try {
        const response = await authenticatedFetch('/api/suppressions/sync?after_change=true', { method: 'POST' });
        const body = await response.json().catch(() => ({}));
        const changed = response.ok ? body : (body.detail && body.detail.list_changed);
        const text = suppressionListChangeText(changed);
        if (text) showToast(text, 'info');
        if (!response.ok) console.warn('[autoSync] Background sync failed:', (body.detail && body.detail.message) || response.status);
    } catch (e) {
        console.warn('[autoSync] Background sync failed:', e.message);
    }
    loadSuppressions();
    loadSuppressionStats();
    loadSuppressionSyncNote();
}

function exportSuppressions() {
    const link = document.createElement('a');
    link.href = '/api/suppressions/export';
    link.download = '';
    document.body.appendChild(link);
    link.click();
    link.remove();
}

async function importSuppressions(event) {
    if (!uiMayAct('outbound')) return;
    const file = event.target.files[0];
    if (!file) return;
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
        const response = await authenticatedFetch('/api/suppressions/import', {
            method: 'POST',
            body: formData
        });
        
        if (!response.ok) throw await responseError(response);
        
        const result = await response.json();
        showToast(i18n.t('Imported {0} suppressions ({1} skipped)', result.imported, result.skipped), 'success');
        loadSuppressions();
        loadSuppressionStats();
        autoSyncToRspamd();
    } catch (error) {
        showToast(i18n.t('Import failed: {0}', uiErrorText(error)), 'error');
    }
    
    event.target.value = '';
}

function clearSuppressionFilters() {
    const search = document.getElementById('suppression-search');
    const reason = document.getElementById('suppression-filter-reason');
    const active = document.getElementById('suppression-filter-active');
    if (search) search.value = '';
    if (reason) reason.value = '';
    if (active) active.value = 'true';
    loadSuppressions(1);
}

let suppressionMenuWasOpen = null;
document.addEventListener('pointerdown', event => {
    if (!(event.target instanceof Element) || !event.target.closest('#suppression-more-btn')) return;
    const menu = document.getElementById('suppression-more-menu');
    suppressionMenuWasOpen = !!menu && menu.matches(':popover-open');
}, true);
function toggleSuppressionMoreMenu() {
    const menu = document.getElementById('suppression-more-menu');
    const wasOpen = suppressionMenuWasOpen;
    suppressionMenuWasOpen = null;
    if (!menu || typeof menu.showPopover !== 'function') return;
    const open = menu.matches(':popover-open');
    if (wasOpen ?? open) {
        if (open) menu.hidePopover();
    } else menu.showPopover();
}


function _cleanRegexDomain(email) {
    if (!email || !email.startsWith('/')) return email;
    const match = email.match(/^\/\^?\.\+@(?:\(\.\+\\\.\)\?)?(.+?)\$?\/i?$/);
    if (match) {
        return match[1].replace(/\\\./g, '.');
    }
    return email;
}

function toggleRegexWizard() {
    const panel = document.getElementById('regex-wizard-panel');
    if (panel) {
        panel.classList.toggle('hidden');
        if (!panel.classList.contains('hidden')) {
            const input = document.getElementById('regex-wizard-input');
            if (input) input.focus();
            updateRegexWizardPreview();
        }
    }
}

function updateRegexWizardPreview() {
    const type = document.getElementById('regex-wizard-type').value;
    const input = document.getElementById('regex-wizard-input');
    const label = document.getElementById('regex-wizard-input-label');
    const preview = document.getElementById('regex-wizard-preview');
    const result = document.getElementById('regex-wizard-result');
    const explain = document.getElementById('regex-wizard-explain');
    const addBtn = document.getElementById('regex-wizard-add-btn');
    
    const config = {
        email:          { label: i18n.t('Email address'),  placeholder: 'user@example.com' },
        domain:         { label: i18n.t('Domain'),          placeholder: 'example.com' },
        tld:            { label: i18n.t('TLD'),             placeholder: 'xyz' },
        keyword:        { label: i18n.t('Keyword'),         placeholder: 'sale' },
    };
    
    const c = config[type] || config.email;
    label.textContent = c.label;
    input.placeholder = c.placeholder;
    
    const value = input.value.trim();
    
    if (!value) {
        preview.classList.add('hidden');
        addBtn.disabled = true;
        return;
    }
    
    let pattern = '';
    let explanation = '';
    
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    
    switch (type) {
        case 'email':
            pattern = `/^${value.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$/i`;
            explanation = i18n.t('Blocks exactly: {0}', value);
            break;
        case 'domain': {
            const domain = suppressionDomainInput(value).replace(/^\*\./, '');
            pattern = `/^.+@(.+\\.)?${escapeRegex(domain)}$/i`;
            explanation = i18n.t('Blocks: *@{0} and all subdomains (e.g. *@sub.{0})', domain);
            break;
        }
        case 'tld':
            pattern = `/^.+\\.${escaped}$/i`;
            explanation = i18n.t('Blocks all addresses from .{0} domains', value);
            break;
        case 'keyword':
            pattern = `/.*${escaped}.*/i`;
            explanation = i18n.t('Blocks any address containing "{0}"', value);
            break;
    }
    
    result.textContent = pattern;
    explain.textContent = explanation;
    preview.classList.remove('hidden');
    addBtn.disabled = false;
}

function regexWizardAdd() {
    const result = document.getElementById('regex-wizard-result');
    const textarea = document.getElementById('map-editor-content');
    const input = document.getElementById('regex-wizard-input');
    if (!result || !textarea) return;
    
    const pattern = result.textContent;
    if (!pattern) return;
    
    let content = textarea.value;
    if (content && !content.endsWith('\n')) {
        content += '\n';
    }
    content += pattern;
    textarea.value = content;
    
    textarea.dispatchEvent(new Event('input'));
    
    showToast(i18n.t('Pattern added: {0}', pattern), 'success');
    
    input.value = '';
    updateRegexWizardPreview();
    
    textarea.scrollTop = textarea.scrollHeight;
}
