let devicesPage = 1;
let devicesSort = { by: 'last_seen', dir: 'desc' };
let devicesRequest = 0;

function devicesSortAttr(key) {
    return ` data-sort-key="${key}" aria-sort="${devicesSort.by === key ? (devicesSort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}"`;
}

function devicesSortBy(key, dir) {
    devicesSort = { by: key, dir };
    loadDevices(1);
}

function applyDevicesFilters() {
    uiFilterBarSync();
    loadDevices(1);
}

function resetDevicesFilters() {
    document.getElementById('devices-search').value = '';
    document.getElementById('devices-type-filter').value = '';
    document.getElementById('devices-seen-filter').value = 'all';
    devicesSort = { by: 'last_seen', dir: 'desc' };
    uiFilterBarSync();
    loadDevices(1);
}

let devicesShownJson = null;

async function loadDevices(page, { quiet = false } = {}) {
    devicesPage = page || devicesPage || 1;
    const request = ++devicesRequest;
    const container = document.getElementById('devices-list');
    const search = document.getElementById('devices-search').value.trim();
    const type = document.getElementById('devices-type-filter').value;
    const seen = document.getElementById('devices-seen-filter').value;

    const params = new URLSearchParams({ page: devicesPage, per_page: 50, seen, sort_by: devicesSort.by, sort_dir: devicesSort.dir });
    if (search) params.append('search', search);
    if (type) params.append('device_type', type);

    try {
        const response = await authenticatedFetch(`/api/devices?${params}`, quiet ? { timeout: PAGE_REFRESH_TIMEOUT } : {});
        if (!response.ok) throw await responseError(response);
        const data = await response.json();
        if (request !== devicesRequest) return;
        const json = JSON.stringify(data);
        if (quiet && (json === devicesShownJson || document.activeElement === document.getElementById('devices-type-filter') || uiTextHeld(container))) return;
        devicesShownJson = json;
        renderDevicesSummary(data);
        renderDevicesTypes(data.device_types, type);
        renderDevicesList(container, data);
    } catch (error) {
        if (request !== devicesRequest) return;
        console.error('Failed to load devices:', error);
        if (quiet && devicesShownJson !== null) return;
        devicesShownJson = null;
        container.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Could not load the devices: {0}', i18n.markup(escapeHtml(uiSentence(uiErrorText(error)))))} <button type="button" class="ui-link-row ui-link" onclick="loadDevices()">${i18n.th('Try again')}</button></p>`;
    }
}

function renderDevicesSummary(data) {
    const note = document.getElementById('devices-last-update');
    if (data.last_status === 'failed') {
        note.innerHTML = `<span class="ui-text-warn">${i18n.th('The last check failed. See Status → Jobs.')}</span>`;
    } else {
        note.textContent = data.last_run ? i18n.t('Checked {0}', formatAgo(data.last_run)) : i18n.t('Not checked yet');
        note.title = data.last_run ? formatTime(data.last_run) : '';
    }
}

function renderDevicesTypes(types, picked) {
    const select = document.getElementById('devices-type-filter');
    const all = [...new Set([...(types || []), ...(picked ? [picked] : [])])];
    select.innerHTML = `<option value="" data-short="${i18n.th('All')}">${i18n.th('All device types')}</option>`
        + all.map(t => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join('');
    select.value = picked;
    uiFilterBarSync();
}

function renderDevicesList(container, data) {
    const pager = document.getElementById('devices-pager');
    document.getElementById('devices-count').textContent = uiCountLabel(data.total, 'device', 'devices');
    document.getElementById('devices-foot').classList.toggle('hidden', data.total_pages <= 1);
    pager.innerHTML = data.total_pages > 1 ? `
        <nav class="ui-pager" aria-label="${i18n.th('Device pages')}">
            ${data.page > 1 ? `<button onclick="loadDevices(${Number(data.page) - 1})" class="ui-btn ui-btn-sm">${i18n.th('← Prev')}</button>` : ''}
            <span class="ui-muted">${i18n.th('Page {0}/{1}', Number(data.page), Number(data.total_pages))}</span>
            ${data.page < data.total_pages ? `<button onclick="loadDevices(${Number(data.page) + 1})" class="ui-btn ui-btn-sm">${i18n.th('Next →')}</button>` : ''}
        </nav>` : '';

    if (!data.items.length) {
        container.innerHTML = data.summary.devices === 0 ? `
            <div class="ui-empty">
                <p><b>${i18n.th('No ActiveSync devices yet')}</b></p>
                <p>${i18n.th('A phone, tablet or Outlook appears here after its first sync over ActiveSync. The SOGo log is read every minute.')}</p>
            </div>` : `
            <div class="ui-empty">
                <p><b>${i18n.th('No devices match these filters')}</b></p>
                <p><button onclick="resetDevicesFilters()" class="ui-btn ui-btn-sm">${i18n.th('Reset filters')}</button></p>
            </div>`;
        return;
    }

    const geoNote = data.geoip ? '' : `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Location needs GeoIP'),
        i18n.th('The country, city and network of each address come from the MaxMind GeoIP databases. Add the MaxMind keys in Settings → MaxMind.'))}</div>`;
    const newAfter = Date.now() - data.thresholds.new_days * 86400000;
    const staleBefore = Date.now() - data.thresholds.stale_days * 86400000;
    container.innerHTML = `${geoNote}
        <div class="ui-table ui-stack" data-sort-handler="devicesSortBy" data-sort-at="devices-search" data-sort-name="${i18n.th('devices')}" data-sort-default="last_seen:desc" style="--ui-cols: minmax(200px, 1.6fr) minmax(170px, 1.4fr) minmax(120px, 1fr) minmax(120px, 1fr) 100px 100px; --ui-table-min: 880px">
            <div class="ui-tr ui-tr-head"><span data-sort-kind="text"${devicesSortAttr('username')}>${i18n.th('User')}</span><span data-sort-kind="text"${devicesSortAttr('device_type')}>${i18n.th('Device')}</span><span data-sort-kind="text"${devicesSortAttr('last_ip')}>${i18n.th('Last IP')}</span><span data-sort-kind="text"${devicesSortAttr('last_command')}>${i18n.th('Last request')}</span><span data-sort-kind="date"${devicesSortAttr('first_seen')}>${i18n.th('First seen')}</span><span data-sort-kind="date"${devicesSortAttr('last_seen')}>${i18n.th('Last seen')}</span></div>
            ${data.items.map(d => renderDeviceRow(d, newAfter, staleBefore)).join('')}
        </div>`;
}

function deviceStatusTag(status) {
    if (!status || status < 400) return '';
    const label = status === 401 ? i18n.t('Sign-in failed') : status === 403 ? i18n.t('Refused') : i18n.t('Error {0}', Number(status));
    return `<span class="ui-tag ui-tag-fail" title="${i18n.th('SOGo answered HTTP {0}', Number(status))}">${escapeHtml(label)}</span>`;
}

function deviceLocation(d) {
    const place = [d.country_name, d.city].filter(Boolean).join(', ');
    if (!place) return '';
    const flag = d.country_code ? getFlagUrl(d.country_code, '16x12') : '';
    const network = [d.asn, d.asn_org].filter(Boolean).join(' ');
    return `<small${network ? ` title="${escapeHtml(network)}"` : ''}>${flag ? `<img class="ui-sec-flag" src="${flag}" alt="" width="16" height="12" onerror="this.remove()">` : ''}${escapeHtml(place)}</small>`;
}

const DEVICE_CLIENT_NOTE = {
    Gmail: i18n.t('Gmail, or another app built on the Android mail code: they name devices the same way'),
};

function renderDeviceRow(d, newAfter, staleBefore) {
    const name = d.model || d.device_type || i18n.t('Unknown device');
    const client = d.client && d.client.toLowerCase() !== name.toLowerCase() ? d.client : '';
    const isNew = new Date(d.first_seen).getTime() >= newAfter;
    const isStale = new Date(d.last_seen).getTime() < staleBefore;
    return `
        <div class="ui-tr">
            <span class="ui-td">${uiEntity('address', d.username)}</span>
            <div class="ui-td ui-q-who">
                <div><bdi title="${escapeHtml(d.model ? i18n.t('Device ID {0} (reported as {1})', d.device_id, d.device_type) : i18n.t('Device ID {0}', d.device_id))}">${escapeHtml(name)}</bdi>${client ? ` <small class="ui-muted" title="${escapeHtml(DEVICE_CLIENT_NOTE[client] || i18n.t('Recognised from how the app names the device'))}">${escapeHtml(client)}</small>` : ''} ${isNew ? uiTag(i18n.t('New'), 'info') : ''}</div>
            </div>
            <div class="ui-td ui-q-who ui-dev-ip"><div><small class="ui-sec-unit">${i18n.th('IP')} </small>${d.last_ip ? uiEntity('ip', d.last_ip, { mono: true }) : '<span class="ui-muted">-</span>'}</div>${deviceLocation(d)}</div>
            <span class="ui-td ui-td-wrap"><small class="ui-sec-unit">${i18n.th('Last request')} </small>${escapeHtml(d.last_command || '-')} ${deviceStatusTag(d.last_status)}</span>
            <span class="ui-td"><small class="ui-sec-unit">${i18n.th('First seen')} </small>${uiTime(d.first_seen, formatAgo(d.first_seen), { title: formatTime(d.first_seen) })}</span>
            <span class="ui-td${isStale ? ' ui-muted' : ''}"><small class="ui-sec-unit">${i18n.th('Last seen')} </small>${uiTime(d.last_seen, formatAgo(d.last_seen), { title: formatTime(d.last_seen) })}</span>
        </div>`;
}
