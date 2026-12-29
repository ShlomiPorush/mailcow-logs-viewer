async function loadAbout() {
    const box = document.getElementById('about-content');
    if (!box) return;
    const get = async url => {
        try {
            const res = await authenticatedFetch(url);
            return res.ok ? await res.json() : null;
        } catch (e) {
            return null;
        }
    };
    const [info, app, version, mailcow, rw, health] = await Promise.all([
        get('/api/settings/info'), get('/api/info'), get('/api/status/app-version'),
        get('/api/status/mailcow-connection'), get('/api/rw-status'), get('/api/health'),
    ]);
    if (!info) {
        box.innerHTML = `<p class="ui-empty ui-text-fail">${i18n.th('Failed to load the app information.')}${uiRetryButton('loadAbout()')}</p>`;
        return;
    }
    if (version) versionInfoCache.version_info = version;
    const appVersion = (app && app.version) || versionInfoCache.app_version || 'Unknown';
    const versionInfo = version || versionInfoCache.version_info || {};
    const config = info.configuration || {};

    box.innerHTML = `
        <div class="ui-list-head"><h2 class="ui-h2">${i18n.th('What the app relies on')}</h2></div>
        <div class="ui-st-cards ui-about-health">${aboutHealthCards(info, mailcow, rw, health).join('')}</div>
        <div class="ui-dash-grid ui-status-pair">
            ${aboutVersionPanel(appVersion, versionInfo)}
            ${aboutConfigurationPanel(config, app)}
        </div>
    `;
    wireVersionPanel(box, appVersion, versionInfo);
}

function aboutHealthCards(info, mailcow, rw, health) {
    const card = (label, tone, value, detail, actions) => `
        <div class="ui-st-card ui-about-card">
            <span class="ui-st-card-label">${escapeHtml(label)}</span>
            <b class="${tone ? `ui-${tone}` : ''}">${escapeHtml(value)}</b>
            <small>${detail}</small>
            ${actions ? `<div class="ui-chip-row">${actions}</div>` : ''}
        </div>`;
    const settingsBtn = section => `<button data-acts="admin" type="button" class="ui-btn ui-btn-sm" onclick="navigateTo('settings', { sub: '${section}' })">${i18n.th('Settings')}</button>`;
    const mono = text => `<span class="ui-mono">${escapeHtml(text)}</span>`;
    const config = info.configuration || {};
    const smtp = info.smtp_configuration || {};
    const imap = info.dmarc_configuration || {};
    const geoip = info.geoip_configuration || {};
    const keyless = (geoip.databases || {}).source === 'ip2location';
    const maxmind = keyless ? null : config.maxmind_status;
    const cards = [];

    const dbOk = health && health.database === 'connected';
    const postgres = `PostgreSQL${config.database_version ? ` ${escapeHtml(config.database_version)}` : ''}`;
    cards.push(card(i18n.t('Database'), health ? (dbOk ? 'ok' : 'fail') : 'warn', health ? (dbOk ? i18n.t('Connected') : i18n.t('Not connected')) : i18n.t('Unknown'),
        !health ? i18n.th('Could not check {0}.', i18n.markup(postgres))
            : dbOk ? i18n.th('{0}. Every log, message and report is stored here.', i18n.markup(postgres))
                : i18n.th('{0} is not answering. Nothing can be read or saved until it is back.', i18n.markup(postgres)), ''));

    cards.push(card(i18n.t('mailcow API'), !mailcow ? 'warn' : mailcow.connected ? 'ok' : 'fail',
        !mailcow ? i18n.t('Unknown') : mailcow.connected ? i18n.t('Connected') : i18n.t('Not connected'),
        !config.mailcow_url ? i18n.th('Add the mailcow address and API key to start reading the logs.')
            : !mailcow ? i18n.th('Could not check {0}.', i18n.markup(mono(config.mailcow_url)))
                : mailcow.connected ? i18n.th('Logs are read from {0}.', i18n.markup(mono(config.mailcow_url)))
                    : i18n.th('No new logs until {0} can be reached.', i18n.markup(mono(config.mailcow_url))), settingsBtn('mailcow')));

    const checked = (name, status, works) => {
        if (!status || !status.configured) return { tone: 'ok', value: i18n.t('Configured'), detail: `${works} ${i18n.th('It has not been checked yet.')}` };
        if (status.valid) return { tone: 'ok', value: i18n.t('Accepted'), detail: works };
        const known = typeof credentialCheckError === 'function' ? credentialCheckError(name, status) : [i18n.t('Not accepted'), ''];
        return { tone: 'fail', value: known[0], detail: escapeHtml(known[1]) };
    };

    const rwOn = rw ? rw.rw_configured : mailcowRwConfigured;
    const rwCheck = rwOn && checked('mailcow_rw_key', config.mailcow_rw_key_status,
        i18n.th('You can ban addresses, release messages and edit maps in mailcow from here.'));
    cards.push(card(i18n.t('Read-write API key'), rwOn ? rwCheck.tone : 'warn', rwOn ? rwCheck.value : i18n.t('Not configured'),
        rwOn ? rwCheck.detail : i18n.th('View only. Add a read-write key to ban, release and edit from here.'), settingsBtn('mailcow')));

    const smtpOn = smtp.enabled && smtp.configured !== false;
    cards.push(card(i18n.t('Email alerts (SMTP)'), smtpOn ? 'ok' : '', smtpOn ? i18n.t('Configured') : i18n.t('Not set up'),
        smtpOn ? i18n.th('Alerts and the weekly summary are sent through {0}.', i18n.markup(mono(`${smtp.host || ''}${smtp.port ? `:${smtp.port}` : ''}`)))
            : i18n.th('Set it up to get alerts and the weekly summary by email.'),
        (smtpOn ? `<button type="button" class="ui-btn ui-btn-sm" onclick="testSmtpConnection()" data-acts="admin">${i18n.th('Test SMTP')}</button>` : '') + settingsBtn('smtp')));

    cards.push(card(i18n.t('Report mailbox (IMAP)'), imap.imap_sync_enabled ? 'ok' : '', imap.imap_sync_enabled ? i18n.t('Collecting') : i18n.t('Not set up'),
        imap.imap_sync_enabled ? i18n.th('DMARC and TLS reports are collected from {0}.', i18n.markup(mono(imap.imap_host || '')))
            : i18n.th('Reports arrive only when you upload them. Connect a mailbox to collect them automatically.'),
        (imap.imap_sync_enabled ? `<button type="button" class="ui-btn ui-btn-sm" onclick="testImapConnection()" data-acts="admin">${i18n.th('Test IMAP')}</button>` : '') + settingsBtn('dmarc_imap')));

    let geoTone = '', geoValue = i18n.t('Not set up'), geoDetail = i18n.th('Set up GeoIP in Settings to see where IP addresses come from.');
    if (geoip.enabled) {
        const licenseBad = maxmind && maxmind.configured && maxmind.valid === false;
        const dbBad = geoip.db_valid === false;
        geoTone = licenseBad || dbBad ? 'fail' : 'ok';
        geoValue = licenseBad ? i18n.t('License invalid') : dbBad ? i18n.t('Database damaged') : i18n.t('Working');
        geoDetail = licenseBad ? (maxmind.error ? i18n.th('MaxMind refused the license key: {0}', i18n.markup(escapeHtml(maxmind.error))) : i18n.th('MaxMind refused the license key.'))
            : dbBad ? i18n.th('The location databases are damaged. Download them again in Settings.')
                : maxmind || keyless ? i18n.th('Shows the country and network of every IP address.')
                    : i18n.th('Shows the country and network of every IP address. The license has not been checked yet.');
    }
    cards.push(card('GeoIP', geoTone, geoValue, geoDetail, settingsBtn('geoip')));

    const rspamdCheck = config.rspamd_configured && checked('rspamd_password', config.rspamd_password_status,
        i18n.th('The Rspamd maps are read, and the suppression list syncs with Rspamd.'));
    cards.push(card('Rspamd', config.rspamd_configured ? rspamdCheck.tone : '', config.rspamd_configured ? rspamdCheck.value : i18n.t('Not set up'),
        config.rspamd_configured ? rspamdCheck.detail
            : i18n.th('Add the Rspamd password to see the Rspamd maps and sync the suppression list.'), settingsBtn('mailcow')));

    const methods = [
        config.basic_auth_enabled ? `Basic Auth${config.auth_username ? ` (${escapeHtml(config.auth_username)})` : ''}` : '',
        config.oauth2_enabled ? `OAuth2${config.oauth2_provider_name ? ` (${escapeHtml(config.oauth2_provider_name)})` : ''}` : '',
    ].filter(Boolean);
    const signingIn = methods.length > 1 ? i18n.th('Signing in with {0} or {1}.', i18n.markup(methods[0]), i18n.markup(methods[1]))
        : methods.length ? i18n.th('Signing in with {0}.', i18n.markup(methods[0])) : i18n.th('Signing in with a password.');
    cards.push(card(i18n.t('Sign-in'), config.auth_enabled ? 'ok' : 'warn', config.auth_enabled ? i18n.t('Required') : i18n.t('Open'),
        config.auth_enabled ? signingIn
            : i18n.th('Anyone who can reach this app can see everything in it.'), settingsBtn('auth')));
    return cards;
}

function aboutVersionPanel(appVersion, versionInfo) {
    return `
        <section class="ui-panel">
            <div class="ui-panel-head">${i18n.th('Version')}</div>
            <div class="ui-kv"><span>${i18n.th('Current Version')}</span><b><button type="button" id="current-version-text" class="ui-link-row ui-link" title="${i18n.th('Click to view changelog')}">v${escapeHtml(appVersion)}</button></b></div>
            <div class="ui-kv"><span>${i18n.th('Latest Version')}</span><b id="settings-latest-version">${renderLatestVersionState(versionInfo)}</b></div>
            <div class="ui-set-version-foot">
                <span id="settings-version-checked" class="ui-muted">${versionInfo.last_checked ? i18n.th('Last checked: {0}', i18n.markup(formatDate(versionInfo.last_checked))) : ''}</span>
                <button type="button" id="check-version-btn" class="ui-btn ui-btn-sm">
                    <svg id="check-version-icon" width="14" height="14" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path>
                    </svg>
                    <span id="check-version-text">${i18n.th('Check Now')}</span>
                </button>
            </div>
            <div id="settings-update-note">${renderUpdateNote(versionInfo)}</div>
        </section>`;
}

function aboutConfigurationPanel(config, app = null) {
    const kv = (label, value, cls = '') => `<div class="ui-kv"><span>${label}</span><b class="${cls}">${value}</b></div>`;
    return `
        <section class="ui-panel">
            <div class="ui-panel-head">${i18n.th('Configuration')}</div>
            ${kv(i18n.th('mailcow URL'), escapeHtml(config.mailcow_url || i18n.t('N/A')), 'ui-mono ui-kv-small')}
            ${kv(i18n.th('Server IP'), config.server_ip ? `<span class="ui-text-ok">✓</span> ${escapeHtml(config.server_ip)}` : `<span class="ui-muted">${i18n.th('Not available')}</span>`, 'ui-mono ui-kv-small')}
            ${kv(i18n.th('Time zone'), aboutTimeZone(config, app), 'ui-kv-small')}
        </section>`;
}

function aboutTimeZone(config, app) {
    const zone = (app && app.timezone) || config.timezone || 'UTC';
    if (app && app.timezone_valid === false) {
        return `${escapeHtml(zone)} <small class="ui-text-warn">${escapeHtml(i18n.t('"{0}" is not a known time zone', app.timezone_configured))}</small>`;
    }
    if (app && !app.timezone_configured) return `${escapeHtml(zone)} <small class="ui-muted">${i18n.th('not set')}</small>`;
    return escapeHtml(zone);
}

function wireVersionPanel(content, appVersion, versionInfo) {
    const currentVersionText = document.getElementById('current-version-text');
    if (currentVersionText) {
        currentVersionText.onclick = async () => {
            try {
                const versionForApi = appVersion.startsWith('v') ? appVersion.substring(1) : appVersion;
                const response = await authenticatedFetch(`/api/status/app-version/changelog/${encodeURIComponent(versionForApi)}`);
                if (response.ok) {
                    const data = await response.json();
                    showChangelogModal(data.changelog);
                } else {
                    showChangelogModal('', i18n.t('Failed to load changelog'));
                }
            } catch (error) {
                console.error('Failed to load changelog:', error);
                showChangelogModal('', i18n.t('Failed to load changelog'));
            }
        };
    }

    if (typeof marked !== 'undefined' && versionInfo && versionInfo.changelog) {
        marked.setOptions({ breaks: true, gfm: true });
        content.querySelectorAll('.update-changelog-content').forEach(el => {
            el.innerHTML = renderMarkdown(versionInfo.changelog);
        });
    }

    const btn = document.getElementById('check-version-btn');
    if (!btn) return;
    const REFRESH_PATH = 'M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15';
    btn.onclick = async () => {
        const icon = document.getElementById('check-version-icon');
        const text = document.getElementById('check-version-text');
        const reset = (cls, delay) => setTimeout(() => {
            btn.classList.remove(cls);
            if (text) text.textContent = i18n.t('Check Now');
            const path = icon && icon.querySelector('path');
            if (path) path.setAttribute('d', REFRESH_PATH);
            btn.disabled = false;
        }, delay);
        btn.disabled = true;
        if (icon) icon.classList.add('animate-spin');
        if (text) text.textContent = i18n.t('Checking...');
        try {
            const response = await authenticatedFetch('/api/status/app-version?force=true');
            if (!response.ok) throw await responseError(response);
            const fresh = await response.json();
            versionInfoCache.version_info = fresh;
            updateVersionInfoUI(fresh);
            btn.classList.add('ui-btn-done');
            if (text) text.textContent = i18n.t('Done');
            if (icon) {
                icon.classList.remove('animate-spin');
                const path = icon.querySelector('path');
                if (path) path.setAttribute('d', 'M5 13l4 4L19 7');
            }
            btn.disabled = false;
            reset('ui-btn-done', 3000);
        } catch (error) {
            console.error('Failed to check version:', error);
            btn.classList.add('ui-btn-failed');
            if (text) text.textContent = i18n.t('Error');
            if (icon) icon.classList.remove('animate-spin');
            reset('ui-btn-failed', 2000);
        }
    };
}
