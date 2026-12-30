let settingsTab = null;
let settingsFirstTab = null;

const SETTINGS_THEME_TOKENS = {
    page: ['--ui-page'],
    content: ['--ui-bg', '--ui-raise', '--ui-side', '--ui-on-accent', '--ui-side-on-ink'],
    panels: ['--ui-panel', '--ui-side-card'],
    lines: ['--ui-line'],
    text: ['--ui-ink', '--ui-accent', '--ui-side-ink', '--ui-side-on'],
    secondary_text: ['--ui-muted', '--ui-side-muted'],
};
const SETTINGS_THEME_MODES = ['light', 'dark'];
const settingsModeColorKeys = mode => Object.keys(SETTINGS_THEME_TOKENS).map(part => `color_${mode}_${part}`);
const SETTINGS_COLOR_KEYS = SETTINGS_THEME_MODES.flatMap(settingsModeColorKeys);
const SETTINGS_PALETTES = {
    light: [
        { id: 'white', name: i18n.t('White') },
        { id: 'soft', name: i18n.t('Soft gray'), colors: ['#E1E5EA', '#F1F3F5', '#E7EAEE', '#CDD3DA', '#1F2937', '#4B5563'] },
        { id: 'warm', name: i18n.t('Warm'), colors: ['#ECE7DD', '#F8F5EE', '#F1EDE4', '#DDD6C8', '#2A2620', '#6B6357'] },
    ],
    dark: [
        { id: 'black', name: i18n.t('Black') },
        { id: 'navy', name: i18n.t('Navy'), colors: ['#0B1120', '#111827', '#1F2937', '#374151', '#F3F4F6', '#9CA3AF'] },
        { id: 'graphite', name: i18n.t('Graphite'), colors: ['#18181B', '#202024', '#2A2A2F', '#3A3A40', '#EDEDEF', '#A1A1AA'] },
    ],
};

const SETTINGS_LABEL_OVERRIDES = {
    mailcow_url: i18n.t('mailcow URL'),
    rspamd_url: i18n.t('Rspamd URL'),
    disabled_features: i18n.t('Disabled Features'),
    mailcow_api_key: i18n.t('Read-only API key'),
    mailcow_api_key_rw: i18n.t('Read-write API key'),
    mailcow_api_timeout: i18n.t('API timeout (seconds)'),
    mailcow_api_verify_ssl: i18n.t('Verify TLS certificates'),
    rspamd_password: i18n.t('Rspamd password'),
    fetch_interval: i18n.t('Fetch message and security logs every (seconds)'),
    fetch_count_postfix: i18n.t('Postfix logs per request'),
    fetch_count_rspamd: i18n.t('Rspamd logs per request'),
    fetch_count_netfilter: i18n.t('Netfilter logs per request'),
    fetch_max_pages: i18n.t('Maximum pages per fetch'),
    retention_days: i18n.t('Keep mail logs (days)'),
    blacklist_emails: i18n.t('Exclude email addresses'),
    max_correlation_age_minutes: i18n.t('Stop linking after (minutes)'),
    correlation_check_interval: i18n.t('Check for links every (seconds)'),
    app_port: i18n.t('Container port'),
    app_url: i18n.t('App URL'),
    app_title: i18n.t('App title'),
    app_logo_url: i18n.t('Logo URL'),
    color_light_page: i18n.t('Page background'),
    color_light_content: i18n.t('Content background'),
    color_light_panels: i18n.t('Panels'),
    color_light_lines: i18n.t('Lines'),
    color_light_text: i18n.t('Text'),
    color_light_secondary_text: i18n.t('Secondary text'),
    color_dark_page: i18n.t('Page background'),
    color_dark_content: i18n.t('Content background'),
    color_dark_panels: i18n.t('Panels'),
    color_dark_lines: i18n.t('Lines'),
    color_dark_text: i18n.t('Text'),
    color_dark_secondary_text: i18n.t('Secondary text'),
    log_level: i18n.t('Log level'),
    date_format: i18n.t('Date format'),
    app_language: i18n.t('System language'),
    time_format: i18n.t('Time format'),
    debug: i18n.t('Debug mode'),
    max_search_results: i18n.t('Maximum search results'),
    csv_export_limit: i18n.t('Maximum CSV rows'),
    scheduler_workers: i18n.t('Background jobs at once'),
    blacklist_dns_servers: i18n.t('DNS resolvers'),
    blacklist_source_server_ip: i18n.t('mailcow public IP'),
    blacklist_source_transports: i18n.t('Transport IPs'),
    blacklist_source_relayhosts: i18n.t('Relayhost IPs'),
    blacklist_source_manual_hosts: i18n.t('Additional hosts'),
    domain_spf_source_server_ip: i18n.t('mailcow public IP'),
    domain_spf_source_transports: i18n.t('Transport IPs'),
    domain_spf_source_relayhosts: i18n.t('Relayhost IPs'),
    domain_spf_source_manual_hosts: i18n.t('Additional sending hosts'),
    domain_spf_source_dmarc_history: i18n.t('IPs from DMARC reports'),
    basic_auth_enabled: i18n.t('Enable Basic Auth'),
    auth_username: i18n.t('Username'),
    auth_password: i18n.t('Password'),
    auth_max_failure_clients: i18n.t('Maximum tracked sign-in addresses'),
    oauth2_enabled: i18n.t('Enable OAuth2 / OIDC'),
    oauth2_provider_name: i18n.t('Provider name'),
    oauth2_issuer_url: i18n.t('Issuer URL'),
    oauth2_authorization_url: i18n.t('Authorization URL'),
    oauth2_token_url: i18n.t('Token URL'),
    oauth2_userinfo_url: i18n.t('User info URL'),
    oauth2_client_id: i18n.t('Client ID'),
    oauth2_client_secret: i18n.t('Client secret'),
    oauth2_redirect_uri: i18n.t('Redirect URI'),
    oauth2_scopes: i18n.t('Scopes'),
    oauth2_use_oidc_discovery: i18n.t('Discover endpoints automatically'),
    oauth2_trust_unverified_email: i18n.t('Trust unverified email addresses'),
    session_secret_key: i18n.t('Session signing key'),
    session_max_entries: i18n.t('Maximum active sessions'),
    smtp_enabled: i18n.t('Enable email delivery'),
    smtp_host: i18n.t('SMTP host'),
    smtp_port: i18n.t('SMTP port'),
    smtp_use_tls: i18n.t('Use STARTTLS'),
    smtp_use_ssl: i18n.t('Use implicit TLS'),
    smtp_verify_ssl: i18n.t('Verify TLS certificates'),
    smtp_user: i18n.t('SMTP username'),
    smtp_password: i18n.t('SMTP password'),
    smtp_from: i18n.t('From address'),
    smtp_relay_mode: i18n.t('Send without authentication'),
    admin_email: i18n.t('Admin email'),
    blacklist_alert_email: i18n.t('Blocklist alert email'),
    enable_weekly_summary: i18n.t('Send weekly summary'),
    dns_change_alerts_enabled: i18n.t('Alert on DNS changes'),
    mailcow_down_alerts_enabled: i18n.t('Alert when mailcow is down'),
    smtp_abuse_enabled: i18n.t('Block mailboxes over the limit'),
    smtp_abuse_threshold: i18n.t('Message limit'),
    smtp_abuse_window_minutes: i18n.t('Count messages over (minutes)'),
    smtp_abuse_revoke_app_passwords: i18n.t('Revoke app passwords when blocking'),
    smtp_abuse_unblock_grace_minutes: i18n.t('Pause blocking after re-enabling (minutes)'),
    smtp_abuse_help_address: i18n.t('Support email'),
    anomaly_detection_enabled: i18n.t('Enable anomaly alerts'),
    anomaly_check_interval: i18n.t('Check every (minutes)'),
    anomaly_volume_multiplier: i18n.t('Sending rate multiplier'),
    anomaly_volume_min_messages: i18n.t('Minimum messages before a volume alert'),
    anomaly_baseline_days: i18n.t('Learn usual sending over (days)'),
    anomaly_auth_failure_threshold: i18n.t('Failed logins before an alert'),
    anomaly_alert_cooldown_hours: i18n.t('Wait before repeating an alert (hours)'),
    dmarc_retention_days: i18n.t('Keep reports (days)'),
    dmarc_manual_upload_enabled: i18n.t('Allow report uploads'),
    dmarc_allow_report_delete: i18n.t('Allow report deletion'),
    dmarc_insights_window_days: i18n.t('Review reports from the last (days)'),
    dmarc_insights_pass_threshold: i18n.t('Minimum DMARC pass rate (%)'),
    dmarc_insights_min_volume: i18n.t('Minimum messages before a suggestion'),
    dmarc_imap_enabled: i18n.t('Import reports automatically'),
    dmarc_imap_host: i18n.t('IMAP host'),
    dmarc_imap_port: i18n.t('IMAP port'),
    dmarc_imap_use_ssl: i18n.t('Use TLS'),
    dmarc_imap_verify_ssl: i18n.t('Verify TLS certificates'),
    dmarc_imap_user: i18n.t('IMAP username'),
    dmarc_imap_password: i18n.t('IMAP password'),
    dmarc_imap_folder: i18n.t('Report folders'),
    dmarc_imap_delete_after: i18n.t('Delete emails after import'),
    dmarc_imap_interval: i18n.t('Import every (seconds)'),
    dmarc_imap_run_on_startup: i18n.t('Import when the app starts'),
    dmarc_imap_batch_size: i18n.t('Emails per batch'),
    dmarc_imap_scan_all_unseen: i18n.t('Check all unread emails'),
    geoip_source: i18n.t('Source'),
    maxmind_account_id: i18n.t('MaxMind account ID'),
    maxmind_license_key: i18n.t('MaxMind license key'),
    raw_logs_enabled: i18n.t('Collect service logs for the Logs page'),
    raw_logs_fetch_interval: i18n.t('Fetch service logs every (seconds)'),
    raw_logs_fetch_count: i18n.t('Logs per service per fetch'),
    raw_logs_retention_days: i18n.t('Keep service logs (days)'),
    rate_limits_retention_days: i18n.t('Keep rate limit history (days)'),
    raw_logs_services: i18n.t('Services'),
    quarantine_rules_max_actions: i18n.t('Maximum actions per run'),
    quarantine_rules_interval: i18n.t('Run Auto-Rules every (minutes)'),
    quarantine_rules_log_retention_days: i18n.t('Keep Auto-Rules history (days)'),
    dmarc_error_email: i18n.t('Report import error email'),
    eas_devices_retention_days: i18n.t('Keep inactive devices (days)'),
    tz: i18n.t('Time zone'),
    suppression_enabled: i18n.t('Handle failed mail automatically'),
    suppression_auto_detect: i18n.t('Read the mail logs for failures'),
    suppression_rspamd_sync: i18n.t('Sync with Rspamd'),
    suppression_hard_bounce_action: i18n.t('Permanent delivery failure'),
    suppression_soft_bounce_action: i18n.t('Temporary delivery failure'),
    suppression_hard_bounce_excluded_codes: i18n.t('Other permanent failures to ignore'),
    suppression_soft_bounce_excluded_codes: i18n.t('Other temporary failures to ignore'),
    suppression_hard_bounce_standard_codes: i18n.t('Ignore common mail problems'),
    suppression_soft_bounce_standard_codes: i18n.t('Ignore common mail problems'),
    queue_cleanup_enabled: i18n.t('Delete delayed mail'),
    queue_cleanup_block: i18n.t('Block new mail to addresses whose delayed mail was deleted'),
    queue_cleanup_threshold_minutes: i18n.t('Delete mail after this many minutes'),
    suppression_soft_bounce_threshold: i18n.t('Temporary failures before blocking'),
    suppression_base_expiry_days: i18n.t('Days per failure'),
    suppression_max_expiry_days: i18n.t('Longest block (days)'),
    suppression_whitelist_domains: i18n.t('Ignore these domains'),
    agent_access_enabled: i18n.t('Enable agent access'),
    agent_access_url: i18n.t('App URL'),
    agent_access_max_days: i18n.t('Maximum access duration (days)'),
    session_idle_enabled: i18n.t('Sign out after inactivity'),
    session_idle_timeout_minutes: i18n.t('Inactivity limit (minutes)'),
    session_expiry_hours: i18n.t('Longest session (hours)')
};

const SETTINGS_LOCK_ICON = '<svg width="12" height="12" fill="currentColor" viewBox="0 0 20 20" aria-hidden="true"><path fill-rule="evenodd" d="M5 9V7a5 5 0 0110 0v2a2 2 0 012 2v5a2 2 0 01-2 2H5a2 2 0 01-2-2v-5a2 2 0 012-2zm8-2v2H7V7a3 3 0 016 0z" clip-rule="evenodd"></path></svg>';

const SETTINGS_SENSITIVE_KEYS = ['mailcow_api_key', 'mailcow_api_key_rw', 'auth_password', 'oauth2_client_secret', 'smtp_password',
    'dmarc_imap_password', 'session_secret_key', 'maxmind_license_key', 'rspamd_password'];

function showBasicAuthVerifyModal() {
    return new Promise((resolve) => {
        const existing = document.getElementById('basic-auth-verify-modal');
        if (existing) existing.remove();

        const { backdrop: overlay } = uiDialog({
            id: 'basic-auth-verify-modal', title: i18n.t('Verify credentials'), size: 'sm', backdropClass: 'ui-confirm',
            close: doCancel, bodyClass: 'ui-form-stack',
            body: `
                    <div class="ui-banner ui-banner-warn"><div><b>${i18n.th('Enable Basic Auth')}</b>
                        <p>${i18n.th('Enter the username and password you configured to confirm you can sign in.')}</p></div></div>
                    <label class="ui-label" for="verify-auth-username">${i18n.th('Username')}
                        <input type="text" id="verify-auth-username" class="ui-input" autocomplete="off" placeholder="${i18n.th('Enter username')}"></label>
                    <label class="ui-label" for="verify-auth-password">${i18n.th('Password')}
                        <input type="password" id="verify-auth-password" class="ui-input" autocomplete="off" placeholder="${i18n.th('Enter password')}"></label>
                    <p id="verify-auth-error" class="ui-banner ui-banner-fail" style="display:none"></p>`,
            foot: `<button type="button" id="verify-auth-cancel" class="ui-btn">${i18n.th('Cancel')}</button>
                <button type="button" id="verify-auth-confirm" class="ui-btn ui-btn-primary">${i18n.th('Verify and enable')}</button>`,
        });

        const usernameInput = document.getElementById('verify-auth-username');
        const passwordInput = document.getElementById('verify-auth-password');
        const errorEl = document.getElementById('verify-auth-error');
        const cancelBtn = document.getElementById('verify-auth-cancel');
        const confirmBtn = document.getElementById('verify-auth-confirm');

        setTimeout(() => usernameInput.focus(), 100);

        function cleanup() {
            overlay.remove();
        }

        function doCancel() {
            cleanup();
            resolve(null);
        }

        function doConfirm() {
            const username = usernameInput.value.trim();
            const password = passwordInput.value;
            if (!username) {
                errorEl.textContent = i18n.t('Enter a username.');
                errorEl.style.display = 'flex';
                usernameInput.focus();
                return;
            }
            if (!password) {
                errorEl.textContent = i18n.t('Enter a password.');
                errorEl.style.display = 'flex';
                passwordInput.focus();
                return;
            }
            cleanup();
            resolve({ username, password });
        }

        cancelBtn.addEventListener('click', doCancel);
        confirmBtn.addEventListener('click', doConfirm);

        overlay.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.target.closest('button')) {
                e.preventDefault();
                doConfirm();
            }
        });
    });
}

function oauth2TestDetailsText(details) {
    if (!details) return '';
    const lines = Object.entries(details).filter(([key]) => key !== 'claims').map(([key, value]) => `${key}: ${value ?? ''}`);
    if (details.claims) lines.push(`claims: ${JSON.stringify(details.claims, null, 2)}`);
    return lines.join('\n');
}

function showOAuth2VerifyModal(payload, provider) {
    return new Promise((resolve) => {
        document.getElementById('oauth2-verify-modal')?.remove();
        let timer = null;
        let closed = false;
        let testId = null;

        const { backdrop: overlay } = uiDialog({
            id: 'oauth2-verify-modal', title: i18n.t('Test sign-in'), size: 'md', backdropClass: 'ui-confirm',
            close: doCancel, bodyClass: 'ui-form-stack',
            body: `
                    <div class="ui-banner ui-banner-warn"><div><b>${i18n.th('Check the sign-in')}</b>
                        <p>${i18n.th('Sign in with {0} to confirm it works before you save, so nobody is locked out.', i18n.markup(escapeHtml(provider)))}</p></div></div>
                    <div id="oauth2-verify-state" class="ui-form-stack" role="status" aria-live="polite"></div>`,
            foot: `<button type="button" id="oauth2-verify-cancel" class="ui-btn">${i18n.th('Cancel')}</button>
                <button type="button" id="oauth2-verify-confirm" class="ui-btn ui-btn-primary" disabled>${i18n.th('Save')}</button>`,
        });

        const stateEl = document.getElementById('oauth2-verify-state');
        const confirmBtn = document.getElementById('oauth2-verify-confirm');

        function stop() {
            closed = true;
            if (timer) clearTimeout(timer);
            timer = null;
        }

        function doCancel() {
            stop();
            overlay.remove();
            resolve(null);
        }

        function doConfirm() {
            if (confirmBtn.disabled || !testId) return;
            stop();
            overlay.remove();
            resolve(testId);
        }

        function showDetails(details, open) {
            const text = oauth2TestDetailsText(details);
            if (!text) return '';
            return `<details${open ? ' open' : ''}><summary>${i18n.th('Details')}</summary>
                    <div class="ui-set-log">${text.split('\n').map(line => `<div>${escapeHtml(line)}</div>`).join('')}</div>
                    <button type="button" class="ui-btn" data-oauth2-copy>${i18n.th('Copy details')}</button></details>`;
        }

        function showResult(result) {
            confirmBtn.disabled = true;
            const details = result.details;
            if (result.ok) {
                const unverified = result.unverified ? ` ${i18n.t('The provider did not verify this address.')}` : '';
                stateEl.innerHTML = `<p class="ui-banner ui-banner-ok">${escapeHtml(`${result.message}${unverified} ${i18n.t('You would get: {0}.', result.access_label)}`)}</p>`;
                confirmBtn.disabled = false;
            } else {
                stateEl.innerHTML = `<p class="ui-banner ui-banner-fail">${escapeHtml(result.message || i18n.t('The sign-in test failed.'))}</p>
                    ${showDetails(details, true)}
                    <button type="button" class="ui-btn" data-oauth2-retry>${i18n.th('Test again')}</button>`;
            }
            stateEl.querySelector('[data-oauth2-copy]')?.addEventListener('click', (e) => copyToClipboard(oauth2TestDetailsText(details), e, i18n.t('Details')));
            stateEl.querySelector('[data-oauth2-retry]')?.addEventListener('click', begin);
        }

        async function poll() {
            if (closed) return;
            try {
                const res = await authenticatedFetch(`/api/settings/test/oauth2/${encodeURIComponent(testId)}`);
                if (!res.ok) throw await responseError(res);
                const result = await res.json();
                if (closed) return;
                if (!result.done) {
                    timer = setTimeout(poll, 1500);
                    return;
                }
                showResult(result);
            } catch (e) {
                if (!closed) showResult({ ok: false, message: uiErrorText(e) });
            }
        }

        async function begin() {
            if (timer) clearTimeout(timer);
            timer = null;
            testId = null;
            confirmBtn.disabled = true;
            stateEl.innerHTML = '<div class="ui-loading"><div class="loading"></div><p>' + i18n.th('Preparing the sign-in...') + '</p></div>';
            try {
                const res = await authenticatedFetch('/api/settings/test/oauth2', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(Object.fromEntries(Object.entries(payload).filter(([key]) => key.startsWith('oauth2_') || key === 'basic_auth_enabled' || key === 'auth_username'))),
                });
                if (!res.ok) throw await responseError(res);
                const started = await res.json();
                if (closed) return;
                if (!started.ok) {
                    showResult(started);
                    return;
                }
                let redirectOrigin = '';
                try {
                    redirectOrigin = new URL(started.redirect_uri || '').origin;
                } catch (e) {
                    redirectOrigin = '';
                }
                if (started.redirect_uri && redirectOrigin !== window.location.origin) {
                    showResult({ ok: false, message: i18n.t("The redirect URI points to {0}, but this page is open at {1}. Open the app at the redirect URI's address, or fix the redirect URI.", redirectOrigin || started.redirect_uri, window.location.origin) });
                    return;
                }
                testId = started.test_id;
                stateEl.innerHTML = `<a class="ui-btn ui-btn-primary" href="${escapeHtml(started.start_url)}" target="_blank" rel="noopener noreferrer">${i18n.th('Sign in with {0}', i18n.markup(escapeHtml(provider)))}</a>
                    <p>${i18n.th('The sign-in opens in a new tab. Come back here when it is done.')}</p>`;
                timer = setTimeout(poll, 1500);
            } catch (e) {
                if (!closed) showResult({ ok: false, message: uiErrorText(e) });
            }
        }

        document.getElementById('oauth2-verify-cancel').addEventListener('click', doCancel);
        confirmBtn.addEventListener('click', doConfirm);
        begin();
    });
}

function showFeatureDisableConfirmModal(featureIds) {
    return new Promise((resolve) => {
        const existing = document.getElementById('feature-disable-confirm-modal');
        if (existing) existing.remove();

        const featureListHtml = featureIds.map(id => {
            const feat = TOGGLEABLE_FEATURES.find(f => f.id === id);
            return `<li><b>${escapeHtml(feat ? feat.label : id)}</b>${feat && feat.description ? ` <span class="ui-muted">${escapeHtml(feat.description)}</span>` : ''}</li>`;
        }).join('');
        const count = featureIds.length;

        const { backdrop: overlay } = uiDialog({
            id: 'feature-disable-confirm-modal', title: i18n.tn(count, 'Disable feature?', 'Disable {0} features?', count),
            label: i18n.t('Disable features'), size: 'sm', role: 'alertdialog', backdropClass: 'ui-confirm', bodyClass: 'ui-form-stack',
            body: `
                    <div class="ui-banner ui-banner-fail"><div><b>${i18n.th('Stored data will be deleted')}</b>
                        <p>${escapeHtml(i18n.tn(count, 'All database records for this feature will be permanently deleted. This cannot be undone.', 'All database records for these features will be permanently deleted. This cannot be undone.'))}</p></div></div>
                    <div><p class="ui-label">${i18n.th('Features being disabled')}</p><ul class="ui-disable-list">${featureListHtml}</ul></div>`,
            foot: `<button type="button" id="feature-disable-cancel" class="ui-btn">${i18n.th('Cancel')}</button>
                <button type="button" id="feature-disable-confirm" class="ui-btn ui-btn-danger-solid">${i18n.th('Disable and delete data')}</button>`,
        });

        const cancelBtn = document.getElementById('feature-disable-cancel');
        const confirmBtn = document.getElementById('feature-disable-confirm');

        function cleanup() { overlay.remove(); }

        cancelBtn.addEventListener('click', () => { cleanup(); resolve(false); });
        confirmBtn.addEventListener('click', () => { cleanup(); resolve(true); });

        overlay.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.target.closest('button')) { e.preventDefault(); cleanup(); resolve(true); }
        });

        overlay.addEventListener('click', (e) => {
            if (uiBackdropClick(e)) { cleanup(); resolve(false); }
        });

        setTimeout(() => confirmBtn.focus(), 100);
    });
}

var SETTINGS_FIELD_DESCRIPTIONS = {
    app_language: i18n.t('The language of notifications, and of the app for anyone who has not chosen a language.'),
    mailcow_api_key: i18n.t('Needs read access to logs.'),
    mailcow_api_key_rw: i18n.t('Optional. Needed for actions that change mailcow.'),
    rspamd_password: i18n.t('Needed to view and edit Rspamd maps.'),
    rspamd_url: i18n.t('Leave empty for most setups.'),
    mailcow_api_verify_ssl: i18n.t('Turn off only for a trusted server with a self-signed certificate.'),

    retention_days: i18n.t('Older mail logs are deleted automatically.'),
    blacklist_emails: i18n.t('Separate addresses with commas.'),

    app_url: i18n.t('Used for links in emails and alerts. If empty, the address of the first admin sign-in is used.'),
    app_title: i18n.t('Shown in the browser tab.'),
    app_logo_url: i18n.t('Leave empty to use the project icon.'),
    scheduler_workers: i18n.t('More jobs at once can speed up updates but use more database connections.'),
    debug: i18n.t('Shows detailed errors. Use only for development or troubleshooting.'),

    blacklist_dns_servers: i18n.t('Use your own resolver. In mailcow: 172.22.1.254.'),
    blacklist_source_server_ip: i18n.t('Turn off if your server sends only through a relay.'),
    blacklist_source_manual_hosts: i18n.t('Separate hosts with commas.'),

    domain_spf_source_server_ip: i18n.t('Turn off if this IP does not send mail for your domains.'),
    domain_spf_source_manual_hosts: i18n.t("If a host is not allowed by a domain's SPF record, that domain shows an SPF error on the Domains page. Separate hosts with commas."),
    domain_spf_source_dmarc_history: i18n.t('Can cause false warnings.'),

    auth_password: i18n.t('Required for Basic Auth.'),
    auth_max_failure_clients: i18n.t('Tracks failed Basic Auth sign-ins by IP address. Lower values make it easier to evade limits by switching addresses.'),
    oauth2_enabled: i18n.t('Uses an external sign-in provider.'),
    oauth2_provider_name: i18n.t('Shown on the sign-in button.'),
    oauth2_trust_unverified_email: i18n.t('Users on the list match even when the provider has not verified their address. Turn on only if people cannot set their own address at the provider.'),
    oauth2_issuer_url: i18n.t('Use the issuer URL from your provider.'),
    oauth2_redirect_uri: i18n.t('Must match the redirect URI registered with your provider.'),
    session_secret_key: i18n.t('Changing this key signs out other users, cancels OAuth2 sign-ins in progress and disconnects all agents. Each agent must be connected again.'),
    session_expiry_hours: i18n.t('Counts from sign-in, even while the user is active. Shortening it signs out users already past the new limit.'),
    session_max_entries: i18n.t('When full, new sign-ins must wait.'),

    agent_access_url: i18n.t('Changing this address stops every agent from working. Connect each agent again using the new address.'),
    agent_access_max_days: i18n.t('Existing access keeps its end date. To change it, edit the agent in the list below.'),

    smtp_port: i18n.t('587 for STARTTLS, 465 for implicit TLS, 25 for plain.'),
    smtp_use_tls: i18n.t('Keep on unless you use implicit TLS or a trusted local relay.'),
    smtp_use_ssl: i18n.t('Port 465 uses implicit TLS even if this is off.'),
    smtp_verify_ssl: i18n.t('Use Off only for a trusted server with a self-signed certificate. Automatic skips localhost, IP addresses and container names.'),
    smtp_from: i18n.t('Required when sending without authentication. Otherwise, leave empty to use the SMTP username.'),
    smtp_relay_mode: i18n.t('Use only with a trusted relay. Requires a From address.'),

    admin_email: i18n.t('Receives system alerts and summaries. Separate addresses with commas.'),
    blacklist_alert_email: i18n.t('Leave empty to use Admin email. Separate addresses with commas.'),
    enable_weekly_summary: i18n.t('Emails the weekly report to Admin email.'),
    dns_change_alerts_enabled: i18n.t("Sends an alert when a domain's DNS records change."),
    mailcow_down_alerts_enabled: i18n.t('Sends an alert when mailcow does not answer, or one of its containers is stopped, for 5 minutes.'),

    smtp_abuse_enabled: i18n.t('Needs a read-write API key.'),
    smtp_abuse_threshold: i18n.t('Set this above your busiest normal sender.'),
    smtp_abuse_revoke_app_passwords: i18n.t('Mail apps that use them lose access.'),
    smtp_abuse_help_address: i18n.t('Leave empty to use Admin email.'),

    anomaly_detection_enabled: i18n.t('Sends alerts without blocking mailboxes or banning IPs.'),
    anomaly_check_interval: i18n.t('Each check examines this period of recent activity.'),

    dmarc_retention_days: i18n.t('Older DMARC and TLS reports are deleted automatically.'),
    dmarc_allow_report_delete: i18n.t('Lets users with write access delete DMARC and TLS reports.'),

    dmarc_imap_port: i18n.t('Use 993 for SSL/TLS. Port 143 sends the connection unencrypted and requires Use TLS to be off.'),
    dmarc_imap_use_ssl: i18n.t('Without TLS, the IMAP password is sent unencrypted.'),
    dmarc_imap_verify_ssl: i18n.t('Use Off only for a trusted server with a self-signed certificate. Automatic skips localhost, IP addresses and container names.'),
    dmarc_imap_delete_after: i18n.t('Permanently deletes imported emails from the mailbox.'),
    dmarc_imap_scan_all_unseen: i18n.t('Use a dedicated report mailbox. Emails without reports are marked as read, so other users could lose track of unread mail.'),
    dmarc_error_email: i18n.t('Leave empty to use Admin email. Separate addresses with commas.'),

    raw_logs_retention_days: i18n.t('Older service logs are deleted daily.'),
    rate_limits_retention_days: i18n.t('Cannot be shorter than service log retention.'),
    eas_devices_retention_days: i18n.t('Set to 0 to keep inactive devices indefinitely.'),
    raw_logs_services: i18n.t('Turning a service off hides it from Logs. Services marked Always collected are still collected for other pages.'),

    suppression_enabled: i18n.t('Turning this off stops automatic blocks, mail deletion, and the removal of blocks when their time is up.'),
    suppression_rspamd_sync: i18n.t('Syncs blocked addresses with Rspamd, which rejects new mail to them. Turning this off keeps the list, but changes to it no longer reach Rspamd.'),
    suppression_whitelist_domains: i18n.t('For example, example.com. Separate domains with commas.'),
    suppression_hard_bounce_excluded_codes: i18n.t('Codes such as 5.1.1 explain why mail failed. For these failures, the app takes no action: it does not block addresses, count failures, or delete waiting mail.'),
    suppression_soft_bounce_excluded_codes: i18n.t('Codes such as 4.2.2 explain why mail failed. For these failures, the app takes no action: it does not block addresses, count failures, or delete waiting mail.'),
    suppression_hard_bounce_standard_codes: i18n.t('The app ignores problems on the list below, such as full mailboxes and sending limits.'),
    suppression_soft_bounce_standard_codes: i18n.t('The app ignores problems on the list below, such as full mailboxes and sending limits.'),
    suppression_soft_bounce_threshold: i18n.t('Each failed try counts, even for the same message.'),
    suppression_base_expiry_days: i18n.t('More failures can make a block last longer.'),
    suppression_max_expiry_days: i18n.t('Keep this at least as high as Days per failure. Lowering it does not shorten blocks already set.'),
    queue_cleanup_block: i18n.t('Requires Sync with Rspamd.'),
    quarantine_rules_max_actions: i18n.t('Requires a read-write API key.'),
    quarantine_rules_log_retention_days: i18n.t('Older action history is deleted automatically.'),
};

var SETTINGS_FIELD_HELP = {
    mailcow_api_key: [
        i18n.t('Create the key in mailcow > System > Configuration > Access > Administrators > API.'),
        i18n.t('The key must be active, and its allowed IPs must include the address this app connects from.'),
    ],
    mailcow_api_key_rw: [
        i18n.t('Used for quarantine, queue, Fail2Ban, rate limits and Rspamd maps.'),
        i18n.t('Create a separate key with write access in mailcow > System > Configuration > Access > Administrators > API.'),
        i18n.t('The key must be active, and its allowed IPs must include the address this app connects from.'),
    ],
    rspamd_url: [
        i18n.t('Empty uses the mailcow URL with /rspamd. This works for most setups, even when this app runs on another server.'),
        i18n.t('Set it only if the path through mailcow fails, for example with a 302 from a reverse proxy, and this app can reach Rspamd directly.'),
        i18n.t('On the same Docker network as mailcow: http://rspamd-mailcow:11334'),
    ],

    fetch_interval: i18n.t('Fetches Postfix, Rspamd and Netfilter logs for Messages, Message linking and Security. Lower values update these pages more often but add load on mailcow.'),
    fetch_count_postfix: i18n.t('The size of one page of logs. The app keeps fetching pages until it catches up.'),
    fetch_count_rspamd: i18n.t('The size of one page of logs. The app keeps fetching pages until it catches up.'),
    fetch_max_pages: i18n.t('A safety limit for Postfix and Rspamd. The most logs in one fetch is the logs per request multiplied by this number.'),
    max_correlation_age_minutes: i18n.t('The app tries to link Postfix and Rspamd logs from the same message until this much time has passed since it first started tracking the message.'),
    retention_days: i18n.t('Recommended: 7 for most setups, 30 for compliance.'),
    blacklist_emails: i18n.t('Mail to or from these addresses is not stored or shown in Messages. Useful for a BCC archive, for example.'),

    scheduler_workers: [
        i18n.t('Sets how many background jobs can run at the same time, from 1 to 64.'),
        i18n.t('Most background jobs share this limit, including log storage, Message linking, blocklist checks and report imports. With fewer workers, a slow report import can delay other jobs.'),
    ],

    blacklist_dns_servers: i18n.t('Spamhaus rejects queries from public resolvers such as Google, Cloudflare and Quad9. Separate resolvers with commas. Leave empty to use the container resolver.'),
    blacklist_source_transports: i18n.t('Checks the public IPs of active mailcow transports. Each next hop is resolved to all its public IPv4 addresses, so relay pools with several addresses are covered.'),
    blacklist_source_relayhosts: i18n.t('Checks the public IPs of active mailcow relayhosts (sender-dependent transports).'),
    blacklist_source_manual_hosts: i18n.t('Accepts IP addresses and hostnames. A hostname covers its public IPv4 addresses, so enter IPv6 addresses directly. These are checked in addition to the sources above and can be hosts unrelated to this server.'),

    domain_spf_source_transports: i18n.t("Checks the public IPs of active mailcow transports against each domain's SPF record. Turn on when mail leaves through transports whose IPs must be in your SPF records."),
    domain_spf_source_relayhosts: i18n.t("Checks the public IPs of active mailcow relayhosts against each domain's SPF record."),
    domain_spf_source_manual_hosts: i18n.t('Accepts IP addresses and hostnames. A hostname covers its public IPv4 addresses, so enter IPv6 addresses directly. Do not add addresses that never send mail, such as an inbound-only MX.'),
    domain_spf_source_dmarc_history: [
        i18n.t('Uses IPs with a passing SPF result in the last 30 days of DMARC reports for each domain.'),
        i18n.t("With relaxed SPF alignment, an IP sending from a subdomain of an email service can pass without being in the domain's own SPF record. It then shows as a false warning."),
    ],

    auth_max_failure_clients: [
        i18n.t('The app keeps a count of failed sign-ins for each IP address to slow down password guessing. IPv6 addresses in the same /64 network share one count.'),
        i18n.t('When the table is full, the address whose last failed sign-in is oldest is removed to make room. A full table does not stop new addresses from signing in.'),
        i18n.t('A larger limit makes it harder for an attacker using many addresses to push earlier counts out of the table. Tracking 10,000 addresses uses roughly 10 MB of memory.'),
    ],
    oauth2_enabled: i18n.t('Works with mailcow, Keycloak, Authentik and other OAuth2 or OIDC providers.'),
    oauth2_issuer_url: [
        i18n.t('The endpoints are discovered from this address.'),
        i18n.t('mailcow: https://mail.example.com'),
        i18n.t('Keycloak: https://keycloak.example.com/realms/myrealm'),
    ],
    session_secret_key: [
        i18n.t('Signs the cookies used to stay signed in and verifies OAuth2 sign-ins returning from the provider. It is used for Basic Auth as well as OAuth2.'),
        i18n.t('Use Generate to fill in a random key, then save. If left empty, the app creates a temporary key when it starts.'),
    ],
    session_expiry_hours: [
        i18n.t('Activity does not restart this time limit. The app warns users five minutes before it ends.'),
        i18n.t('A session cannot last longer than the limit in effect when the user signed in. To use a longer limit, the user must sign in again.'),
        i18n.t('Sign-out after inactivity is controlled separately by the inactivity settings.'),
    ],
    session_idle_enabled: i18n.t('Typing, clicking, scrolling with the wheel and touching count as activity. Pages that refresh by themselves do not. A minute before sign-out, the page asks whether you are still there.'),
    session_max_entries: i18n.t('Counts active sessions per process. New sign-ins wait until a session expires or a user signs out. Existing sessions stay signed in.'),

    agent_access_url: i18n.t('The HTTPS address agents use to reach this app, without a path, such as https://logs.example.com.'),

    smtp_verify_ssl: [
        i18n.t('Checks the server certificate before the password is sent, so nobody in between can read it.'),
        i18n.t('Off: no check. Use only for a server with a self-signed certificate.'),
        i18n.t('Automatic: checks host names such as smtp.example.com. Skips localhost, IP addresses and container names.'),
        i18n.t('On: always checks.'),
    ],

    dns_change_alerts_enabled: [
        i18n.t('Covers MX, SPF, DKIM, DMARC, TLSA, MTA-STS and TLS-RPT records, DNSSEC that stops validating, and a TLSA record that no longer matches the mail server certificate.'),
        i18n.t('The alert names the domain and shows the old and new value. A failed DNS lookup never counts as a change.'),
    ],
    mailcow_down_alerts_enabled: [
        i18n.t('Email may be sent through mailcow itself. Add a destination such as Telegram or ntfy, so the alert reaches you while mailcow is down.'),
        i18n.t('Another message is sent when the problem is over.'),
        i18n.t('Finding a stopped container needs mailcow 2026-03 or later. Containers you ignore on the Status page are left out.'),
    ],

    smtp_abuse_enabled: i18n.t('Disables sending for a mailbox that goes over the limit. The mailbox can still receive mail. If SMTP is set up, the owner gets an email.'),
    smtp_abuse_threshold: i18n.t('The most messages one mailbox may send in the period below. Above this, sending is disabled for that mailbox.'),
    smtp_abuse_revoke_app_passwords: i18n.t('Recommended. A compromised mailbox usually sends through an app password, so deleting them cuts off the attacker.'),
    smtp_abuse_unblock_grace_minutes: i18n.t('After you re-enable a mailbox, it is not blocked again for this long. Without this pause it would be blocked again within a minute, because its old messages are still being counted.'),
    smtp_abuse_help_address: i18n.t('Shown in the email that tells the mailbox owner that sending was paused.'),

    anomaly_volume_multiplier: i18n.t('How far above its usual rate a mailbox must send before an alert. For example, 5 means five times its usual rate.'),
    anomaly_volume_min_messages: i18n.t('A mailbox must send at least this many messages in the check period before a spike can alert. This avoids alerts on tiny numbers, such as 2 messages instead of the usual 0.'),
    anomaly_auth_failure_threshold: i18n.t('Alerts when one username collects this many failed logins in the check period, which usually means password guessing.'),
    anomaly_alert_cooldown_hours: i18n.t('After an alert, the same alert for the same mailbox or username stays quiet for this long. This prevents a flood of alerts during one incident.'),

    dmarc_insights_pass_threshold: i18n.t('A stricter policy can be suggested at or above this rate. A higher rate gives more cautious advice.'),

    dmarc_imap_enabled: i18n.t('Connects to the IMAP mailbox below on a schedule and imports the DMARC and TLS reports it finds. Use a mailbox that receives reports sent to the rua= addresses in your DMARC and TLS-RPT records.'),
    dmarc_imap_port: i18n.t('SSL/TLS protects the connection from the start. STARTTLS, which upgrades an unencrypted connection to TLS, is not supported.'),
    dmarc_imap_verify_ssl: [
        i18n.t('Checks the server certificate before the password is sent, so nobody in between can read it.'),
        i18n.t('Off: no check. Use only for a server with a self-signed certificate.'),
        i18n.t('Automatic: checks host names such as imap.example.com. Skips localhost, IP addresses and container names.'),
        i18n.t('On: always checks.'),
    ],
    dmarc_imap_folder: i18n.t('Choose one or more folders. Turn on With subfolders for a folder to import reports from that folder and all its subfolders, including any created later.'),
    dmarc_imap_delete_after: i18n.t('If the server cannot remove single emails, they are marked as deleted and left for your mail client to remove.'),
    dmarc_imap_scan_all_unseen: [
        i18n.t('Normally, the app checks only unread emails whose subjects look like DMARC or TLS reports. Turn this on to check every unread email in the chosen folders and any subfolders included with With subfolders.'),
        i18n.t('Useful when reports arrive with subjects in other languages. Emails without reports are never deleted.'),
    ],

    raw_logs_enabled: [
        i18n.t('Collects raw logs from the mailcow services selected below for the Logs page.'),
        i18n.t('Dovecot logs are also collected for message details and Security. Ratelimited logs are collected while Rate Limits is enabled, and SOGo logs while Devices is enabled. These pages keep the logs they need when collection for the Logs page is off.'),
    ],
    raw_logs_fetch_interval: i18n.t('Fetches raw logs from the services selected for the Logs page, plus any service logs needed by other pages. This schedule still applies to those services when collection for the Logs page is off.'),
    raw_logs_fetch_count: i18n.t('Higher values catch more logs but add load on mailcow.'),
    rate_limits_retention_days: i18n.t('Keeps the senders that hit a rate limit, for the Rate Limits page.'),

    suppression_hard_bounce_action: [
        i18n.t('If you choose deletion, the app deletes other mail to the failed address that is still waiting to be sent.'),
        i18n.t('The app deletes a message only if every address it goes to failed permanently in the same check. A message that also goes to any other address stays.'),
        i18n.t('Mail also stays if an address is protected or the app ignores its failure. When the action includes blocking, each address must already be blocked in the app.'),
        i18n.t('Deleting mail does not tell the person who sent it.'),
    ],
    suppression_soft_bounce_action: [
        i18n.t('For deletion, the minutes count from when mail first arrived to be sent. This includes time before the first failed try.'),
        i18n.t('The app checks every 5 minutes. Mail is not always deleted at the exact minute you set.'),
        i18n.t('Mail stays if an address is protected or the app ignores the failure. When the action includes blocking, all addresses must already be blocked in the app.'),
        i18n.t('Deleting mail does not tell the person who sent it.'),
    ],
    suppression_rspamd_sync: [
        i18n.t('The list of blocked addresses is on Outbound > Suppressions.'),
        i18n.t('The app sends changes to Rspamd and reads changes made there. It only syncs blocks in this app\'s part of the Rspamd list.'),
        i18n.t('The app checks Rspamd every 10 minutes. Changes made in the app are sent as soon as possible.'),
        i18n.t('Turning sync off keeps the list, but it cannot be changed until sync is on again.'),
        i18n.t('When you save, you can also remove this app\'s blocks from Rspamd if the app can reach and change them. Blocks kept in Rspamd can still reject new mail.'),
        i18n.t('Turning sync on again sends the list to Rspamd and reads the changes made there meanwhile.'),
        i18n.t('Reading blocks needs the Rspamd password. Sending changes also needs a read-write API key.'),
    ],
    suppression_enabled: [
        i18n.t('The app checks for failed mail every 5 minutes. It checks whether blocks have ended every hour.'),
        i18n.t('Turning this off keeps blocks already set.'),
        i18n.t('Blocks stay in Rspamd while this is off. Remove them by hand, or turn this on again to let blocks end.'),
        i18n.t('Sync with Rspamd has its own switch. With sync on, you can still add or remove blocks by hand.'),
    ],
    suppression_hard_bounce_standard_codes: [
        i18n.t('This switch makes the app ignore failures listed under View common mail problems.'),
        i18n.t('Some codes cover a whole group of failures. In 5.7.x, x means any number.'),
        i18n.t('Turning this off lets the app follow your chosen action for these failures. The app still ignores failures with codes you added yourself.'),
    ],
    suppression_soft_bounce_standard_codes: [
        i18n.t('This switch makes the app ignore failures listed under View common mail problems.'),
        i18n.t('Some codes cover a whole group of failures. In 4.4.x, x means any number.'),
        i18n.t('Turning this off lets the app follow your chosen action for these failures. The app still ignores failures with codes you added yourself.'),
    ],
    suppression_base_expiry_days: [
        i18n.t('When the app first saves an address, it uses this many days.'),
        i18n.t('Each later failure can make the block last longer. The app multiplies Days per failure by the number of failures, up to Longest block.'),
        i18n.t('Permanent and temporary failures count together. A block can already be longer when it starts after several temporary failures.'),
        i18n.t('More failures never make a block end sooner. Blocks set by hand and blocks loaded from Rspamd keep their own end dates.'),
    ],
    suppression_max_expiry_days: [
        i18n.t('Limits each block length calculated from Days per failure and the number of failures.'),
        i18n.t('Lowering this does not shorten blocks already set.'),
    ],
    suppression_whitelist_domains: [
        i18n.t('The app does not automatically block mail to these domains or delete mail waiting to be sent to them.'),
        i18n.t('If a message also goes to one of these domains, the whole message stays.'),
        i18n.t('Enter example.com to protect that domain. Mail to sub.example.com is not covered.'),
        i18n.t('The app always ignores domains hosted on this server, including alias domains. This setting does not remove existing blocks or stop you from adding blocks by hand.'),
    ],
    quarantine_rules_max_actions: i18n.t('The most messages Auto-Rules can release or delete in one run. This prevents mass processing from a rule that is too broad.'),
    quarantine_rules_interval: i18n.t('Lower values react faster to new quarantine items. Higher values add less load on mailcow.'),
};

const SETTINGS_SEGMENTED_OPTIONS = {
    smtp_verify_ssl: [['false', i18n.t('Off')], ['auto', i18n.t('Automatic')], ['true', i18n.t('On')]],
    dmarc_imap_verify_ssl: [['false', i18n.t('Off')], ['auto', i18n.t('Automatic')], ['true', i18n.t('On')]]
};

function settingsPickSegment(btn) {
    const group = btn.closest('.ui-seg');
    const field = group && group.parentElement.querySelector('input[type="hidden"]');
    if (field === null || field === undefined || btn.disabled) return;
    field.value = btn.getAttribute('data-value');
    group.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
    field.form && field.form.dispatchEvent(new Event('input', { bubbles: true }));
}

const SETTINGS_SOFT_BOUNCE_QUEUE = { value: 'queue', needs: 'rw sync',
    label: i18n.t('Delete mail still waiting to be sent after {minutes} minutes. Block new mail to those addresses.'), hint: i18n.t('Checks run every 5 minutes.') };
const SETTINGS_SOFT_BOUNCE_QUEUE_DELETE = { value: 'queue_delete', needs: 'rw',
    label: i18n.t('Delete mail still waiting to be sent after {minutes} minutes.'), hint: i18n.t('New mail to these addresses is still allowed.') };
const SETTINGS_CHOICE_NOTES = {
    rw: i18n.t('Add a read-write API key in Settings > mailcow > Connection to use this choice.'),
    'rw-queue': i18n.t('To delete waiting mail, add a read-write API key in Settings > mailcow > Connection.')
};
const SETTINGS_LOG_CHOICES = { hard: ['suppress', 'delete'], soft: ['count', 'suppress'] };
const SETTINGS_SYNC_TWINS = { hard: { suppress: 'delete' }, soft: { queue: 'queue_delete', count: 'ignore', suppress: 'ignore' } };
const SETTINGS_FIELD_NEEDS = {
    session_idle_timeout_minutes: 'session_idle_enabled',
    oauth2_provider_name: 'oauth2_enabled',
    oauth2_trust_unverified_email: 'oauth2_enabled'
};

function settingsShowNeeds(root) {
    Object.entries(SETTINGS_FIELD_NEEDS).forEach(([key, parent]) => {
        const row = root.querySelector('#edit-' + key)?.closest('.ui-set-field, .ui-set-bool, .ui-set-wide');
        if (row) row.dataset.needs = parent;
    });
    root.querySelectorAll('[data-needs]:not(.ui-set-choice-opt)').forEach(el => {
        const parents = el.dataset.needs.split(' ').map(need => {
            const [id, value] = need.split('=');
            return { field: root.querySelector('#edit-' + id), value };
        }).filter(parent => parent.field);
        const off = parents.some(({ field, value }) => value === undefined ? !field.checked : !value.split('|').includes(field.value));
        if (parents.some(({ value }) => value !== undefined)) {
            el.hidden = off;
            return;
        }
        el.inert = off;
        el.classList.toggle('is-off', off);
    });
}

function settingsBounceChoice(kind, config, lockedKeys, defaults) {
    const soft = kind === 'soft';
    const actionKey = soft ? 'suppression_soft_bounce_action' : 'suppression_hard_bounce_action';
    const keys = soft ? ['queue_cleanup_enabled', 'queue_cleanup_block', actionKey, 'queue_cleanup_threshold_minutes', 'suppression_soft_bounce_threshold']
        : [actionKey, 'suppression_auto_detect'];
    const locked = key => lockedKeys.has(key);
    const action = String(config[actionKey] ?? '');
    const logsOn = config.suppression_auto_detect === true;
    const queueOn = soft && config.queue_cleanup_enabled === true;
    const blockOn = config.queue_cleanup_block !== false;
    const needsLogs = value => SETTINGS_LOG_CHOICES[kind].includes(value);
    const picked = queueOn ? (blockOn ? 'queue' : 'queue_delete') : needsLogs(action) && !logsOn ? 'ignore' : action;
    const options = soft ? [SETTINGS_SOFT_BOUNCE_QUEUE, SETTINGS_SOFT_BOUNCE_QUEUE_DELETE, ...SETTINGS_FIELD_OPTIONS[actionKey]]
        : SETTINGS_FIELD_OPTIONS[actionKey];
    const isQueue = value => value === 'queue' || value === 'queue_delete';
    const open = value => (soft
        ? (!locked('queue_cleanup_enabled') || isQueue(value) === queueOn)
            && (!isQueue(value) || !locked('queue_cleanup_block') || (value === 'queue') === blockOn)
            && (!locked(actionKey) || isQueue(value) || value === action)
        : !locked(actionKey) || value === action || value === (SETTINGS_SYNC_TWINS.hard[action] || action))
        && !(locked('suppression_auto_detect') && !logsOn && needsLogs(value));
    const number = key => '<input type="number" min="1" class="ui-input ui-set-choice-num" id="edit-' + key + '" name="' + key + '" value="' +
        escapeHtml(String(config[key] ?? '')) + '" aria-label="' + escapeHtml(settingsFieldLabel(key)) + '"' + (locked(key) ? ' disabled' : '') + '>';
    const minutes = '<input type="number" min="1" class="ui-input ui-set-choice-num" data-mirror="queue_cleanup_threshold_minutes" value="' +
        escapeHtml(String(config.queue_cleanup_threshold_minutes ?? '')) + '" aria-label="' + escapeHtml(settingsFieldLabel('queue_cleanup_threshold_minutes')) + '"' +
        (locked('queue_cleanup_threshold_minutes') ? ' disabled' : '') + ' oninput="settingsMirror(this)">';
    const group = 'choice-' + kind;
    const rows = options.map(o => {
        const id = group + '-' + o.value;
        const text = o.label.split(/(\{minutes\}|\{count\})/).filter(Boolean).map(part =>
            part === '{minutes}' ? minutes
                : part === '{count}' ? number('suppression_soft_bounce_threshold')
                : '<label for="' + id + '">' + escapeHtml(part.trim()) + '</label>').join(' ');
        return '<div class="ui-set-choice-opt' + (o.value === picked ? ' is-picked' : '') + '" data-needs="' + escapeHtml(o.needs || '') + '" onclick="settingsPickCard(event, this)">' +
            '<input type="radio" id="' + id + '" name="' + group + '" value="' + escapeHtml(o.value) + '" data-choice' +
            (o.value === picked ? ' checked' : '') + (open(o.value) ? '' : ' disabled data-locked="1"') + ' onchange="settingsPickBounce(this)">' +
            '<div class="ui-set-choice-text"><div>' + text + '</div>' + (o.hint ? '<small class="ui-set-desc">' + escapeHtml(o.hint) + '</small>' : '') +
            ((o.needs || '').split(' ').includes('sync') ? '<small class="ui-set-desc" data-sync-need hidden>' + i18n.th('Turn on Sync with Rspamd to block new mail.') + '</small>' : '') +
            '<small class="ui-set-choice-note" data-note hidden></small></div></div>';
    }).join('');
    const checkbox = (key, on) => '<input type="checkbox" hidden id="edit-' + key + '" name="' + key + '"' + (on ? ' checked' : '') + (locked(key) ? ' disabled' : '') + '>';
    const carriers = soft
        ? checkbox('queue_cleanup_enabled', queueOn) + checkbox('queue_cleanup_block', blockOn) +
          '<input type="hidden" id="edit-queue_cleanup_threshold_minutes" name="queue_cleanup_threshold_minutes" value="' +
          escapeHtml(String(config.queue_cleanup_threshold_minutes ?? '')) + '"' + (locked('queue_cleanup_threshold_minutes') ? ' disabled' : '') + '>'
        : checkbox('suppression_auto_detect', logsOn);
    const lockedNames = keys.concat(soft ? ['suppression_auto_detect'] : []).filter(locked).map(key => key.toUpperCase());
    const resetTo = Object.fromEntries(keys.filter(key => !locked(key) && defaults[key] !== undefined).map(key => [key, defaults[key]]));
    const differs = key => typeof resetTo[key] === 'boolean' ? config[key] !== resetTo[key]
        : typeof resetTo[key] === 'number' ? Number(config[key]) !== resetTo[key] : String(config[key] ?? '') !== String(resetTo[key] ?? '');
    const changed = Object.keys(resetTo).some(differs);
    return '<div class="ui-set-field ui-set-wide ui-set-choice' + (changed ? ' is-changed' : '') + '" data-choice="' + kind + '" data-rw="' +
            (config.mailcow_api_key_rw ? '1' : '0') + '" data-defaults="' + escapeHtml(JSON.stringify(resetTo)) + '" data-loaded="' + escapeHtml(picked) + '">' +
        '<div class="ui-set-choice-head"><span class="ui-label" id="label-' + group + '">' + i18n.th('Action') + '</span>' +
            (SETTINGS_FIELD_HELP[actionKey] ? uiHelp(soft ? i18n.t('Temporary delivery failure action') : i18n.t('Permanent delivery failure action'), SETTINGS_FIELD_HELP[actionKey]) : '') +
            (lockedNames.length ? '<span class="ui-set-pill" title="' + i18n.th('Set by an environment variable, change it there') + '">' + SETTINGS_LOCK_ICON + ' ' + i18n.th('Set by ENV: {0}', lockedNames.join(', ')) + '</span>' : '') +
            '<span class="ui-set-pill is-changed" title="' + i18n.th('Differs from the default') + '"' + (changed ? '' : ' hidden') + '>' + i18n.th('Changed') + '</span></div>' +
        '<small class="ui-set-choice-note" data-sync-changed hidden></small>' +
        '<div class="ui-set-choice-list" role="radiogroup" aria-labelledby="label-' + group + '">' + rows + '</div>' +
        carriers + '<input type="hidden" id="edit-' + actionKey + '" name="' + actionKey + '" value="' + escapeHtml(action) + '" data-saved="' + escapeHtml(action) + '"' + (locked(actionKey) ? ' disabled' : '') + '>' +
        (Object.keys(resetTo).length ? '<button type="button" class="ui-set-clear is-reset" onclick="settingsResetChoice(this)"' + (changed ? '' : ' hidden') + '>' + i18n.th('Reset to default') + '</button>' : '') +
        '</div>';
}

function settingsMirror(input) {
    const key = input.dataset.mirror;
    const field = document.getElementById('edit-' + key);
    if (field && !field.disabled) field.value = input.value;
    document.querySelectorAll('[data-mirror="' + key + '"]').forEach(other => { if (other !== input) other.value = input.value; });
}

function settingsShowMirrors() {
    document.querySelectorAll('[data-mirror]').forEach(input => {
        const field = document.getElementById('edit-' + input.dataset.mirror);
        if (field) input.value = field.value;
    });
}

function settingsSyncBounce() {
    const picked = kind => { const r = document.querySelector('input[name="choice-' + kind + '"]:checked'); return r ? r.value : ''; };
    const field = key => document.getElementById('edit-' + key);
    const set = (el, value) => { if (!el || el.disabled) return; if (el.type === 'checkbox') el.checked = value; else el.value = value; };
    const hard = picked('hard'), soft = picked('soft');
    const logs = settingsSyncLogs();
    const logsField = field('suppression_auto_detect');
    const reading = logsField ? logsField.checked : logs;
    const hardField = field('suppression_hard_bounce_action'), softField = field('suppression_soft_bounce_action');
    if (hard && hardField) set(hardField, reading ? hard : hardField.dataset.saved);
    if (soft && softField) {
        const queue = soft === 'queue' || soft === 'queue_delete';
        set(field('queue_cleanup_enabled'), queue);
        if (queue) set(field('queue_cleanup_block'), soft === 'queue');
        set(softField, queue || !reading ? softField.dataset.saved : soft);
    }
    settingsShowEffective();
}

function settingsSyncLogs() {
    const picked = kind => { const r = document.querySelector('input[name="choice-' + kind + '"]:checked'); return r ? r.value : ''; };
    const logs = SETTINGS_LOG_CHOICES.hard.includes(picked('hard')) || SETTINGS_LOG_CHOICES.soft.includes(picked('soft'));
    const logsField = document.getElementById('edit-suppression_auto_detect');
    if (logsField && !logsField.disabled) logsField.checked = logs;
    return logs;
}

function settingsShowEffective() {
    const field = key => document.getElementById('edit-' + key);
    const logsField = field('suppression_auto_detect');
    const reading = !logsField || logsField.checked;
    const sync = field('suppression_rspamd_sync');
    const syncOn = !sync || sync.checked;
    const effective = (kind, value) => {
        const shown = !reading && SETTINGS_LOG_CHOICES[kind].includes(value) ? 'ignore' : value;
        return syncOn ? shown : (SETTINGS_SYNC_TWINS[kind][shown] || shown);
    };
    const show = (kind, value) => {
        const radios = [...document.querySelectorAll('input[name="choice-' + kind + '"]')];
        if (radios.some(r => r.value === value)) radios.forEach(r => { r.checked = r.value === value; });
    };
    const hardField = field('suppression_hard_bounce_action');
    if (hardField) show('hard', effective('hard', hardField.value));
    const queue = field('queue_cleanup_enabled'), block = field('queue_cleanup_block'), softField = field('suppression_soft_bounce_action');
    if (softField) show('soft', queue && queue.checked ? effective('soft', block && !block.checked ? 'queue_delete' : 'queue') : effective('soft', softField.value));
}

let settingsSyncSnapshot = null;
const SETTINGS_SYNC_CARRIERS = ['suppression_hard_bounce_action', 'suppression_soft_bounce_action', 'queue_cleanup_enabled', 'queue_cleanup_block', 'suppression_auto_detect'];

function settingsApplySync(toggled) {
    const sync = document.getElementById('edit-suppression_rspamd_sync');
    if (!sync || !document.querySelector('.ui-set-choice')) return;
    const on = sync.checked;
    if (!toggled) settingsSyncSnapshot = null;
    const field = key => document.getElementById('edit-' + key);
    const picked = kind => { const r = document.querySelector('input[name="choice-' + kind + '"]:checked'); return r ? r.value : ''; };
    if (toggled && !on) {
        settingsSyncSnapshot = SETTINGS_SYNC_CARRIERS.map(key => {
            const el = field(key);
            return [key, el ? (el.type === 'checkbox' ? el.checked : el.value) : null];
        });
        ['hard', 'soft'].forEach(kind => {
            const twin = SETTINGS_SYNC_TWINS[kind][picked(kind)];
            const radio = twin && document.querySelector('input[name="choice-' + kind + '"][value="' + twin + '"]');
            if (radio) radio.checked = true;
        });
        settingsSyncBounce();
    } else if (toggled && on && settingsSyncSnapshot) {
        settingsSyncSnapshot.forEach(([key, value]) => {
            const el = field(key);
            if (!el || el.disabled || value === null) return;
            if (el.type === 'checkbox') el.checked = value; else el.value = value;
        });
        settingsSyncSnapshot = null;
    }
    document.querySelectorAll('.ui-set-choice-opt').forEach(opt => {
        if (!(opt.dataset.needs || '').split(' ').includes('sync')) return;
        const radio = opt.querySelector('input[type="radio"]');
        opt.inert = !on;
        radio.disabled = !on || radio.dataset.locked === '1';
        const need = opt.querySelector('[data-sync-need]');
        if (need) need.hidden = on;
    });
    settingsShowEffective();
    const minutes = (field('queue_cleanup_threshold_minutes') || {}).value || '';
    const notes = {
        delete: i18n.t('Sync with Rspamd is off. The choice changed to deleting waiting mail without blocking new mail.'),
        queue_delete: i18n.t('Sync with Rspamd is off. The choice changed to deleting mail after {0} minutes without blocking new mail.', minutes),
        ignore: i18n.t('Sync with Rspamd is off. The mail server keeps trying without blocking new mail.')
    };
    document.querySelectorAll('.ui-set-choice').forEach(box => {
        const kind = box.dataset.choice;
        const twin = SETTINGS_SYNC_TWINS[kind][box.dataset.loaded];
        const note = box.querySelector('[data-sync-changed]');
        const show = !on && twin && picked(kind) === twin;
        note.textContent = show ? notes[twin] : '';
        note.hidden = !show;
    });
    document.querySelectorAll('.ui-set-choice').forEach(settingsShowChoice);
    const form = sync.form;
    if (toggled && form) form.dispatchEvent(new Event('input', { bubbles: true }));
}

function settingsPickBounce(radio) {
    const box = radio.closest('.ui-set-choice');
    if (!box || radio.matches(':disabled')) return;
    settingsSyncBounce();
    document.querySelectorAll('.ui-set-choice').forEach(settingsShowChoice);
}

function settingsPickCard(event, card) {
    if (event.target.closest('input, label')) return;
    const radio = card.querySelector('input[type="radio"]');
    if (!radio || radio.matches(':disabled') || radio.checked) return;
    radio.checked = true;
    radio.focus({ preventScroll: true });
    radio.dispatchEvent(new Event('change', { bubbles: true }));
}

function settingsShowChoice(box) {
    const rw = box.dataset.rw === '1';
    box.querySelectorAll('.ui-set-choice-opt').forEach(opt => {
        const radio = opt.querySelector('input[type="radio"]');
        const needs = (opt.dataset.needs || '').split(' ');
        const missing = !radio.checked || rw ? null : needs.includes('rw') ? 'rw' : needs.includes('rw-queue') ? 'rw-queue' : null;
        const note = opt.querySelector('[data-note]');
        opt.classList.toggle('is-picked', radio.checked);
        note.textContent = missing ? SETTINGS_CHOICE_NOTES[missing] : '';
        note.hidden = !missing;
    });
    const changed = Object.entries(JSON.parse(box.dataset.defaults || '{}')).some(([key, value]) => {
        const el = document.getElementById('edit-' + key);
        if (!el) return false;
        if (el.type === 'checkbox') return el.checked !== (value === true);
        return typeof value === 'number' ? Number(el.value) !== value : el.value !== String(value);
    });
    box.classList.toggle('is-changed', changed);
    box.querySelectorAll('.ui-set-pill.is-changed, .is-reset').forEach(el => { el.hidden = !changed; });
}

function settingsResetChoice(btn) {
    const box = btn.closest('.ui-set-choice');
    const form = box.closest('form');
    Object.entries(JSON.parse(box.dataset.defaults || '{}')).forEach(([key, value]) => {
        const el = document.getElementById('edit-' + key);
        if (!el || el.disabled) return;
        if (el.type === 'checkbox') el.checked = value === true;
        else el.value = String(value);
    });
    settingsShowMirrors();
    settingsShowEffective();
    settingsSyncLogs();
    settingsShowEffective();
    settingsApplySync(false);
    if (form) form.dispatchEvent(new Event('input', { bubbles: true }));
}

const SETTINGS_CODE_KEYS = { hard: 'suppression_hard_bounce_excluded_codes', soft: 'suppression_soft_bounce_excluded_codes' };
const SETTINGS_STATUS_CODES = [
    ['0.0', i18n.t('Unspecified failure')],
    ['1.0', i18n.t('Other email address problem')], ['1.1', i18n.t('Delivery address not accepted')], ['1.2', i18n.t('Delivery domain not accepted')],
    ['1.3', i18n.t('Delivery address written in the wrong format')], ['1.4', i18n.t('Delivery address matches more than one mailbox')],
    ['1.6', i18n.t('Mailbox moved without a forwarding address')], ['1.7', i18n.t('Sender address written in the wrong format')],
    ['1.8', i18n.t('Sender domain not accepted')], ['1.9', i18n.t('Message relayed to a non-compliant mail server')], ['1.10', i18n.t('Delivery domain says it does not accept mail (null MX)')],
    ['2.0', i18n.t('Other mailbox problem')], ['2.1', i18n.t('Mailbox disabled')], ['2.2', i18n.t('Mailbox full')],
    ['2.3', i18n.t('Message exceeds the mailbox size limit')], ['2.4', i18n.t('Mailing list expansion problem')],
    ['3.0', i18n.t('Other mail server problem')], ['3.1', i18n.t('Mail server storage full')], ['3.2', i18n.t('Mail server not accepting messages')],
    ['3.3', i18n.t('Mail server does not support the requested features')], ['3.4', i18n.t('Message too large for the mail server')], ['3.5', i18n.t('Mail server settings are wrong')],
    ['4.0', i18n.t('Other connection or delivery path problem')], ['4.1', i18n.t('No response from the receiving server')], ['4.2', i18n.t('Connection failed during delivery')],
    ['4.3', i18n.t('Directory server failure')], ['4.4', i18n.t('Cannot find a path to deliver mail')], ['4.5', i18n.t('Mail servers too busy')], ['4.6', i18n.t('Mail keeps passing between the same servers')],
    ['4.7', i18n.t('Delivery time expired')],
    ['5.0', i18n.t('Other problem with mail commands')], ['5.1', i18n.t('Invalid command')], ['5.2', i18n.t('Command written in the wrong format')], ['5.3', i18n.t('Too many delivery addresses')],
    ['5.4', i18n.t('Command has the wrong details')], ['5.5', i18n.t('Wrong protocol version')], ['5.6', i18n.t('Sign-in reply too long')],
    ['6.0', i18n.t('Other problem with message contents')], ['6.1', i18n.t('Message format not supported')], ['6.2', i18n.t('Message needs a format change that is not allowed')],
    ['6.3', i18n.t('Message needs a format change that is not supported')], ['6.5', i18n.t('Could not change the message format')], ['6.6', i18n.t('Message content not available')],
    ['6.7', i18n.t('Non-ASCII sender or recipient address not permitted')], ['6.8', i18n.t('Sending client does not allow a required UTF-8 reply')],
    ['6.9', i18n.t('Cannot deliver a message with UTF-8 headers')],
    ['7.0', i18n.t('Other security problem')], ['7.1', i18n.t('Delivery not allowed')], ['7.2', i18n.t('Sender not allowed to send to the mailing list')],
    ['7.3', i18n.t('Security conversion required but not possible')], ['7.4', i18n.t('Security features not supported')], ['7.5', i18n.t('Cryptographic failure')],
    ['7.6', i18n.t('Cryptographic algorithm not supported')], ['7.7', i18n.t('Message integrity failure')], ['7.8', i18n.t('Wrong sign-in details')],
    ['7.9', i18n.t('Sign-in method not secure enough')], ['7.10', i18n.t('Encryption required')], ['7.11', i18n.t('Sign-in method needs encryption')],
    ['7.12', i18n.t('Password needs to be changed')], ['7.13', i18n.t('User account disabled')], ['7.14', i18n.t('Trust relationship required')],
    ['7.15', i18n.t('Message priority too low')], ['7.16', i18n.t('Message too large for its priority')], ['7.17', i18n.t('Mailbox owner has changed')],
    ['7.18', i18n.t('Domain owner has changed')], ['7.19', i18n.t('Cannot verify recipient ownership history (RRVS)')], ['7.20', i18n.t('No passing DKIM signature found')],
    ['7.21', i18n.t('No acceptable DKIM signature found')], ['7.22', i18n.t('No valid author-matched DKIM signature found')], ['7.23', i18n.t('SPF validation failed')],
    ['7.24', i18n.t('SPF validation error')], ['7.25', i18n.t('Reverse DNS check failed')], ['7.26', i18n.t('Several identity checks failed')],
    ['7.27', i18n.t('Sender domain says it does not accept mail (null MX)')], ['7.28', i18n.t('Mail flood detected')], ['7.29', i18n.t('ARC validation failed')], ['7.30', i18n.t('REQUIRETLS support required')]
];
const SETTINGS_STATUS_CODE_NAMES = new Map(SETTINGS_STATUS_CODES);
const SETTINGS_PROVIDER_CODE_NAMES = new Map([
    ['5.2.121', i18n.t("Address reached its hourly limit for mail from one sender (Microsoft)")], ['5.2.122', i18n.t("Address reached its hourly mail limit (Microsoft)")],
    ['5.4.8', i18n.t('MTA-STS validation failed (Microsoft)')], ['5.4.300', i18n.t('Message expired (Microsoft)')]
]);
const SETTINGS_CODE_SUBJECT_NAMES = new Map([
    ['4', i18n.t('All connection and delivery path problems')], ['5', i18n.t('All problems with mail commands')],
    ['6', i18n.t('All problems with message contents')], ['7', i18n.t('All security problems and mail rules')]
]);
const SETTINGS_STANDARD_KEYS = { hard: 'suppression_hard_bounce_standard_codes', soft: 'suppression_soft_bounce_standard_codes' };
const SETTINGS_STANDARD_CODES = {
    5: [
        [i18n.t('Sender address'), ['5.1.7', '5.1.8', '5.1.9']],
        [i18n.t('Mailbox'), ['5.2.2', '5.2.3', '5.2.4', '5.2.121', '5.2.122']],
        [i18n.t('Mail server'), ['5.3.1', '5.3.2', '5.3.3', '5.3.4', '5.3.5']],
        [i18n.t('Connections and delivery paths'), ['5.4.0', '5.4.2', '5.4.3', '5.4.5', '5.4.6', '5.4.7', '5.4.8', '5.4.300']],
        [i18n.t('Mail commands'), ['5.5.1', '5.5.2', '5.5.3', '5.5.4', '5.5.5', '5.5.6']],
        [i18n.t('Message content'), ['5.6.x']],
        [i18n.t('Security and mail rules'), ['5.7.x']]
    ],
    4: [
        [i18n.t('Unspecified failure'), ['4.0.0']],
        [i18n.t('Sender address'), ['4.1.7', '4.1.8', '4.1.9']],
        [i18n.t('Mailbox'), ['4.2.1', '4.2.2', '4.2.3', '4.2.4']],
        [i18n.t('Mail server'), ['4.3.1', '4.3.2', '4.3.3', '4.3.4', '4.3.5']],
        [i18n.t('Connections and delivery paths'), ['4.4.x']],
        [i18n.t('Mail commands'), ['4.5.x']],
        [i18n.t('Message content'), ['4.6.x']],
        [i18n.t('Security and mail rules'), ['4.7.x']]
    ]
};
let settingsCodesSeen = null;

function settingsCodeName(code) {
    code = String(code);
    if (code.endsWith('.x')) return SETTINGS_CODE_SUBJECT_NAMES.get(code.split('.')[1]) || '';
    return SETTINGS_STATUS_CODE_NAMES.get(code.slice(2)) || SETTINGS_PROVIDER_CODE_NAMES.get(code) || '';
}

function settingsStandardCovers(code) {
    const [cls, subject] = String(code).split('.');
    return (SETTINGS_STANDARD_CODES[cls] || []).some(([, codes]) => codes.includes(code) || codes.includes(cls + '.' + subject + '.x'));
}

function settingsStandardOn(box) {
    const toggle = document.getElementById('edit-' + SETTINGS_STANDARD_KEYS[box.dataset.codes]);
    return !!toggle && toggle.checked;
}

function settingsStandardCodes(kind, cls, config, lockedKeys, defaults) {
    const key = SETTINGS_STANDARD_KEYS[kind];
    if (config[key] === undefined) return '';
    const groups = SETTINGS_STANDARD_CODES[cls].map(([title, codes]) => '<div><h5>' + escapeHtml(title) + '</h5>' +
        codes.map(code => '<span><b>' + escapeHtml(code) + '</b>' + escapeHtml(settingsCodeName(code)) + '</span>').join('') + '</div>').join('');
    return '<div class="ui-set-codes-std">' +
        renderSettingsEditField(key, config[key], [], SETTINGS_FIELD_DESCRIPTIONS[key] || '', lockedKeys.has(key), defaults[key]) +
        '<details class="ui-set-codes-std-list"><summary>' + i18n.th('View common mail problems') + '</summary><div class="ui-set-codes-groups">' + groups + '</div></details></div>';
}

function settingsCodeOf(text, cls) {
    const match = String(text || '').trim().match(/^([45])\.(\d{1,3})\.(\d{1,3})$/);
    return match && match[1] === cls ? `${cls}.${Number(match[2])}.${Number(match[3])}` : '';
}

function settingsCodeList(field) {
    return String(field.value || '').split(/[\s,]+/).filter(Boolean);
}

function settingsBounceCodes(kind, config, lockedKeys, defaults) {
    const key = SETTINGS_CODE_KEYS[kind];
    if (config[key] === undefined) return '';
    const locked = lockedKeys.has(key);
    const cls = kind === 'hard' ? '5' : '4';
    const id = 'codes-' + kind;
    const desc = SETTINGS_FIELD_DESCRIPTIONS[key];
    const picker = locked ? '' : uiPicker({
        id: 'settings-' + id, label: i18n.t('Failure codes'), value: i18n.th('Choose a failure'), field: true, labelledBy: 'label-' + id + '-also',
        search: i18n.t('Search codes'), options: SETTINGS_STATUS_CODES.map(([code, name]) => ({
            label: `${cls}.${code} ${name}`, value: `${cls}.${code}`, onclick: `settingsPickCode('${kind}', '${cls}.${code}')`
        }))
    });
    return '<div class="ui-set-field ui-set-wide ui-set-codes' + (locked ? ' is-locked' : '') + '" data-codes="' + kind + '" data-class="' + cls + '" data-default="' +
            escapeHtml(String(defaults[key] ?? '')) + '">' +
        '<details class="ui-collapse ui-set-codes-fold"><summary>' +
        '<span class="ui-set-choice-head"><span class="ui-label" id="label-' + id + '">' + escapeHtml(SETTINGS_CODES_HEADING) + '</span>' +
            (locked ? '<span class="ui-set-pill" title="' + i18n.th('Set by an environment variable, change it there') + '">' + SETTINGS_LOCK_ICON + ' ' + i18n.th('Set by ENV: {0}', key.toUpperCase()) + '</span>' : '') +
            '<span class="ui-set-pill is-changed" title="' + i18n.th('Differs from the default') + '" hidden>' + i18n.th('Changed') + '</span></span>' +
            '<small class="ui-set-desc" data-codes-summary></small>' +
            '<svg class="ui-collapse-chevron" width="18" height="18" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"></path></svg>' +
        '</summary><div class="ui-set-codes-body">' +
        '<small class="ui-set-desc">' + escapeHtml(desc) + '</small>' +
        settingsStandardCodes(kind, cls, config, lockedKeys, defaults) +
        '<span class="ui-label ui-set-codes-also" id="label-' + id + '-also">' + escapeHtml(settingsFieldLabel(key)) + '</span>' +
        '<div class="ui-chip-row" data-codes-list aria-labelledby="label-' + id + '-also"></div>' +
        (locked ? '' : '<div class="ui-sec-ladd ui-flush ui-set-codes-add">' + picker +
            '<span class="ui-set-codes-other"><input type="text" class="ui-input" id="' + id + '-other" data-search-focus autocomplete="off" spellcheck="false" maxlength="20"' +
                ' placeholder="' + i18n.th('Or type a {0}.x.x code', cls) + '" aria-label="' + i18n.th('Or type a {0}.x.x code', cls) + '" oninput="settingsCodeTyped(this)"' +
                ' onkeydown="if (event.key === \'Enter\') { event.preventDefault(); settingsAddCode(this); }">' +
            '<button type="button" class="ui-btn" onclick="settingsAddCode(this)">' + i18n.th('Add') + '</button></span></div>' +
            '<small class="ui-set-codes-error ui-text-fail" data-codes-error role="status" hidden></small>') +
        '<div class="ui-set-codes-seen" data-codes-seen hidden></div>' +
        '<input type="hidden" id="edit-' + key + '" name="' + key + '" value="' + escapeHtml(String(config[key] ?? '')) + '"' + (locked ? ' disabled' : '') + '>' +
        '</div></details>' +
        (locked ? '' : '<button type="button" class="ui-set-clear is-reset" onclick="settingsResetCodes(this)" hidden>' +
            i18n.th('Reset to default ({0})', i18n.markup(escapeHtml(String(defaults[key] ?? '') || i18n.t('empty')))) + '</button>') +
        '</div>';
}

function settingsCodesSummary(standard, count) {
    if (standard) {
        return count === 0 ? i18n.t('The app ignores problems like a full mailbox.')
            : i18n.tn(count, 'The app ignores problems like a full mailbox, plus failures with {0} code you added.', 'The app ignores problems like a full mailbox, plus failures with {0} codes you added.', count);
    }
    return count === 0 ? i18n.t('This list has no failures to ignore.')
        : i18n.tn(count, 'The app ignores failures with {0} chosen code.', 'The app ignores failures with {0} chosen codes.', count);
}

function settingsShowCodes(box) {
    const field = box.querySelector('input[type="hidden"]');
    if (!field) return;
    const locked = field.disabled;
    const codes = settingsCodeList(field);
    const chip = code => {
        const name = settingsCodeName(code);
        return '<span class="ui-sec-chip"><b>' + escapeHtml(code) + '</b>' + (name ? ' ' + escapeHtml(name) : '') +
            (locked ? '' : '<button type="button" data-code="' + escapeHtml(code) + '" onclick="settingsRemoveCode(this)" aria-label="' +
                i18n.th('Remove {0}', i18n.markup(escapeHtml(code))) + '" title="' + i18n.th('Remove') + '">&times;</button>') + '</span>';
    };
    box.querySelector('[data-codes-list]').innerHTML = codes.length ? codes.map(chip).join('') : '<span class="ui-muted">' + i18n.th('You have not added any failures to ignore.') + '</span>';
    const standard = settingsStandardOn(box);
    box.dataset.standard = String(standard);
    const covered = code => standard && settingsStandardCovers(code);
    box.querySelectorAll('.ui-picker-panel [role="option"]').forEach(option => {
        const on = covered(option.dataset.value);
        option.disabled = on;
        let tag = option.querySelector('small');
        if (on && !tag) {
            tag = document.createElement('small');
            tag.textContent = i18n.t('Already ignored');
            option.appendChild(tag);
        } else if (!on && tag) tag.remove();
    });
    const seenBox = box.querySelector('[data-codes-seen]');
    const seen = settingsCodesSeen && !locked
        ? (settingsCodesSeen[box.dataset.class === '5' ? 'permanent' : 'temporary'] || []).filter(s => !codes.includes(s.code) && !covered(s.code)) : [];
    seenBox.hidden = !seen.length;
    const seenDays = Number(seen.length && settingsCodesSeen.days) || 0;
    seenBox.innerHTML = seen.length ? '<h4 class="ui-set-codes-h">' + escapeHtml(i18n.tn(seenDays, 'Failures seen in the last {0} day', 'Failures seen in the last {0} days', seenDays.toLocaleString())) + '</h4>' +
        '<small class="ui-set-desc">' + escapeHtml(i18n.t('Choose a failure for the app to ignore. The small number shows how often it happened.')) + '</small>' +
        '<div class="ui-chip-row">' + seen.map(s => {
            const name = settingsCodeName(s.code);
            return '<button type="button" class="ui-chip" data-code="' + escapeHtml(s.code) + '" onclick="settingsAddSeenCode(this)" title="' +
                escapeHtml(uiCountLabel(s.count, 'failure', 'failures')) + '">+ <b>' + escapeHtml(s.code) + '</b>' + (name ? ' ' + escapeHtml(name) : '') +
                ' <small>' + escapeHtml(Number(s.count).toLocaleString()) + '</small></button>';
        }).join('') + '</div>' : '';
    const changed = !locked && field.value !== box.dataset.default;
    box.classList.toggle('is-changed', changed);
    box.querySelectorAll(':scope > .ui-set-codes-fold > summary .ui-set-pill.is-changed, :scope > .is-reset').forEach(el => { el.hidden = !changed; });
    const summary = box.querySelector('[data-codes-summary]');
    if (summary) {
        const effective = new Set(codes.map(code => settingsCodeOf(code, box.dataset.class)).filter(code => code && !covered(code)));
        summary.textContent = settingsCodesSummary(box.querySelector('[id^="edit-suppression_"][id$="_standard_codes"]') ? standard : null, effective.size);
    }
}

function settingsSetCodes(box, codes) {
    const field = box.querySelector('input[type="hidden"]');
    if (!field || field.disabled) return;
    const order = code => code.split('.').map(Number);
    const sorted = [...new Set(codes)].sort((a, b) => {
        const x = order(a), y = order(b);
        return x[1] - y[1] || x[2] - y[2];
    });
    field.value = sorted.join(',');
    const other = box.querySelector('.ui-set-codes-other input');
    if (other) settingsCodeTyped(other);
    settingsShowCodes(box);
    field.form && field.form.dispatchEvent(new Event('input', { bubbles: true }));
}

function settingsAddCode(el) {
    const box = el.closest('.ui-set-codes');
    const input = box.querySelector('.ui-set-codes-other input');
    const error = box.querySelector('[data-codes-error]');
    const cls = box.dataset.class;
    if (!input.value.trim()) return false;
    const code = settingsCodeOf(input.value, cls);
    if (!code) {
        error.textContent = i18n.t('Type a code like {0}.2.2 that starts with {0}. Or choose a failure from the list.', cls);
        error.hidden = false;
        input.setAttribute('aria-invalid', 'true');
        return false;
    }
    settingsCodeTyped(input);
    settingsSetCodes(box, settingsCodeList(box.querySelector('input[type="hidden"]')).concat(code));
    input.value = '';
    input.focus();
    return true;
}

function settingsCodeTyped(input) {
    const error = input.closest('.ui-set-codes').querySelector('[data-codes-error]');
    error.hidden = true;
    input.removeAttribute('aria-invalid');
}

function settingsPickCode(kind, code) {
    const box = document.querySelector('.ui-set-codes[data-codes="' + kind + '"]');
    if (box) settingsSetCodes(box, settingsCodeList(box.querySelector('input[type="hidden"]')).concat(code));
}

function settingsAddSeenCode(btn) {
    const box = btn.closest('.ui-set-codes');
    settingsSetCodes(box, settingsCodeList(box.querySelector('input[type="hidden"]')).concat(btn.dataset.code));
}

function settingsRemoveCode(btn) {
    const box = btn.closest('.ui-set-codes');
    const code = btn.dataset.code;
    settingsSetCodes(box, settingsCodeList(box.querySelector('input[type="hidden"]')).filter(c => c !== code));
    const next = box.querySelector('[data-codes-list] button') || box.querySelector('.ui-picker-btn');
    if (next) next.focus();
}

function settingsResetCodes(btn) {
    const box = btn.closest('.ui-set-codes');
    settingsSetCodes(box, String(box.dataset.default || '').split(/[\s,]+/).filter(Boolean));
}

function settingsShowCodesNeeds() {
    document.querySelectorAll('.ui-set-codes').forEach(box => {
        const picked = document.querySelector('input[name="choice-' + box.dataset.codes + '"]:checked');
        const off = !!picked && picked.value === 'ignore';
        box.inert = off;
        box.classList.toggle('is-off', off);
    });
}

async function settingsLoadCodesSeen(content) {
    const boxes = content.querySelectorAll('.ui-set-codes');
    if (!boxes.length) return;
    try {
        const res = await authenticatedFetch('/api/suppressions/bounce-codes');
        if (!res.ok) return;
        settingsCodesSeen = await res.json();
    } catch (e) {
        return;
    }
    boxes.forEach(settingsShowCodes);
}

const SETTINGS_RSPAMD_CONNECTION_KEYS = ['mailcow_url', 'mailcow_api_key_rw', 'rspamd_password', 'rspamd_url'];

function settingsErrorText(res, body) {
    return uiSentence(uiHttpErrorText(res.status, body));
}

async function settingsRspamdState() {
    const res = await authenticatedFetch('/api/suppressions/rspamd/state?check_map=true');
    if (!res.ok) throw new Error('Could not check the Rspamd blocks. Check the connection and try again.');
    return res.json();
}

async function settingsRspamdTransition(payload, data, newDisabled) {
    const locked = new Set(data.env_locked_keys || []);
    const before = data.editable_config || {};
    const value = key => (key in payload && !locked.has(key)) ? payload[key] : before[key];
    const wasDisabled = new Set((window.disabledFeatures || []).map(s => s.trim().toLowerCase()));
    const featureWasOn = !wasDisabled.has('suppressions'), featureOn = !newDisabled.has('suppressions');
    const wasOn = featureWasOn && before.suppression_rspamd_sync === true;
    const nowOn = featureOn && value('suppression_rspamd_sync') === true;
    const featureOff = featureWasOn && !featureOn;
    const featureOnNow = !featureWasOn && featureOn;
    if (featureOnNow && !nowOn) return { action: 'none' };
    if (wasOn === nowOn && !featureOff) return { action: 'none' };
    const connectionChanged = SETTINGS_RSPAMD_CONNECTION_KEYS.some(key => key in payload && !locked.has(key)
        && payload[key] !== '********' && String(payload[key] ?? '') !== String(before[key] ?? ''));
    if (connectionChanged) {
        showToast(i18n.t('Save your mailcow or Rspamd connection changes first. Then change Sync with Rspamd.'), 'error');
        return null;
    }
    let state;
    try { state = await settingsRspamdState(); } catch (e) { state = { readable: false, writable: false, managed_count: null, active_count: null, reason_text: i18n.t('Rspamd cannot be reached.') }; }
    const n = state.managed_count;

    if (!nowOn || featureOff) {
        if (n === 0) return { action: 'none' };
        const lead = i18n.t('The app keeps its list, but changes to it no longer reach Rspamd.');
        if (n === null || !state.writable) {
            const why = state.reason_text || i18n.t('Rspamd cannot be reached.');
            const message = n === null
                ? [lead, i18n.t('The app cannot check or remove its blocks in Rspamd.'), why].join('\n')
                : [lead, i18n.tn(n, 'Rspamd still has {0} block from this app that may reject new mail. The app cannot remove them now.',
                    'Rspamd still has {0} blocks from this app that may reject new mail. The app cannot remove them now.', n), why].join('\n');
            const keep = await showChoiceModal({ title: i18n.t("Keep this app's Rspamd blocks?"), message, choices: [{ value: 'keep', label: i18n.t('Keep blocks'), kind: 'primary' }] });
            return keep ? { action: 'keep', feature_off: featureOff } : null;
        }
        const picked = await showChoiceModal({
            title: i18n.t("Keep this app's Rspamd blocks?"),
            message: [lead, i18n.tn(n, "Keep or remove this app's {0} block in Rspamd? Blocks you keep can still reject new mail.",
                "Keep or remove this app's {0} blocks in Rspamd? Blocks you keep can still reject new mail.", n)].join('\n'),
            choices: [{ value: 'keep', label: i18n.t('Keep blocks') }, { value: 'remove', label: i18n.t('Remove blocks'), kind: 'danger' }]
        });
        return picked ? { action: picked, feature_off: featureOff, count: n } : null;
    }

    const pending = state.pending_count;
    if (!pending) return { action: 'import', feature_on: featureOnNow };
    const title = featureOnNow ? i18n.t('Turn on Suppressions?') : i18n.t('Turn on sync with Rspamd?');
    if (!state.readable) {
        const why = state.reason_text || i18n.t('Rspamd cannot be reached.');
        const ok = await showChoiceModal({
            title,
            message: [i18n.t('The app cannot check its blocks in Rspamd now.'), why, i18n.t('With sync on, the app sends saved changes when it can connect.')].join('\n'),
            choices: [{ value: 'apply', label: i18n.t('Turn on'), kind: 'primary' }]
        });
        return ok ? { action: 'apply', feature_on: featureOnNow } : null;
    }
    if (!state.writable) return { action: 'apply', feature_on: featureOnNow };
    const picked = await showChoiceModal({
        title,
        message: [i18n.tn(pending, "Apply the {0} waiting change, or delete the list and this app's blocks in Rspamd?",
            "Apply the {0} waiting changes, or delete the list and this app's blocks in Rspamd?", pending),
            i18n.t('Deleting the list removes everything saved with it for good. Other blocks in Rspamd stay.')].join('\n'),
        choices: [{ value: 'fresh', label: i18n.t('Delete list and Rspamd blocks'), kind: 'danger' }, { value: 'apply', label: i18n.t('Apply changes'), kind: 'primary' }]
    });
    return picked ? { action: picked, feature_on: featureOnNow } : null;
}

async function settingsRspamdAfterSave(plan, saved) {
    const off = plan.feature_off ? i18n.t('Suppressions are off.') : i18n.t('Sync with Rspamd is off.');
    const on = plan.feature_on ? i18n.t('Suppressions are on.') : i18n.t('Sync with Rspamd is on.');
    if (plan.action === 'remove') {
        const transition = saved && saved.rspamd_off_transition;
        if (!transition) {
            return [plan.feature_off ? i18n.t('Another window already turned Suppressions off. No Rspamd blocks were removed by this save.')
                : i18n.t('Another window already turned Sync with Rspamd off. No Rspamd blocks were removed by this save.'), 'error'];
        }
        const res = await authenticatedFetch('/api/suppressions/rspamd/clear', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ transition })
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) {
            return [(body.detail && body.detail.code === 'not_confirmed')
                ? `${off} ${i18n.t('Check Rspamd to see whether its blocks were removed before trying again.')}`
                : `${off} ${i18n.t('The app could not remove its blocks in Rspamd.')}\n${settingsErrorText(res, body)}`, 'error'];
        }
        return [`${off} ${i18n.tn(body.removed_blocks, 'Removed {0} app block from Rspamd.', 'Removed {0} app blocks from Rspamd.', body.removed_blocks)}`, 'success'];
    }
    if (plan.action === 'keep') return [`${off} ${i18n.t('Existing Rspamd blocks were kept.')}`, 'success'];
    if (plan.action === 'apply') {
        const res = await authenticatedFetch('/api/suppressions/sync?after_change=true', { method: 'POST' });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) return [`${on} ${i18n.t('Changes have not reached Rspamd yet.')}\n${settingsErrorText(res, body)}`, 'error'];
        const list = (body.list_added || body.list_removed)
            ? ` ${i18n.t('List updated from Rspamd: {0} added, {1} deleted.', body.list_added || 0, body.list_removed || 0)}` : '';
        if (body.written) return [`${on} ${i18n.t('Rspamd updated: {0} added, {1} removed.', body.added, body.removed)}${list}`, 'success'];
        if (body.pending_count) {
            const waiting = plan.feature_on
                ? i18n.tn(body.pending_count, 'Suppressions are on, but {0} change waits: a read-write API key is missing. Add it in Settings > mailcow > Connection.',
                    'Suppressions are on, but {0} changes wait: a read-write API key is missing. Add it in Settings > mailcow > Connection.', body.pending_count)
                : i18n.tn(body.pending_count, 'Sync with Rspamd is on, but {0} change waits: a read-write API key is missing. Add it in Settings > mailcow > Connection.',
                    'Sync with Rspamd is on, but {0} changes wait: a read-write API key is missing. Add it in Settings > mailcow > Connection.', body.pending_count);
            return [`${waiting}${list}`, 'error'];
        }
        return [`${on} ${i18n.t('Rspamd is already up to date.')}${list}`, 'success'];
    }
    if (plan.action === 'import') {
        const res = await authenticatedFetch('/api/suppressions/rspamd/import', { method: 'POST' });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) return [`${on} ${i18n.t('The app could not load its blocks from Rspamd yet.')}\n${settingsErrorText(res, body)}\n${i18n.t('The app will try again.')}`, 'error'];
        if (body.reason === 'no_password') return [`${on} ${i18n.t('Add the Rspamd password in Settings > mailcow > Rspamd to load the blocks.')}`, 'error'];
        if (!body.loaded) return [on, 'success'];
        return body.imported
            ? [`${on} ${i18n.tn(body.imported, 'Loaded {0} block from Rspamd.', 'Loaded {0} blocks from Rspamd.', body.imported)}`, 'success']
            : [`${on} ${i18n.t('Rspamd has no saved blocks from this app to load.')}`, 'success'];
    }
    if (plan.action === 'fresh') return [`${on}\n${i18n.t("The old list, everything saved with it, and this app's blocks in Rspamd were deleted.")}`, 'success'];
    return null;
}

const SETTINGS_CODES_HEADING = i18n.t('Failures to ignore');

const SETTINGS_GENERATE_KEY = i18n.t('Generate');
const SETTINGS_PASSWORD_REMOVE_OFF = i18n.t('Turn off Basic Auth to remove the password.');
const SETTINGS_PASSWORD_REMOVE_ENV = i18n.t('AUTH_ENABLED in the environment keeps Basic Auth on. Remove it there to remove the password.');

const SETTINGS_FIELD_OPTIONS = {
    webhook_type: [
        { value: 'generic', label: i18n.t('Generic - JSON POST {title, message, ...}') },
        { value: 'slack', label: i18n.t('Slack - Incoming Webhook') },
        { value: 'discord', label: i18n.t('Discord - Webhook URL') },
        { value: 'telegram', label: i18n.t('Telegram - Bot API (set chat ID)') },
        { value: 'ntfy', label: i18n.t('ntfy - topic URL') },
        { value: 'gotify', label: i18n.t('Gotify - /message?token=...') }
    ],
    log_level: ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'].map(level => ({ value: level, label: level })),
    app_language: i18n.languages().map(({ code, name }) => ({ value: code, label: name })),
    geoip_source: [
        { value: 'maxmind', label: 'MaxMind GeoLite2' },
        { value: 'ip2location', label: 'IP2Location LITE' },
        { value: 'off', label: i18n.t('Off') }
    ],
    date_format: [
        { value: 'browser', label: i18n.t('Browser') },
        { value: 'DD/MM/YYYY', label: 'DD/MM/YYYY' },
        { value: 'MM/DD/YYYY', label: 'MM/DD/YYYY' },
        { value: 'DD.MM.YYYY', label: 'DD.MM.YYYY' },
        { value: 'YYYY-MM-DD', label: 'YYYY-MM-DD' }
    ],
    time_format: [
        { value: '24h', label: i18n.t('24-hour (13:05)') },
        { value: '12h', label: i18n.t('12-hour (1:05 PM)') },
        { value: 'browser', label: i18n.t('Browser') }
    ],
    suppression_hard_bounce_action: [
        { value: 'suppress', label: i18n.t('Block new mail to the failed address. Delete any mail to it still waiting to be sent.'), needs: 'logs rw-queue sync' },
        { value: 'delete', label: i18n.t('Delete any mail to the failed address still waiting to be sent.'), needs: 'logs rw-queue', hint: i18n.t('New mail to this address is still allowed.') },
        { value: 'ignore', label: i18n.t('Do nothing.') }
    ],
    suppression_soft_bounce_action: [
        { value: 'count', label: i18n.t('Keep retrying. Block new mail to the address after {count} failures.'), needs: 'logs sync',
            hint: i18n.t('Each failed try counts, even for the same message.') },
        { value: 'suppress', label: i18n.t('Keep retrying. Block new mail to the address after the first failure.'), needs: 'logs sync' },
        { value: 'ignore', label: i18n.t('Keep retrying without blocking new mail.') }
    ]
};

function settingsLogLevel(value) {
    const level = String(value || '').trim().toUpperCase();
    return SETTINGS_FIELD_OPTIONS.log_level.some(opt => opt.value === level) ? level : 'WARNING';
}

function settingsAgentUrlSuggestion(redirectUri, pageOrigin) {
    for (const candidate of [redirectUri, pageOrigin]) {
        let url;
        try {
            url = new URL(String(candidate || '').trim());
        } catch (e) {
            continue;
        }
        const host = url.hostname.toLowerCase();
        const loopback = host === 'localhost' || host === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(host);
        if (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) return url.origin;
    }
    return '';
}

function settingsSuggestAgentUrl(root, fill) {
    const field = root && root.querySelector('#edit-agent_access_url');
    if (!field || field.disabled) return;
    const redirect = root.querySelector('#edit-oauth2_redirect_uri');
    const suggestion = settingsAgentUrlSuggestion(redirect ? redirect.value : '', location.origin);
    field.placeholder = suggestion;
    const on = root.querySelector('#edit-agent_access_enabled');
    if (fill && on && on.checked && !field.value.trim() && suggestion) {
        field.value = suggestion;
        field.dispatchEvent(new Event('input', { bubbles: true }));
    }
}

function settingsShowLearnedUrl(root, learned) {
    const field = root.querySelector('#edit-app_url');
    if (field && !field.disabled) field.placeholder = learned || '';
}

function settingsLockAgentAccess(root, signInChanged, signInElsewhere) {
    const toggle = root && root.querySelector('#edit-agent_access_enabled');
    const row = toggle && toggle.closest('.ui-set-bool');
    if (!row) return;
    const signIn = !!signInElsewhere || ['basic_auth_enabled', 'oauth2_enabled'].some(key => {
        const box = root.querySelector('#edit-' + key);
        return !!box && box.checked;
    });
    if (!signIn && signInChanged && toggle.checked && !toggle.disabled) {
        toggle.checked = false;
        toggle.dispatchEvent(new Event('input', { bubbles: true }));
    }
    const main = row.querySelector('.ui-set-bool-main') || toggle;
    main.inert = !signIn;
    main.classList.toggle('is-off', !signIn);
    let note = row.querySelector('[data-agent-lock]');
    if (signIn) {
        if (note) note.remove();
        return;
    }
    if (!note) {
        note = document.createElement('small');
        note.className = 'ui-text-warn';
        note.setAttribute('role', 'status');
        note.dataset.agentLock = '';
        note.textContent = i18n.t('Turn on Basic Auth or OAuth2 in Settings > Authentication first.');
        row.appendChild(note);
    }
}

function settingsTimeZoneNames() {
    let names = [];
    try {
        names = Intl.supportedValuesOf('timeZone');
    } catch (e) {
        return [];
    }
    return ['UTC', ...names.filter(name => name !== 'UTC')];
}

const SETTINGS_TZ_NOT_SET = i18n.t('Not set (UTC)');

function settingsZoneOffset(name) {
    try {
        const part = new Intl.DateTimeFormat('en-US', { timeZone: name || 'UTC', timeZoneName: 'longOffset' })
            .formatToParts(new Date()).find(p => p.type === 'timeZoneName');
        if (!part) return '';
        return part.value === 'GMT' ? 'UTC+00:00' : part.value.replace('GMT', 'UTC');
    } catch (e) {
        return '';
    }
}

function settingsZoneButton(name) {
    const offset = settingsZoneOffset(name);
    return escapeHtml(name || SETTINGS_TZ_NOT_SET) + (offset ? ` <small class="ui-zone-offset">${offset}</small>` : '');
}

function settingsPickZone(option) {
    const field = document.getElementById('edit-tz');
    if (!field || field.disabled) return;
    field.value = option.dataset.value;
    settingsShowZone(field);
    field.form && field.form.dispatchEvent(new Event('input', { bubbles: true }));
}

function settingsShowZone(field) {
    const host = field.parentElement.querySelector('.ui-picker');
    if (!host) return;
    host.querySelector('.ui-picker-btn > span').innerHTML = settingsZoneButton(field.value);
    host.querySelectorAll('[role="option"]').forEach(o => o.setAttribute('aria-selected', String(o.dataset.value === field.value)));
    const note = field.parentElement.querySelector('[data-zone-note]');
    if (note) note.hidden = field.value !== field.dataset.saved;
}

function settingsTimeZoneKnown(name) {
    try {
        new Intl.DateTimeFormat('en-US', { timeZone: name });
        return true;
    } catch (e) {
        return false;
    }
}

var SETTINGS_EDIT_TABS = [
    {
        id: 'mailcow', label: 'mailcow', description: i18n.t('Connect this app to mailcow and Rspamd.'), groups: [
            { label: i18n.t('Connection'), keys: ['mailcow_url', 'mailcow_api_key', 'mailcow_api_key_rw'] },
            { label: 'Rspamd', keys: ['rspamd_password', 'rspamd_url'] },
            { label: i18n.t('Advanced'), keys: ['mailcow_api_timeout', 'mailcow_api_verify_ssl'] }
        ]
    },
    {
        id: 'fetch', label: i18n.t('Fetch'), description: i18n.t('Choose how often to fetch mail logs, how long to keep them and how to link logs from the same message.'), groups: [
            { label: i18n.t('Timing'), keys: ['fetch_interval'] },
            { label: i18n.t('Logs per request'), keys: ['fetch_count_postfix', 'fetch_count_rspamd', 'fetch_count_netfilter'] },
            { label: i18n.t('Pagination'), keys: ['fetch_max_pages'] },
            { label: i18n.t('Retention'), keys: ['retention_days'] },
            { label: i18n.t('Excluded addresses'), keys: ['blacklist_emails'] },
            { label: i18n.t('Message linking'), keys: ['max_correlation_age_minutes', 'correlation_check_interval'] }
        ]
    },
    {
        id: 'application', label: i18n.t('Application'), description: i18n.t('Set the app appearance, time display, and search limits.'), groups: [
            { label: i18n.t('Appearance'), keys: ['app_port', 'app_url', 'app_title', 'app_logo_url'] },
            { label: i18n.t('Light colors'), palette: 'light', keys: ['color_light_page', 'color_light_content', 'color_light_panels', 'color_light_lines', 'color_light_text', 'color_light_secondary_text'] },
            { label: i18n.t('Dark colors'), palette: 'dark', keys: ['color_dark_page', 'color_dark_content', 'color_dark_panels', 'color_dark_lines', 'color_dark_text', 'color_dark_secondary_text'] },
            { label: i18n.t('Time'), keys: ['tz', 'date_format', 'time_format'] },
            { label: i18n.t('Language'), keys: ['app_language'] },
            { label: i18n.t('Logging'), keys: ['log_level', 'debug'] },
            { label: i18n.t('Limits'), keys: ['max_search_results', 'csv_export_limit', 'scheduler_workers'] }
        ]
    },
    {
        id: 'features', label: i18n.t('Features'), description: i18n.t('Choose which features to use. Turning a feature off deletes its stored data, except the suppression list. You will be asked to confirm when you save.'), groups: [
            { label: i18n.t('Features'), keys: ['disabled_features'] }
        ]
    },
    {
        id: 'blacklist', label: i18n.t('Blocklists'), description: i18n.t('Choose which sending IPs to check against blocklists.'), groups: [
            { label: i18n.t('Monitoring sources'), keys: ['blacklist_source_server_ip', 'blacklist_source_transports', 'blacklist_source_relayhosts', 'blacklist_source_manual_hosts'] },
            { label: i18n.t('DNS resolver'), keys: ['blacklist_dns_servers'] }
        ]
    },
    {
        id: 'domains', label: i18n.t('Domains'), description: i18n.t("Choose which sending IPs to check against your domains' SPF records."), groups: [
            { label: i18n.t('SPF check sources'), keys: ['domain_spf_source_server_ip', 'domain_spf_source_transports', 'domain_spf_source_relayhosts', 'domain_spf_source_manual_hosts', 'domain_spf_source_dmarc_history'] }
        ]
    },
    {
        id: 'auth', label: i18n.t('Authentication'), description: i18n.t('Choose how users sign in and how long they stay signed in.'), groups: [
            { label: i18n.t('Basic Auth'), intro: i18n.t('Changing sign-in methods, credentials or provider endpoints signs out other users and disconnects agents.'), keys: ['basic_auth_enabled', 'auth_username', 'auth_password', 'auth_max_failure_clients'] },
            { label: 'OAuth2 / OIDC', keys: ['oauth2_enabled', 'oauth2_provider_name', 'oauth2_trust_unverified_email'] },
            { label: i18n.t('Endpoint discovery'), needs: 'oauth2_enabled', keys: ['oauth2_issuer_url', 'oauth2_use_oidc_discovery'] },
            { label: i18n.t('Manual endpoints'), needs: 'oauth2_enabled', keys: ['oauth2_authorization_url', 'oauth2_token_url', 'oauth2_userinfo_url'] },
            { label: i18n.t('Provider credentials'), needs: 'oauth2_enabled', keys: ['oauth2_client_id', 'oauth2_client_secret', 'oauth2_redirect_uri', 'oauth2_scopes'] },
            { label: i18n.t('Session limits'), intro: i18n.t('These limits apply to browser sessions, including Basic Auth and OAuth2 / OIDC. Agents and API tokens are not affected.'), keys: ['session_idle_enabled', 'session_idle_timeout_minutes', 'session_expiry_hours'] },
            { label: i18n.t('Sessions'), keys: ['session_secret_key', 'session_max_entries'] }
        ]
    },
    {
        id: 'users', label: i18n.t('Users'), description: i18n.t('Manage who can sign in and what each user can do.'), groups: []
    },
    {
        id: 'agents', label: i18n.t('Agents'), description: i18n.t('Allow AI agents, such as Claude Code and Codex, to access and use this app.'), groups: [
            { label: i18n.t('Access'), keys: ['agent_access_enabled', 'agent_access_url', 'agent_access_max_days'] }
        ]
    },
    {
        id: 'smtp', label: 'SMTP', description: i18n.t('Set up email delivery for alerts and reports.'), groups: [
            { label: i18n.t('Enable'), keys: ['smtp_enabled'] },
            { label: i18n.t('Server'), needs: 'smtp_enabled', keys: ['smtp_host', 'smtp_port'] },
            { label: i18n.t('Security'), needs: 'smtp_enabled', keys: ['smtp_use_tls', 'smtp_use_ssl', 'smtp_verify_ssl'] },
            { label: i18n.t('Authentication'), needs: 'smtp_enabled', keys: ['smtp_user', 'smtp_password', 'smtp_relay_mode'] },
            { label: i18n.t('Sender'), needs: 'smtp_enabled', keys: ['smtp_from'] }
        ]
    },
    {
        id: 'notifications', label: i18n.t('Notifications'), description: i18n.t('Choose where to send alerts.'), groups: [
            { label: i18n.t('Email addresses'), keys: ['admin_email', 'blacklist_alert_email', 'dmarc_error_email', 'enable_weekly_summary'] },
            { label: i18n.t('Alert types'), keys: ['dns_change_alerts_enabled', 'mailcow_down_alerts_enabled'] }
        ]
    },
    {
        id: 'smtp_abuse', label: i18n.t('Outgoing spam'), description: i18n.t('Block sending from mailboxes that exceed a fixed message limit within a set time. See and manage them in Security > Settings > Outgoing spam.'), groups: [
            { label: i18n.t('Enable'), keys: ['smtp_abuse_enabled'] },
            { label: i18n.t('Limit'), needs: 'smtp_abuse_enabled', keys: ['smtp_abuse_threshold', 'smtp_abuse_window_minutes'] },
            { label: i18n.t('Response'), needs: 'smtp_abuse_enabled', keys: ['smtp_abuse_revoke_app_passwords', 'smtp_abuse_unblock_grace_minutes', 'smtp_abuse_help_address'] }
        ]
    },
    {
        id: 'anomaly', label: i18n.t('Anomaly detection'), description: i18n.t('Get alerts about unusual sending and repeated failed logins.'), groups: [
            { label: i18n.t('Enable'), keys: ['anomaly_detection_enabled'] },
            { label: i18n.t('Sending spikes'), keys: ['anomaly_volume_multiplier', 'anomaly_volume_min_messages', 'anomaly_baseline_days'] },
            { label: i18n.t('Failed logins'), keys: ['anomaly_auth_failure_threshold'] },
            { label: i18n.t('Timing'), keys: ['anomaly_check_interval', 'anomaly_alert_cooldown_hours'] }
        ]
    },
    {
        id: 'dmarc', label: i18n.t('DMARC & TLS'), description: i18n.t('Manage report retention, uploads, deletion, and policy suggestions.'), groups: [
            { label: i18n.t('Retention'), keys: ['dmarc_retention_days'] },
            { label: i18n.t('Features'), keys: ['dmarc_manual_upload_enabled', 'dmarc_allow_report_delete'] },
            { label: i18n.t('Policy suggestions'), keys: ['dmarc_insights_window_days', 'dmarc_insights_pass_threshold', 'dmarc_insights_min_volume'] }
        ]
    },
    {
        id: 'dmarc_imap', label: i18n.t('DMARC & TLS IMAP'), description: i18n.t('Import DMARC and TLS reports from a mailbox.'), groups: [
            { label: i18n.t('Enable'), keys: ['dmarc_imap_enabled'] },
            { label: i18n.t('Connection'), keys: ['dmarc_imap_host', 'dmarc_imap_port', 'dmarc_imap_use_ssl', 'dmarc_imap_verify_ssl'] },
            { label: i18n.t('Authentication'), keys: ['dmarc_imap_user', 'dmarc_imap_password'] },
            { label: i18n.t('Settings'), keys: ['dmarc_imap_folder', 'dmarc_imap_delete_after', 'dmarc_imap_interval', 'dmarc_imap_run_on_startup', 'dmarc_imap_batch_size', 'dmarc_imap_scan_all_unseen'] }
        ]
    },
    {
        id: 'geoip', label: 'GeoIP', description: i18n.t('Set up GeoIP to show where IP addresses are located.'), groups: [
            { label: i18n.t('Source'), keys: ['geoip_source'] },
            { label: i18n.t('Credentials'), needs: 'geoip_source=maxmind', keys: ['maxmind_account_id', 'maxmind_license_key'] },
            { label: i18n.t('Status'), keys: [] }
        ]
    },
    {
        id: 'logs', label: i18n.t('Logs'), description: i18n.t('Choose which service logs to collect and how long to keep them.'), groups: [
            { label: i18n.t('Enable'), keys: ['raw_logs_enabled'] },
            { label: i18n.t('Collection'), keys: ['raw_logs_fetch_interval', 'raw_logs_fetch_count'] },
            { label: i18n.t('Retention'), keys: ['raw_logs_retention_days', 'rate_limits_retention_days'] },
            { label: i18n.t('Services'), keys: ['raw_logs_services'] }
        ]
    },
    {
        id: 'devices', label: i18n.t('Devices'), description: i18n.t('Choose how long to keep inactive devices.'), groups: [
            { label: i18n.t('Retention'), keys: ['eas_devices_retention_days'] }
        ]
    },
    {
        id: 'outbound', label: i18n.t('Outbound'), description: i18n.t('Choose what happens when outgoing mail cannot be delivered.'), groups: [
            { label: i18n.t('Address blocking'), keys: ['suppression_rspamd_sync'], intro: i18n.t('Requires the Rspamd password and a read-write API key in Settings > mailcow.') },
            { label: i18n.t('Automatic actions'), keys: ['suppression_enabled'], intro: i18n.t('Deleted mail is gone for good. The app does not tell the person who sent it.') },
            { label: i18n.t('Permanent delivery failure'), choice: 'hard', needs: 'suppression_enabled',
                keys: ['suppression_hard_bounce_action', 'suppression_auto_detect', 'suppression_hard_bounce_standard_codes', 'suppression_hard_bounce_excluded_codes'],
                intro: i18n.t('The mail server has stopped trying to deliver this message to the failed address.') },
            { label: i18n.t('Temporary delivery failure'), choice: 'soft', needs: 'suppression_enabled',
                keys: ['queue_cleanup_enabled', 'queue_cleanup_block', 'suppression_soft_bounce_action', 'queue_cleanup_threshold_minutes', 'suppression_soft_bounce_threshold',
                    'suppression_soft_bounce_standard_codes', 'suppression_soft_bounce_excluded_codes'],
                intro: i18n.t('The mail server could not deliver the message yet. It keeps trying.') },
            { label: i18n.t('Block duration'), needs: 'suppression_enabled suppression_rspamd_sync', keys: ['suppression_base_expiry_days', 'suppression_max_expiry_days'] },
            { label: i18n.t('Domains to ignore'), needs: 'suppression_enabled', keys: ['suppression_whitelist_domains'] }
        ]
    },
    {
        id: 'quarantine', label: i18n.t('Quarantine'), description: i18n.t('Set how often Auto-Rules run and how many messages they can release or delete.'), groups: [
            { label: i18n.t('Auto-Rules schedule'), keys: ['quarantine_rules_max_actions', 'quarantine_rules_interval', 'quarantine_rules_log_retention_days'] }
        ]
    }
];

var SETTINGS_TAB_GROUPS = [
    { label: i18n.t('General'), tabs: ['features', 'application'] },
    { label: 'mailcow', tabs: ['mailcow', 'fetch', 'logs'] },
    { label: i18n.t('Alerts'), tabs: ['notifications', 'smtp'] },
    { label: i18n.t('Security'), tabs: ['auth', 'users', 'agents', 'anomaly', 'smtp_abuse'] },
    { label: i18n.t('Data'), tabs: ['domains', 'dmarc', 'dmarc_imap', 'geoip', 'blacklist', 'outbound', 'quarantine', 'devices', 'other'] }
];

function settingsReplaceSecret(btn) {
    const box = btn.closest('.ui-set-secret');
    if (!box) return;
    const hidden = box.querySelector('input[type="hidden"]');
    const input = document.createElement('input');
    input.type = 'password';
    input.name = hidden.name;
    input.id = hidden.id;
    input.className = 'ui-input';
    input.placeholder = i18n.t('New value');
    input.autocomplete = 'new-password';
    box.replaceWith(input);
    input.focus();
    input.form && input.form.dispatchEvent(new Event('input', { bubbles: true }));
}

function settingsRemoveSecret(btn) {
    const box = btn.closest('.ui-set-secret');
    if (!box) return;
    const hidden = box.querySelector('input[type="hidden"]');
    const state = box.querySelector('.ui-set-secret-state');
    const removing = hidden.value === '********';
    hidden.value = removing ? '' : '********';
    if (state) state.textContent = removing ? i18n.t('Removed when you save') : i18n.t('Stored');
    box.classList.toggle('is-removing', removing);
    btn.textContent = removing ? i18n.t('Keep') : i18n.t('Remove');
    hidden.form && hidden.form.dispatchEvent(new Event('input', { bubbles: true }));
}

function settingsLockPasswordRemove(root, legacyAuth) {
    const btn = root && root.querySelector('[data-needs-basic-off]');
    const basic = root && root.querySelector('#edit-basic_auth_enabled');
    if (!btn) return;
    const on = !!basic && (basic.type === 'checkbox' ? basic.checked : basic.value === 'true');
    const locked = on || legacyAuth === true;
    if (locked && btn.closest('.is-removing')) settingsRemoveSecret(btn);
    const why = on ? SETTINGS_PASSWORD_REMOVE_OFF : SETTINGS_PASSWORD_REMOVE_ENV;
    btn.disabled = locked;
    btn.title = locked ? why : '';
    const note = root.querySelector('[data-remove-note]');
    if (note) {
        note.textContent = why;
        note.classList.toggle('hidden', !locked);
    }
}

function settingsGenerateSecret(btn) {
    const field = btn.closest('.ui-set-field');
    const replace = field && field.querySelector('.ui-set-secret button');
    if (replace) settingsReplaceSecret(replace);
    const input = field && field.querySelector('input[type="password"]');
    if (!input) return;
    input.value = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, '0')).join('');
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.focus();
}

let settingsRawLogsRequired = {};
let settingsRestoreColors = () => {};

function settingsShowColor(field) {
    const swatch = field.parentElement && field.parentElement.querySelector('input[type="color"]');
    if (swatch && /^#[0-9A-Fa-f]{6}$/.test(field.value)) swatch.value = field.value.toLowerCase();
}

function settingsFollowColor(event) {
    const target = event.target;
    if (target.type === 'color') {
        const field = target.parentElement.querySelector('input[name]');
        field.value = target.value.toUpperCase();
        field.dispatchEvent(new Event('input', { bubbles: true }));
    } else if (SETTINGS_COLOR_KEYS.includes(target.name)) {
        settingsShowColor(target);
    }
}

function settingsPaletteValues(mode, palette, defaults) {
    return Object.fromEntries(settingsModeColorKeys(mode).map((key, i) =>
        [key, String((palette.colors ? palette.colors[i] : defaults[key]) || '').toUpperCase()]));
}

function settingsPalettePicker(mode, label, config, lockedKeys, defaults) {
    const keys = settingsModeColorKeys(mode);
    const locked = keys.some(key => lockedKeys.has(key));
    const current = keys.map(key => String(config[key] || '').toUpperCase()).join();
    const palettes = SETTINGS_PALETTES[mode].map(palette => ({ ...palette, values: settingsPaletteValues(mode, palette, defaults) }));
    const match = palettes.find(palette => keys.map(key => palette.values[key]).join() === current);
    const picked = match ? match.id : 'custom';
    const group = 'palette-' + mode;
    const paint = value => 'background:' + escapeHtml(value);
    const mini = values => '<span class="ui-set-palette-mini" aria-hidden="true" style="' + paint(values[keys[1]]) + ';border-color:' + escapeHtml(values[keys[3]]) + '">' +
        '<i style="' + paint(values[keys[0]]) + '"></i><b style="' + paint(values[keys[4]]) + '"></b><b style="' + paint(values[keys[5]]) + '"></b></span>';
    const card = (id, name, values) => '<div class="ui-set-choice-opt' + (id === picked ? ' is-picked' : '') + '" onclick="settingsPickCard(event, this)">' +
        '<input type="radio" id="' + group + '-' + id + '" name="' + group + '" value="' + id + '" data-choice' + (id === picked ? ' checked data-search-focus' : '') + (locked ? ' disabled' : '') +
        (values ? ' data-colors="' + escapeHtml(JSON.stringify(values)) + '"' : '') + ' onchange="settingsPickPalette(this)">' +
        '<div class="ui-set-choice-text"><label for="' + group + '-' + id + '">' + escapeHtml(name) + '</label>' +
        (values ? mini(values) : '<span class="ui-set-palette-mini is-custom" aria-hidden="true"></span>') + '</div></div>';
    return '<div class="ui-set-field ui-set-wide ui-set-palette" data-palette="' + mode + '"' + (locked ? ' data-locked="1"' : '') + '>' +
        '<input type="hidden" id="setting-' + group + '">' +
        '<div class="ui-set-choice-list ui-set-palettes" role="radiogroup" aria-label="' + escapeHtml(label) + '">' +
        palettes.map(palette => card(palette.id, palette.name, palette.values)).join('') + card('custom', i18n.t('Custom')) + '</div></div>';
}

function settingsShowPaletteFields(box) {
    const open = box.dataset.locked === '1' || box.querySelector('input[value="custom"]').checked;
    settingsModeColorKeys(box.dataset.palette).forEach(key => {
        const row = document.getElementById('edit-' + key)?.closest('.ui-set-field');
        if (row) row.hidden = !open;
    });
}

function settingsPickPalette(radio) {
    const box = radio.closest('.ui-set-palette');
    box.querySelectorAll('.ui-set-choice-opt').forEach(opt => {
        opt.classList.toggle('is-picked', opt.contains(radio));
        opt.querySelector('input').toggleAttribute('data-search-focus', opt.contains(radio));
    });
    Object.entries(JSON.parse(radio.dataset.colors || '{}')).forEach(([key, value]) => {
        const field = document.getElementById('edit-' + key);
        if (!field || field.disabled) return;
        field.value = value;
        field.dispatchEvent(new Event('input', { bubbles: true }));
    });
    settingsShowPaletteFields(box);
}

function settingsThemeCss(valueOf, defaults) {
    const parts = Object.keys(SETTINGS_THEME_TOKENS);
    const rules = SETTINGS_THEME_MODES.map(mode => {
        const values = Object.fromEntries(parts.map(part => [part, String(valueOf(`color_${mode}_${part}`) || '').toUpperCase()]));
        if (parts.some(part => !/^#[0-9A-F]{6}$/.test(values[part]))) return null;
        const changed = parts.filter(part => values[part] !== String(defaults[`color_${mode}_${part}`] || '').toUpperCase());
        if (!changed.length) return '';
        const shown = ['page', ...changed.filter(part => part !== 'page')];
        return (mode === 'dark' ? 'html.dark' : 'html:not(.dark)') + '{' +
            shown.flatMap(part => SETTINGS_THEME_TOKENS[part].map(token => token + ':' + values[part] + ';')).join('') + '}';
    });
    return rules.includes(null) ? null : rules.join('');
}

function settingsPreviewColors(valueOf, defaults) {
    const css = settingsThemeCss(valueOf, defaults);
    if (css === null) return;
    let style = document.getElementById('theme-colors');
    if (!style) {
        style = document.createElement('style');
        style.id = 'theme-colors';
        document.head.appendChild(style);
    }
    style.textContent = css;
}

function settingsFieldLabel(key) {
    if (SETTINGS_LABEL_OVERRIDES[key]) return SETTINGS_LABEL_OVERRIDES[key];
    const labelKey = /^dmarc_(imap_|retention_days$|manual_upload_enabled$|allow_report_delete$)/.test(key) ? key.slice('dmarc_'.length) : key;
    const label = labelKey.replace(/_/g, ' ').replace(/\b\w/g, function (l) { return l.toUpperCase(); });
    return label.replace(/\bSsl\b/gi, 'SSL').replace(/\bImap\b/gi, 'IMAP').replace(/\bTls\b/gi, 'TLS')
        .replace(/\bOauth\b/gi, 'OAuth').replace(/\bOidc\b/gi, 'OIDC').replace(/\bApi\b/gi, 'API')
        .replace(/\bUrl\b/gi, 'URL').replace(/\bIp\b/gi, 'IP').replace(/\bDns\b/gi, 'DNS')
        .replace(/\bDmarc\b/gi, 'DMARC').replace(/\bSpf\b/gi, 'SPF').replace(/\bDkim\b/gi, 'DKIM')
        .replace(/\bSmtp\b/gi, 'SMTP').replace(/\bCsv\b/gi, 'CSV').replace(/\bEnv\b/gi, 'ENV')
        .replace(/\bDb\b/gi, 'DB').replace(/\bRw\b/g, '(read-write)').replace(/^Mailcow\b/, 'mailcow');
}

const SETTINGS_TAB_FEATURE_MAP = {
    'domains': 'domains',
    'blacklist': 'blacklist',
    'dmarc': 'dmarc',
    'dmarc_imap': 'dmarc',
    'outbound': 'suppressions',
    'quarantine': 'quarantine',
    'devices': 'devices'
};

function settingsTabOff(tabId) {
    const feature = SETTINGS_TAB_FEATURE_MAP[tabId];
    return !!(feature && window.disabledFeatures && window.disabledFeatures.includes(feature));
}

function settingsSearchIndex() {
    const items = [];
    SETTINGS_EDIT_TABS.forEach(function (tab) {
        if (settingsTabOff(tab.id)) return;
        (tab.groups || []).forEach(function (group) {
            group.keys.forEach(function (key) {
                items.push({ key: key, target: group.palette ? 'palette-' + group.palette : undefined, label: settingsFieldLabel(key), tab: tab.id, tabLabel: tab.label, group: group.label });
            });
        });
    });
    return items;
}

function renderSettingsEditField(key, value, sensitiveKeys, description, envLocked, defaultValue) {
    const keyAttr = escapeHtml(key);
    const LOCK = SETTINGS_LOCK_ICON;
    if (key === 'disabled_features') {
        const disabledSet = new Set(
            (value || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
        );
        const isLocked = envLocked;

        let html = `<div class="ui-set-wide ui-set-featurelist">`;

        if (isLocked) {
            html += `<p class="ui-set-env">${LOCK} ${i18n.th('Set by ENV ({0}), change it there', 'DISABLED_FEATURES')}</p>`;
        }

        html += `<div class="ui-set-features">`;

        for (const feature of TOGGLEABLE_FEATURES) {
            const isEnabled = !disabledSet.has(feature.id);
            const checkedAttr = isEnabled ? 'checked' : '';
            const disabledAttr = isLocked ? 'disabled' : '';

            html += `<label class="ui-feature ${isEnabled ? 'is-on' : 'is-off'}${isLocked ? ' is-locked' : ''}">
                <input type="checkbox" ${checkedAttr} ${disabledAttr} class="ui-check"
                    onchange="updateDisabledFeaturesCheckbox('${feature.id}', this.checked, this)">
                <span><b>${escapeHtml(feature.label)}</b><small>${escapeHtml(feature.description)}</small></span>
            </label>`;
        }

        html += `</div>
            <input type="hidden" id="setting-disabled_features" name="disabled_features" value="${escapeHtml(value || '')}">
        </div>`;

        return html;
    }

    if (key === 'raw_logs_services') {
        const ALL_LOG_SERVICES = [
            { id: 'postfix', label: 'Postfix', description: i18n.t('Mail sent and received (MTA)') },
            { id: 'rspamd-history', label: 'Rspamd', description: i18n.t('Spam filter verdicts') },
            { id: 'dovecot', label: 'Dovecot', description: i18n.t('IMAP and POP3 logins and mail delivery') },
            { id: 'sogo', label: 'SOGo', description: i18n.t('Webmail, calendars, contacts and ActiveSync') },
            { id: 'netfilter', label: 'Netfilter', description: i18n.t('Fail2ban bans and failed logins') },
            { id: 'ratelimited', label: 'Ratelimited', description: i18n.t('Senders that hit a rate limit') },
            { id: 'acme', label: 'ACME', description: i18n.t('TLS certificate renewals') },
            { id: 'api', label: 'API', description: i18n.t('Requests to the mailcow API') },
            { id: 'autodiscover', label: 'Autodiscover', description: i18n.t('Mail client setup requests') },
            { id: 'watchdog', label: 'Watchdog', description: i18n.t('Container health checks') }
        ];
        const enabledServices = (value || '').split(',').map(function(s) { return s.trim().toLowerCase(); }).filter(Boolean);
        const all = enabledServices.includes('all');
        const disabledAttr = envLocked ? 'disabled' : '';

        let html = '<div class="ui-set-wide ui-set-featurelist">';
        if (description && description.trim()) html += '<p class="ui-set-desc">' + escapeHtml(description) + '</p>';
        if (envLocked) html += '<p class="ui-set-env">' + LOCK + ' ' + i18n.th('Set by ENV ({0}), change it there', 'RAW_LOGS_SERVICES') + '</p>';
        html += '<div class="ui-set-features">';
        ALL_LOG_SERVICES.forEach(function(svc) {
            const on = all || enabledServices.includes(svc.id);
            const usedBy = settingsRawLogsRequired[svc.id];
            const also = usedBy ? '<small class="ui-set-also">' + escapeHtml(i18n.t('Always collected for {0}', usedBy.join(', '))) + '</small>' : '';
            html += '<label class="ui-feature ' + (on ? 'is-on' : 'is-off') + (envLocked ? ' is-locked' : '') + '">' +
                '<input type="checkbox" class="raw-logs-service-cb ui-check" data-service="' + svc.id + '" ' + (on ? 'checked' : '') + ' ' + disabledAttr + '>' +
                '<span><b>' + escapeHtml(svc.label) + '</b><small>' + escapeHtml(svc.description) + '</small>' + also + '</span></label>';
        });
        html += '</div>';
        html += '<input type="hidden" id="edit-raw_logs_services" name="raw_logs_services" value="' + escapeHtml(value || '') + '">';
        return html + '</div>';
    }

    const isBool = typeof value === 'boolean';
    const isNum = typeof value === 'number';
    const sensitive = sensitiveKeys.includes(key);
    const displayVal = value === null || value === undefined ? '' : (isBool ? value : String(value));
    const label = settingsFieldLabel(key);
    const descHtml = (description && description.trim()) ? '<p class="ui-set-desc">' + escapeHtml(description) + '</p>' : '';
    const help = SETTINGS_FIELD_HELP[key] ? uiHelp(label, SETTINGS_FIELD_HELP[key]) : '';
    const fieldName = name => help ? '<div class="ui-set-name">' + name + help + '</div>' : name;
    const disabledAttr = envLocked ? 'disabled' : '';
    const envLockedHtml = '';
    const labelLockIcon = envLocked ? ' <span class="ui-set-pill" title="' + i18n.th('Set by an environment variable, change it there') + '">' + LOCK + ' ' + i18n.th('Set by ENV') + '</span>' : '';

    const hasDefault = defaultValue !== null && defaultValue !== undefined;
    const USER_SPECIFIC_KEYS = new Set([
        'mailcow_url', 'mailcow_api_key', 'mailcow_api_key_rw',
        'basic_auth_enabled', 'auth_username', 'auth_password',
        'oauth2_enabled', 'oauth2_provider_name', 'oauth2_issuer_url', 'oauth2_use_oidc_discovery',
        'oauth2_authorization_url', 'oauth2_token_url', 'oauth2_userinfo_url',
        'oauth2_client_id', 'oauth2_client_secret', 'oauth2_redirect_uri', 'oauth2_scopes',
        'session_secret_key',
        'smtp_enabled', 'smtp_host', 'smtp_port', 'smtp_user', 'smtp_password', 'smtp_from',
        'admin_email', 'blacklist_alert_email', 'dmarc_error_email',
        'dmarc_imap_enabled', 'dmarc_imap_host', 'dmarc_imap_port',
        'dmarc_imap_user', 'dmarc_imap_password', 'dmarc_imap_folder',
        'maxmind_account_id', 'maxmind_license_key',
        'app_url', 'app_title', 'app_logo_url', 'blacklist_emails', 'local_domains',
        'enable_weekly_summary', 'agent_access_enabled', 'agent_access_url'
    ]);
    const isUserSpecific = USER_SPECIFIC_KEYS.has(key);
    const isChanged = hasDefault && !sensitive && !isUserSpecific && (function() {
        if (key === 'tz') return (String(value || '').trim() || 'UTC') !== (String(defaultValue || '').trim() || 'UTC');
        if (isBool) return value !== defaultValue;
        if (isNum) return Number(value) !== Number(defaultValue);
        return String(value || '') !== String(defaultValue || '');
    })();

    let clearBtnHtml = '';
    if (!envLocked && key !== 'geoip_source') {
        if (hasDefault && !isUserSpecific && isChanged) {
            const defaultSegment = !isBool && (SETTINGS_SEGMENTED_OPTIONS[key] || []).find(([v]) => v === String(defaultValue));
            const defaultLabel = defaultSegment ? escapeHtml(defaultSegment[1])
                : sensitive || String(defaultValue) === '' ? i18n.th('empty') : escapeHtml(String(defaultValue));
            clearBtnHtml = '<button type="button" class="settings-clear-btn ui-set-clear is-reset" data-key="' + keyAttr + '" data-default="' + escapeHtml(String(defaultValue)) + '" data-sensitive="' + sensitive + '" data-isbool="' + isBool + '">' +
                (isBool ? i18n.th('Reset to default: {0}', i18n.markup(defaultLabel)) : i18n.th('Reset to default ({0})', i18n.markup(defaultLabel))) + '</button>';
        } else if (!isBool && String(displayVal).trim() !== '' && !(sensitive && displayVal === '') && !(hasDefault && !isUserSpecific && String(displayVal) === String(defaultValue))) {
            clearBtnHtml = '<button type="button" class="settings-clear-btn ui-set-clear" data-key="' + keyAttr + '" data-default="' + (hasDefault ? escapeHtml(String(defaultValue)) : '') + '" data-sensitive="' + sensitive + '" data-isbool="false">' +
                i18n.th('Clear') + '</button>';
        }
    }

    if (key === 'dmarc_imap_folder') {
        const raw = value === null || value === undefined ? '' : String(value);
        return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<span class="ui-label" id="label-' + keyAttr + '">' + escapeHtml(label) + '</span>') +
            descHtml +
            (envLocked ? '<p class="ui-set-env">' + LOCK + ' ' + i18n.th('Set by ENV ({0}), change it there', 'DMARC_IMAP_FOLDER') + '</p>' : '') +
            '<div class="ui-set-folders" role="group" aria-labelledby="label-' + keyAttr + '"><ul class="ui-set-folder-rows" data-folder-rows>' + settingsFolderRows(raw) + '</ul>' +
            (envLocked ? '' : '<div><button type="button" class="ui-btn ui-btn-sm" onclick="settingsChooseFolders()">' + i18n.th('Choose folders') + '</button></div>') + '</div>' +
            '<input type="hidden" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="' + uiEntityAttr(raw) + '"' + (envLocked ? ' disabled' : '') + '>' +
            clearBtnHtml + '</div>';
    }

    const changed = isChanged && !envLocked ? ' is-changed' : '';
    const changedPill = changed ? ' <span class="ui-set-pill is-changed" title="' + i18n.th('Differs from the default') + '">' + i18n.th('Changed') + '</span>' : '';

    const generateHtml = key === 'session_secret_key' && !envLocked
        ? '<div><button type="button" class="ui-btn ui-btn-sm" onclick="settingsGenerateSecret(this)">' + escapeHtml(SETTINGS_GENERATE_KEY) + '</button></div>' : '';

    if (sensitive && displayVal === '********') {
        return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<label class="ui-label">' + escapeHtml(label) + labelLockIcon + '</label>') + descHtml +
            '<div class="ui-set-secret"><span class="ui-set-secret-state">' + (envLocked ? i18n.th('Stored in the environment') : i18n.th('Stored')) + '</span>' +
            (envLocked ? '' : '<button type="button" class="ui-btn ui-btn-sm" onclick="settingsReplaceSecret(this)">' + i18n.th('Replace') + '</button>' +
                '<button type="button" class="ui-btn ui-btn-sm" onclick="settingsRemoveSecret(this)"' + (key === 'auth_password' ? ' data-needs-basic-off' : '') + '>' + i18n.th('Remove') + '</button>') +
            '<input type="hidden" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="********"' + (envLocked ? ' disabled' : '') + '></div>' +
            (key === 'auth_password' && !envLocked ? '<small class="ui-muted hidden" data-remove-note>' + escapeHtml(SETTINGS_PASSWORD_REMOVE_OFF) + '</small>' : '') +
            generateHtml + '</div>';
    }

    const segments = SETTINGS_SEGMENTED_OPTIONS[key];
    if (segments) {
        const current = segments.some(([v]) => v === String(displayVal)) ? String(displayVal) : segments[0][0];
        const buttons = segments.map(([v, text]) =>
            '<button type="button" data-value="' + escapeHtml(v) + '" aria-pressed="' + (v === current) + '" ' + disabledAttr +
            ' onclick="settingsPickSegment(this)">' + escapeHtml(text) + '</button>').join('');
        return '<div class="ui-set-field ui-set-seg' + (envLocked ? ' is-locked' : '') + changed + '">' + fieldName('<span class="ui-label" id="label-' + keyAttr + '">' + escapeHtml(label) + labelLockIcon + changedPill + '</span>') +
            descHtml +
            '<div class="ui-seg" role="group" aria-labelledby="label-' + keyAttr + '">' + buttons + '</div>' +
            '<input type="hidden" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="' + escapeHtml(current) + '"' + (envLocked ? ' disabled' : '') + '>' +
            clearBtnHtml + '</div>';
    }

    if (isBool) {
        const asSpan = html => html.replace(/^<p /, '<span ').replace(/<\/p>$/, '</span>');
        const boolName = escapeHtml(label) + labelLockIcon + (envLocked ? '' : (isChanged ? ' <span class="ui-set-pill is-changed" title="' + i18n.th('Differs from the default') + '">' + i18n.th('Changed') + '</span>' : ''));
        const boolBox = '<input type="checkbox" id="edit-' + keyAttr + '" name="' + keyAttr + '" ' + (displayVal ? 'checked' : '') + ' ' + disabledAttr + ' class="ui-check">';
        const boolRow = help
            ? '<div class="ui-set-bool-main">' + boolBox + '<div class="ui-set-bool-text">' +
                fieldName('<label for="edit-' + keyAttr + '" class="ui-set-bool-label">' + boolName + '</label>') + descHtml + '</div></div>'
            : '<label for="edit-' + keyAttr + '" class="ui-set-bool-main">' + boolBox +
                '<span class="ui-set-bool-text"><span class="ui-set-bool-label">' + boolName + '</span>' + asSpan(descHtml) + asSpan(envLockedHtml) + '</span></label>';
        return '<div class="ui-set-bool' + (envLocked ? ' is-locked' : (isChanged ? ' is-changed' : '')) + '">' + boolRow +
            clearBtnHtml + '</div>';
    }

    const zones = key === 'tz' ? settingsTimeZoneNames() : [];
    if (zones.length) {
        const current = String(displayVal).trim();
        const unknown = current !== '' && (!settingsTimeZoneKnown(current)
            || (typeof appTimezoneStatus !== 'undefined' && appTimezoneStatus.valid === false && appTimezoneStatus.configured === current));
        const names = current && !zones.includes(current) ? [current, ...zones] : zones;
        const options = [{ value: '', label: SETTINGS_TZ_NOT_SET }, ...names.map(name => ({ value: name, label: name === current && unknown ? i18n.t('{0} (unknown)', name) : name }))]
            .map(o => ({ ...o, hint: settingsZoneOffset(o.value) || undefined, selected: o.value === current, onclick: 'settingsPickZone(this)' }));
        const picker = uiPicker({
            id: 'settings-' + key, label, value: settingsZoneButton(current), options, search: i18n.t('Search time zones'),
            field: true, labelledBy: 'label-' + keyAttr, disabled: envLocked
        });
        const note = unknown
            ? '<small class="ui-text-warn" role="status" data-zone-note>' + escapeHtml(envLocked
                ? i18n.t('"{0}" is not a known time zone, so the app uses UTC. Fix TZ in the environment.', current)
                : i18n.t('"{0}" is not a known time zone, so the app uses UTC. Pick a time zone from the list.', current)) + '</small>'
            : '';
        return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<span class="ui-label" id="label-' + keyAttr + '">' + escapeHtml(label) + labelLockIcon + changedPill + '</span>') +
            descHtml + picker +
            '<input type="hidden" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="' + escapeHtml(current) + '" data-saved="' + escapeHtml(current) + '"' + (envLocked ? ' disabled' : '') + '>' +
            note + clearBtnHtml + '</div>';
    }

    const listedOptions = SETTINGS_FIELD_OPTIONS[key];
    if (listedOptions) {
        let optionsHtml = '';
        const current = key === 'log_level' ? settingsLogLevel(displayVal) : String(displayVal);
        const fieldOptions = key === 'app_language' && !listedOptions.some(opt => opt.value === current)
            ? [{ value: current, label: i18n.t('{0} (not available, English is used)', current) }, ...listedOptions]
            : listedOptions;
        fieldOptions.forEach(function(opt) {
            const selected = current === opt.value ? 'selected' : '';
            optionsHtml += '<option value="' + escapeHtml(opt.value) + '" ' + selected + '>' + escapeHtml(opt.label) + '</option>';
        });
        return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<label for="edit-' + keyAttr + '" class="ui-label">' + escapeHtml(label) + labelLockIcon + changedPill + '</label>') +
            descHtml +
            '<select id="edit-' + keyAttr + '" name="' + keyAttr + '" ' + disabledAttr + ' class="ui-select' + changed + '">' +
            optionsHtml + '</select>' +
            clearBtnHtml +
            envLockedHtml + '</div>';
    }

    if (SETTINGS_COLOR_KEYS.includes(key)) {
        return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<label for="edit-' + keyAttr + '" class="ui-label">' + escapeHtml(label) + labelLockIcon + changedPill + '</label>') +
            descHtml +
            '<div class="ui-set-color"><input type="color" value="' + escapeHtml(displayVal.toLowerCase()) + '" aria-label="' + escapeHtml((key.startsWith('color_dark_') ? i18n.t('Dark colors') : i18n.t('Light colors')) + ', ' + label) + '" ' + disabledAttr + '>' +
            '<input type="text" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="' + escapeHtml(displayVal) + '" required pattern="#[0-9A-Fa-f]{6}" maxlength="7" spellcheck="false" autocomplete="off" ' + disabledAttr + ' class="ui-input' + changed + '"></div>' +
            clearBtnHtml +
            envLockedHtml + '</div>';
    }

    const inputType = sensitive ? 'password' : (isNum ? 'number' : 'text');
    const placeholder = envLocked ? i18n.t('Set by ENV') : (sensitive ? i18n.t('Not set') : '');
    const valAttr = (isBool ? '' : displayVal);
    return '<div class="ui-set-field' + (envLocked ? ' is-locked' : '') + '">' + fieldName('<label for="edit-' + keyAttr + '" class="ui-label">' + escapeHtml(label) + labelLockIcon + changedPill + '</label>') +
        descHtml +
        '<input type="' + inputType + '" id="edit-' + keyAttr + '" name="' + keyAttr + '" value="' + escapeHtml(valAttr) + '" placeholder="' + escapeHtml(placeholder) + '" ' + disabledAttr + ' class="ui-input' + changed + '">' +
        generateHtml + clearBtnHtml +
        envLockedHtml + '</div>';
}

const SETTINGS_OAUTH2_TESTED_KEYS = ['oauth2_issuer_url', 'oauth2_use_oidc_discovery', 'oauth2_authorization_url',
    'oauth2_token_url', 'oauth2_userinfo_url', 'oauth2_client_id', 'oauth2_client_secret', 'oauth2_redirect_uri', 'oauth2_scopes'];

function settingsNeedsSignInTest(payload, data) {
    const locked = new Set(data.env_locked_keys || []);
    const onBefore = key => data.editable_config[key] === true || (data.configuration && data.configuration[key] === true);
    const onAfter = key => (key in payload && !locked.has(key)) ? payload[key] === true : onBefore(key);
    const legacy = data.legacy_auth_enabled === true;
    const usableName = name => !!String(name || '').trim() && !String(name).includes(':');
    const nameBefore = data.editable_config.auth_username;
    const nameAfter = ('auth_username' in payload && !locked.has('auth_username')) ? payload.auth_username : nameBefore;
    if (!onAfter('oauth2_enabled')) return false;
    if (!onBefore('oauth2_enabled')) return true;
    if ((onAfter('basic_auth_enabled') || legacy) && usableName(nameAfter)) return false;
    return ((onBefore('basic_auth_enabled') || legacy) && usableName(nameBefore))
        || SETTINGS_OAUTH2_TESTED_KEYS.some(key => key in payload && !locked.has(key));
}

function settingsChangedValues(form, config, initialValues, fieldValue) {
    const payload = {};
    for (const key of Object.keys(config)) {
        const el = form.querySelector('[name="' + CSS.escape(key) + '"]');
        if (!el || (initialValues.has(key) && initialValues.get(key) === fieldValue(el))) continue;
        if (el.type === 'checkbox') {
            payload[key] = el.checked;
        } else if (!(SETTINGS_SENSITIVE_KEYS.includes(key) && el.value === '********')) {
            payload[key] = typeof config[key] === 'number' ? (el.value === '' ? 0 : Number(el.value)) : el.value;
        }
    }
    return payload;
}

function settingsCheckFields(form, initialValues, fieldValue) {
    form.querySelectorAll('[aria-invalid="true"]').forEach(el => el.removeAttribute('aria-invalid'));
    form.querySelectorAll('.ui-set-invalid').forEach(el => el.remove());
    const bad = [...form.querySelectorAll('input, select, textarea')].filter(el => {
        if (el.disabled || el.type === 'hidden') return false;
        const name = el.name || el.dataset.mirror;
        if (name && initialValues.has(name) && initialValues.get(name) === fieldValue(el)) return false;
        return !el.checkValidity();
    });
    const usable = el => !el.closest('[inert]') && el.getClientRects().length > 0;
    const keyOf = el => el.name || el.dataset.mirror;
    const named = bad.filter((el, i) => {
        const key = keyOf(el);
        if (!key) return true;
        const same = bad.filter(other => keyOf(other) === key);
        return el === (same.find(usable) || same[0]);
    });
    bad.length = 0;
    bad.push(...named);
    if (!bad.length) return true;
    bad.forEach(el => {
        el.setAttribute('aria-invalid', 'true');
        const note = document.createElement('small');
        note.className = 'ui-set-invalid ui-text-fail';
        note.id = `${el.id || el.name}-invalid`;
        note.textContent = el.validationMessage || i18n.t('This value is not valid.');
        el.setAttribute('aria-describedby', [el.getAttribute('aria-describedby'), note.id].filter(Boolean).join(' '));
        const line = el.closest('.ui-set-choice-opt, .ui-set-field, .ui-set-bool, .ui-set-wide');
        if (line) line.appendChild(note);
        else el.insertAdjacentElement('afterend', note);
        el.addEventListener('input', () => {
            el.removeAttribute('aria-invalid');
            note.remove();
        }, { once: true });
    });
    const first = bad[0];
    const panel = first.closest('[id^="settings-tab-panel-"]');
    if (panel && panel.classList.contains('hidden')) {
        const tab = form.closest('#settings-content')?.querySelector(`.settings-edit-tab[data-tab="${panel.id.replace('settings-tab-panel-', '')}"]`);
        if (tab) tab.click();
    }
    for (let fold = first.closest('details:not([open])'); fold; fold = fold.parentElement.closest('details:not([open])')) fold.open = true;
    first.focus({ preventScroll: true });
    { let area = first.parentElement; while (area && !(area.scrollHeight > area.clientHeight && /auto|scroll/.test(getComputedStyle(area).overflowY))) area = area.parentElement; if (area) area.scrollTop += first.getBoundingClientRect().top - area.getBoundingClientRect().top - area.clientHeight / 2; }
    const label = first.closest('.ui-set-field, .ui-set-bool, .ui-set-wide')?.querySelector('.ui-label');
    const name = label ? label.textContent.replace(/\s+/g, ' ').trim() : i18n.t('A field');
    showToast(bad.length === 1 ? i18n.t('{0}: {1}', name, first.validationMessage)
        : i18n.tn(bad.length, '{0} field needs a valid value, starting with {1}', '{0} fields need a valid value, starting with {1}', bad.length, name), 'error');
    return false;
}

async function loadSettings() {
    const loading = document.getElementById('settings-loading');
    const content = document.getElementById('settings-content');

    if (!loading || !content) {
        console.error('Settings elements not found');
        return;
    }

    uiLoadingShow(loading);
    content.classList.add('hidden');

    try {
        const settingsResponse = await authenticatedFetch('/api/settings/info');

        if (!settingsResponse.ok) {
            throw await responseError(settingsResponse);
        }

        const data = await settingsResponse.json();
        settingsRawLogsRequired = data.raw_logs_required || {};

        try {
            const editableRes = await authenticatedFetch('/api/settings');
            if (editableRes.ok) {
                const editableData = await editableRes.json();
                if (data.settings_edit_via_ui_enabled === undefined) data.settings_edit_via_ui_enabled = editableData.settings_edit_via_ui_enabled;
                if (data.settings_edit_via_ui_enabled && !data.editable_config) data.editable_config = editableData.configuration || {};
                if (editableData.default_config) data.default_config = editableData.default_config;
                if (editableData.learned_app_url) data.learned_app_url = editableData.learned_app_url;
                if (editableData.settings_migrated !== undefined) data.settings_migrated = editableData.settings_migrated;
                if (editableData.env_locked_keys) data.env_locked_keys = editableData.env_locked_keys;
                data.legacy_auth_enabled = data.legacy_auth_enabled === true || editableData.legacy_auth_enabled === true;
            }
        } catch (e) {
            console.warn('Could not load editable settings:', e);
        }

        renderSettings(content, data);

        loading.classList.add('hidden');
        content.classList.remove('hidden');
        showSettingsToastAfterReload();

        (async () => {
            try {
                const [appInfoResponse, versionResponse] = await Promise.all([
                    authenticatedFetch('/api/info'),
                    authenticatedFetch('/api/status/app-version')
                ]);

                const appInfo = appInfoResponse.ok ? await appInfoResponse.json() : null;
                const versionInfo = versionResponse.ok ? await versionResponse.json() : null;

                if (appInfo) {
                    versionInfoCache.app_version = appInfo.version;
                }
                if (versionInfo) {
                    versionInfoCache.version_info = versionInfo;
                }
            } catch (error) {
                console.error('Failed to load version info:', error);
            }
        })();

    } catch (error) {
        console.error('Failed to load settings:', error);
        loading.innerHTML = `
            <div class="ui-empty">
                <p class="ui-text-fail">${i18n.th('Could not load settings.')}</p>
                <p>${escapeHtml(uiErrorText(error))}</p>
                <p><button type="button" class="ui-btn ui-btn-sm" onclick="loadSettings()">${i18n.th('Try again')}</button></p>
            </div>
        `;
    }
}

function renderLatestVersionState(versionInfo) {
    if (versionInfo.latest_version === 'unknown') return `${i18n.th('Not known')} ${uiTag(i18n.t('Check failed'), 'warn')}`;
    const tag = versionInfo.update_available ? uiTag(i18n.t('Update available'), 'ok')
        : versionInfo.latest_version ? uiTag(i18n.t('Up to date'), 'info') : '';
    return `${versionInfo.latest_version ? `v${escapeHtml(versionInfo.latest_version)}` : i18n.th('Checking...')} ${tag}`;
}

function renderUpdateNote(versionInfo) {
    if (!versionInfo.update_available) return '';
    return `
        <div class="ui-alert ui-alert-info ui-set-update">
            <div class="ui-alert-text">
                <div class="ui-alert-title"><b>${i18n.th('Update available!')}</b></div>
                <p>${i18n.th('A new version (v{0}) is available on GitHub.', i18n.markup(escapeHtml(versionInfo.latest_version)))}</p>
                ${versionInfo.changelog ? `<div class="update-changelog-content markdown-body ui-set-changelog"></div>` : ''}
                <a href="https://github.com/ShlomiPorush/mailcow-logs-viewer/releases/latest" target="_blank" rel="noopener noreferrer" class="ui-link">${i18n.th('View release notes')}</a>
            </div>
        </div>`;
}

function updateVersionInfoUI(versionInfo) {
    const latest = document.getElementById('settings-latest-version');
    if (latest) latest.innerHTML = renderLatestVersionState(versionInfo);
    const checked = document.getElementById('settings-version-checked');
    if (checked) checked.textContent = versionInfo.last_checked ? i18n.t('Last checked: {0}', formatDate(versionInfo.last_checked)) : '';
    const note = document.getElementById('settings-update-note');
    if (note) {
        note.innerHTML = renderUpdateNote(versionInfo);
        const changelogEl = note.querySelector('.update-changelog-content');
        if (changelogEl && typeof marked !== 'undefined' && versionInfo.changelog) {
            marked.setOptions({ breaks: true, gfm: true });
            changelogEl.innerHTML = renderMarkdown(versionInfo.changelog);
        }
    }
}

function renderSettings(content, data) {
    const config = data.configuration || {};

    const kv =(label, value, cls = '') => `<div class="ui-kv"><span>${label}</span><b class="${cls}">${value}</b></div>`;
    const readOnlyFacts = [
        [i18n.th('Fetch interval'), i18n.th('{0} seconds', i18n.markup(escapeHtml(String(config.fetch_interval || 0))))],
        [i18n.th('Postfix logs per request'), i18n.th('{0} per request', i18n.markup(escapeHtml(String(config.fetch_count_postfix || config.fetch_count || 0))))],
        [i18n.th('Rspamd logs per request'), i18n.th('{0} per request', i18n.markup(escapeHtml(String(config.fetch_count_rspamd || config.fetch_count || 0))))],
        [i18n.th('Netfilter logs per request'), i18n.th('{0} per request', i18n.markup(escapeHtml(String(config.fetch_count_netfilter || config.fetch_count || 0))))],
        [i18n.th('Maximum pages per fetch'), `${escapeHtml(String(config.fetch_max_pages || 50))}`],
        [i18n.th('Retention'), i18n.th('{0} days', i18n.markup(escapeHtml(String(config.retention_days || 0))))],
        [i18n.th('Stop linking after'), i18n.th('{0} minutes', i18n.markup(escapeHtml(String(config.max_correlation_age_minutes || 10))))],
        [i18n.th('Check for links every'), i18n.th('{0} seconds', i18n.markup(escapeHtml(String(config.correlation_check_interval || 120))))],
        [i18n.th('Time zone'), escapeHtml(config.timezone || i18n.t('N/A'))],
        [i18n.th('Date format'), escapeHtml(config.date_format || 'browser')],
        [i18n.th('Time format'), escapeHtml(config.time_format || '24h')],
        [i18n.th('System language'), escapeHtml(settingsLanguageName(config.app_language))],
        [i18n.th('Log level'), escapeHtml(settingsLogLevel(config.log_level))],
        [i18n.th('Excluded email addresses'), config.blacklist_enabled ? i18n.th('Enabled ({0} addresses)', i18n.markup(escapeHtml(String(config.blacklist_count)))) : i18n.th('Disabled')],
        [i18n.th('Background job workers'), `${escapeHtml(String(config.scheduler_workers || 4))}`],
    ];

    const editing = !!(data.settings_edit_via_ui_enabled && data.editable_config);
    content.innerHTML = `
        ${!data.settings_edit_via_ui_enabled ? `<div class="ui-list-note ui-flush">${uiLocked(i18n.t('Editing settings is off'),
            i18n.th('To edit settings here, set {0} in {1} and run {2}.', i18n.markup('<code>SETTINGS_EDIT_VIA_UI_ENABLED=true</code>'), i18n.markup('<code>.env</code>'), i18n.markup('<code>docker compose up -d</code>')), '')}</div>` : ''}

        ${!data.settings_edit_via_ui_enabled ? `
        <section class="ui-panel">
            <div class="ui-panel-head">${i18n.th('Runtime')}</div>
            <div class="ui-md-ids ui-set-facts">
                ${readOnlyFacts.map(([label, value]) => `<div class="ui-md-fact"><span>${label}</span><div>${value}</div></div>`).join('')}
                ${Object.keys(CREDENTIAL_CHECKS).map(name => `<div class="ui-md-fact"><span>${escapeHtml(CREDENTIAL_CHECKS[name].label)}</span>${credentialCheckFact(name, config[name + '_status'], '')}</div>`).join('')}
                ${data.geoip_configuration?.databases?.source === 'off' ? '' : data.geoip_configuration?.databases?.source !== 'maxmind' ? `<div class="ui-md-fact"><span>${i18n.th('GeoIP status')}</span>
                    <div class="ui-chip-row">${renderGeoIPDbStatus(data.geoip_configuration)}</div>
                </div>` : `<div class="ui-md-fact"><span>${i18n.th('MaxMind status')}</span>
                    <div class="ui-chip-row">
                        <span id="maxmind-license-status">${renderMaxMindStatus(data.configuration.maxmind_status)}</span>
                        ${data.geoip_configuration ? renderGeoIPDbStatus(data.geoip_configuration) : ''}
                        ${maxmindValidateButton(data.geoip_configuration)}
                    </div>
                </div>`}
            </div>
        </section>
        ` : ''}

        ${data.settings_edit_via_ui_enabled && data.editable_config ? (function () {
            const sensitiveKeys = SETTINGS_SENSITIVE_KEYS;
            const envLockedKeys = new Set(data.env_locked_keys || []);
            const defaults = data.default_config || {};
            const allAssignedKeys = new Set(SETTINGS_EDIT_TABS.flatMap(function (t) { return (t.groups || []).flatMap(function (g) { return g.keys; }); }));
            const configKeys = Object.keys(data.editable_config);
            const otherKeys = configKeys.filter(function (k) { return !allAssignedKeys.has(k); });
            const tabs = otherKeys.length ? SETTINGS_EDIT_TABS.concat([{ id: 'other', label: i18n.t('Other'), groups: [{ label: i18n.t('Settings'), keys: otherKeys }] }]) : SETTINGS_EDIT_TABS;

            const filteredTabs = tabs.filter(function (tab) { return !settingsTabOff(tab.id); });

            const tabById = {};
            filteredTabs.forEach(function (t) { tabById[t.id] = t; });
            const isTabVisible = function (tab) {
                if (!tab) return false;
                if (tab.id === 'geoip' || tab.id === 'users') return true;
                return (tab.groups || [])
                    .flatMap(function (g) { return g.keys; })
                    .some(function (k) { return data.editable_config[k] !== undefined; });
            };
            const visibleIds = filteredTabs.filter(isTabVisible).map(function (t) { return t.id; });

            const grouped = SETTINGS_TAB_GROUPS.map(function (g) {
                return { label: g.label, tabs: g.tabs.filter(function (id) { return visibleIds.indexOf(id) !== -1; }) };
            });
            const assignedIds = new Set(SETTINGS_TAB_GROUPS.reduce(function (acc, g) { return acc.concat(g.tabs); }, []));
            const leftover = visibleIds.filter(function (id) { return !assignedIds.has(id); });
            if (leftover.length && grouped.length) {
                grouped[grouped.length - 1].tabs = grouped[grouped.length - 1].tabs.concat(leftover);
            }
            const firstVisibleId = visibleIds.length ? visibleIds[0] : null;

            let mobileNavHtml = '<div class="settings-mobile-nav">'
                + '<label for="settings-tab-select" class="sr-only">' + i18n.th('Settings category') + '</label>'
                + '<select id="settings-tab-select" class="ui-select">';
            grouped.forEach(function (group) {
                if (!group.tabs.length) return;
                mobileNavHtml += '<optgroup label="' + escapeHtml(group.label) + '">';
                group.tabs.forEach(function (id) {
                    const tab = tabById[id];
                    if (!tab) return;
                    const selected = id === firstVisibleId ? ' selected' : '';
                    mobileNavHtml += '<option value="' + id + '"' + selected + '>' + escapeHtml(tab.label) + '</option>';
                });
                mobileNavHtml += '</optgroup>';
            });
            mobileNavHtml += '</select></div>';

            let navHtml = '<nav class="settings-edit-nav" aria-label="' + i18n.th('Settings categories') + '">';
            grouped.forEach(function (group) {
                if (!group.tabs.length) return;
                navHtml += '<div class="ui-set-navgroup"><p>' + escapeHtml(group.label) + '</p><div>';
                group.tabs.forEach(function (id) {
                    const tab = tabById[id];
                    if (!tab) return;
                    const active = id === firstVisibleId ? ' aria-current="true"' : '';
                    navHtml += '<button type="button" class="settings-edit-tab"' + active + ' data-tab="' + id + '">' + escapeHtml(tab.label) + '</button>';
                });
                navHtml += '</div></div>';
            });
            navHtml += '</nav>';

            let tabsHtml = '';
            filteredTabs.forEach(function (tab, idx) {
                const allKeysInTab = (tab.groups || []).flatMap(function (g) { return g.keys; });
                const keysInTab = allKeysInTab.filter(function (k) { return data.editable_config[k] !== undefined; });
                if (keysInTab.length === 0 && tab.id !== 'geoip' && tab.id !== 'users') return;
                const hidden = ' hidden';
                const desc = '<h2 class="ui-set-title">' + escapeHtml(tab.label) + '</h2>' + (tab.description ? '<p class="ui-set-tabdesc">' + escapeHtml(tab.description) + '</p>' : '');
                tabsHtml += '<div id="settings-tab-panel-' + tab.id + '" class="settings-edit-panel' + hidden + '">' + desc;

                const statusBlock = function (facts, needs) {
                    return '<section class="ui-panel ui-set-group"' + (needs ? ' data-needs="' + escapeHtml(needs) + '"' : '') + '><h3 class="ui-set-group-title">' + i18n.th('Status') + '</h3><div class="ui-md-ids ui-set-facts">'
                        + facts.map(function (f) { return '<div class="ui-md-fact"><span>' + escapeHtml(f[0]) + '</span><div class="ui-chip-row">' + f[1] + '</div></div>'; }).join('')
                        + '</div></section>';
                };
                const onOff = function (on, offTone) { return on ? uiTag(i18n.t('Enabled'), 'ok') : uiTag(i18n.t('Disabled'), offTone || ''); };

                if (tab.id === 'mailcow') {
                    tabsHtml += '<section class="ui-panel ui-set-group"><h3 class="ui-set-group-title">' + i18n.th('Status') + '</h3><div class="ui-md-ids ui-set-facts">'
                        + Object.keys(CREDENTIAL_CHECKS).map(function (name) {
                            return '<div class="ui-md-fact"><span>' + escapeHtml(CREDENTIAL_CHECKS[name].label) + '</span>' + credentialCheckFact(name, config[name + '_status'], '-tab') + '</div>';
                        }).join('')
                        + '</div></section>';
                }

                if (tab.id === 'smtp' && data.smtp_configuration) {
                    const facts = [[i18n.t('Email delivery'), onOff(data.smtp_configuration.enabled) + '<button type="button" onclick="testSmtpConnection()" class="ui-btn ui-btn-sm">' + i18n.th('Send test email') + '</button>']];
                    if (data.smtp_configuration.enabled) {
                        facts.push([i18n.t('Server'), '<span class="ui-mono">' + escapeHtml(data.smtp_configuration.host) + ':' + escapeHtml(data.smtp_configuration.port) + '</span>']);
                        facts.push([i18n.t('Admin email'), '<span class="ui-mono">' + escapeHtml(data.smtp_configuration.admin_email || i18n.t('N/A')) + '</span>']);
                    }
                    tabsHtml += statusBlock(facts);
                }

                if (tab.id === 'notifications') {
                    tabsHtml += '<section id="notification-channels-panel" class="ui-panel ui-set-channels"></section>';
                }

                if (tab.id === 'dmarc_imap' && data.dmarc_configuration) {
                    const facts = [
                        [i18n.t('Automatic report import'), onOff(data.dmarc_configuration.imap_sync_enabled) + '<button type="button" onclick="testImapConnection()" class="ui-btn ui-btn-sm">' + i18n.th('Test IMAP connection') + '</button>'],
                        [i18n.t('Report uploads'), onOff(data.dmarc_configuration.manual_upload_enabled, 'fail')]
                    ];
                    if (data.dmarc_configuration.imap_sync_enabled) {
                        facts.push([i18n.t('IMAP server'), '<span class="ui-mono">' + escapeHtml(data.dmarc_configuration.imap_host || i18n.t('N/A')) + '</span>']);
                    }
                    tabsHtml += statusBlock(facts);
                }

                let statusAfterSource = '';
                if (tab.id === 'geoip') {
                    const geoipCfg = data.geoip_configuration || {};
                    const dbs = geoipCfg.databases || {};
                    const cityDb = dbs.City || {};
                    const asnDb = dbs.ASN || {};
                    const dbLine = function (name, db) {
                        return db.available
                            ? '<span>' + i18n.th('{0}: {1}MB', name, i18n.markup(escapeHtml(String(db.size_mb)))) + ' <small class="ui-muted">' + i18n.th('({0}d old)', i18n.markup(escapeHtml(String(db.age_days)))) + '</small></span>'
                            : '<span class="ui-muted">' + i18n.th('{0}: Not installed', name) + '</span>';
                    };
                    const licenseRow = data.editable_config.geoip_source !== 'maxmind' ? [] : [
                        [i18n.t('License'), '<span id="maxmind-license-status-tab">' + renderMaxMindStatus(data.configuration.maxmind_status) + '</span>'
                            + maxmindValidateButton(data.geoip_configuration)]];
                    statusAfterSource = statusBlock([
                        ...licenseRow,
                        [i18n.t('Database status'), '<span id="geoip-db-status" class="ui-chip-row">' + (renderGeoIPDbStatus(geoipCfg) || '<span class="ui-muted">' + i18n.th('Not configured') + '</span>') + '</span>'],
                        [i18n.t('Databases'), (cityDb.available || asnDb.available) ? dbLine('City', cityDb) + dbLine('ASN', asnDb) : '<span class="ui-muted">' + i18n.th('Not installed') + '</span>']
                    ], 'geoip_source=maxmind|ip2location');
                }

                let renderedGroups = 0;
                (tab.groups || []).forEach(function (group) {
                    const groupKeys = group.keys.filter(function (k) { return data.editable_config[k] !== undefined; });
                    if (groupKeys.length === 0) return;
                    renderedGroups++;
                    tabsHtml += '<section class="ui-panel ui-set-group"' + (group.needs ? ' data-needs="' + escapeHtml(group.needs) + '"' : '') + '><h3 class="ui-set-group-title">' + escapeHtml(group.label) + '</h3>' +
                        (group.intro ? '<p class="ui-set-desc ui-set-group-intro">' + escapeHtml(group.intro) + '</p>' : '') + '<div class="ui-set-grid">';
                    if (group.palette) tabsHtml += settingsPalettePicker(group.palette, group.label, data.editable_config, envLockedKeys, defaults);
                    if (group.choice) tabsHtml += settingsBounceChoice(group.choice, data.editable_config, envLockedKeys, defaults)
                        + settingsBounceCodes(group.choice, data.editable_config, envLockedKeys, defaults);
                    else groupKeys.forEach(function (key) {
                        tabsHtml += renderSettingsEditField(key, data.editable_config[key], sensitiveKeys, SETTINGS_FIELD_DESCRIPTIONS[key] || '', envLockedKeys.has(key), defaults[key]);
                    });
                    tabsHtml += '</div></section>';
                    if (groupKeys.includes('geoip_source')) tabsHtml += statusAfterSource;
                });
                tabsHtml += '</div>';
            });
            return mobileNavHtml + `
        <div class="settings-edit-layout ui-set-edit">
            ${navHtml}
            <div class="settings-edit-content" data-keep-scroll>
                ${!data.settings_migrated ? `<div class="ui-set-actions" id="settings-edit-actions">
                    <button type="button" id="settings-import-env-btn" class="ui-btn ui-btn-primary">${i18n.th('Migrate Settings from ENV')}</button>
                    <p class="ui-set-migrate-note">${i18n.th('Copy your current configuration to the database to start editing settings here.')}</p>
                </div>` : ''}
                <form id="settings-edit-form" class="ui-set-form">
                    <fieldset class="ui-set-fieldset"${data.settings_migrated ? '' : ' disabled'}>
                    ` + tabsHtml + `
                    </fieldset>
                </form>
                <div class="hidden" data-tab-extra="users"><div id="users-panel" class="ui-agent-sections"></div></div>
                <div class="hidden" data-tab-extra="agents"><div id="agents-panel" class="ui-agent-sections"></div></div>
            </div>
        </div>
        ${uiSaveBar('settings-savebar', { form: 'settings-edit-form', discard: 'settingsRestoreColors(); loadSettings()' })}
        `;
        })() : ''}

        ${!data.settings_edit_via_ui_enabled ? `
        <div class="ui-dash-grid ui-status-pair">
            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.th('SMTP configuration')}
                    <button type="button" onclick="testSmtpConnection()" class="ui-btn ui-btn-sm ui-head-actions">${i18n.th('Send test email')}</button></div>
                <div class="ui-kv"><span>${i18n.th('Email delivery')}</span><b>${data.smtp_configuration?.enabled ? uiTag(i18n.t('Enabled'), 'ok') : uiTag(i18n.t('Disabled'), '')}</b></div>
                ${data.smtp_configuration?.enabled ? `
                <div class="ui-kv"><span>${i18n.th('Server')}</span><b class="ui-mono ui-kv-small">${escapeHtml(String(data.smtp_configuration.host))}:${escapeHtml(String(data.smtp_configuration.port))}</b></div>
                <div class="ui-kv"><span>${i18n.th('Admin email')}</span><b class="ui-mono ui-kv-small">${escapeHtml(data.smtp_configuration.admin_email || i18n.t('N/A'))}</b></div>
                ` : ''}
            </section>

            <section class="ui-panel">
                <div class="ui-panel-head">${i18n.th('DMARC & TLS reports')}
                    <button type="button" onclick="testImapConnection()" class="ui-btn ui-btn-sm ui-head-actions">${i18n.th('Test IMAP connection')}</button></div>
                <div class="ui-kv"><span>${i18n.th('Automatic report import')}</span><b>${data.dmarc_configuration?.imap_sync_enabled ? uiTag(i18n.t('Enabled'), 'ok') : uiTag(i18n.t('Disabled'), '')}</b></div>
                <div class="ui-kv"><span>${i18n.th('Report uploads')}</span><b>${data.dmarc_configuration?.manual_upload_enabled ? uiTag(i18n.t('Enabled'), 'ok') : uiTag(i18n.t('Disabled'), 'fail')}</b></div>
                ${data.dmarc_configuration?.imap_sync_enabled ? `<div class="ui-kv"><span>${i18n.th('IMAP server')}</span><b class="ui-mono ui-kv-small">${escapeHtml(data.dmarc_configuration.imap_host || i18n.t('N/A'))}</b></div>` : ''}
            </section>
        </div>

        <div id="users-panel" class="ui-agent-sections"></div>
        <div id="agents-panel" class="ui-agent-sections"></div>
        ` : ''}
    `;

    if (typeof loadUsersPanel === 'function') {
        loadUsersPanel();
    }
    if (typeof loadAgentsPanel === 'function') {
        loadAgentsPanel();
    }

    if (data.settings_edit_via_ui_enabled && data.editable_config) {
        if (typeof loadNotificationChannels === 'function') {
            loadNotificationChannels();
        }

        const switchSettingsTab = function (tabId, scrollToTop) {
            settingsTab = tabId;
            if (typeof routerSyncSubpage === 'function') routerSyncSubpage('settings', tabId);
            content.querySelectorAll('.settings-edit-tab').forEach(function (b) {
                const isActive = b.getAttribute('data-tab') === tabId;
                if (isActive) b.setAttribute('aria-current', 'true');
                else b.removeAttribute('aria-current');
            });
            content.querySelectorAll('.settings-edit-panel').forEach(function (panel) {
                panel.classList.add('hidden');
            });
            const panel = content.querySelector('#settings-tab-panel-' + tabId);
            if (panel) panel.classList.remove('hidden');
            content.querySelectorAll('[data-tab-extra]').forEach(function (extra) {
                extra.classList.toggle('hidden', extra.getAttribute('data-tab-extra') !== tabId);
            });

            const select = content.querySelector('#settings-tab-select');
            if (select && select.value !== tabId) select.value = tabId;

            if (scrollToTop && window.matchMedia('(max-width: 1023px)').matches) {
                const anchor = content.querySelector('.settings-mobile-nav');
                let scroller = anchor && anchor.parentElement;
                while (scroller && !/(auto|scroll)/.test(getComputedStyle(scroller).overflowY)) scroller = scroller.parentElement;
                if (anchor && panel && scroller) {
                    const target = panel.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop - anchor.offsetHeight - 8;
                    if (target < scroller.scrollTop) scroller.scrollTo({ top: Math.max(0, target), behavior: 'smooth' });
                }
            } else if (scrollToTop) {
                const column = content.querySelector('.settings-edit-content');
                if (column && column.scrollTop > 0) column.scrollTo({ top: 0 });
            }
        };

        content.querySelectorAll('.settings-edit-tab').forEach(function (btn) {
            btn.addEventListener('click', function () {
                switchSettingsTab(btn.getAttribute('data-tab'), true);
            });
        });

        window.settingsShowTab = id => switchSettingsTab(id, false);
        const firstTabBtn = content.querySelector('.settings-edit-tab');
        settingsFirstTab = firstTabBtn ? firstTabBtn.getAttribute('data-tab') : null;
        if (settingsTab && content.querySelector('#settings-tab-panel-' + CSS.escape(settingsTab))) {
            switchSettingsTab(settingsTab, false);
        } else if (settingsFirstTab) {
            const named = settingsTab;
            settingsTab = settingsFirstTab;
            if (named && typeof routerSyncSubpage === 'function') routerSyncSubpage('settings', settingsFirstTab, true);
            switchSettingsTab(settingsFirstTab, false);
        }

        const tabSelect = content.querySelector('#settings-tab-select');
        if (tabSelect) {
            tabSelect.addEventListener('change', function () {
                switchSettingsTab(tabSelect.value, true);
            });
        }

        content.querySelectorAll('.settings-clear-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
                const key = btn.getAttribute('data-key');
                const defaultVal = btn.getAttribute('data-default');
                const isSensitive = btn.getAttribute('data-sensitive') === 'true';
                const isBool = btn.getAttribute('data-isbool') === 'true';
                const el = content.querySelector('[name="' + CSS.escape(key) + '"]');
                if (!el) return;
                if (isBool) {
                    el.checked = defaultVal === 'true';
                } else if (isSensitive) {
                    el.value = '';
                    el.type = 'text';
                } else {
                    el.value = defaultVal || '';
                    const seg = el.parentElement && el.parentElement.querySelector('.ui-seg');
                    if (seg) seg.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.getAttribute('data-value') === el.value)));
                    if (key === 'tz') settingsShowZone(el);
                    if (key === 'dmarc_imap_folder') settingsShowFolders(el);
                    if (SETTINGS_COLOR_KEYS.includes(key)) el.dispatchEvent(new Event('input', { bubbles: true }));
                }
                const parent = el.closest('.ui-set-bool, .ui-set-field');
                if (parent) parent.classList.remove('is-changed');
                el.classList.remove('is-changed');
                btn.remove();
            });
        });

        content.querySelectorAll('.raw-logs-service-cb').forEach(function(cb) {
            cb.addEventListener('change', function() {
                const allCbs = content.querySelectorAll('.raw-logs-service-cb');
                const selected = [];
                allCbs.forEach(function(c) { if (c.checked) selected.push(c.getAttribute('data-service')); });
                const row = cb.closest('.ui-feature');
                if (row) { row.classList.toggle('is-on', cb.checked); row.classList.toggle('is-off', !cb.checked); }
                const hiddenInput = content.querySelector('#edit-raw_logs_services');
                if (hiddenInput) hiddenInput.value = selected.join(',');
            });
        });

        const form = content.querySelector('#settings-edit-form');
        const importBtn = content.querySelector('#settings-import-env-btn');

        const fieldValue = el => el.type === 'checkbox' ? String(el.checked) : el.value;
        const initialValues = new Map();
        if (form) form.querySelectorAll('[name]:not([data-choice])').forEach(el => initialValues.set(el.name, fieldValue(el)));
        settingsFieldUnsaved = name => {
            const el = form && form.querySelector('[name="' + CSS.escape(name) + '"]');
            return !!el && initialValues.has(name) && initialValues.get(name) !== fieldValue(el);
        };
        const updateDirty = () => {
            if (!form) return;
            const dirty = new Set();
            form.querySelectorAll('[name]:not([data-choice])').forEach(el => {
                if (initialValues.has(el.name) && initialValues.get(el.name) !== fieldValue(el)) dirty.add(el.name);
            });
            uiSaveBarUpdate('settings-savebar', dirty.size);
            content.querySelectorAll('.settings-edit-tab').forEach(tabBtn => {
                const panel = content.querySelector('#settings-tab-panel-' + tabBtn.getAttribute('data-tab'));
                const has = !!panel && [...panel.querySelectorAll('[name]')].some(el => dirty.has(el.name));
                tabBtn.classList.toggle('has-changes', has);
            });
        };
        uiUnsavedRegister('settings', {
            count: () => {
                if (!form || !form.isConnected || !form.getClientRects().length) return 0;
                let n = 0;
                form.querySelectorAll('[name]:not([data-choice])').forEach(el => {
                    if (initialValues.has(el.name) && initialValues.get(el.name) !== fieldValue(el)) n++;
                });
                return n;
            },
            keeps: target => target.route === 'settings' && !target.reload,
            drop: () => settingsRestoreColors(),
        });
        if (form) {
            settingsRestoreColors = () => settingsPreviewColors(key => initialValues.get(key), data.default_config || {});
            const previewColors = () => settingsPreviewColors(key => form.elements[key] && form.elements[key].parentElement.querySelector('input[type="color"]').value, data.default_config || {});
            content.querySelectorAll('.ui-set-palette').forEach(settingsShowPaletteFields);
            previewColors();
            form.addEventListener('input', settingsFollowColor);
            form.addEventListener('input', previewColors);
            form.addEventListener('input', updateDirty);
            form.addEventListener('change', updateDirty);
            const showChoices = () => content.querySelectorAll('.ui-set-choice').forEach(settingsShowChoice);
            showChoices();
            form.addEventListener('input', showChoices);
            content.querySelectorAll('.ui-set-codes').forEach(settingsShowCodes);
            const followStandard = () => content.querySelectorAll('.ui-set-codes').forEach(box => {
                if (String(settingsStandardOn(box)) !== box.dataset.standard) settingsShowCodes(box);
            });
            form.addEventListener('change', followStandard);
            form.addEventListener('input', followStandard);
            settingsShowCodesNeeds();
            form.addEventListener('change', settingsShowCodesNeeds);
            form.addEventListener('input', settingsShowCodesNeeds);
            settingsLoadCodesSeen(content);
            settingsShowNeeds(content);
            settingsLockPasswordRemove(content, data.legacy_auth_enabled);
            settingsApplySync(false);
            settingsSuggestAgentUrl(content, true);
            settingsShowLearnedUrl(content, data.learned_app_url);
            settingsLockAgentAccess(content, false, data.legacy_auth_enabled);
            form.addEventListener('change', event => {
                if (event.target && event.target.id === 'edit-suppression_rspamd_sync') settingsApplySync(true);
                if (event.target && ['edit-basic_auth_enabled', 'edit-oauth2_enabled'].includes(event.target.id)) settingsLockAgentAccess(content, true, data.legacy_auth_enabled);
                settingsSuggestAgentUrl(content, !!event.target && event.target.id === 'edit-agent_access_enabled');
                settingsShowNeeds(content);
                settingsLockPasswordRemove(content, data.legacy_auth_enabled);
            });
            form.addEventListener('input', () => settingsSuggestAgentUrl(content, false));
            content.querySelectorAll('.settings-clear-btn').forEach(btn => btn.addEventListener('click', () => setTimeout(() => { updateDirty(); settingsShowNeeds(content); settingsLockPasswordRemove(content, data.legacy_auth_enabled); settingsSuggestAgentUrl(content, false); content.querySelectorAll('.ui-set-codes').forEach(settingsShowCodes); })));
        }

        if (form) {
            form.noValidate = true;
            form.onsubmit = (e) => {
                e.preventDefault();
                return uiOnce('settings-save', () => settingsSubmit());
            };
            const settingsSubmit = async () => {
                if (!settingsCheckFields(form, initialValues, fieldValue)) return;
                const payload = settingsChangedValues(form, data.editable_config, initialValues, fieldValue);

                const wasBasicAuthEnabled = data.editable_config.basic_auth_enabled === true ||
                    (data.configuration && data.configuration.basic_auth_enabled === true);
                const isEnablingBasicAuth = payload.basic_auth_enabled === true && !wasBasicAuthEnabled;

                if (isEnablingBasicAuth) {
                    const passwordEl = form.querySelector('[name="auth_password"]');
                    const passwordVal = passwordEl ? passwordEl.value : '';
                    if (!passwordVal || passwordVal === '********' && !data.editable_config.auth_password) {
                        showToast(i18n.t('Set a password before enabling Basic Auth.'), 'error');
                        return;
                    }

                    const verified = await showBasicAuthVerifyModal();
                    if (!verified) return;

                    payload.verify_username = verified.username;
                    payload.verify_password = verified.password;
                }

                if (settingsNeedsSignInTest(payload, data)) {
                    const providerEl = form.querySelector('[name="oauth2_provider_name"]');
                    const provider = (providerEl && providerEl.value.trim()) || i18n.t('your provider');
                    const testId = await showOAuth2VerifyModal(payload, provider);
                    if (!testId) return;
                    payload.verify_oauth2_test = testId;
                }

                const PURGEABLE_FEATURES = ['netfilter', 'domains', 'dmarc', 'mailbox-stats', 'logs', 'blacklist', 'quarantine', 'devices'];
                const CONFIRM_FEATURES = [...PURGEABLE_FEATURES, 'rate-limits'];
                let newlyDisabledFeatures = [];
                let featuresChanged = false;
                if ('disabled_features' in payload) {
                    const oldDisabled = new Set(
                        (window.disabledFeatures || []).map(s => s.trim().toLowerCase())
                    );
                    const newDisabled = new Set(
                        (payload.disabled_features || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
                    );
                    newlyDisabledFeatures = [...newDisabled].filter(f => !oldDisabled.has(f));
                    featuresChanged = newlyDisabledFeatures.length > 0 || [...oldDisabled].some(f => !newDisabled.has(f));

                    const confirmNewlyDisabled = newlyDisabledFeatures.filter(f => CONFIRM_FEATURES.includes(f));
                    if (confirmNewlyDisabled.length > 0) {
                        const confirmed = await showFeatureDisableConfirmModal(confirmNewlyDisabled);
                        if (!confirmed) return;
                    }
                }

                const newDisabledSet = new Set('disabled_features' in payload
                    ? (payload.disabled_features || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
                    : (window.disabledFeatures || []).map(s => s.trim().toLowerCase()));
                const rspamdPlan = await settingsRspamdTransition(payload, data, newDisabledSet);
                if (rspamdPlan === null) return;
                if (rspamdPlan.action === 'fresh') {
                    try {
                        const res = await authenticatedFetch('/api/suppressions/start-fresh', { method: 'POST' });
                        if (!res.ok) {
                            const body = await res.json().catch(() => ({}));
                            showToast(i18n.t('Sync with Rspamd is still off. {0}', settingsErrorText(res, body)), 'error');
                            return;
                        }
                    } catch (freshErr) {
                        showToast(i18n.t('Sync with Rspamd is still off: {0}', uiErrorText(freshErr)), 'error');
                        return;
                    }
                }

                try {
                    uiSaveBarBusy('settings-savebar', true);
                    const res = await authenticatedFetch('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
                    if (!res.ok) {
                        throw await responseError(res);
                    }
                    const saved = await res.json().catch(() => ({}));
                    form.querySelectorAll('[name]:not([data-choice])').forEach(el => initialValues.set(el.name, fieldValue(el)));
                    uiSaveBarBusy('settings-savebar', false);
                    let checkToast = null;
                    for (const name of Object.keys(CREDENTIAL_CHECKS)) {
                        if (!saved[name + '_changed']) continue;
                        const toast = await validateCredential(name);
                        if (toast && !(checkToast && checkToast[1] === 'error')) checkToast = toast;
                    }
                    let rspamdToast;
                    try {
                        rspamdToast = await settingsRspamdAfterSave(rspamdPlan, saved);
                    } catch (rspamdErr) {
                        rspamdToast = [i18n.t('Settings saved, but Rspamd could not be reached: {0}', uiErrorText(rspamdErr)), 'error'];
                    }
                    if (rspamdToast && !(checkToast && checkToast[1] === 'error')) checkToast = rspamdToast;
                    if (checkToast) showToast(...checkToast);
                    if (isEnablingBasicAuth) {
                        showToast(i18n.t('Basic Auth enabled.'), 'success');
                    }
                    
                    const _maxmindHasValues = (payload.maxmind_license_key && payload.maxmind_license_key !== '' && payload.maxmind_license_key !== '********');
                    const _geoipSource = saved.configuration?.geoip_source ?? data.editable_config.geoip_source;
                    const _geoipSourceChanged = _geoipSource !== data.editable_config.geoip_source;
                    const shellChanged = SETTINGS_READ_AT_PAGE_LOAD.some(key =>
                        key in payload && String(payload[key] ?? '') !== String(data.editable_config[key] ?? ''));
                    const needsReload = featuresChanged || shellChanged;
                    if (needsReload) {
                        const purgeableNewlyDisabled = newlyDisabledFeatures.filter(f => PURGEABLE_FEATURES.includes(f));
                        if (purgeableNewlyDisabled.length > 0) {
                            showToast(i18n.t('Purging data for {0} disabled feature(s)...', purgeableNewlyDisabled.length), 'info');
                            for (const feature of purgeableNewlyDisabled) {
                                let failed = null;
                                try {
                                    const res = await authenticatedFetch('/api/settings/purge-feature-data', {
                                        method: 'POST',
                                        headers: { 'Content-Type': 'application/json' },
                                        body: JSON.stringify({ feature })
                                    });
                                    if (!res.ok) failed = settingsErrorText(res, await uiReadJson(res));
                                } catch (purgeErr) {
                                    failed = uiErrorText(purgeErr);
                                }
                                if (failed) checkToast = [i18n.t('The data of {0} could not be deleted. Try again.', feature), 'error'];
                            }
                        }

                        if (checkToast) {
                            try { sessionStorage.setItem(SETTINGS_TOAST_AFTER_RELOAD, JSON.stringify(checkToast)); } catch (e) {}
                        }
                    }

                    if ((_maxmindHasValues || _geoipSourceChanged) && _geoipSource !== 'off') {
                        showGeoIPSetupModal(needsReload, _geoipSource === 'ip2location');
                        await loadSettings();
                        return;
                    }

                    if (needsReload) {
                        showToast(featuresChanged ? i18n.t('Features updated - reloading...') : i18n.t('Settings saved - reloading...'), 'success');
                        setTimeout(() => location.reload(), 600);
                        return;
                    }

                    if (!checkToast && !isEnablingBasicAuth) showToast(i18n.t('Settings saved'), 'success');
                    await loadSettings();
                } catch (err) {
                    uiSaveBarBusy('settings-savebar', false);
                    showToast(i18n.t('Could not save settings: {0}', uiErrorText(err)), 'error');
                }
            };
        }
        if (importBtn) {
            importBtn.onclick = async () => {
                if (!await showConfirmModal({ title: i18n.t('Migrate settings from ENV'), message: i18n.t('Copy the current environment settings to the database? This replaces any settings already stored there.'), confirmText: i18n.t('Migrate') })) return;
                try {
                    importBtn.disabled = true;
                    const res = await authenticatedFetch('/api/settings/import-from-env', { method: 'POST' });
                    if (!res.ok) throw await responseError(res);
                    const result = await res.json();
                    if (result.env_locked_keys) {
                        data.env_locked_keys = result.env_locked_keys;
                    }
                    await loadSettings();
                } catch (err) {
                    showToast(i18n.t('Could not migrate settings: {0}', uiErrorText(err)), 'error');
                } finally {
                    importBtn.disabled = false;
                }
            };
        }
    }
}

async function showGeoIPSetupModal(reloadPage = false, keyless = false) {
    const closeWhenDone = () => {
        const button = document.getElementById('geoip-setup-close-btn');
        if (button && !button.disabled) button.click();
    };
    const { backdrop: overlay, dialog } = uiDialog({
        id: 'geoip-setup-overlay', title: i18n.t('GeoIP database setup'), size: 'sm',
        close: closeWhenDone, backdropClose: closeWhenDone,
        bodyId: 'geoip-setup-steps', bodyClass: 'ui-run-steps',
        body: `${keyless ? '' : `
                <div id="geoip-step-1" class="ui-run-step">
                    <div id="geoip-step-1-icon" class="ui-run-icon">${UI_RUN_ICONS.running}</div>
                    <div>
                        <p class="ui-run-title">${i18n.th('Checking credentials')}</p>
                        <p id="geoip-step-1-detail" class="ui-set-desc">${i18n.th('Checking MaxMind credentials')}</p>
                    </div>
                </div>`}
                <div id="geoip-step-2" class="ui-run-step opacity-40">
                    <div id="geoip-step-2-icon" class="ui-run-icon">${UI_RUN_ICONS.waiting}</div>
                    <div>
                        <p class="ui-run-title">${i18n.th('Download databases')}</p>
                        <p id="geoip-step-2-detail" class="ui-set-desc">${i18n.th('Waiting...')}</p>
                        <div id="geoip-progress-bar" class="hidden ui-meter ui-meter-info ui-run-bar">
                            <i id="geoip-progress-fill" style="width: 0%"></i>
                        </div>
                    </div>
                </div>
                <div id="geoip-step-3" class="ui-run-step opacity-40">
                    <div id="geoip-step-3-icon" class="ui-run-icon">${UI_RUN_ICONS.waiting}</div>
                    <div>
                        <p class="ui-run-title">${i18n.th('Check the databases')}</p>
                        <p id="geoip-step-3-detail" class="ui-set-desc">${i18n.th('Waiting...')}</p>
                    </div>
                </div>`,
        foot: `<button id="geoip-setup-close-btn" class="ui-btn" data-cancel disabled>
                    ${i18n.th('Close')}
                </button>`,
    });

    const closeBtn = document.getElementById('geoip-setup-close-btn');
    const closeX = dialog.querySelector('[data-dialog-x]');
    closeX.disabled = true;
    const setupOver = () => { closeBtn.disabled = false; closeX.disabled = false; };
    closeBtn.addEventListener('click', async () => {
        overlay.remove();
        if (reloadPage) {
            location.reload();
            return;
        }
        await loadSettings();
    });
    
    let stepNow = keyless ? 2 : 1;
    const setStepStatus = (step, status, detail) => {
        stepNow = step;
        const iconEl = document.getElementById(`geoip-step-${step}-icon`);
        const stepEl = document.getElementById(`geoip-step-${step}`);
        const detailEl = document.getElementById(`geoip-step-${step}-detail`);
        
        stepEl.classList.remove('opacity-40');
        if (detail) detailEl.textContent = detail;
        
        iconEl.innerHTML = UI_RUN_ICONS[status];
    };
    
    try {
        if (!keyless) {
            const credRes = await authenticatedFetch('/api/settings/geoip/status');
            if (!credRes.ok) throw await responseError(credRes);
            const credStatus = await credRes.json();

            if (credStatus.configured) {
                const valLicRes = await authenticatedFetch('/api/settings/maxmind/validate', { method: 'POST' });
                const valLicData = valLicRes.ok ? await valLicRes.json() : null;
            
                if (valLicData && valLicData.valid) {
                    setStepStatus(1, 'success', i18n.t('Credentials configured'));
                } else if (valLicData && valLicData.error) {
                    setStepStatus(1, 'error', i18n.t('Could not validate the license. Check your MaxMind credentials. Details: {0}', valLicData.error));
                    setupOver();
                    return;
                } else {
                    setStepStatus(1, 'success', i18n.t('Credentials configured'));
                }
            } else {
                setStepStatus(1, 'error', i18n.t('Add a MaxMind account ID and license key in Settings > GeoIP.'));
                setupOver();
                return;
            }
        }

        setStepStatus(2, 'running', i18n.t('Checking existing databases...'));
        
        const statusRes = await authenticatedFetch('/api/settings/geoip/status');
        if (!statusRes.ok) throw await responseError(statusRes);
        const geoipStatus = await statusRes.json();
        const dbs = geoipStatus.databases || {};
        const current = db => db?.available && db.source === dbs.source;

        if (current(dbs.City) && current(dbs.ASN)) {
            setStepStatus(2, 'success', i18n.t('Databases installed'));
        } else {
            setStepStatus(2, 'running', i18n.t('Downloading GeoIP databases...'));
            const progressBar = document.getElementById('geoip-progress-bar');
            const progressFill = document.getElementById('geoip-progress-fill');
            progressBar.classList.remove('hidden');
            
            let progress = 5;
            progressFill.style.width = progress + '%';
            const run = await geoipDownloadRun({ onTick: () => {
                progress = Math.min(90, progress + (90 - progress) * 0.08);
                progressFill.style.width = progress + '%';
            } });
            if (run.ok === true) {
                progressFill.style.width = '100%';
                await new Promise(resolve => setTimeout(resolve, 400));
            }
            const downloadComplete = run.ok === true ? true : run.ok === false ? run.error : false;

            if (downloadComplete === true) {
                setStepStatus(2, 'success', i18n.t('Download job finished'));
            } else {
                progressBar.classList.remove('ui-meter-info');
                progressBar.classList.add(run.ok === null ? 'ui-warn' : 'ui-fail');
                progressFill.style.width = '100%';
                const failure = typeof downloadComplete === 'string' ? downloadComplete : '';
                const errMsg = typeof downloadComplete === 'string' ? downloadComplete : i18n.t('The download did not finish in time. Check Status for progress.');
                const isCredError = failure.toLowerCase().includes('401') || failure.toLowerCase().includes('unauthorized') || failure.toLowerCase().includes('invalid');
                if (isCredError && !keyless) {
                    setStepStatus(1, 'error', i18n.t('MaxMind rejected the download. Check your account ID and license key.'));
                }
                setStepStatus(2, 'error', errMsg);
                setupOver();
                return;
            }
        }
        
        setStepStatus(3, 'running', i18n.t('Checking the databases...'));
        
        const valRes = await authenticatedFetch('/api/settings/geoip/validate', { method: 'POST' });
        if (!valRes.ok) throw await responseError(valRes);
        const valData = await valRes.json();
        
        if (valData.valid) {
            setStepStatus(3, 'success', i18n.t('Database check passed. GeoIP is ready.'));
        } else {
            setStepStatus(3, 'error', valData.error || i18n.t('Database check failed. Check the application logs, then close this window and try Repair.'));
        }
        
    } catch (err) {
        console.error('GeoIP setup error:', err);
        setStepStatus(stepNow, 'error', uiErrorText(err));
    }
    
    setupOver();
}

async function validateMaxMindLicense() {
    const checkingHtml = `
        <span class="ui-tag ui-tag-info">
            <svg class="w-3 h-3 me-1 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
            </svg>
            ${i18n.th('Checking…')}
        </span>
    `;
    ['maxmind-license-status', 'maxmind-license-status-tab'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.innerHTML = checkingHtml;
    });

    try {
        const response = await authenticatedFetch('/api/settings/maxmind/validate', { method: 'POST' });
        const result = response.ok ? await response.json()
            : { configured: true, valid: false, error: i18n.t('Request failed'), failure: uiHttpErrorText(response.status, await uiReadJson(response)) };

        const statusHtml = renderMaxMindStatus(result);
        ['maxmind-license-status', 'maxmind-license-status-tab'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = statusHtml;
        });

        if (result.valid) {
            showToast(i18n.t('MaxMind license is valid'), 'success');
        } else if (result.error) {
            showToast(i18n.t('Could not validate the MaxMind license: {0}', result.failure || result.error), 'error');
        }
    } catch (error) {
        console.error('Failed to validate MaxMind license:', error);
        const errorHtml = renderMaxMindStatus({ configured: true, valid: false, error: i18n.t('Connection error') });
        ['maxmind-license-status', 'maxmind-license-status-tab'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = errorHtml;
        });
        showToast(i18n.t('Could not validate the MaxMind license: {0}', uiErrorText(error)), 'error');
    }
}

async function geoipJobState(timeout = 15000) {
    try {
        const res = await authenticatedFetch('/api/settings/geoip/status', { timeout });
        return res.ok ? await res.json() : null;
    } catch (e) {
        return null;
    }
}

async function geoipDownloadRun({ onStarted, onTick, every = 2000, limit = 3 * 60 * 1000, now = () => Date.now() } = {}) {
    const deadline = now() + limit;
    const left = () => Math.max(1, Math.min(15000, deadline - now()));
    const before = await geoipJobState(left());
    let res = null;
    try {
        res = await authenticatedFetch('/api/settings/geoip/download', { method: 'POST', timeout: left() });
    } catch (e) {
        res = null;
    }
    if (res && !res.ok) {
        return { started: false, ok: false, error: uiHttpErrorText(res.status, await uiReadJson(res)) };
    }
    if (onStarted) onStarted();
    let seenRun = !!before;
    for (let i = 0; now() < deadline; i++) {
        await new Promise(resolve => setTimeout(resolve, every));
        if (now() >= deadline) break;
        if (onTick) onTick(i);
        const st = await geoipJobState(left());
        if (!st) continue;
        if (st.job_status === 'running') { seenRun = true; continue; }
        if (!seenRun || (before && st.job_last_run === before.job_last_run)) continue;
        if (st.job_status === 'success') return { started: true, ok: true, status: st };
        return { started: true, ok: false, error: st.job_error || i18n.t('The download failed.'), status: st };
    }
    return { started: true, ok: null };
}

async function repairGeoIPDatabase() {
    const statusEl = document.getElementById('geoip-db-status');
    if (statusEl) {
        statusEl.innerHTML = `
            <span class="ui-tag ui-tag-info">
                <svg class="w-3 h-3 me-1 animate-spin" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
                </svg>
                ${i18n.th('Repairing…')}
            </span>
        `;
    }

    try {
        const run = await geoipDownloadRun({ onStarted: () => showToast(i18n.t('GeoIP download check started...'), 'info') });
        if (run.ok === null) {
            showToast(i18n.t('The repair is taking longer than expected. Check Status for progress.'), 'warning');
            if (statusEl) {
                statusEl.innerHTML = '<span class="text-xs text-gray-500">' + i18n.th('Check Status page') + '</span>';
            }
            return;
        }
        if (!run.started) throw new Error(run.error);

        const validateRes = await authenticatedFetch('/api/settings/geoip/validate', { method: 'POST' });
        const result = validateRes.ok ? await validateRes.json() : null;
        if (statusEl && result) {
            statusEl.innerHTML = renderGeoIPDbStatus({ db_valid: result.valid, databases: run.status && run.status.databases });
        }
        if (!run.ok) {
            showToast(result && result.valid ? i18n.t('{0} Previously installed data is still in use.', run.error) : run.error, 'error');
        } else if (result && result.valid) {
            showToast(i18n.t('GeoIP database check passed.'), 'success');
        } else {
            showToast(i18n.t('Database check still failed after the download. Check the application logs.'), 'error');
        }

    } catch (error) {
        console.error('Failed to repair GeoIP databases:', error);
        showToast(i18n.t('Could not repair the GeoIP databases: {0}', uiErrorText(error)), 'error');
        if (statusEl) {
            statusEl.innerHTML = renderGeoIPDbStatus({ db_valid: false });
        }
    }
}

const CREDENTIAL_CHECKS = {
    mailcow_rw_key: {
        label: i18n.t('Read-write API key'),
        endpoint: '/api/settings/mailcow/rw-key/validate',
        missing: i18n.t('Add a read-write API key first'),
        accepted: i18n.t('mailcow accepted the read-write API key'),
        errors: {
            rejected: [i18n.t('Rejected'), i18n.t("mailcow rejected the read-write API key. Check that the key is active and allows this server's IP in mailcow > System > Configuration > Access > Administrators > API. A key from mailcow.conf takes its allowed IPs from API_ALLOW_FROM in that file.")],
            read_only: [i18n.t('Read-only key'), i18n.t('This key is read-only. Enter a read-write API key from mailcow > System > Configuration > Access > Administrators > API.')],
            connection: [i18n.t('Connection error'), i18n.t('Could not reach mailcow to check the read-write API key. Check the mailcow URL and try again.')],
            unexpected: [i18n.t('Unexpected answer'), i18n.t('mailcow returned an unexpected response for the read-write API key. Check the mailcow URL and the application logs.')]
        }
    },
    rspamd_password: {
        label: i18n.t('Rspamd password'),
        endpoint: '/api/settings/rspamd/password/validate',
        missing: i18n.t('Add the Rspamd password first'),
        accepted: i18n.t('Rspamd accepted the password'),
        errors: {
            rejected: [i18n.t('Rejected'), i18n.t('Rspamd rejected the password. Enter the password from mailcow > System > Configuration > Access > Rspamd UI.')],
            redirected: [i18n.t('Redirected'), i18n.t('A proxy answered before Rspamd could check the password. Set the Rspamd URL to reach Rspamd directly, for example http://rspamd-mailcow:11334.')],
            connection: [i18n.t('Connection error'), i18n.t('Could not reach Rspamd to check the password. Check the Rspamd URL, or the mailcow URL when it is empty, and try again.')],
            unexpected: [i18n.t('Unexpected answer'), i18n.t('Rspamd gave an unexpected answer when checking the password. Check the Rspamd URL and the application logs.')]
        }
    }
};

function credentialCheckError(name, status) {
    const errors = CREDENTIAL_CHECKS[name].errors;
    return errors[status && status.error] || errors.unexpected;
}

function renderCredentialStatus(name, status) {
    if (status === null || status === undefined) return uiTag(i18n.t('Not checked'), '');
    if (!status.configured) return uiTag(i18n.t('Not configured'), '');
    if (status.valid) return uiTag(i18n.t('Accepted'), 'ok');
    const known = credentialCheckError(name, status);
    return `<span title="${escapeHtml(known[1])}">${uiTag(known[0], 'fail')}</span>`;
}

function credentialCheckedAt(status) {
    if (!status || status.configured === false) return '';
    return status.checked_at ? i18n.th('Checked {0}', i18n.markup(escapeHtml(formatTime(status.checked_at)))) : i18n.th('Not checked yet');
}

function credentialValidateButton(name, status) {
    return status && status.configured === false
        ? `<button type="button" class="ui-btn ui-btn-sm" disabled title="${escapeHtml(CREDENTIAL_CHECKS[name].missing)}">${i18n.th('Validate')}</button>`
        : `<button type="button" onclick="validateCredential('${name}', true)" class="ui-btn ui-btn-sm">${i18n.th('Validate')}</button>`;
}

function credentialCheckFact(name, status, suffix) {
    const id = 'credential-' + name + suffix;
    return `<div class="ui-chip-row"><span id="${id}-status">${renderCredentialStatus(name, status)}</span>${credentialValidateButton(name, status)}</div>`
        + `<span id="${id}-checked" class="ui-md-sub">${credentialCheckedAt(status)}</span>`;
}

async function validateCredential(name, toastNow) {
    const check = CREDENTIAL_CHECKS[name];
    const show = (part, html) => ['', '-tab'].forEach(suffix => {
        const el = document.getElementById('credential-' + name + suffix + '-' + part);
        if (el) el.innerHTML = html;
    });
    show('status', uiTag(i18n.t('Checking…'), 'info'));
    let result;
    try {
        const response = await authenticatedFetch(check.endpoint, { method: 'POST' });
        result = response.ok ? await response.json() : { configured: true, valid: false, error: 'unexpected' };
    } catch (error) {
        console.error('Failed to check the ' + check.label + ':', error); // nosemgrep: javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring
        result = { configured: true, valid: false, error: 'connection' };
    }
    if (result.stale) {
        show('status', renderCredentialStatus(name, null));
        show('checked', i18n.th('Changed while it was checked. Validate again.'));
        const toast = [i18n.t('The {0} changed while it was checked. Validate it again.', check.label), 'info'];
        if (toastNow) showToast(...toast);
        return null;
    }
    show('status', renderCredentialStatus(name, result));
    show('checked', credentialCheckedAt(result.configured ? { ...result, checked_at: new Date().toISOString() } : result));
    if (!result.configured) return null;
    const toast = result.valid ? [check.accepted, 'success'] : [credentialCheckError(name, result)[1], 'error'];
    if (toastNow) showToast(...toast);
    return toast;
}

const SETTINGS_READ_AT_PAGE_LOAD = ['app_title', 'app_logo_url', 'basic_auth_enabled', 'oauth2_enabled', 'mailcow_url', 'tz', 'date_format', 'time_format', 'app_language', ...SETTINGS_COLOR_KEYS];

function settingsLanguageName(code) {
    const found = i18n.languages().find(language => language.code === code);
    return found ? found.name : i18n.t('{0} (not available, English is used)', code || 'en');
}

const SETTINGS_TOAST_AFTER_RELOAD = 'settingsToastAfterReload';

function showSettingsToastAfterReload() {
    let toast = null;
    try {
        toast = JSON.parse(sessionStorage.getItem(SETTINGS_TOAST_AFTER_RELOAD) || 'null');
        sessionStorage.removeItem(SETTINGS_TOAST_AFTER_RELOAD);
    } catch (e) {}
    if (Array.isArray(toast)) showToast(String(toast[0]), toast[1] === 'success' ? 'success' : 'error');
}

function renderMaxMindStatus(status) {
    if (status === null || status === undefined) return uiTag(i18n.t('Not checked'), '');
    if (!status.configured) return uiTag(i18n.t('Not configured'), '');
    return status.valid ? uiTag(i18n.t('License valid'), 'ok') : uiTag(status.error || i18n.t('Invalid'), 'fail');
}

function maxmindValidateButton(geoipConfig) {
    if (!geoipConfig) return '';
    return geoipConfig.enabled
        ? '<button type="button" onclick="validateMaxMindLicense()" class="ui-btn ui-btn-sm">' + i18n.th('Validate') + '</button>'
        : '<button type="button" class="ui-btn ui-btn-sm" disabled title="' + i18n.th('Add a MaxMind account ID and license key first') + '">' + i18n.th('Validate') + '</button>';
}

function renderGeoIPDbStatus(geoipConfig) {
    if (!geoipConfig) return '';

    if (geoipConfig.enabled === false) return '';

    const dbValid = geoipConfig.db_valid;

    if (dbValid === true) return uiTag(i18n.t('Databases ready'), 'ok');
    if (dbValid === false) {
        return `
            <span id="geoip-db-status" class="ui-chip-row">
                ${uiTag(i18n.t('Database check failed'), 'fail')}
                <button type="button" onclick="repairGeoIPDatabase()" class="ui-btn ui-btn-sm">${i18n.th('Repair')}</button>
            </span>
        `;
    }
    const dbs = geoipConfig.databases || {};
    const cityAvail = dbs.City && dbs.City.available;
    return cityAvail ? uiTag(i18n.t('Not checked'), '') : uiTag(i18n.t('Not installed'), 'warn');
}

async function testSmtpConnection() {
    const run = showConnectionTestModal(i18n.t('SMTP connection test'), i18n.t('Testing SMTP connection...'));

    try {
        const response = await authenticatedFetch('/api/settings/test/smtp', {
            method: 'POST'
        });

        if (!response.ok) {
            throw await responseError(response);
        }

        const result = await response.json();

        const logs = result.logs || [i18n.t('No logs available')];
        updateConnectionTestModal(result.success ? 'success' : 'error', logs, run);

    } catch (error) {
        updateConnectionTestModal('error', [
            i18n.t('Could not test SMTP. Check your connection and try again.'),
            i18n.t('Error: {0}', uiErrorText(error))
        ], run);
    }
}

async function testImapConnection() {
    const run = showConnectionTestModal(i18n.t('IMAP connection test'), i18n.t('Testing IMAP connection...'));

    try {
        const response = await authenticatedFetch('/api/settings/test/imap', {
            method: 'POST'
        });

        if (!response.ok) {
            throw await responseError(response);
        }

        const result = await response.json();

        const logs = result.logs || [i18n.t('No logs available')];
        updateConnectionTestModal(result.success ? 'success' : 'error', logs, run);

    } catch (error) {
        updateConnectionTestModal('error', [
            i18n.t('Could not test IMAP. Check your connection and try again.'),
            i18n.t('Error: {0}', uiErrorText(error))
        ], run);
    }
}

let connectionTestRun = 0;
function showConnectionTestModal(title, message) {
    document.getElementById('connection-test-modal')?.remove();
    connectionTestRun += 1;
    uiDialog({
        id: 'connection-test-modal', title, size: 'md', close: closeConnectionTestModal, backdropClose: closeConnectionTestModal,
        body: `<div id="connection-test-content">
                    <div class="ui-loading" role="status"><div class="loading"></div><p>${escapeHtml(message)}</p></div>
                </div>`,
        foot: '<button onclick="closeConnectionTestModal()" class="ui-btn">' + i18n.th('Close') + '</button>',
    });
    return connectionTestRun;
}

function updateConnectionTestModal(status, logs, run) {
    const content = document.getElementById('connection-test-content');
    if (!content || (run !== undefined && run !== connectionTestRun)) return;

    if (!Array.isArray(logs)) {
        logs = [i18n.t('Error: Invalid response format')];
    }

    const ok = status === 'success';
    content.innerHTML = `
        <div class="ui-md-verdict-bar ${ok ? 'ui-md-verdict-ok' : 'ui-md-verdict-fail'}">${ok ? i18n.th('Test passed') : i18n.th('Test failed')}</div>
        <div class="ui-set-log">
            ${logs.map(log => {
        let tone = '';
        if (log.includes('✓')) tone = 'ok';
        if (log.includes('✗') || log.includes('ERROR')) tone = 'fail';
        if (log.includes('WARNING')) tone = 'warn';
        return `<div class="${tone ? `is-${tone}` : ''}">${escapeHtml(log)}</div>`;
    }).join('')}
        </div>
    `;
}

function closeConnectionTestModal() {
    const modal = document.getElementById('connection-test-modal');
    if (modal) {
        modal.remove();
    }
}

const SETTINGS_FOLDER_ICON = '<svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linejoin="round" d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4.6l2 2.2h8.4A1.5 1.5 0 0 1 21 8.7v9.8a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5z"/></svg>';
const SETTINGS_IMAP_CONNECTION_KEYS = ['dmarc_imap_host', 'dmarc_imap_port', 'dmarc_imap_use_ssl', 'dmarc_imap_verify_ssl', 'dmarc_imap_user', 'dmarc_imap_password'];

let settingsFieldUnsaved = () => false;

function settingsParseFolders(value) {
    const text = typeof value === 'string' ? value : '';
    if (!text.trim()) return { legacy: 'INBOX' };
    let items;
    try { items = JSON.parse(text); } catch (e) { return { legacy: text }; }
    if (!Array.isArray(items) || !items.length) return { legacy: text };
    const entries = [];
    for (const item of items) {
        if (typeof item === 'string' && item) {
            entries.push({ name: item, subfolders: false, item });
        } else if (item && typeof item === 'object' && !Array.isArray(item)
            && Object.keys(item).every(k => k === 'name' || k === 'subfolders')
            && typeof item.name === 'string' && item.name
            && (item.subfolders === undefined || typeof item.subfolders === 'boolean')) {
            entries.push({ name: item.name, subfolders: item.subfolders === true, item });
        } else {
            return { legacy: text };
        }
    }
    return { entries };
}

// escapeHtml drops the backslash of \", which changes the folder name shown.
function settingsFolderRows(value) {
    const parsed = settingsParseFolders(value);
    const list = parsed.entries || [{ name: parsed.legacy, subfolders: false }];
    return list.map(e => '<li class="ui-set-folder" title="' + uiEntityAttr(e.name) + '">' + SETTINGS_FOLDER_ICON +
        '<span class="ui-set-folder-name" dir="auto">' + uiEntityAttr(e.name) + '</span>' +
        (e.subfolders ? uiTag(i18n.t('With subfolders'), 'info') : '') + '</li>').join('');
}

function settingsShowFolders(input) {
    const field = input && input.closest('.ui-set-field');
    const rows = field && field.querySelector('[data-folder-rows]');
    if (rows) rows.innerHTML = settingsFolderRows(input.value);
}

let settingsFoldersRun = 0;
async function settingsChooseFolders() {
    const input = document.getElementById('edit-dmarc_imap_folder');
    if (!input || input.disabled) return;
    document.getElementById('settings-folders-modal')?.remove();
    const run = ++settingsFoldersRun;
    const close = () => {
        settingsFoldersRun += 1;
        document.getElementById('settings-folders-modal')?.remove();
    };
    const { body, foot } = uiDialog({
        id: 'settings-folders-modal', title: i18n.t('Choose folders'), size: 'md', close, footClass: 'ui-set-tree-foot',
        body: '<div class="ui-loading" role="status"><div class="loading"></div><p>' + i18n.th('Reading the folders on the server...') + '</p></div>',
        foot: '<button type="button" class="ui-btn" data-folders-close data-cancel>' + i18n.th('Cancel') + '</button>',
    });
    foot.querySelector('[data-folders-close]').addEventListener('click', close);
    const say = text => {
        body.innerHTML = '<p class="ui-set-tree-msg" role="status">' + uiEntityAttr(text) + '</p>';
        foot.innerHTML = '<button type="button" class="ui-btn" data-folders-close data-cancel>' + i18n.th('Close') + '</button>';
        foot.querySelector('[data-folders-close]').addEventListener('click', close);
    };
    if (SETTINGS_IMAP_CONNECTION_KEYS.some(name => settingsFieldUnsaved(name))) {
        say(i18n.t('Save the connection settings first, then choose folders.'));
        return;
    }
    let result = null;
    let failure = '';
    try {
        const res = await authenticatedFetch('/api/settings/imap/folders', { method: 'POST' });
        const data = (await uiReadJson(res)) || {};
        if (res.ok) result = data;
        else failure = settingsErrorText(res, data);
    } catch (err) {
        failure = uiErrorText(err);
    }
    if (run !== settingsFoldersRun || !body.isConnected) return;
    if (!result) {
        say(failure || i18n.t('The folders could not be loaded. Try again in a moment.'));
        return;
    }
    if (!result.ok) {
        say(result.message || i18n.t('The folders could not be read from the server. Try again in a moment.'));
        return;
    }
    settingsFolderPicker(result, input, body, foot, close);
}

function settingsFolderPicker(result, input, body, foot, close) {
    const folders = (Array.isArray(result.folders) ? result.folders : []).filter(f => f && typeof f.name === 'string' && f.name);
    const byName = new Map(folders.map(f => [f.name, f]));
    const inbox = folders.find(f => f.name.toUpperCase() === 'INBOX');
    const listed = name => byName.get(name) || (inbox && name.toUpperCase() === 'INBOX' ? inbox : null);
    const parentOf = new Map();
    folders.forEach(f => {
        for (let i = f.name.length - 1; i > 0; i--) {
            const p = byName.get(f.name.slice(0, i));
            if (p && p !== f && p.delimiter && f.name.startsWith(p.name + p.delimiter)) { parentOf.set(f, p); break; }
        }
    });
    const kids = new Map();
    const roots = [];
    folders.forEach(f => {
        const p = parentOf.get(f);
        if (!p) roots.push(f);
        else (kids.get(p) || kids.set(p, []).get(p)).push(f);
    });
    const rows = [];
    const walk = (list, depth) => list.forEach(f => {
        const p = parentOf.get(f);
        rows.push({ f, depth, label: p ? f.name.slice(p.name.length + p.delimiter.length) : f.name });
        walk(kids.get(f) || [], depth + 1);
    });
    walk(roots, 0);

    const draft = new Map();
    const missing = [];
    const add = (name, subfolders, item, legacy) => {
        const folder = listed(name);
        const key = folder ? folder.name : name;
        if (draft.has(key)) {
            const known = draft.get(key);
            if (subfolders && !known.subfolders) {
                known.subfolders = true;
                known.item = null;
            }
            return;
        }
        const entry = { name, subfolders, item, folder, legacy };
        draft.set(key, entry);
        if (!folder) missing.push({ key, entry });
    };
    const parsed = settingsParseFolders(input.value);
    if (parsed.entries) {
        parsed.entries.forEach(e => add(e.name, e.subfolders, e.item, false));
    } else {
        const saved = result.legacy && result.legacy.value === input.value ? result.legacy : null;
        const match = saved ? (saved.name ? listed(saved.name) : null)
            : (/^[\x20-\x7e]+$/.test(parsed.legacy) && !parsed.legacy.includes('&') ? listed(parsed.legacy) : null);
        if (match) add(match.name, false, null, false);
        else add(saved ? saved.value : parsed.legacy, false, null, true);
    }

    const coverOf = f => {
        for (const e of draft.values()) {
            if (e.subfolders && e.folder && e.folder !== f && e.folder.delimiter && f.name.startsWith(e.folder.name + e.folder.delimiter)) return e;
        }
        return null;
    };
    const indent = depth => 'padding-inline-start:' + (8 + depth * 22) + 'px';
    const treeHtml = () => {
        const top = missing.map((m, i) => {
            const on = draft.has(m.key);
            return '<div class="ui-set-tree-node is-missing" style="' + indent(0) + '">' +
                '<label class="ui-set-tree-pick"><input type="checkbox" class="ui-check" data-missing="' + i + '"' + (on ? ' checked' : '') + '>' +
                SETTINGS_FOLDER_ICON + '<span class="ui-set-tree-name" dir="auto">' + uiEntityAttr(m.entry.name) + '</span></label>' +
                (m.entry.subfolders ? uiTag(i18n.t('With subfolders'), 'info') : '') + uiTag(i18n.t('Not found on the server'), 'warn') + '</div>';
        }).join('');
        return top + rows.map((row, i) => {
            const f = row.f;
            const own = draft.get(f.name);
            const cover = coverOf(f);
            const subs = !!(own && own.subfolders) && !cover;
            const name = '<span class="ui-set-tree-name" dir="auto">' + uiEntityAttr(row.label) + '</span>';
            const pick = f.selectable !== false
                ? '<label class="ui-set-tree-pick"><input type="checkbox" class="ui-check" data-pick="' + i + '"' + (own || cover ? ' checked' : '') + (cover ? ' disabled' : '') + '>' + SETTINGS_FOLDER_ICON + name + '</label>'
                : '<span class="ui-set-tree-pick"><span class="ui-set-tree-gap"></span>' + SETTINGS_FOLDER_ICON + name + '</span>';
            const subsBox = f.can_have_children && !cover && ((kids.get(f) || []).length > 0 || subs)
                ? '<label class="ui-set-tree-subs' + (subs ? ' is-on' : '') + '"><input type="checkbox" class="ui-check" data-subs="' + i + '"' + (subs ? ' checked' : '') +
                    ' aria-label="' + uiEntityAttr(i18n.t('{0} with subfolders', f.name)) + '">' + i18n.th('With subfolders') + '</label>'
                : '';
            return '<div class="ui-set-tree-node' + (cover ? ' is-covered' : '') + (f.selectable === false ? ' is-noselect' : '') + '" style="' + indent(row.depth) + '" title="' + uiEntityAttr(f.name) + '">' + pick + subsBox + '</div>' +
                (subs ? '<p class="ui-set-tree-future" style="padding-inline-start:' + (38 + row.depth * 22) + 'px">' + i18n.th('Subfolders added later are read too.') + '</p>' : '');
        }).join('');
    };

    const unreadable = Number(result.unreadable) || 0;
    body.innerHTML = '<p class="ui-set-tree-intro">' + uiEntityAttr(i18n.t('Folders in {0} on {1}', result.user || '', result.host || '')) + '</p>' +
        (rows.length || missing.length ? '' : '<p class="ui-set-tree-msg">' + i18n.th('The server listed no folders.') + '</p>') +
        '<div class="ui-set-tree" data-folder-tree></div>' +
        (unreadable > 0 ? '<p class="ui-set-tree-note">' + uiEntityAttr(i18n.tn(unreadable, "{0} folder could not be read from the server's folder list.",
            "{0} folders could not be read from the server's folder list.", unreadable.toLocaleString())) + '</p>' : '');
    foot.innerHTML = '<span class="ui-set-tree-sum" aria-live="polite"></span>' +
        '<button type="button" class="ui-btn" data-folders-close data-cancel>' + i18n.th('Cancel') + '</button>' +
        '<button type="button" class="ui-btn ui-btn-primary" data-folders-apply>' + i18n.th('Use these folders') + '</button>';
    const tree = body.querySelector('[data-folder-tree]');
    const sum = foot.querySelector('.ui-set-tree-sum');
    const apply = foot.querySelector('[data-folders-apply]');
    foot.querySelector('[data-folders-close]').addEventListener('click', close);

    const redraw = () => {
        const active = document.activeElement && tree.contains(document.activeElement) ? document.activeElement : null;
        const focusKey = active ? ['pick', 'subs', 'missing'].map(k => active.dataset[k] !== undefined ? '[data-' + k + '="' + active.dataset[k] + '"]' : '').join('') : '';
        tree.innerHTML = treeHtml();
        if (focusKey) tree.querySelector(focusKey)?.focus();
        const blocking = [...draft.values()].find(e => e.legacy);
        const now = rows.filter(row => row.f.selectable !== false && (draft.has(row.f.name) || coverOf(row.f))).length;
        const later = [...draft.values()].filter(e => e.subfolders && e.folder).length;
        apply.disabled = !draft.size || !!blocking;
        sum.classList.toggle('is-blocked', apply.disabled);
        sum.textContent = blocking ? i18n.t('Uncheck {0} to save a new choice.', blocking.name)
            : !draft.size ? i18n.t('Choose at least one folder.')
            : !later ? i18n.tn(now, '{0} folder now', '{0} folders now', now)
            : later === 1 ? i18n.tn(now, '{0} folder now, plus new subfolders of one folder', '{0} folders now, plus new subfolders of one folder', now)
            : i18n.tn(now, '{0} folder now, plus new subfolders of {1} folders', '{0} folders now, plus new subfolders of {1} folders', now, later);
    };

    tree.addEventListener('change', event => {
        const box = event.target;
        if (!box || box.type !== 'checkbox') return;
        if (box.dataset.missing !== undefined) {
            const m = missing[Number(box.dataset.missing)];
            if (box.checked) draft.set(m.key, m.entry); else draft.delete(m.key);
        } else if (box.dataset.pick !== undefined) {
            const f = rows[Number(box.dataset.pick)].f;
            if (!box.checked) draft.delete(f.name);
            else if (!draft.has(f.name)) draft.set(f.name, { name: f.name, subfolders: false, item: null, folder: f, legacy: false });
        } else if (box.dataset.subs !== undefined) {
            const f = rows[Number(box.dataset.subs)].f;
            const own = draft.get(f.name);
            if (box.checked) {
                const below = f.name + (f.delimiter || '');
                [...draft.keys()].forEach(key => { if (f.delimiter && key !== f.name && key.startsWith(below)) draft.delete(key); });
                draft.set(f.name, own ? { ...own, subfolders: true, item: own.subfolders ? own.item : null }
                    : { name: f.name, subfolders: true, item: null, folder: f, legacy: false });
            } else if (own) {
                if (f.selectable === false) draft.delete(f.name);
                else draft.set(f.name, { ...own, subfolders: false, item: own.subfolders ? null : own.item });
            }
        }
        redraw();
    });

    apply.addEventListener('click', () => {
        if (apply.disabled) return;
        const order = [];
        missing.forEach(m => { if (draft.get(m.key) === m.entry) order.push(m.entry); });
        const seen = new Set();
        folders.forEach(f => {
            const e = draft.get(f.name);
            if (e && !seen.has(e)) { seen.add(e); order.push(e); }
        });
        if (!order.length) return;
        input.value = JSON.stringify(order.map(e => e.item !== null ? e.item : (e.subfolders ? { name: e.name, subfolders: true } : e.name)));
        input.dispatchEvent(new Event('change', { bubbles: true }));
        settingsShowFolders(input);
        close();
    });

    redraw();
}
