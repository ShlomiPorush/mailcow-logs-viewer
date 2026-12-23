# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.1.0] - 2026-12-23

Version 3.1 opens the app to more people: in their own language, and with access to just their own mail.

Most of what is new here started as your ideas and reports. Thank you, and keep them coming!

### Added

- **Translations** - The whole app, including its notifications, can now be translated. Russian is the first language, thanks to [@alienkeep](https://github.com/alienkeep). Want to see yours next? [Here is how to add it](https://shlomiporush.github.io/mailcow-logs-viewer/Translating/). [#651](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/651).
- **Limited users** - Limit a user to the addresses and domains you choose, and the app shows them only that mail. With OAuth login, you can let everyone in your organization sign in and see only their own mailbox, without adding them one by one. [#656](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/656). Thanks to [@spanguel](https://github.com/spanguel).
- **Country allowlist** - If your users sign in from only a few countries, list those, and the Countries rule can ban failed logins from everywhere else. [#661](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/661). Thanks to [@itsaw](https://github.com/itsaw).
- **DNS change details** - When the app detects a DNS change, its alert now shows you exactly what changed: the record before and after.
- **Quarantine search** - Quarantine now has a search box and a domain filter, so you no longer scroll through the whole list to find one message. [#678](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/678). Thanks to [@skeelkat](https://github.com/skeelkat).
- **Multiple outcomes in Messages** - Pick several outcomes at once in Messages, such as Deferred, Bounced and Rejected, to see everything that did not get through. On a computer, hold Ctrl or Cmd while you click. [#618](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/618). Thanks to [@wralb](https://github.com/wralb).
- **DMARC sender exclusions** - Exclude senders you cannot fix, such as a recipient's mail filter that forwards your mail, so they no longer drag down your pass rates. [#685](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/685). Thanks to [@q16marvin](https://github.com/q16marvin).
- **Remove old containers from Status** - Removed a container from your mailcow? You can now clear it from the Status page too. [#677](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/677). Thanks to [@skeelkat](https://github.com/skeelkat).
- **App icon in AI agents** - AI agents that connect to the app can now show its icon next to the connection.

### Changed

- **Account menu** - Theme, language, documentation and sign-out now sit together in one menu at the bottom of the sidebar. The theme can also follow your device's light or dark mode.
- **Direct OAuth login** - If OAuth is your only login method, the app takes you straight to your provider.
- **Username of failed web logins** - Failed logins to the mailcow UI and SOGo now show the username that was tried. Applies to logins recorded after the upgrade. [#695](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/695). Thanks to [@kskarlatos](https://github.com/kskarlatos).

### Fixed

- **False DNS alerts** - One DNS server that fails to find your record no longer sets off an alert. The app now double-checks with another one first. [#649](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/649). Thanks to [@mjisoton](https://github.com/mjisoton).
- **Repeated bans by the Countries rule** - The Countries rule no longer bans an address again just because Fail2ban lifted its ban.
- **Full dates in the YYYY-MM-DD format** - Short dates now include the year: 2026-12-10 instead of 12-10. [#674](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/674). Thanks to [@kskarlatos](https://github.com/kskarlatos).

### Security

- **Verified Python packages** - Every Python package in the image is now checked against a known fingerprint when the image is built, so a tampered package cannot slip in. [#616](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/616). Thanks to [@DEV-F0x](https://github.com/DEV-F0x).

## [3.0.0] - 2026-11-30

Version 3.0 was months in the making: an all-new interface, a layout that works just as well on your phone, more features, and better visibility into security events, with protection rules that ban attackers for you.

Every page was redesigned. A new global search in the top bar helps you find anything across the whole app, such as messages, IP addresses or settings.

You can now add users with their own access permissions. To help you troubleshoot, you can also connect AI agents such as Claude Code or Codex, which can look into your logs and, when you allow it, take action for you.

Thanks to everyone who reported issues and suggested ideas along the way.

> [!WARNING]
> The first start of 3.0 updates the database before the app opens. On a large database this can take a few minutes, and the app's log shows each step. Meanwhile the browser shows the step and opens the app when it is done.

### Added

- **Users with their own access** - Add people under Settings > Users. Each person signs in with a password or through OAuth2 and gets a role: Admin, Operator, Viewer or Custom. People who already sign in through OAuth2 stay Admin until you change them. [#544](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/544), [#573](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/573). Thanks to [@mumsa5054-source](https://github.com/mumsa5054-source) and [@rglauco](https://github.com/rglauco).
- **OAuth2 sign-in test** - Turning on OAuth2 in Settings first asks you to sign in with your provider, and shows who signed in and the access they would get.
- **Recovery command** - If you lock yourself out, or the app does not start because of its sign-in settings, `docker compose run --rm app python -m app.recover` sets a new password for the built-in admin. You do not need to edit `.env`.
- **Trust unverified email addresses** - Some OAuth2 providers mark every email address as unverified. A new setting lets people with those addresses sign in with the access set for them in Users.
- **AI agents** - Let AI agents such as Claude Code or Codex work with the app. A signed-in person approves each agent and decides whether it can only look or also take action. Off by default.
- **Protection rules** - The Security page can ban attackers for you. Rules catch addresses that try trap accounts or unknown accounts, fail from a country you watch, fail many times from one network, or keep coming back, and each rule has its own ban length.
- **Cards for addresses, domains and IPs** - Click an IP address, an email address or a domain to see what the app knows about it, with quick actions such as Ban, Allow or Open messages.
- **Search everything** - The search in the top bar finds pages, settings, messages, domains, mailboxes, blocked addresses, jobs and attackers, and can act on them, for example ban an IP or run a job. It replaces the Dashboard search box.
- **Needs attention bell** - A bell in the header shows what needs a look, such as a changed DNS record, a report email that failed to import, a possibly stolen password or an address that could not be banned.
- **Dashboard period and zoom** - Choose the period the Dashboard shows, zoom into its charts, see a week's trend for each key figure, and undo a dismissed alert.
- **What led to a security alert** - A sending spike, a burst of failed sign-ins or an outgoing spam block now shows the mail or sign-ins around it, so you can tell a hijacked mailbox from a normal mailing. The alert emails include a chart of the last 24 hours.
- **Devices page** - See the phones, tablets and Outlook clients that sync over ActiveSync, with their user, last IP address and country. Thanks to AonH and DocFraggle on the [mailcow community forum](https://community.mailcow.email/d/6177-kleines-eas-monitoringscript).
- **Mailbox activity** - Mailbox Stats shows a small chart of each mailbox's sent and received mail, and the services it can use.
- **Block details** - See why an address is blocked: its delivery failures, deleted queue messages and changes made by hand.
- **About page and credential checks** - The About page shows the health of everything the app depends on, its version and its configuration. The read-write API key and the Rspamd password are checked when you save them and every 6 hours.
- **Ignore a stopped container or a blocklist** - Mark a container you stopped on purpose, or a blocklist you don't care about, so it no longer causes warnings, alerts or emails.
- **Delete all reports of a domain** - With report deletion on, delete every DMARC and TLS report of one domain at once. The report list can also be searched and sorted. Related to [#412](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/412). Thanks to [@eakteam](https://github.com/eakteam).
- **Several folders for DMARC and TLS reports** - Read reports from the IMAP folders you choose, with their subfolders if you want. [#564](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/564). Thanks to [@MrWeez](https://github.com/MrWeez).
- **Notifications** - Send alert emails to several addresses, separated by commas, and send Telegram alerts to one topic of a group.
- **Date and time format** - Choose how dates and times look on every page and in emails, under Settings > Application.
- **Sign out after inactivity** - Sign people out after a set time without activity. It is off by default. A shorter maximum session now also applies to sessions that are already open.
- **mailcow 2026-11 support** - Failed sign-ins in mailcow's new log format count again on the Security page and in alerts. Mailbox Stats shows mailboxes with sign-in turned off, shared mailboxes and the last SOGo sign-in.
- **API reference** - Open `/docs` for a working reference of the app's API, including what every call returns.
- **Documentation website** - All the documentation is now on one website, [shlomiporush.github.io/mailcow-logs-viewer](https://shlomiporush.github.io/mailcow-logs-viewer/), with search and a page for every part of the app.
- **Help on every page** - Every page has a help button that explains the page and links to its part of the documentation website.
- **Updates without downtime** - A new version can start next to the running one and take over when the old one stops, so the app stays online during an update. The Deployment guide explains what your server needs.

### Changed

- **New interface** - The menu is now a sidebar that you can collapse to icons, and you can sort every list by any column. Messages loads more as you scroll, and on a wide screen shows a message's details next to the list.
- **Pages update by themselves** - Every page refreshes on its own, so the Refresh button is gone.
- **DMARC & TLS page redesigned** - One page instead of tabs: all your domains with a to-do list, and for each domain its mail flow, senders, reports and records, with a ready-to-copy record for the next policy step.
- **Security page rebuilt** - Every address that tried to get in appears once, under To review, Banned or History, with what happened to it, next to the countries and networks the attacks come from. Banned has an Unban all button for Fail2ban's own bans.
- **Outbound and Rspamd pages** - The queue and the suppression list are now one page, Outbound, and the Rspamd maps have their own page. In `DISABLED_FEATURES`, `spam-filter` is now `suppressions` and `rspamd`; the old name still turns off both.
- **Outbound settings** - Stuck mail can be deleted without blocking its recipients. By default, a failure that is not caused by the address, such as a full mailbox or rejected content, no longer blocks it. [#562](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/562). Thanks to [@mumsa5054-source](https://github.com/mumsa5054-source).
- **Two-way sync with Rspamd** - Changes in the suppression list reach Rspamd, and changes made in Rspamd reach the list, so the Sync button is gone. With `SUPPRESSION_RSPAMD_SYNC=false` the list is kept but does not reach Rspamd, and Needs attention says so.
- **Turning a feature off deletes its data** - When a feature is off, in Settings or in `DISABLED_FEATURES`, the app deletes the data only that feature uses at startup, such as its DMARC reports or quarantine rules. Turn the feature on before upgrading if you want to keep that data. The suppression list is always kept.
- **One time zone** - Every page, email and job uses the time zone from `TZ` or Settings > Application, instead of the browser's. Without one, times show in UTC, so set it to keep local times. [#19](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/19). Thanks to [@seal-82](https://github.com/seal-82).
- **SMTP abuse protection is now Outgoing spam** - The feature is called Outgoing spam in Settings and on the Security page. It and Anomaly detection are no longer marked Beta.
- **Message linking settings** - The Correlation tab in Settings is now Message linking, under Settings > Fetch.
- **Emails redesigned** - Every email has the new look, works in light and dark mode and on phones, and has a plain-text version. The subjects of the blocklist, weekly summary and report import emails changed, so update any mail filters that match them.
- **Rate Limits history** - Kept for 90 days by default (`RATE_LIMITS_RETENTION_DAYS`), separately from the other logs.
- **mailcow version check** - The Dashboard notices a new mailcow version within an hour instead of a day.
- **API changes** - `/api/auth/logout` and `/api/blacklist/check` now accept only `POST`, and `GET /api/domains/{domain}/dns-check` is now `POST /api/domains/{domain}/check-dns`. Update any scripts that call them.

### Security

- **No start with a missing or example secret** - The app does not start if `POSTGRES_PASSWORD`, `MAILCOW_API_KEY` or the secret of your sign-in method is empty, or if any password, key or secret is still an example value such as `changeme`. Set a real value before upgrading. [ENV settings](documentation/ENV_Settings.md#required-settings) shows how to change the database password.
- **Protection from other websites** - While the app was open in your browser, a page on another website could send requests to it in your name and make changes. The app now accepts requests only from its own pages. Behind a reverse proxy, pass the browser's `Host` header (see the [reverse proxy guide](documentation/Reverse_Proxy.md)). If a website of your own calls the app's API from the browser, add it to `CORS_ALLOWED_ORIGINS`; scripts and tools such as curl are not affected.
- **Notifications do not follow redirects** - A notification URL that redirects now fails with an error. Use its final URL.
- **Outgoing spam counts only signed-in senders** - Only mail sent by a mailbox that signed in counts, so mail from outside that uses one of your addresses as its sender can no longer get a mailbox's sending turned off. Mail sent from an alias now counts for its mailbox, so if you whitelisted an alias that sends in bulk, whitelist its mailbox instead.
- **Changing the password signs out other sessions** - Changing the password ends every other open session, and a session can no longer start a new one without the password.
- **Live Logs stops when you sign out** - An open Live Logs page used to keep showing logs after its session ended.
- **OAuth2 sign-in** - Sign-in uses PKCE and keeps nothing on the server until it completes, so a flood of sign-in attempts can no longer stop everyone from signing in. The OAuth2 guide explains how to limit who can sign in.
- **Sign-in stays on when the database does not answer** - If you turned on sign-in in Settings and the database did not answer while the app loaded its settings, the app ran without sign-in, open to anyone. Now it keeps sign-in on, and if it cannot read its settings at startup, it does not start.
- **Failed sign-ins from attackers no longer lock you out** - An attacker who failed to sign in from many addresses could stop you from signing in from a new address, even with the right password. Now the right password always works, and IPv6 addresses are counted per /64 network.
- **Warning without sign-in** - The log and the Dashboard warn when no sign-in method is set up.
- **Trusting your reverse proxy** - The reverse proxy guide explains `FORWARDED_ALLOW_IPS`. Without it, the app sees every visitor as the proxy, so one attacker's failed sign-ins can slow down everyone.
- **Certificate checks for SMTP and IMAP** - New settings `SMTP_VERIFY_SSL` and `DMARC_IMAP_VERIFY_SSL` check the mail server's certificate before the app sends it a password. They can be Off, Automatic or On, are Off by default, and Automatic is recommended.
- **Changing a server needs its password again** - When you change the SMTP, IMAP, Rspamd, OAuth2 or notification server in Settings, enter its password or token again. Before, the app sent the saved password to the new server.
- **Limits for DMARC and TLS reports** - Rarely, a report email is unusually large. An email over 20 MB or with more than 10 reports now stays in the mailbox and is marked as failed, a report may unpack to 10 MB instead of 50 MB, and the unused original report text is no longer stored.
- **A fake report can no longer hide a real one** - Rarely, two reports have the same ID but different content. Both are now kept and marked Shared report ID, instead of the second one being dropped.
- **Fake bounces no longer block recipients** - A remote server that Postfix rejected could have the rejection counted as a bounce. Now only the result of a real delivery attempt counts.
- **Automatic blocks are exact addresses** - A recipient address written like a regular expression, such as `/.*/`, could make an automatic block cover every address. Automatic blocks are now always the exact address, and the next sync corrects lines already in the map.
- **Senders can no longer link their mail to other messages** - The Message-ID was partly read from text the sender controls, so a sender could tie its mail to another message or make an earlier message show as discarded. Now the Message-ID comes only from Postfix, and Sieve results only from Dovecot.
- **Excluded addresses stay out of Messages** - Mail of addresses in `BLACKLIST_EMAILS` is left out of every Messages view and export, including mail stored before you added them.
- **Safer display of values** - Values from logs, reports, mailcow and settings are always shown as plain text, on every page, in emails, and in Slack and Discord alerts, so they cannot add links or mention people.
- **Safer requests to mailcow and domains** - Domain names and quarantine IDs are encoded in requests to mailcow, and DNS checks limit how long and how much they read from a domain's own servers.
- **Limits for quarantine regex rules** - Regex rules look at the first 1,000 characters, refuse nested repetition such as `(a+)+`, and stop each match after 0.1 seconds.
- **MaxMind license key kept out of the logs** - A failed GeoIP download no longer writes the key to the log.
- **Hardened image** - The image has no test tools or unused Python packages, the shipped `docker-compose.yml` runs it read-only, the build actions are pinned to exact versions, and the page's security policy blocks `eval`.

### Fixed

- **When mailcow does not answer** - Pages say so right away instead of waiting or showing an internal server error. The app catches up on its own within five minutes once mailcow is back, and keeps the local domain list. [#384](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/384). Thanks to [@kskarlatos](https://github.com/kskarlatos).
- **mailcow changes sent twice** - A quarantine release or another change is no longer sent again when mailcow answers slowly.
- **Messages that never showed** - Messages with an empty or missing Message-ID header now appear on Messages.
- **Messages with many recipients** - Message details keep each recipient's result and logs within reach, and the list counts every recipient. [#476](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/476). Thanks to [@mjisoton](https://github.com/mjisoton).
- **Recipients lost or rewritten** - Two deliveries with almost the same log line are no longer treated as one, so neither is lost. Recipients show as the sender wrote them, not as the mailbox an alias leads to.
- **Reused queue IDs** - A message that Postfix gave a used queue ID no longer shows the earlier message's time, lines or status. Stored messages are corrected on upgrade.
- **Message status** - Messages that expired in the queue no longer stay deferred, Sieve discards are kept, and mail that Rspamd marked as spam shows as delivered once it was delivered, with its SPAM tag.
- **One odd line no longer stops an import** - A log line, quarantine item or report email with an unusual character or a value over 255 characters is fixed or skipped on its own, without losing the lines fetched with it.
- **Rspamd history** - Imports of several pages no longer skip an entry between two pages.
- **Quarantined mail with only an HTML part** - Message details show the text of the HTML part instead of a dash. [#413](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/413). Thanks to [@kskarlatos](https://github.com/kskarlatos).
- **Bounces in the DMARC mailbox** - Bounces and other mail without a report are skipped instead of marked as failed. [#417](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/417). Thanks to [@Cisco30](https://github.com/Cisco30).
- **DMARC & TLS reports** - Plain .xml DMARC reports and TLS-RPT ZIP files with any file name now import, report dates keep the right day, an import deletes only its own email, and import errors are always kept and sent to your notification channels.
- **Domains without recent reports** - A rate with no messages behind it shows "-" instead of a red 0%, and domains that are no longer on the server are marked. [#412](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/412). Thanks to [@eakteam](https://github.com/eakteam).
- **DNS failures shown as missing records** - The record cards now say that the check failed. [#360](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/360). Thanks to [@piperino721](https://github.com/piperino721).
- **DNS checks** - SPF is checked according to RFC 7208, a DMARC record that starts with `sp=` shows its `p=` policy, checking one domain no longer resets the time of the last full check, and change alerts also report a removed SPF, DMARC or DKIM record and a changed DKIM key.
- **Suppressions and the queue** - Each delivery failure counts once, blocks you set or turned off by hand stay as you left them, and mail to excluded or hosted domains is never blocked or deleted automatically. With Count then suppress, the upgrade lifts automatic soft bounce blocks and counts their bounces again from zero.
- **Suppression list** - No more repeated or skipped rows, and saving no longer moves the expiry date.
- **Rspamd maps** - The suppression sync no longer writes the map when it cannot read it, and the map editor refuses to save over a change made in the meantime, keeping your edits.
- **Fail2ban** - A single IPv6 address is banned as /128, not /32, and Unban works when Fail2ban bans whole networks. An old /32 entry is marked Whole network; use Repair on Security > Lists if it was meant as one address.
- **Security** - IPv6 attackers are listed with their own address, and the Events CSV export follows your filters.
- **Changes mailcow refused** - Rate Limits and Outgoing spam say when mailcow refused a change, and why, instead of showing it as done or as an internal server error.
- **Blocklist alerts** - Alerts count and list only hosts that need attention, not hosts listed only on blocklists that never alert, such as UCEPROTECT Level 2 and 3.
- **Blocklist check of a host name** - A name without an address shows an error instead of clean, and a name with only an IPv6 address is checked.
- **Quarantine rules** - Editing a Contains or Regex rule no longer changes its value or its match type, and rules this already changed are repaired on upgrade or marked for Repair. Exact Match on Subject ignores case.
- **Messages and Logs** - Time ranges stay after a refresh, and CSV exports follow every filter.
- **Pages that went empty with the Logs page off** - The logs other pages need are always collected.
- **Status and jobs** - Every job is listed, a manual run no longer stalls the log import or hides its failure, failed imports and weekly summaries show as failed, and a failed update check no longer says Up to date.
- **GeoIP download failures** - Status, Setup and Repair now show a failed MaxMind download, for example with a wrong license key, and what to check. The last working database stays in use.
- **Zeros after a failed read** - Mailbox Stats and the weekly summary no longer show zeros when the database could not be read, and the summary shows Unknown when mailcow did not report the queue or quarantine.
- **Mail server that does not answer** - Sending an email gives up after 30 seconds without an answer instead of waiting forever.
- **Feature switches** - Turning off Mailbox Stats no longer empties the Rate Limits page, and adding a MaxMind license starts GeoIP updates without a restart.
- **Passwords with letters outside English** - The sign-in page now accepts them.
- **Empty DMARC IMAP settings** - An empty `DMARC_IMAP_PORT` or `DMARC_IMAP_INTERVAL` uses the default instead of breaking the import.
- **One notification destination stopping the others** - An invalid webhook URL is refused when you save it and no longer holds up the other destinations.
- **Clear errors instead of internal server errors** - You get a clear message when a proxy answers instead of Rspamd, a map line is too long or a suppression file is not UTF-8. A quarantine item with an impossible time is listed last, without a time.
- **Unknown API addresses** - The API answers an unknown address with a JSON `404` error instead of the web page.
- **Setup texts** - The mailcow API key path, the address each key must allow, env.example and the Logs settings defaults are now correct. [#384](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/384).

## [2.9.0] - 2026-10-04

### Added

- **DNSSEC and DANE checks** - The Domains page shows whether each domain is DNSSEC validated, and whether DANE actually works: TLSA records must be DNSSEC validated and match the certificate each mail server presents. A TLSA record that stops matching the certificate triggers a DNS change alert. [#287](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/287). Thanks to [@Neocridas](https://github.com/Neocridas).
- **TLS-RPT record check** - The DMARC page is now called **DMARC & TLS**, and each domain shows a TLS-RPT Record card next to the DMARC Record card: whether the domain publishes a TLS-RPT record and where TLS reports are sent, so a missing or broken record explains why no reports arrive. A change to the record triggers a DNS change alert. [#328](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/328). Thanks to [@homonto](https://github.com/homonto).

### Security

- **Safer display of stored values** - Escape more values from reports and settings where the interface shows them, reject report domains that are not valid domain names, and accept only known services in the raw logs service list.

### Fixed

- **Hebrew and Arabic subjects** - Subjects written in Hebrew or Arabic were shown left to right, so brackets, punctuation and numbers landed on the wrong side. They are now shown in their own reading direction in the message lists, the message details, Quarantine and Rate Limits.
- **DKIM records rewritten by DNS providers** - A published record with reordered tags, an added `h=sha256`, a missing `t=s` or a folded key is no longer reported as a mismatch. Only a different key, key type or hash that breaks signing is an error; other tag differences show as warnings. [#292](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/292). Thanks to [@phende](https://github.com/phende).
- **DMARC reports with empty rows** - Some providers send aggregate reports whose rows have no source IP and a count of 0. Such a report failed on every sync with a database error; the empty rows are now skipped and the report is stored. [#324](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/324). Thanks to [@fadorator](https://github.com/fadorator).
- **Fail2ban Unban** - Unban on the Security page failed with an error: the app called an endpoint mailcow does not have. It now uses mailcow's own unban request. Saving the Fail2ban settings, and Ban, also no longer switch off mailcow's "manage external" option.
- **Settings edits lost before the first migration** - With UI editing enabled, the settings form accepted changes before **Migrate Settings from ENV** was clicked, but offered no Save button, so the changes were lost. The form is now read-only until the migration, with a short explanation next to the button. The Settings UI docs describe this step. [#354](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/354). Thanks to [@numericOverflow](https://github.com/numericOverflow).

## [2.8.0] - 2026-09-24

### Added

- **Rate Limits** - View sending activity and per-sender history, edit mailbox and domain limits individually or in bulk, and reset counters with an audit trail. Works independently of Mailbox Stats.
- **MTA-STS checks** - Validate domain records, policy files and MX coverage, with DNS change alerts. [#83](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/83). Thanks to [@q16marvin](https://github.com/q16marvin).
- **Sieve delivery outcomes** - Show discarded messages, destination folders, forwards and rejection reasons in message details. Requires the `dovecot` raw log service. [#65](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/65). Thanks to [@mrclschstr](https://github.com/mrclschstr) and [@Meeppoo](https://github.com/Meeppoo).
- **Alias domains** - Count alias traffic toward target mailboxes and check alias-domain DNS records. [#92](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/92). Thanks to [@Neocridas](https://github.com/Neocridas).
- Add pagination and total counts to DMARC and TLS report management. [#155](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/155)

### Security

- **OAuth browser binding** - Login callbacks require the browser that started the flow; attempts expire after ten minutes and are single-use. [#135](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/135). Thanks to [@ShlomiPorush](https://github.com/ShlomiPorush).
- **Consistent login limits** - Password checks share a failure counter and honor trusted-proxy settings; use `FORWARDED_ALLOW_IPS` for per-client limits behind a trusted proxy. [#130](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/130). Thanks to [@ShlomiPorush](https://github.com/ShlomiPorush).
- **Safer CSV exports** - Treat formula-like values as text while preserving numeric scores and suppression re-import compatibility. [#137](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/137). Thanks to [@ShlomiPorush](https://github.com/ShlomiPorush).
- **Safer report uploads** - Update request parsing to reject oversized text fields and avoid blocking during temporary-file handling. [#133](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/133). Thanks to [@ShlomiPorush](https://github.com/ShlomiPorush).
- **Precise suppression matching** - Anchor and escape recipient patterns so suppressing one address cannot block others; existing maps migrate automatically.
- Add configurable session and failed-login storage limits without evicting active sessions. [#229](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/229)
- Hide internal exception details in API errors and sensitive values in settings validation. [#243](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/243)

### Performance

- **More responsive requests** - Move blocking database and file work into workers across imports, statistics, DNS checks, suppressions and maintenance.
- **Lower export memory use** - Read, prepare and serialize CSV data incrementally.
- Download CSV files through the browser without buffering the entire file in memory. [#230](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/230)

### Fixes and maintenance

- Show a loading state on the first DMARC page load and log slow requests for diagnosis.
- Remove leftover Mailbox Stats and Rate Limits data when disabled, preserving shared data while either feature needs it.
- Restore the dashboard message timeline. Thanks to [@Meeppoo](https://github.com/Meeppoo) for spotting it in the #65 branch.
- Classify mail between hosted domains as internal only when it also has a local origin.
- Catch up on live-log bursts and downtime by paging beyond the newest 1,000 lines.
- Track forwarded deliveries separately and link related deliveries in message details. [#36](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/36). Thanks to [@piperino721](https://github.com/piperino721).
- Count each message once per mailbox using its most successful delivery. [#36](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/36).
- Refresh deferred messages when late delivery logs arrive. [#114](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/114).
- Restore the documented system summary and summary email endpoints. [#237](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/237)
- Keep summaries, MaxMind validation and application page loads responsive during I/O. [#231](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/231)
- Separate message correlation from scheduling for easier maintenance. [#235](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/235)
- Keep raw-log collection, retention and background maintenance responsive. [#232](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/232)
- Move message details into a dedicated frontend module. [#233](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/233)
- Process DMARC and TLS-RPT uploads without blocking other requests. [#227](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/227)
- Keep DMARC domain overviews responsive during database and DNS checks. [#225](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/225)
- Save manual suppressions without blocking other requests. [#223](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/223)
- Skip duplicate addresses within a suppression CSV import. [#220](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/220)
- Refresh container status without blocking other requests. [#213](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/213)
- Load domain lists and cached DNS results without blocking other requests. [#211](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/211)
- Load mailbox statistics without blocking other requests. [#209](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/209)
- Load quarantine rule previews without blocking other requests. [#207](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/207)
- Process automatic quarantine rules without blocking other requests. [#205](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/205)
- Read and save blacklist scans without blocking other requests. [#203](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/203)
- Synchronize suppression maps without blocking other requests or rewriting unchanged content. [#201](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/201)
- Keep requests responsive during deferred queue cleanup. [#199](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/199)
- Detect and save bounced-recipient suppressions without blocking other requests. [#197](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/197)
- Save manual DNS checks without blocking other requests. [#195](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/195)
- Save background DNS checks without blocking other requests. [#193](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/193)
- Synchronize monitored hosts without blocking other requests. [#191](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/191)
- Save GeoIP license status without blocking other requests. [#189](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/189)
- Synchronize alias statistics without blocking other requests. [#187](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/187)
- Synchronize mailbox statistics without blocking other requests. [#185](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/185)
- Synchronize alias-domain mappings without blocking other requests. [#183](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/183)
- Process Rspamd imports without blocking other requests. [#181](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/181)
- Process Postfix imports without blocking other requests. [#179](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/179)
- Process Netfilter imports without blocking requests or duplicating overlapping batches. [#177](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/177)
- Process Dovecot delivery updates without blocking other requests. [#175](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/175)
- Correlate messages without blocking other requests. [#173](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/173)
- Complete correlations with late Postfix logs without blocking other requests. [#171](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/171)
- Apply late message status updates without blocking other requests. [#169](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/169)
- Expire suppressions in one database update without blocking other requests. [#167](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/167)
- Read CSV export data in batches and release database sessions after downloads. [#165](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/165)
- Fetch only the database fields needed by CSV exports. [#163](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/163)
- Expire incomplete correlations in one database update without blocking requests. [#161](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/161)
- Prepare CSV rows incrementally to reduce memory usage. [#159](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/159)
- Keep requests responsive during BCC queue cleanup. [#157](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/157)
- Exclude raw report bodies from report-list queries. [#153](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/153)
- Fetch report counts in two queries instead of querying each report separately. [#151](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/151)
- Serialize CSV downloads in chunks to reduce memory usage. [#149](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/149)
- Run retention cleanup without blocking other requests. [#147](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/147)
- Keep requests responsive during database health checks. [#145](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/145)
- Prevent slow live-log viewers from delaying other viewers. [#143](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/143)
- Clean up expired sessions, login counters and abandoned OAuth states every minute. [#141](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/141)
- Return HTTP 503 when the database health check fails. [#139](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/139)
- Preserve non-English text in spreadsheet CSV downloads. [#137](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/137)

## [2.7.1] - 2026-09-10

### Added

- **The viewer has its own icon** - a project icon now appears as the browser favicon, in the application header and on the login page, with Android and Apple touch icon sizes and a theme colour for mobile browsers. Setting `APP_LOGO_URL` still replaces it with your own logo; leaving it empty now shows the project icon instead of nothing

### Security

- **Live log endpoints were reachable without logging in** - the raw-logs router was mounted twice, once under `/api` and once at the site root so the WebSocket had a clean address. The second mount also published its regular endpoints at `/raw-logs/...`, where the authentication check does not apply, and one of them hands out the token that opens the live log stream. Anyone who could reach the web interface could read the mail server logs without credentials. Only the WebSocket route is mounted at the root now, and a test fails if any other endpoint ever escapes `/api` again. **If your instance is reachable from the internet, upgrade.**
- **The mailcow password is no longer stored in the browser** - signing in used to keep the username and password in the browser session storage in clear text, where any script on the page could read them. The password is now sent once, at login, and the server replies with a session cookie that JavaScript cannot read at all. Nothing changes in how you log in. Two notes: restarting the container signs everyone out (sessions are held in memory), and API scripts that send the password on every request keep working unchanged
- **Log lines could inject HTML into the viewer** - four values shown on the Logs page (the watchdog health counters and an unparsable timestamp) were written into the page without escaping. Mail server log content is influenced from outside, so a crafted value could have run script in the browser of whoever was watching the page. Every value on that page is escaped now, along with the error messages shown when a page fails to load
- **A crafted address could stall the server** - the address check used by the abuse-protection whitelist slowed down with the square of the input length on certain crafted values, so a single request could freeze the application for seconds. Addresses are now length-capped and matched with a pattern that cannot backtrack, and a bulk whitelist update is limited to 5000 entries
- **Domain suppressions built a safer pattern** - adding a domain to the suppression list turned it into a regular expression by escaping only the dots, so an unusual domain name could change the resulting Rspamd rule. Only plain domain names are accepted now, and every special character is escaped
- **Tighter Spamhaus zone matching** - a blacklist zone whose name merely ended with `spamhaus.org` (for example a lookalike domain) was treated as a genuine Spamhaus zone. Only real subdomains of `spamhaus.org` count now

### Fixed

- **Excessive DNS queries to the mailcow host** ([#84](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/84)) - every call to the mailcow API opened a new connection, so the background jobs re-resolved the mailcow hostname hundreds of times per hour and ignored the record TTL, which showed up as a tenfold increase in DNS traffic. The API client is now reused and keeps idle connections alive between polls. Thanks to [@sOliverBa](https://github.com/sOliverBa) for the unbound measurements that pinned it down
- **Rspamd map rewritten every sync even when nothing changed** ([#80](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/80)) - the suppression sync embedded a timestamp comment in `global_rcpt_blacklist.map`, so every 10-minute sync produced "new" content, forcing Rspamd to truncate, rewrite and reload the map each time - occasionally logging a harmless "regexp map is empty" warning when it re-read mid-write. The map is now only written when the suppression entries actually changed, so the warning can appear at most on real updates. Thanks to [@Neocridas](https://github.com/Neocridas) for the accurate diagnosis
- **Weekly Summary Report was never sent since 2.7.0** ([#81](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/81)) - scheduled and on-demand summaries failed with "object dict can't be used in 'await' expression" before the email step, because the blacklist helper became a plain function in 2.7.0 while the report still awaited it. The report builds and sends again. Thanks to [@piperino721](https://github.com/piperino721) for confirming the scheduled runs were affected too
- **"Run" on the DMARC IMAP Sync job returned 404** ([#82](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/82)) - the job was listed on the Status page but missing from the manual job runner. It can now be started from the Status page like every other job, and a test keeps the two lists in sync
- **Detect Suppressions crashed when a recipient bounced more than once per scan** - each bounce log line created its own suppression insert, and duplicates within one batch violated the unique email index, failing the whole job (no suppressions were saved). Repeated bounces now update the pending entry, so the recipient is suppressed once with an accurate bounce count
- **"Run Check for this Host" button did nothing** - the per-host check button on the Status page referenced a function that was removed back around v2.3, throwing a console error on every click. It now runs a forced check for that host with the same progress bar as the main Check button
- **Deleted relayhosts/transports came back after sync** - the immediate settings reconcile could not tell a host deactivated by its source toggle from one removed in mailcow, and reactivated it on the next page load. Re-adding rows is now exclusively the sync job's responsibility (which reads the live mailcow state)
- **DNSBL answers outside 127.0.0.0/8 are no longer treated as listings** - a resolver that rewrites NXDOMAIN (ISP ad redirection, captive portal) can answer RBL queries with arbitrary addresses; per RFC 5782 those are now reported as "unknown" with an explanation instead of a false "listed". Also hardened the DoH fallback against Spamhaus rejection codes
- **False Spamhaus listings from filtering resolvers** ([#78](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/78)) - a local DNS blocker (router adblock, Pi-hole, ISP filter) that intercepts the RBL domain can answer with `127.0.0.1`, which counted as "listed". Per RFC 5782 `127.0.0.1` is never a valid listing; additionally, answers from Spamhaus zones are validated against Spamhaus's documented return codes (`127.0.0.2-11`) - anything else is reported as "unknown" with the raw answer shown

### Changed

- **Anomaly detection learns daily send patterns** - a mailbox that sends a large batch at the same time every day (scheduled reports, digests) no longer triggers a daily volume-spike alert. The detector compares the burst against the same time-of-day slot on previous days: recurring similar volume there means "scheduled", while a burst at an unusual hour - or one far above the usual batch size - still alerts. No whitelist needed, so off-schedule abuse of the same mailbox is still caught
- **Blacklist zone cards show the raw DNS answer on hover** - hovering a listed/error entry now reveals the actual DNSBL response code (e.g. `127.0.0.3`), which distinguishes a genuine listing from resolver interference when comparing with the RBL's own lookup page
- **Deactivated monitored hosts are purged after 30 days** - hosts removed from mailcow or from the source settings are kept (inactive) for 30 days in case they return, then deleted by the daily cleanup job. Active hosts are never affected

## [2.7.0] - 2026-07-30

### Added

- **Per-check IP sources for blacklist monitoring and SPF checks** ([#76](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/76), [#23](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/23)) - each check now has its own configurable IP sources instead of one global list. Blacklist monitoring: toggle the auto-detected WAN IP, mailcow transports and relayhosts independently (`BLACKLIST_SOURCE_SERVER_IP` / `_TRANSPORTS` / `_RELAYHOSTS`), plus `BLACKLIST_SOURCE_MANUAL_HOSTS` for extra IPs or hostnames - including hosts unrelated to this mailcow server. Domain SPF checks: choose which IPs must pass each domain's SPF record (`DOMAIN_SPF_SOURCE_SERVER_IP` / `_TRANSPORTS` / `_RELAYHOSTS` / `_MANUAL_HOSTS`), so relay setups validate the relay IPs instead of the WAN IP. A new `DOMAIN_SPF_SOURCE_DMARC_HISTORY` source additionally validates the SPF-passing sender IPs observed in the last 30 days of DMARC aggregate reports. IPv6 is supported end to end (including `ip6:` mechanisms, AAAA lookups and nibble-reversed RBL queries). Configuration model and the DMARC-history idea from [PR #77](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/77) by [@Meeppoo](https://github.com/Meeppoo)
- **Sort quarantine by score** ([#75](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/75)) - the Quarantine page can now sort by spam score in both directions (highest first to spot extreme spam, lowest first to find false positives). The chosen sort survives refreshes and message actions
- **Notification destinations** - send alerts to Slack, Discord, Telegram, ntfy, Gotify or a custom JSON endpoint, alongside email. Add **as many destinations as you like** under Settings → Notifications; each one asks only for the fields that service actually needs (Telegram: bot token + chat ID, ntfy: server + topic) and the endpoint URL is built for you. Per-destination enable/disable, "Send test", and last-delivery status. An existing single-webhook configuration is migrated automatically
- **Choose which alerts each destination receives** - every notification now belongs to a named type (Security, IP blacklist, DNS record changes, DMARC processing errors), each with a short explanation in the UI, so it is clear what the app sends and where. Tick the types per destination, e.g. security alerts to your phone and everything else to a team channel. Existing destinations keep receiving all alerts
- **Anomaly detection (beta)** - background job that flags likely compromised mailboxes (a mailbox sending far above its own baseline) and auth-failure bursts (brute-force / credential stuffing). Alerts appear as a dashboard banner and are sent via email + webhook. Tunable under Settings → Anomaly Detection; off by default. **Beta**: this feature has seen limited real-world testing - please report issues
- **SMTP abuse protection (beta)** - automatically disables SMTP (sending) for a mailbox that exceeds a hard outbound limit, the usual signature of a compromised account. Receiving over IMAP is never affected, app passwords are revoked, and both the operator and the mailbox owner are notified. Includes a whitelist, manual disable/re-enable controls under Security → Abuse Protection, and an audit trail. Requires a Read-Write mailcow API key; off by default. **Beta**: this feature has seen limited real-world testing - please report issues. **Contributed by [@jongautur](https://github.com/jongautur) ([#73](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/73))**
- **TLSA (DANE) checks and DNS change alerts** ([#72](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/72)) - the Domains page now also checks the TLSA (DANE) records published for each domain's mail servers, alongside SPF, DKIM and DMARC. When any of those four records changes, an alert naming the domain and showing the old and new value is sent by email and to your notification destinations, so you can update the records at your registrar. A failed DNS lookup is never treated as a change
- **DMARC insights** - the DMARC page now shows policy recommendations (e.g. "safe to move from p=none to p=quarantine" when pass rate and volume are healthy) and flags new sending sources that are failing DMARC (possible spoofing)
- **Documentation** for all of the above: new environment variables in `ENV_Settings.md`, new endpoints in `API.md`, and an in-app help page for Abuse Protection

### Fixed

- **Blacklist alerts never reached notification destinations when no email was configured** - both blacklist alert paths (new listing, cleared/improved) were skipped entirely unless an admin email was set, so webhook-only setups received nothing. Alerts now fire when either an email or at least one notification destination is configured
- **Times shown ahead by 1-2 hours** ([#19](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/19)) - when the PostgreSQL container ran with a non-UTC `TZ` (e.g. `Europe/Berlin`), timestamps were shifted to local wall time at insert, then labeled UTC and shifted again in the browser - showing times ahead by exactly the UTC offset (1h in winter, 2h in summer). Every DB session is now pinned to UTC, so the database container's timezone no longer matters. Entries stored before the fix keep the old shift until they age out with `RETENTION_DAYS`
- **Relay hosts in `[host]:port` form were never monitored** - Postfix bracket syntax (e.g. `[relay.example.com]:587`) was parsed incorrectly, leaving a stray `]` that made DNS resolution fail silently. Thanks to @Meeppoo for spotting it
- **Relay pools are now fully monitored** - a relay hostname with multiple A records (round-robin pool) had only its first IP monitored; all public IPs are now resolved (honoring `BLACKLIST_DNS_SERVERS`) and monitored, so a listing on any pool member is caught
- **Blacklist host sync no longer stops when the Domains page is disabled** - the transports/relayhosts sync only feeds blacklist monitoring, so it is now gated on the blacklist feature instead
- **Dashboard blacklist card covers all monitored hosts** - the summary card previously reflected only the auto-detected WAN IP; it now aggregates every monitored host (configured outbound IPs, transports, relayhosts) and shows how many are listed. Idea from [PR #77](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/77) by [@Meeppoo](https://github.com/Meeppoo)
- **SPF check transparency** - the Domains page SPF card gained an expandable "Checked IPs" section showing exactly which IPs were validated, where each came from (configured or auto-detected) and its per-IP verdict. Idea from [PR #77](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/77) by [@Meeppoo](https://github.com/Meeppoo)
- **Modal flash on page load fixed** and the transports sync status card now follows the blacklist feature flag. Both from [PR #77](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/77) by [@Meeppoo](https://github.com/Meeppoo)
- **Spamhaus blacklist checks stopped working** - Spamhaus rejects DNSBL queries that arrive through public resolvers (Google, Cloudflare, Quad9, DoH), answering with a `127.255.255.x` rejection code. The app queried only public resolvers, and a 2.3.2 refactor had removed the retry that used to work around it, so all four Spamhaus zones silently returned "error". RBL lookups now use your own resolver first (configurable via `BLACKLIST_DNS_SERVERS`), retry other resolvers when a query is rejected, explain the rejection in the UI, and a host whose Spamhaus zones could not be checked is reported as **unknown instead of clean**
- **Live Log Viewer WebSocket dropped intermittently (regression in 2.6.3)** - `get_ws_token` was mistakenly converted from `async def` to `def` in the 2.6.3 endpoint-threadpooling change, moving it to a worker thread while the async WebSocket endpoint kept reading/mutating the same in-memory token store on the event loop. Under load (busy server + reconnect loop) this raced the token store and dropped connections (1006). Restored to `async` and made the token cleanup snapshot-safe
- **Mailbox stats summary crashed on an empty database** (`total_sent_failed` variable-name mismatch) - affected fresh installs before the first stats sync
- Removed sourcemap references from vendored chart.js/DOMPurify (harmless 404s for `.map` files in the logs)
- **DMARC pass rate was drastically understated** - the domains table, top summary and per-domain charts counted a message as passing DMARC only when BOTH aligned SPF and aligned DKIM passed. Per RFC 7489 either one is sufficient, and common legitimate flows pass only one (forwarding breaks SPF but DKIM survives). All views now use the correct either-passes rule, matching the Insights panel
- **Confirmation dialogs and toasts now HTML-escape their message** - user-influenced values (channel names, rule names, email addresses, domains) were interpolated into `innerHTML` unescaped, allowing stored HTML/script injection by anyone able to influence those names

### Changed

- **Blacklist zone list cleaned up and made IPv6-honest** - removed the 9 SORBS zones (SORBS shut down in 2024, so those checks were meaningless) and the CBL zone (absorbed into Spamhaus XBL). IPv6 addresses are now checked only against zones that actually serve IPv6 (Spamhaus, s5h.net) instead of reporting a false "clean" from ~26 IPv4-only lists that cannot even hold an IPv6 listing. Cached results are re-scanned once after upgrading because the zone count changed
- **Rspamd maps failed with a 302 behind a reverse proxy** ([#71](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/71)) - when the app runs outside mailcow's Docker network, the proxy in front of mailcow can redirect `/rspamd` before the password header is evaluated. New `RSPAMD_URL` setting points straight at the Rspamd controller (e.g. `http://rspamd-mailcow:11334`); the 302 error message now names it too. Thanks to [@curiosity71](https://github.com/curiosity71) for the diagnosis
- **Settings reorganised** - excluded email addresses moved to the Fetch tab (they are excluded during fetching), OAuth2 merged into the Authentication tab, and the Blacklist tab is now clearly the IP blacklist (RBL) monitor
- **Settings navigation on mobile** - the category list is replaced by a single sticky picker that stays visible while scrolling, so switching category no longer means scrolling back to the top. The desktop sidebar is unchanged
- **Settings "Edit configuration" redesigned** - the 17 categories that used to wrap across several rows of tabs are now a grouped vertical sidebar (Connection / Notifications / Security / Email Data / Features & Advanced), with the fields on the right. Categories for disabled features are hidden and their group header collapses when empty. Also fixes a pre-existing quirk where the highlighted tab could be a skipped/empty one. No change to the fields, saving, or ENV-lock behavior
- Security-headers middleware reimplemented as a pure ASGI middleware (was `@app.middleware("http")` / `BaseHTTPMiddleware`), which by construction never touches WebSocket connections - hardening against proxy/WebSocket edge cases
- **Schema migrations moved to Alembic** - new schema changes are now versioned Alembic revisions (`backend/alembic/`) applied automatically on startup; existing installs adopt it transparently via a no-op baseline, and the legacy startup migrations are frozen at their 2.6.3 state
- **Frontend split into modules** - the monolithic `app.js` was split into per-page scripts (`utils.js`, `settings.js`, `domains.js`, `dmarc.js`, `logs-viewer.js`, `mailbox-stats.js`, `notifications.js`, `smtp-abuse.js`). No behavior change; relevant if you carry local frontend patches

---

## [2.6.3] - 2026-07-12

### Security

- **Decompression bomb protection** - a malicious compressed DMARC/TLS-RPT report (emailed or uploaded) could exhaust memory and crash the container; size limits are now enforced
- **XSS fixes** - malicious data inside DMARC reports could execute scripts in the browser via inline `onclick` handlers; markdown content (docs, changelogs) is now also sanitized with DOMPurify
- **Hardened XML parsing** - DMARC reports are parsed with `defusedxml` to block entity-expansion attacks
- **Security headers** added to all responses (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`)
- **Brute-force protection** - after 10 failed login attempts within 15 minutes, further attempts are blocked temporarily
- **Less info exposed without login** - `/api/info` and `/api/health` no longer reveal the mailcow URL, hosted domains, or configuration to unauthenticated visitors

### Fixed

- **"Sync Transports & Relayhosts" job crashed** when a relayhost hostname was long (e.g. Microsoft 365 relays) - the database column was too short ([#70](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/70))
- **Security tab showed old, unrelated events** - now limited to 1 hour around the message, as the tab always claimed ([#68](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/68))
- **"Test SMTP" / "Test IMAP" buttons refreshed the page** instead of showing the test results
- **Some logs were silently lost** when a large backlog was imported across multiple fetch cycles
- **OAuth2 login always failed** when `SESSION_SECRET_KEY` was not configured
- **App froze during slow operations** - database queries, email sending, and SMTP/IMAP connection tests no longer block the entire application
- **Postfix logs page was slow on large databases** - replaced hundreds of queries per page view with a single paginated query
- **Live log viewer memory leak** - the page now keeps at most 5,000 log lines, so leaving the Logs tab open no longer slows the browser
- **Error responses leaked internal details** - 500 errors now return a generic message (full errors still go to the server log)
- Internal cleanups: removed a duplicate background-job definition and a duplicate migration, deduplicated helper functions, stricter exception handling

### Added

- **Log Viewer sort order toggle** - choose between newest entries at the bottom (default) or at the top; the choice is remembered ([#69](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/69))
- **Automated tests + CI** - pytest suite for the backend and a GitHub Actions workflow that runs on every push/PR

---

## [2.6.2] - 2026-06-18

### Fixed

#### Manual Execution of Raw Log Jobs Fails with 404 ([#67](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/67))
- **Clicking "Run" on "Fetch Raw Logs" or "Cleanup Raw Logs" background jobs returned `Unknown job` error** — the manual job trigger endpoint was missing both raw log jobs from its job mapping
  - Added `fetch_raw_logs` and `cleanup_raw_logs` to the manual trigger endpoint
  - Correctly reads job status from the raw logs worker's separate status tracking (not the main scheduler)

#### DMARC IMAP Reports with Non-English Subjects Not Imported ([#66](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/66))
- **DMARC reports from providers using non-English subjects were silently skipped** — the IMAP search only matched English subject patterns like "Report Domain:", "DMARC", "Report-ID:"
  - Added new setting `DMARC_IMAP_SCAN_ALL_UNSEEN` (default: off) — when enabled, scans all unread emails for DMARC/TLS-RPT attachments, not just subject-matched ones
  - Recommended for dedicated DMARC mailboxes that receive reports from international providers

#### Scheduler Stability ([#63](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/63))
- **Background jobs skipping with warnings** (`maximum number of running instances reached`, `Run time of job was missed`) after prolonged uptime
  - Added `misfire_grace_time=30` and `coalesce=True` to both schedulers to tolerate delayed jobs and prevent pileups
  - Cached log discovery results for 5 minutes to reduce API calls during fetch cycles
  - Increased default `RAW_LOGS_FETCH_INTERVAL` from 20 to 30 seconds

#### DMARC Daily Reports Not Split by Reporter ([#41](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/41))
- **DMARC report details merged all reporters into a single row** per source IP — when multiple providers (Google, Microsoft, Yahoo, etc.) reported on the same sending IP, only the first reporter was shown
  - Reports are now split by reporter so each provider gets its own row with independent statistics

#### Noisy Error Traceback on Shutdown
- **`CancelledError` traceback logged during graceful shutdown** — APScheduler raised an unhandled exception when `fetch_all_logs` was interrupted mid-cycle by the event loop shutting down
  - `asyncio.CancelledError` is now caught explicitly and logged as a INFO message instead of ERROR traceback

---

## [2.6.1] - 2026-05-17

### Fixed

#### GeoIP Backfill Infinite Loop on Startup
- **Application startup could hang indefinitely** when IP addresses could not be resolved by the GeoIP database
  - The backfill loop fetched rows with `country_code IS NULL`, but only updated them when a valid country was returned — unresolvable IPs were never updated and re-fetched forever
  - Now assigns fallback values (`ZZ` / `Unknown`) for any IP that cannot be resolved, ensuring every row is processed exactly once
  - Thanks to [@P7aM5qzEddT66lE](https://github.com/P7aM5qzEddT66lE) for reporting and submitting the fix ([#58](https://github.com/ShlomiPorush/mailcow-logs-viewer/pull/58))

#### Startup Crash with `DEBUG=true`
- **Application crashed immediately on startup** when `DEBUG=true` was set in environment variables ([#57](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/57))
  - Engine initialization now conditionally applies `pool_size`/`max_overflow` only when using the standard connection pool

#### Settings Page Freeze (~30 Seconds)
- **Settings page could hang for up to 30 seconds**, especially after the application hadn't been accessed for several days
  - Root cause: the `GET /api/settings/info` endpoint made a **synchronous external HTTP call** to MaxMind's license validation API on every page load — if DNS cache expired or the network was slow, TCP connect timeout could block for 30+ seconds
  - MaxMind license validation is now **fully on-demand**: the settings page no longer checks license validity automatically. Instead, a "Validate" button lets users check when they want to
  - Added `POST /api/settings/maxmind/validate` endpoint for on-demand validation

### Changed

#### MaxMind License Status
  - Validation results are now **persisted in the database** (`system_settings` table) and survive page refreshes, container restarts, and re-deployments
  - Clearing MaxMind credentials properly resets the status back to "Not checked"

#### MaxMind Settings UI Improvements
- **"Validate" button** for MaxMind license validation now appears **only when credentials are configured** (not when empty)
- **"Repair" button** added for corrupted GeoIP databases — automatically re-downloads and re-validates database files when "DB Corrupt" status is detected

#### Fail2Ban IP Lists Redesign ([#51](https://github.com/ShlomiPorush/mailcow-logs-viewer/issues/51))
- **Added Active Bans list** showing all currently banned IPs with visual distinction between permanent and temporary bans
  - **Permanent bans** (red badge): IPs from the denylist — cannot be unbanned directly, must be removed from the denylist
  - **Temporary bans** (amber badge): dynamically banned by Fail2Ban with remaining ban time displayed and an "Unban" button
  - IPs queued for unbanning show a "Unbanning..." status indicator
- Simplified IP Lists layout from 3 columns to 2 (Allowlist + Denylist) with the Active Bans section below

---

## [2.6.0] - 2026-05-06

### Added

#### Dynamic Feature Toggles
- **Enable or disable application features on-the-fly** from the Settings page without requiring a restart
  - Toggle individual features: Security (Netfilter/Fail2Ban), Queue, Quarantine, Spam Filter, Domains, DMARC, Mailbox Statistics, Logs, Blacklist Monitor
  - Page auto-reloads after toggling features so all UI changes take effect immediately

#### Feature Toggle — UI Integration
- **Navigation tabs** are dynamically hidden/shown based on enabled features
- **Settings page**: Related settings tabs (DMARC, DMARC IMAP, Logs, Spam Filter, Quarantine) are hidden when their feature is disabled

#### Feature Toggle — Background Job Guards
- **Runtime feature checks** added to all feature-specific background jobs — disabling a feature immediately stops its related jobs without restart
  - Previously, feature checks only occurred at startup (job registration). Now each job verifies its feature is still enabled at every execution

#### Feature Toggle — Status Page
- **"Feature Off" badge** on background job cards for disabled features

#### Data Purge on Feature Disable
- **Disabling a feature now purges all related data** from the database (with confirmation warning)

#### Quarantine — Rspamd Training Actions
- **Learn Not Spam**: Release a quarantined message and train Rspamd that it is not spam
- **Learn Spam**: Delete a quarantined message and train Rspamd that it is spam

#### Quarantine — Email Detail Modal
- **Full email details view** — click "Details" or the subject line to open a modal with:
  - Header info: Subject, From (Header), Envelope From, Recipients (with type badges), Score, Action
  - Rspamd Symbols table sorted by absolute score impact; score-0 symbols in a collapsed accordion
  - Email content preview (plain text or HTML body)

### Changed

#### Paginated Log Synchronization
- **Full history import** — Postfix and Rspamd logs are now fetched using paginated API calls, importing the entire mailcow log history instead of only the most recent batch
  - Fetches logs in configurable page sizes (`FETCH_COUNT_POSTFIX`, `FETCH_COUNT_RSPAMD`) with offset-based pagination
  - Postfix and Rspamd run in parallel via `asyncio.gather` for faster data population
- **Log discovery via binary-search probing** — Before fetching begins, the system probes the mailcow API at progressively finer positions (100k → 10k → 1k → 100 → 10 → 1) to determine exactly how many logs exist, enabling accurate progress logging (`Page 5/250 (2%)`) and eliminating blind pagination
- **Configurable page limit** (`FETCH_MAX_PAGES`, default: 50) — Safety cap on pages per cycle. When the limit is reached, the current offset is saved and the next cycle resumes from exactly where it left off, ensuring complete ingestion across multiple runs
- **Early stop on catch-up** — If an entire page contains only duplicates (no new logs), fetching stops early instead of scanning remaining pages unnecessarily
- **Batch existence pre-check** — Each page of logs is checked against the database in a single query before insertion, preventing `UniqueViolation` errors without relying on database-level exception handling
- **Blacklist filtering during ingestion** — Logs matching blacklisted email addresses (`BLACKLIST_EMAILS`) are filtered out during import and their related database records are cleaned up

### Fixed

#### GeoIP Error When MaxMind Not Configured
- **`ERROR - Failed to load GeoIP City database` on every startup**: When MaxMind credentials are not configured, stale or empty `.mmdb` files in the data directory caused repeated ERROR-level log messages. The system now checks that database files are non-empty before attempting to load them, downgrades the message to DEBUG level, and marks GeoIP as unavailable so it does not retry

#### Mailbox Stats — Case-Insensitive Email Matching
- **Alias/mailbox message counts ignored letter case**: If an alias was stored as `test@domain.com` but a message was sent from `TEST@domain.com`, it would not be counted in the mailbox statistics. All sender/recipient comparisons in the mailbox stats module now use case-insensitive matching

#### Mailbox Stats — Query Performance Issue
- **Page took minutes to load and froze on search**: Message counting was done individually for each mailbox and alias, causing hundreds of database queries per page load. Now all counts are calculated in bulk using just 2 queries total, making the page load in seconds

#### Messages — Incorrect Timestamp Displayed
- **All messages showed the same date/time**: The messages page displayed `last_seen` (when the system processed the correlation) instead of `first_seen` (the actual email timestamp from Rspamd). This caused all messages imported in the same batch to show identical times. Now displays the real email time and sorts by it

### Technical

#### New Configuration Settings
| Setting | Default | Description |
|---------|---------|-------------|
| `DISABLED_FEATURES` | `""` (empty) | Comma-separated list of features to disable. Valid values: `netfilter`, `queue`, `quarantine`, `spam-filter`, `domains`, `dmarc`, `mailbox-stats`, `logs`, `blacklist` |
| `FETCH_MAX_PAGES` | `50` | Maximum number of pages to fetch per cycle for Postfix/Rspamd (safety limit to prevent infinite loops) |

#### API Changes
- `GET /api/info` now includes `disabled_features` array in the response — lists all currently disabled feature IDs
- `GET /api/settings/info` background jobs include `feature_disabled: true` for jobs whose feature is turned off
- `POST /api/settings/purge-feature-data` — new endpoint to delete all database data for a disabled feature (body: `{ "feature": "<id>" }`)

#### New API Endpoints
```
POST /api/quarantine/learnham          - Release & train as not spam (requires RW API key)
POST /api/quarantine/learnspam         - Delete & train as spam (requires RW API key)
GET  /api/quarantine/{id}/details      - Get full quarantine item details (proxied from mailcow)
```

---

## [2.5.0] - 2026-04-23

### Added

#### Quarantine Auto-Rules
- **Auto-release or delete quarantined emails** based on user-defined rules
  - Match by Sender, Sender Domain, Recipient, or Subject — using Exact Match, Contains, or Regex
  - Actions: Release (deliver to inbox) or Delete (permanently remove)
  - Delete rules always take priority over Release (acl-style deny/allow)
  - Per-rule Enable/Disable toggle, dry-run testing, and full action history log
  - Safety limit: max actions per run (default: 50)
- **Inline rule creation** from quarantine items — "Rule" button pre-fills sender, recipient, subject
- **New "Quarantine" tab in Settings** and background job on Status page

#### Spam Filter — Rspamd Maps Editor
- **Direct editor for all 13 Rspamd map files** — sender/recipient deny/allow lists, bad words, fishy TLDs, and more
  - Built-in **Regex Wizard** for generating patterns without regex knowledge
  - **Validate** button to check regex syntax before saving
  - Read-only mode when `MAILCOW_API_KEY_RW` is not configured

#### Spam Filter — Email Suppression & Deferred Queue Cleanup
- **Automatic email suppression** — block outgoing emails to recipients that bounce
  - **Hard bounces (5.x.x)**: Detected from Postfix logs, recipients suppressed immediately
  - **Deferred queue cleanup**: Scans the live mail queue every 5 min for emails stuck longer than threshold (default: 60 min) — deletes from queue and suppresses. Replaces log-based soft bounce detection for reliability on busy servers
  - **Progressive blocking**: Each repeat bounce extends suppression (base × bounce count, capped at max)
  - **Immediate Rspamd sync**: Suppressions pushed to Rspamd right away
  - Manual management, import/export CSV, domain regex, permanent or timed blocks, quick-extend buttons
- **"Suppress" button on Queue page** — quick-add recipient to suppression list
- **Background jobs** on Status page: Detect Suppressions, Cleanup Deferred Queue, Sync to Rspamd, Expire Suppressions
- **Spam Filter settings** grouped into clear sections: Hard Bounces, Soft Bounces, Deferred Queue Cleanup, Block Duration, Whitelist

#### MaxMind GeoIP — Robust Initialization & Setup UX
- **Eager-load at startup**, database integrity validation, auto-recovery of corrupt databases
- **Setup Modal** when credentials are configured: credential check → download with progress bar → integrity validation
- **Health badges in settings**: License, DB Health, combined City + ASN info

#### Documentation
- **New `Spam_Filter.md` help page** — Suppressions and Rspamd Maps user guide
- **New `Quarantine.md` help page** — Auto-Rules guide with match modes, quick-fill, and dry-run testing

### Changed
- **Adjusted page width** to `max-w-[1400px]` for better readability on wide screens

### Security
- **Upgraded `python-dotenv` ≥1.2.2** — fixes symlink-following vulnerability

### Technical

#### New Configuration Settings
| Setting | Default | Description |
|---------|---------|-------------|
| `QUARANTINE_RULES_MAX_ACTIONS` | `50` | Max emails to release/delete per scheduler run |
| `QUARANTINE_RULES_INTERVAL` | `5` | Minutes between rule processing runs |
| `QUARANTINE_RULES_LOG_RETENTION_DAYS` | `30` | Days to keep action history |
| `SUPPRESSION_ENABLED` | `false` | Enable the suppression system |
| `SUPPRESSION_AUTO_DETECT` | `true` | Auto-detect hard bounces from Postfix logs |
| `SUPPRESSION_RSPAMD_SYNC` | `true` | Auto-sync suppression list to Rspamd |
| `SUPPRESSION_WHITELIST_DOMAINS` | `""` | Domains that should never be suppressed |
| `SUPPRESSION_HARD_BOUNCE_ACTION` | `suppress` | Hard bounce action: suppress or ignore |
| `SUPPRESSION_SOFT_BOUNCE_ACTION` | `count` | Soft bounce action: suppress, count, or ignore |
| `SUPPRESSION_SOFT_BOUNCE_THRESHOLD` | `3` | Soft bounces before suppression (when action=count) |
| `SUPPRESSION_BASE_EXPIRY_DAYS` | `7` | Base block duration in days (× bounce count) |
| `SUPPRESSION_MAX_EXPIRY_DAYS` | `90` | Maximum block duration cap |
| `QUEUE_CLEANUP_ENABLED` | `true` | Auto-delete stuck deferred emails from queue |
| `QUEUE_CLEANUP_THRESHOLD_MINUTES` | `60` | Minutes before a stuck deferred email is deleted |

#### New API Endpoints
```
GET    /api/quarantine/rules                - List all quarantine rules
POST   /api/quarantine/rules                - Create a new rule
PUT    /api/quarantine/rules/{id}           - Update a rule
DELETE /api/quarantine/rules/{id}           - Delete a rule
PUT    /api/quarantine/rules/{id}/toggle    - Enable/disable a rule
POST   /api/quarantine/rules/test           - Dry-run test all rules against current quarantine
GET    /api/quarantine/rules/logs           - Get action history (paginated)

GET    /api/suppressions                    - List suppressions (paginated, searchable, filterable)
GET    /api/suppressions/stats              - Suppression statistics summary
GET    /api/suppressions/config             - Suppression feature configuration
POST   /api/suppressions                    - Create a suppression (email or domain, permanent or timed)
PUT    /api/suppressions/{id}               - Update suppression (notes, expiry, permanent toggle)
DELETE /api/suppressions/{id}               - Delete a suppression permanently
POST   /api/suppressions/import             - Bulk import from CSV
GET    /api/suppressions/export             - Export all suppressions as CSV
POST   /api/suppressions/sync              - Manual sync to Rspamd

GET    /api/rspamd/config                   - Check Rspamd configuration status
GET    /api/rspamd/maps                     - List all available Rspamd maps
GET    /api/rspamd/maps/{filename}          - Read a specific Rspamd map file
PUT    /api/rspamd/maps/{filename}          - Update a Rspamd map file (requires RW key)
POST   /api/rspamd/validate                - Validate regex patterns

GET    /api/settings/geoip/status           - Detailed GeoIP status (license, DB health, job status)
POST   /api/settings/geoip/download         - Trigger GeoIP database download in background
POST   /api/settings/geoip/validate         - Validate GeoIP database integrity (test IP lookups)
```

---

## [2.4.0] - 2026-04-16

### Added

#### Live Log Viewer
- **New "Logs" page** — live terminal style log viewer for all mailcow services
  - **10 mailcow services supported**: Postfix, Dovecot, SOGo, Netfilter, Ratelimited, Rspamd, Watchdog, ACME, API, Autodiscover
  - **Real-time updates via WebSocket** — new log entries pushed instantly from the server, no polling
  - **Terminal-style dark output** with color-coded log lines (errors red, warnings yellow, success green)
  - **Service sidebar** with entry count badges and quick filter
  - **Postfix Smart Filters** — one-click filter chips for common issues: Postscreen, NOQUEUE Reject, DNSBL Block, Pregreet, Sender/Recipient Restrictions, Relay Denied, Connections
  - **Full-text search** across log messages with highlighted results
  - **Controls**: Pause/Resume, Auto-scroll, Font size selector, Word wrap toggle, Clear display
  - **Status bar**: WebSocket connection indicator (green/red/yellow), entry count, last update time
  - **Timezone-aware timestamps** — dates formatted consistently with the rest of the app (`DD.MM.YYYY, HH:mm:ss`)
- **Date Range Analysis** — full forensic log retrieval by date range
  - **Date Range Picker** with From/To datetime inputs and quick presets (1h, 6h, 24h, 48h)
  - **Infinite scroll pagination** — automatically loads older pages when scrolling up
  - **Status bar indicators** — shows `Loaded X of Y entries` for data availability feedback
- **Live Mode toggle** — dedicated Live button next to Pause with visual active state

#### Background Raw Logs Worker
- **Separate `AsyncIOScheduler` instance** — completely independent from the main scheduler, ensuring log ingestion never impacts existing correlation processing
- **Sequential API fetching** — services fetched one at a time to minimize mailcow API load
- **Pre-check hash deduplication** — queries existing SHA-256 hashes before inserting, preventing duplicate entries without generating database errors
- **Automatic cleanup** — daily job at 3:00 AM removes entries older than retention period
- **Raw JSON storage** — full API response stored as-is in JSONB, frontend defines display templates per service
- **Configurable per-service selection** — users choose which services to collect via checkbox UI in Settings page
- **Graceful handling of unavailable services** — services returning dict/error responses are silently skipped

#### Settings — Logs Tab
- **New "Logs" tab in Settings**
- **Checkbox-based service selection** — choose which mailcow services to collect logs from via checkboxes

#### Status Page — Categorized Background Jobs
- **Background jobs grouped by category** with section headers and icons:

#### New Configuration Settings
| Setting | Default | Description |
|---------|---------|-------------|
| `RAW_LOGS_ENABLED` | `true` | Enable/disable raw log collection |
| `RAW_LOGS_FETCH_INTERVAL` | `20` | Seconds between fetch cycles |
| `RAW_LOGS_FETCH_COUNT` | `1000` | Logs per service per cycle |
| `RAW_LOGS_RETENTION_DAYS` | `2` | Days before auto-cleanup (48 hours) |
| `RAW_LOGS_SERVICES` | `all` | Comma-separated list, or `all` for all 10 services |

#### Quarantine Management Actions
- **Release and delete quarantined emails directly from the UI**: The Quarantine page now supports managing quarantined messages when a Read-Write API key (`MAILCOW_API_KEY_RW`) is configured
  - **Per-item actions**: Each quarantine entry shows "Release" and "Delete" buttons
  - **Bulk actions**
  - **Release All / Delete All**: Toolbar buttons to release or delete all visible quarantine items with confirmation
  - When no Read-Write API key is configured, the quarantine page remains read-only (no buttons or checkboxes shown)

#### Mail Queue Management Actions
- **Manage mail queue items directly from the UI**: The Queue page now supports managing queued messages when a Read-Write API key (`MAILCOW_API_KEY_RW`) is configured
  - **Per-item actions**: Each queue entry shows "Retry" (re-attempt delivery), "Hold"/"Unhold" (context-aware), and "Delete" buttons
  - **Bulk actions**
  - Delete and bulk actions require a confirmation dialog
  - **Queue status badge**: Each item displays a color-coded status badge showing the queue name (active=green, deferred=orange, hold=yellow, bounce/corrupt=red, incoming=blue)
  - When no Read-Write API key is configured, the queue page remains read-only

### Fixed

#### Basic Auth Lockout Prevention
- **Credential verification before enabling Basic Auth from UI**: When toggling Basic Auth ON and clicking Save, a **verification modal** now appears asking the user to type their username and password
  - Credentials are validated both **client-side** and **server-side** (timing-safe comparison)
  - Enabling Basic Auth without a password configured is now blocked with a clear error message
- **Clearing password while Basic Auth is enabled is now blocked**: The server now returns `400 Bad Request` if the password is being cleared while Basic Auth is enabled

#### Read-Write API Key Exposure
- **`MAILCOW_API_KEY_RW` now masked in API responses**: The Read-Write API key was not included in the sensitive keys list. It is now masked with `********` like all other sensitive fields

#### Postfix Log Import Crash on Duplicate Key
- **`duplicate key value violates unique constraint "uq_postfix_log"` causing batch loss**: Fixed by using SAVEPOINT pattern so a single failed log insertion does not roll back the entire batch

### Technical

#### New API Endpoints
```
GET  /api/raw-logs/services              - List enabled services with metadata and entry counts
GET  /api/raw-logs/{service}             - Query stored logs (paginated, searchable, filterable)
GET  /api/raw-logs/{service}/smart-filters - Get smart filter definitions for a service
GET  /api/raw-logs/worker-status         - Worker health and job status
WS   /ws/raw-logs?service={service}      - WebSocket endpoint for real-time log streaming
GET  /api/rw-status                      - Check if Read-Write API key is configured
POST /api/quarantine/release             - Release quarantined messages (requires RW API key)
POST /api/quarantine/delete              - Delete quarantined messages (requires RW API key)
POST /api/queue/action                   - Perform queue action: deliver, hold, unhold, flush, super_delete
POST /api/queue/delete                   - Delete mail queue items (requires RW API key)
```

#### Settings API Changes
- `PUT /api/settings`: When `basic_auth_enabled` is being set to `true`, the request body must now include `verify_username` and `verify_password` fields matching the configured credentials

## [2.3.3] - 2026-03-31

### Added

#### Click-to-Copy for Important Data
- **Click-to-copy on key data fields across the application**: Hovering over copyable values reveals a small clipboard icon; clicking copies the value to clipboard with visual feedback (checkmark animation) and a "Copied!" toast notification

#### Date Range Filter on Messages Page
- **Date range picker for filtering messages by time period**: Same dropdown picker pattern as the Mailbox Statistics page
  - **Quick Select presets**: All Time (default), Today, 7 Days, 30 Days, 90 Days
  - **Custom Range**: Manual From/To date picker with validation

#### Security Events Chart by Country
- **Stacked horizontal bar chart** on the Security page showing ban, warning, and unban events grouped by country

#### Fail2Ban Settings & Editing
- **Fail2Ban configuration viewer on Security page**: Two new collapsible panels display the current Fail2Ban configuration fetched live from the mailcow API
  - **Fail2ban Settings**
  - **Fail2ban IP Lists**
  - Settings are fetched once per session and cached in the frontend
  - Both panels are collapsed by default to keep the Security page clean
- **Fail2Ban settings editing**: When a Read-Write API key is configured, users can edit Fail2Ban settings and IP lists directly from the UI
  - Fields start **disabled** — an "Edit Settings" / "Edit IP Lists" button must be clicked first to prevent accidental changes
  - Save sends all parameters to mailcow's `POST /api/v1/edit/fail2ban` endpoint
  - Warning displayed when no Read-Write API key is configured

#### Read-Write API Key (Dual-Key Architecture)
- **New optional `MAILCOW_API_KEY_RW` environment variable** for write operations (editing Fail2Ban, future edit features)
  - The existing `MAILCOW_API_KEY` remains read-only and is used for all data retrieval
  - Write operations require the separate Read-Write key for security separation
  - If no RW key is configured, edit controls are disabled in the UI

#### Settings Improvements
- **Default value comparison**: Settings fields now show whether they differ from their default value
  - Fields changed from default get an **amber border** highlight
  - **"Reset to default (value)"** button appears on changed fields, showing what the default is
  - **"Clear"** button appears on user-specific fields (credentials, connection details, feature toggles) that have a value
  - User-specific settings (auth, SMTP, IMAP, OAuth2 credentials, etc.) show plain "Clear" instead of "Reset to default" since their values are inherently per-deployment
- **Settings field clearing fixed**: Sensitive fields (API keys, passwords) can now be properly cleared — previously, clearing a field was silently ignored

### Technical

#### New API Endpoints
```
GET  /api/fail2ban           - Get Fail2Ban configuration from mailcow (real-time proxy)
POST /api/fail2ban           - Update Fail2Ban configuration (requires RW API key)
GET  /api/fail2ban/rw-status - Check if Read-Write API key is configured
```

#### Settings API Changes
- `GET /api/settings` and `GET /api/settings/info` now include `default_config` in the response — a map of each editable key to its default value (or `null` for required fields with no default)
- `PUT /api/settings` now uses `********` as the "unchanged" sentinel for sensitive keys; empty string properly clears the value

---

## [2.3.2] - 2026-03-25

### Added

#### DNS-over-HTTPS (DoH) Fallback
- **Automatic DoH fallback when UDP port 53 is blocked**: Some VPS providers block outgoing traffic on UDP port 53, preventing DNS record validation (SPF, DKIM, DMARC) and blacklist checks from working
  - DNS queries now try traditional UDP resolvers first (fast path, no change for most users)
  - If all UDP resolvers fail (timeout/blocked), automatically falls back to DNS-over-HTTPS (DoH) via Cloudflare and Google on port 443
  - Applies to all DNS operations: domain DNS validation, blacklist checking, and hostname resolution
  - No configuration needed — fallback is fully automatic

#### Docker Data Directory Permissions Auto-Fix
- **Automatic permission fix for bind-mounted data directory**: When Docker runs as root, the host `./data` directory is created with root ownership, preventing the application (running as UID 1000) from writing to it
  - New `entrypoint.sh` script detects if the container is running as root
  - If root: automatically fix host directory permissions
  - If non-root: starts the application directly without any permission changes
  - No user action required — the fix is built into the image

### Fixed

#### APP_PORT Ignored After Importing Settings to Database
- **Port misconfiguration after .env import**: When using "Import from ENV" to migrate settings to the database, `APP_PORT` was incorrectly imported as an editable setting
  - `APP_PORT` is a Docker-level setting controlling the host port mapping in `docker-compose.yml`, not an application-level setting
  - After removing `APP_PORT` from `.env` (since it was "migrated" to DB), Docker Compose defaulted to port 8080, while the UI/DB still showed the configured port (e.g. 8083)
  - `app_port` is now excluded from editable settings — it remains an ENV/Docker-only setting

### Changed

#### ENV Variables Now Override Database Settings (Lockout Prevention)
- **Settings priority inverted**: ENV variables now always take precedence over database-stored values (new order: Default → DB → ENV)
  - Previously, DB overrode ENV, meaning a configuration mistake in the UI (e.g., wrong OIDC URL, bad auth password) could lock users out with no way to fix it except editing the database directly
  - Now, setting a value in `.env` / `docker-compose.yml` always overrides the DB value, acting as an "escape hatch" for lockout recovery
  - Fields controlled by ENV are marked with a 🔒 lock icon in the Settings UI
  - DB values are still saved and used as fallback when the ENV variable is removed

---

## [2.3.1] - 2026-03-20

### Fixed

#### Critical Security Fix: Basic Auth Credential Bypass
- **Authentication bypass when using `BASIC_AUTH_ENABLED`**: Fixed a critical vulnerability where `BASIC_AUTH_ENABLED=true` accepted **any username and password**
  - Root cause: `verify_credentials()` checked the deprecated `auth_enabled` field (always `false`) instead of `is_basic_auth_enabled`
  - When only `BASIC_AUTH_ENABLED=true` was set (without the deprecated `AUTH_ENABLED`), credential verification was completely skipped
  - Both `BASIC_AUTH_ENABLED` and legacy `AUTH_ENABLED` now work correctly
  - **All users using `BASIC_AUTH_ENABLED=true` should update immediately**

#### Settings Persistence After Restart
- **Settings saved via UI were lost on restart**: Database-stored settings were not loaded during application startup
  - Startup log messages now show effective configuration values (after DB overrides are applied)

#### ENV Conflict Warning False Positives
- **"This value differs from ENV" warning shown incorrectly**: Warning appeared for settings that differed from defaults, even when no ENV variable was explicitly set
  - Warning now only appears when an ENV variable is explicitly set AND differs from the DB value

#### OAuth2 / Service Config Not Working from UI
- **OAuth2, SMTP, and other services ignored UI settings**: Singleton service instances (`OAuth2Client`, `MailcowAPI`) captured settings by value at import time instead of reading dynamically
  - Service configs are now reloaded after settings save, import-from-env, and on startup

#### Health Endpoint Auth Status
- Fixed `/api/health` reporting incorrect authentication status by using the deprecated `auth_enabled` field instead of the actual `is_authentication_enabled` property

---

## [2.3.0] - 2026-03-19

### Added

#### Settings Management via Web UI
- Added settings editor accessible from Settings page (controlled by `SETTINGS_EDIT_VIA_UI_ENABLED=true`)
- Settings organized into tabs: Mailcow, Fetch, Correlation, Application, Blacklist, Authentication, OAuth2, SMTP, Alerts, DMARC, DMARC IMAP, MaxMind
- Settings stored in database override ENV variables
- Migration tool to import current ENV configuration to database
- Visual warnings for settings where ENV differs from DB

#### SSL Verification Toggle for mailcow API
- **Development Environment Support**: Added `MAILCOW_API_VERIFY_SSL` configuration option to allow connections to mailcow API with self-signed SSL certificates
  - Default: `true` (SSL verification enabled for security)
  - Set to `false` for development environments with self-signed certificates
  - All API calls to mailcow now use consistent SSL verification settings
  - Centralized API client ensures all requests use the same configuration

#### DMARC Record Status and Settings on DMARC Domain Page
- **Domain overview**: On the DMARC tab, when viewing a domain (e.g. after clicking a domain), a **DMARC Record** card now shows the current DNS record status and settings
  - **Parsed settings**: Policy, Subdomain policy, Aggregate report URIs (rua), Forensic report URIs (ruf), DKIM/SPF alignment, Percentage, Failure reporting options (only present tags shown)

#### DMARC Reports Automatic Cleanup
- **Scheduled retention cleanup**: Old DMARC and TLS reports are now automatically deleted based on `DMARC_RETENTION_DAYS` (default: 60 days)

#### Blacklist Notifications – Cleared and Improved
- **Cleared notification**: Email alert when all monitored hosts are no longer on any (actionable) blacklists (previously at least one was listed)
- **Improved notification**: Email alert when the number of listed hosts decreases (e.g. from 3 to 2), with subject "Blacklist Improved – X → Y Host(s) Listed" and list of hosts still listed

#### Alias Domains Support for Mail Direction
- **mailcow alias-domain API**: Sync of alias domains from `/api/v1/get/alias-domain/all` so that emails sent from alias domains are classified correctly
- **Direction fallback**: When Rspamd reports inbound (e.g. user unknown), direction is reclassified to outbound if the sender domain is local (including alias) and at least one recipient is external

### Fixed

#### Alias Domain Mail Shown as Inbound
- **Direction classification**: Emails sent from an alias domain (subdomain configured as alias of the main domain) toward the Internet were incorrectly shown as "inbound" in logs. They are now correctly shown as "outbound" by including alias domains in the local domains cache and applying a sender/recipient fallback when Rspamd does not set MAILCOW_AUTH or user for alias-domain sends.

#### DMARC IMAP Sync Application Freezing
- **Connection Timeout and Thread Pool**: Fixed issue where the application would freeze during IMAP connection attempts
  - IMAP sync operations now run in a thread pool executor to prevent blocking the event loop
  - Improved error messages with detailed host and port information for easier troubleshooting
  - Connection errors are now handled gracefully without crashing the application

#### Basic Auth Login with Wrong Credentials
- **Login validation**: Fixed issue where entering incorrect username or password did not show an error and gave the illusion of successful login
  - Login form now calls `GET /api/auth/verify` (protected endpoint) instead of `/api/info` (public) to validate credentials
  - Invalid credentials now return 401 and display "Invalid username or password" on the login page
  - Credentials and password field are cleared on failure

### Technical

#### New Environment Variables
- `MAILCOW_API_VERIFY_SSL` - Control SSL certificate verification for mailcow API connections (default: `true`)
  - Set to `false` for development environments with self-signed certificates
  - All mailcow API requests respect this setting
- `SETTINGS_EDIT_VIA_UI_ENABLED` - Enable settings editor in UI (default: `false`)
  - Set to `true` to enable settings editor in UI
  - Set to `false` to disable settings editor in UI

---

## [2.2.5] - 2026-02-15

### Added

#### OAuth2/OIDC Authentication Support
- **Generic OAuth2/OIDC Integration**: Complete OAuth2/OIDC authentication support for any standard identity provider
  - Works with Authentik, Mailcow, Keycloak, Google, Microsoft Azure AD, Auth0, and any OAuth2/OIDC provider
  - Supports both OIDC Discovery (automatic endpoint discovery) and manual endpoint configuration
  - Provider-agnostic implementation - no provider-specific code required
  - Dual authentication methods: Both Basic Auth and OAuth2 can be enabled simultaneously
  - Secure session management with HTTP-only cookies
  - **See [OAuth2 Configuration Guide](./documentation/OAuth2_Configuration.md) for detailed setup instructions**

#### mailcow Update Indicator
- **Footer Update Badge**: Added a distinct "Update Available" badge in the footer for Mailcow server updates.
  - Complements the existing header icon.
  - Clickable to view the full changelog in a modal.

#### Live Container Logs
- **Terminal Viewer**: Added a terminal icon `(>_)` in the footer to view application logs directly from the UI.
- **Live Updates**: Logs modal automatically refreshes every 2 seconds for real-time monitoring.
- **Auto-Scroll**: Smart scrolling logic keeps view at the bottom during updates unless user scrolls up.

### Changed

#### Authentication Configuration
- **Simplified Authentication Flags**: Removed `AUTH_METHOD` configuration option
  - Authentication method now determined automatically by enabled flags
  - `BASIC_AUTH_ENABLED=true` enables Basic Auth
  - `OAUTH2_ENABLED=true` enables OAuth2
  - Both can be enabled simultaneously for dual authentication
  - `AUTH_ENABLED` still supported for backward compatibility (deprecated)

- **Login Page Enhancement**: Dynamic authentication method display
  - OAuth2 login button appears when OAuth2 is enabled
  - Basic Auth form appears when Basic Auth is enabled
  - "OR" separator only shown when both methods are available
  - Provider name dynamically displayed on OAuth2 button

#### GDPR Compliance
- **Local Resource Loading**: All external JavaScript and CSS resources now loaded from local server
  - Removed all CDN dependencies (Tailwind CSS, Marked.js, Chart.js, GitHub Markdown CSS)
  - All libraries now served from `/static/assets/libs/` directory
  - Application is now GDPR compliant with no external resource requests
  - No data transfer to third-party CDN services (jsdelivr, cdnjs, etc.)

### Fixed

#### Container Status Counting
- **Stopped Containers Not Counted**: Fixed issue where stopped containers were not being counted in the "Stopped" total on the Status page
  - mailcow API only returns active containers, so stopped containers don't appear in the response
  - Implemented database cache system (`known_containers` table) to track all containers that have been seen
  - Containers are automatically added to cache when first seen in API response
  - Stopped containers (known but not in API response) are now correctly identified and counted as "Stopped"
  - Ensures accurate container counts even when containers are completely stopped

#### IP Blacklist Monitor
- **Spamhaus DNS Query Blocking**: Fixed issue where Spamhaus was blocking DNS queries, causing incorrect "Clean" status when IPs were actually listed on blacklists

#### Domain DNS Checks
- **DNS Reliability**: Added DNS fallback system for all domain DNS validation checks (SPF, DKIM, DMARC) to prevent false negatives due to DNS server failures

### Technical

#### New API Endpoints
```
GET  /api/auth/login          - Initiate OAuth2 login flow
GET  /api/auth/callback       - Handle OAuth2 callback from provider
GET  /api/auth/logout         - Logout and clear session
GET  /api/auth/status         - Check authentication status
GET  /api/auth/provider-info  - Get provider configuration for frontend
```

#### New Environment Variables
- OAuth2/OIDC configuration variables (see `env.example` and [OAuth2 Configuration Guide](./documentation/OAuth2_Configuration.md))
- `BASIC_AUTH_ENABLED` - New flag for Basic Auth (replaces deprecated `AUTH_ENABLED`)

---

## [2.2.0] - 2026-01-28

### Added

#### Weekly Server Summary Report
- **Automated Weekly Email Report**: Comprehensive server status report sent every Friday
  - **System Health**: Mailbox/Alias/Domain counts, Storage usage, Queue & Quarantine stats
  - **Traffic Overview**: Total Sent/Received messages, Failure rates with visual severity indicators
  - **Blacklist Status**: Current status of all monitored hosts (shows detailed RBLs if listed)
  - **DNS Security**: Alerts for domains with critical SPF/DKIM/DMARC configuration errors
  - **Problem Areas**: "Top 5 Worst Mailboxes" table identifying accounts with high failure rates
  - Configurable via `ENABLE_WEEKLY_SUMMARY` (default: true) and `ADMIN_EMAIL`

#### IP Blacklist Monitor
- **DNS Blacklist Checking**: New feature to check mail server IP against ~50 popular DNSBLs
  - Real-time checking against major blacklists: Spamhaus ZEN/SBL/XBL/PBL, Barracuda, SpamCop, SORBS, UCEPROTECT, and more
  - Status page section with summary cards (Server IP, Status, Listed Count, Last Check)
  - Expandable list showing all 50+ blacklist check results
  - "Check Now" button for manual refresh
  - Dashboard summary card for quick status overview

- **Automated Daily Checks**: Background scheduler runs daily at 5:00 AM
  - Results cached for 24 hours to prevent excessive DNS queries
  - Startup check runs 60 seconds after application start
  - Job status visible in Background Jobs section on Status page

- **Email Notifications**: Automatic alerts when server is listed on blacklists
  - Sends detailed HTML email with list of blacklists where server is listed
  - Includes lookup links for each blacklist
  - Configurable via `BLACKLIST_ALERT_EMAIL` (falls back to `ADMIN_EMAIL`)

#### DMARC Reports Management
- **Reports Management Modal**: New popup to view and manage all DMARC and TLS reports
  - Clickable "Manage Reports" link below the domains table
  - Mobile-responsive card layout for smaller screens
  - Color-coded type badges (blue for DMARC, green for TLS)

- **Report Deletion**: Optional ability to delete individual reports
  - Controlled by `DMARC_ALLOW_REPORT_DELETE` environment variable (default: false)
  - When enabled, delete button appears for each report
  - Confirmation dialog before deletion
  - Cascading delete removes associated records (DMARCRecord/TLSReportPolicy)
  - Automatically clears DMARC cache after deletion
  - Refreshes both modal and domains list after successful deletion

### Changes

#### Background Jobs Improvements
- **Manual Job Execution**: Added "Run Now" buttons to each background job card
  - Allows manually triggering any of the 13 background jobs
  - Displays loading state and success/warning toast notifications
  - Toasts now show human-readable job names (e.g. "Alias Statistics")

- **UI Updates**:
  - Wrapped "Background Jobs" section in a collapsible accordion (closed by default) to save space

### Fixed

#### SPF Validation
- **Recursive Redirect Support**: Added full support for SPF `redirect=` mechanism
  - Now correctly follows redirects to target domains
  - Recursively validates IP authorization against the redirected policy

#### DKIM Validation
- **Flexible Tag Parsing**: Improved DKIM record normalization
  - Now correctly handles spaces between tags (e.g., `v=DKIM1; k=rsa` vs `v=DKIM1;k=rsa`)
  - Prevents false negatives when DNS providers add optional whitespace

#### Mailbox Stats
- **Rate Limit Display**: Fixed issue where Rate Limit was displaying as "None" even when configured
  - Adjusted backend ingestion to correctly parse nested Rate Limit objects from Mailcow API response

#### General
- **Naming Consistency**: Renamed "Mailcow" to "mailcow" across the application to match the official product name
  - Updated frontend interface labels and logs
  - Updated backend logs, API descriptions, and configuration fields
  - Updated documentation and README

- **Email Subject Quote Display**: Fixed escaped quotes (`\"`) appearing in email subjects
  - Subjects with double quotes now display correctly without backslashes

- **Job Status Persistence**: Fixed issue where jobs (like `expire_correlations`, `cleanup_logs`) were getting stuck in "running" state if no items were processed.

- **Spam Alias Logic Support**: Enhanced log parsing to correctly handle emails delivered to spam aliases (e.g., `spam@localhost`)
  - Parses `orig_to` field from Postfix logs to identify the real recipient
  - Detects deliveries to `rspamd-pipe-spam` command
  - Marks email status as `SPAM` instead of `CLEAN/Delivered` when routed to spam alias
  - Correctly associates the log with the original recipient

- **Rspamd SPAM_TRAP Detection**: Added support for `SPAM_TRAP` symbol in Rspamd logs
  - Automatically marks emails as `SPAM` if the `SPAM_TRAP` symbol is present in the Rspamd result
  - Updates both the Rspamd log record and the associated correlation status

### Technical

#### New API Endpoints
```
GET    /api/dmarc/reports/config  - Get report management configuration
GET    /api/dmarc/reports/all     - Get all DMARC and TLS reports
DELETE /api/dmarc/reports/{type}/{id} - Delete a specific report
GET /api/blacklist/check        - Get blacklist check results (uses cache)
GET /api/blacklist/check?force=true - Force new check ignoring cache
GET /api/blacklist/config       - Get blacklist configuration
GET /api/blacklist/summary      - Get compact summary for dashboard
POST /api/settings/jobs/{job_name}/run

#### New Environment Variables
- `DMARC_ALLOW_REPORT_DELETE`: Enable/disable report deletion from UI (default: false)
- `BLACKLIST_ALERT_EMAIL`: Email address for blacklist alerts (optional, uses `ADMIN_EMAIL` if not set)
- `ENABLE_WEEKLY_SUMMARY`: Enable/disable weekly server summary report (default: true)

---

## [2.1.2] - 2026-01-20

### Added

#### Mailbox Statistics Page
- **Complete Mailbox Statistics Feature**: New page showing per-mailbox message statistics
  - Summary cards: Total Sent, Received, Failed, and Failure Rate
  - Accordion-style mailbox list with expandable details
  - Message counts aggregated from MessageCorrelation table (not Mailcow API)
  - Per-alias message statistics with sent/received/failed counts
  - Combined totals (mailbox + all its aliases)

- **Clickable Statistics Links**: All stat cards and alias table cells are clickable
  - Click on any stat (Sent, Received, Internal, Delivered, Deferred, Bounced, Rejected) to navigate to Messages page
  - Search automatically pre-filled with the mailbox/alias email address

- **Mailbox Details Display (Domains-style)**:
  - Quota usage with percentage
  - Messages in mailbox count
  - Last IMAP/SMTP/POP3 login times
  - Created and Modified dates
  - Rate limiting settings (value/frame)
  - Access permissions indicators: IMAP, POP3, SMTP, Sieve, SOGo, TLS Enforce
  - Color-coded status dots (green=enabled, red=disabled)

- **Filtering & Search**:
  - **Date Range Picker with Presets**:
    - Quick select preset buttons: Today, 7 Days, 30 Days, 90 Days
    - Custom date range with From/To date inputs
  - Domain filter dropdown
  - Search by mailbox username, name, or alias address
  - "Active Only" checkbox (default: checked)
  - "Hide Zero Activity" checkbox (default: checked) - filters mailboxes and aliases with no messages
  - Sort by: Sent, Received, Failure Rate, Quota Used, Username

- **Pagination**: 50 mailboxes per page with navigation controls

#### Background Jobs
- **Mailbox Statistics Job**: Fetches mailbox data from Mailcow API every 5 minutes
  - Syncs quota, messages, login times, rate limits, and attributes
  - Marks deleted mailboxes as inactive (preserves historical data)
  
- **Alias Statistics Job**: Fetches alias data from Mailcow API every 5 minutes
  - Links aliases to their target mailboxes
  - Marks deleted aliases as inactive (preserves historical data)

#### SMTP Relay Mode
- **No-Authentication SMTP Support**: New option for sending emails through local relay servers without credentials
  - Enable via `SMTP_RELAY_MODE=true` in environment variables
  - When enabled, `SMTP_USER` and `SMTP_PASSWORD` are not required
  - Useful for local Postfix relay servers, internal mail gateways, or trusted SMTP relays
  - Connection test in Settings page properly handles relay mode authentication bypass

#### Clean URL Routing (History API)
- **Shareable URLs for All Pages**: Implemented History API-based routing for the SPA
  - Direct navigation to any tab via clean URLs (e.g., `/dashboard`, `/messages`, `/dmarc`, `/settings`)
  - Browser Back/Forward buttons now work correctly between pages
  - URLs can be bookmarked and shared

- **DMARC Nested Routes**: Deep linking support for all DMARC views
  - `/dmarc` - Domains list
  - `/dmarc/{domain}` - Domain overview
  - `/dmarc/{domain}/reports` - Daily Reports tab
  - `/dmarc/{domain}/sources` - Source IPs tab
  - `/dmarc/{domain}/tls` - TLS Reports tab
  - `/dmarc/{domain}/report/{date}` - Specific daily report details
  - `/dmarc/{domain}/source/{ip}` - Specific source IP details

- **Removed Internal Back Button**: DMARC section no longer uses custom back button
  - Users now use browser's native Back button
  - Cleaner UI without duplicate navigation controls

#### TLS-RPT (TLS Reporting) Support
- **Complete TLS-RPT Implementation**: Full support for TLS aggregate reports (RFC 8460)
  - TLS-RPT parser for JSON reports (gzip compressed)
  - Database models for TLS reports and policies
  - IMAP auto-import support for TLS-RPT emails
  - Manual upload support for TLS-RPT files

- **TLS Reports Tab in DMARC Page**:
  - New "TLS Reports" sub-tab alongside Daily Reports and Source IPs
  - Daily aggregated view showing reports grouped by date
  - Success rate with color-coded progress bars (green ≥95%, yellow ≥80%, red <80%)
  - Provider breakdown with session counts

- **TLS Report Details View**:
  - Click any daily report to see detailed breakdown
  - Stats cards: Sessions, Success Rate, Successful, Failed
  - Providers table with per-provider success rates

- **TLS in Domain List**:
  - TLS Success Rate column in DMARC domains table
  - TLS report count displayed per domain
  - Domains with only TLS reports (no DMARC) now included in list

#### DMARC Navigation Improvements
- **Breadcrumb Navigation**: Clear path indicator for all DMARC views
  - Shows current location: `domain.com > Daily Reports > Jan 14, 2026`
  - Clickable links to navigate back to any level
  - Displayed below page description

#### Mobile Navigation Hamburger Menu
- **Hamburger Menu for Mobile**: 
  - Replaced horizontal scrolling tabs with a proper hamburger menu on mobile devices

### Fixed

#### DMARC Source IPs - Broken Flag Images
- **Fixed broken flag images when MAXMIND is not configured**: When GeoIP integration is not set up, the Source IPs tab was showing broken images
  - Now displays a generic server icon instead of a broken image when country data is unavailable
  - Flag is completely hidden in source details view when no GeoIP data exists
  - Added `onerror` fallback handlers to gracefully handle missing flag files
  - Improves UX for users who haven't configured MAXMIND integration

#### DMARC Parser
- **DMARC 2.0 XML Namespace Support**: Fixed parsing error for DMARC reports using XML namespaces
  - Reports from GMX and other providers using the new format now parse correctly
  - Parser now tries both namespaced and non-namespaced element lookups

### Improved

#### Backend API Performance
- **In-Memory Caching for Statistics API**: Added 5-minute TTL cache for `/api/mailbox-stats/all` endpoint
  - Cache key generated from all query parameters
  - First request fetches from database, subsequent requests return from cache
  - Cache automatically expires after 5 minutes for fresh data
  - Significantly reduces database load and improves response times

- **In-Memory Caching for DMARC API**: Added 5-minute TTL cache for `/api/dmarc/domains` endpoint
  - Reduces heavy database queries for domain statistics
  - Cache cleared on new report imports

#### DMARC IMAP Auto-Import
- **Batch Processing**: Emails are now processed in configurable batches to prevent memory issues
  - New `DMARC_IMAP_BATCH_SIZE` environment variable (default: 10)
  - Processes emails in chunks, re-searching after each batch
  - Progress logging shows batch number and completion status
  - Prevents application crashes when syncing mailboxes with lots of emails

- **UID-Based Email Handling**: Fixed "Invalid messageset" IMAP errors
  - Changed from sequence numbers to UIDs for all IMAP operations
  - UIDs remain stable even after deleting emails during sync
  - Affects SEARCH, FETCH, STORE operations

- **Flexible DMARC Email Detection**: Now supports more email providers
  - Yahoo and other providers that don't include "Report-ID:" now detected correctly
  - Primary validation is now attachment-based (.xml.gz or .zip files)
  - Accepts: "Report Domain:" only, "Report Domain:" + "Submitter:", or "DMARC" keyword
  
- **Improved Error Reporting in Notifications**: 
  - Error notification emails now show actual error messages
  - Parse failures show: "Failed to parse: filename.xml.gz"
  - Processing errors show: "Error processing filename: exception details"
  - Duplicate reports no longer counted as failures

- **Infinite Loop Prevention**: Fixed sync running endlessly when emails fail validation
  - Added `UNSEEN` filter to search criteria
  - Failed or processed emails are marked as Seen and excluded from next search
  - Prevents re-processing the same emails repeatedly

- **Microsoft Outlook Support**: Fixed DMARC reports from Microsoft not being recognized
  - Now detects DMARC reports by filename pattern (contains `!` separator)
  - Supports filenames like: `enterprise.protection.outlook.com!domain!timestamp!timestamp.xml.gz`

- **Enhanced Attachment Extraction**: More robust attachment detection
  - Now supports plain `.xml` files in addition to `.xml.gz` and `.zip`
  - Falls back to Content-Type `name` parameter when filename header is missing
  - Recognizes attachments by Content-Type: `application/gzip`, `application/zip`, `text/xml`, etc.
  - Added debug logging to help troubleshoot attachment detection issues

#### Domains Page - DKIM View Record
- **DKIM Record Viewer**: Added "View Record" functionality for DKIM, similar to SPF
  - Displays the full DNS record name including selector (e.g., `dkim._domainkey.example.com`)
  - Shows the DKIM public key record value
  - Helps users identify exactly which DNS record to configure

### Technical

#### New API Endpoints
```
GET  /api/mailbox-stats/summary
GET  /api/mailbox-stats/all
GET  /api/mailbox-stats/domains
```

#### API Parameters
- `date_range`: today, 7days, 30days, 90days, custom
- `start_date`: Custom start date (YYYY-MM-DD) - required when date_range is 'custom'
- `end_date`: Custom end date (YYYY-MM-DD) - required when date_range is 'custom'
- `domain`: Filter by specific domain
- `active_only`: true/false
- `hide_zero`: true/false (filter zero-activity mailboxes)
- `search`: Search mailbox/alias addresses
- `sort_by`: sent_total, received_total, failure_rate, quota_used, username
- `sort_order`: asc, desc
- `page`, `page_size`: Pagination

---

## [2.0.4] - 2026-01-15

### Fixed

### DMARC Manual Upload Button Not Showing
- Fixed issue where manual upload button was hidden even when enabled in settings

### DKIM Record Validation False Negatives
- Fixed DKIM validation incorrectly reporting mismatch when parameter order differs
- Changed validation from string comparison to parameter-based comparison
- DKIM records now validated correctly regardless of parameter order (e.g., `p=...;s=t` equals `s=t;p=...`)
- Follows RFC standard where DKIM parameter order is insignificant

---

## [2.0.0] - 2026-01-14

### Added

#### DMARC Backend
- Daily data aggregation for performance
- GeoIP enrichment with MaxMind database support (City + ASN)
- Automatic MaxMind database downloads and updates
- Weekly scheduler for MaxMind databases updates (Sunday 3 AM)

#### DMARC Frontend - Complete UI Implementation
- **Domains List View**: 
  - Stats dashboard showing total domains, messages, pass rate, and unique IPs
  - Full domain overview with 30-day statistics
  - Color-coded pass rates (green ≥95%, yellow ≥80%, red <80%)
  - Policy badges (reject/quarantine/none) with appropriate styling
  - Empty state with helpful messaging for first-time users
  
- **Domain Overview Page**:
  - Breadcrumb navigation in DMARC page
  - Domain-specific stats cards (total messages, compliance rate, unique sources)
  - Daily Volume Graph showing 30-day email trends

- **Daily Reports Tab**:
  - Aggregated daily report cards
  - Shows report count, unique IPs, total messages per day
  - SPF and DKIM pass percentages displayed
  - Overall DMARC pass rate
  - Chronological ordering (newest first)
  
- **Source IPs Tab with Complete GeoIP Info**:
  - City names from MaxMind City database
  - ISP/Organization names
  - Country flag emoji display
  - Message counts and pass rates per IP
  
- **Upload DMARC Functionality**:
  - Upload button
  - Supports XML, GZ, and ZIP file formats
  - Toast notifications for success/duplicate/error states
  - Auto-refresh of current view after successful upload
  - Client-side file validation

#### DMARC IMAP Auto-Import System
- **Automatic Report Fetching**: Complete IMAP integration for automatic DMARC report imports
  - Configurable sync interval (default: 1 hour) via `DMARC_IMAP_INTERVAL`
  - Automatic connection to IMAP mailbox and report processing
  - Supports SSL/TLS connections (`DMARC_IMAP_USE_SSL`)
  - Configurable folder monitoring (default: INBOX via `DMARC_IMAP_FOLDER`)
  - Optional email deletion after processing (`DMARC_IMAP_DELETE_AFTER`)
  - Background job runs automatically at specified intervals
  - Manual sync trigger available in DMARC page
  
- **DMARC IMAP Sync History**:
  - Comprehensive sync statistics tracking (emails found, processed, created, duplicates, failed)
  - Interactive modal showing all past sync operations
  - Color-coded status indicators (success/error)
  - Duration display for each sync
  - Failed email count with highlighting
  - "View History" button in DMARC tab
  - Sync history persists across restarts

- **DMARC Error Notifications**: Automatic email alerts for IMAP sync failures
  - Sends detailed error reports when IMAP sync encounters failures
  - Email includes: failed email count, message IDs, subjects, and error descriptions
  - Link to sync history in notification email
  - Only sends when failures occur and SMTP is configured
  - Configurable error recipient via `DMARC_ERROR_EMAIL` (defaults to `ADMIN_EMAIL`)

#### Global SMTP Configuration & Notifications
- **Centralized SMTP Service**: Generic email infrastructure for all notification types
  - Configured via environment variables: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`
  - Support for TLS/SSL connections (`SMTP_USE_TLS`)
  - Configurable sender address (`SMTP_FROM`) and admin email (`ADMIN_EMAIL`)
  - Can be enabled/disabled globally (`SMTP_ENABLED`)
  - Ready for future notification types beyond DMARC

- **Settings UI Enhancements**:
  - New "Global SMTP Configuration" section showing current SMTP settings
  - New "DMARC Management" section showing manual upload and IMAP status
  - Display of SMTP server, port, and admin email when configured
  - Display of IMAP server when auto-import enabled

- **Test Connection Buttons**: 
  - Added diagnostic test buttons in Settings page for both SMTP and IMAP
  - Interactive popup showing connection attempt logs in real-time
  - Tests authentication, server connectivity, mailbox access, and email sending

#### DMARC Tab Enhancements
- **IMAP Sync Controls**: Dynamic UI based on configuration
  - "Sync from IMAP" button appears when IMAP auto-import enabled
  - "Upload Report" button hidden when manual upload disabled (`DMARC_MANUAL_UPLOAD_ENABLED=false`)
  - Last sync information displayed below sync button (time and status icon)

#### MaxMind GeoIP Integration
- **Configuration**:
  - MaxMind account ID and license key via .env
  - `MAXMIND_ACCOUNT_ID` - MaxMind account ID
  - `MAXMIND_LICENSE_KEY` - MaxMind license key
  - Free GeoLite2 databases available at maxmind.com
  - Databases stored in `/app/data/` directory

- **Automatic Database Management**:
  - Auto-downloads MaxMind GeoLite2 databases on first startup
  - Dual database support: GeoLite2-City + GeoLite2-ASN
  - Weekly automatic updates (Sunday 3 AM via scheduler)
  - Database persistence via Docker volume mount (`./data:/app/data`)
  
- **GeoIP Enrichment Service**:
  - Enriches all DMARC source IPs automatically during upload
  - Dual readers for City and ASN lookups
  - City names, Country code, Country name, Country emoji flags
  - ASN Number, ASN organization
  
- **Graceful Degradation**:
  - Works without MaxMind license key (returns null for geo fields)
  - Continues operation if databases unavailable
  - Default globe emoji (🌍) for unknown locations
  - Non-blocking errors (logs warnings but doesn't crash)
  
- **Background Job**:
  - Runs weekly on Sunday at 3 AM
  - Checks database age (updates if >7 days old)
  - Downloads both City and ASN Databases
  - Automatic retry with exponential backoff
  - Status tracking in Status page

- **MaxMind License Validation**: Added real-time validation of MaxMind license key in Settings page
  - Validates license key using MaxMind's validation API
  - Displays status badge: "Configured" (green with checkmark) or "Not configured" (gray)
  - Shows error details if validation fails (red badge with X icon)

#### SPF Validation Enhancements
- **DNS Lookup Counter**: SPF validation now counts and validates DNS lookups according to RFC 7208
  - Recursive counting through `include:` directives
  - Counts `a`, `mx`, `exists:`, `redirect=`, and `include:` mechanisms
  - Maximum limit of 10 DNS lookups enforced
  - Returns error when limit exceeded: "SPF has too many DNS lookups (X). Maximum is 10"

- **Server IP Authorization Check**: SPF validation now verifies mail server IP is authorized
  - Fetches server IP from Mailcow API on startup
  - Caches IP in memory for performance (no repeated API calls)
  - Checks if server IP is authorized via:
    - Direct `ip4:` match (including CIDR ranges)
    - `a` record lookup
    - `mx` record lookup
    - Recursive `include:`
  - Returns error if server IP not found in SPF: "Server IP X.X.X.X is NOT authorized in SPF record"
  - Shows authorization method in success message: "Server IP authorized via ip4:X.X.X.X"

- **Enhanced SPF Validation**: Complete SPF record validation
  - Detects multiple SPF records (RFC violation - only one allowed)
  - Validates basic syntax (`v=spf1` with space)
  - Checks for valid mechanisms only (ip4, ip6, a, mx, include, exists, all)
  - Validates presence of `all` mechanism
  - Prevents infinite loops in circular includes
  - Depth protection (maximum 10 recursion levels)

#### DKIM Parameter Validation
- **Testing Mode Detection** (`t=y`): Critical error detection
  - Detects DKIM testing mode flag
  - Returns error status with message: "DKIM is in TESTING mode (t=y)"
  - Warning: "Emails will pass validation even with invalid signatures. Remove t=y for production!"
  - Prevents false validation in production environments

- **Strict Subdomain Mode Detection** (`t=s`): Informational flag
  - Detects strict subdomain restriction flag
  - Displayed as informational text (not warning)
  - Message: "DKIM uses strict subdomain mode (t=s)"
  - Does NOT affect DKIM status (remains "success")

- **Revoked Key Detection** (`p=` empty): Error detection
  - Detects intentionally disabled DKIM keys
  - Returns error status with message: "DKIM key is revoked (p= is empty)"
  - Indicates DKIM record has been decommissioned

- **Weak Hash Algorithm Detection** (`h=sha1`): Security warning
  - Detects deprecated SHA1 hash algorithm
  - Returns warning status with message: "DKIM uses SHA1 hash algorithm (h=sha1)"
  - Recommendation: "SHA1 is deprecated and insecure. Upgrade to SHA256 (h=sha256)"

- **Key Type Validation** (`k=`): Configuration check
  - Validates key type is `rsa` or `ed25519`
  - Warning for unknown key types
  - Helps identify configuration errors

### Fixed

#### Message Correlation System
- **Final Status Update Job Enhancement**: Fixed correlations not updating when Postfix logs arrive milliseconds after correlation creation
  - Increased batch size from 100 to 500 correlations per run for faster processing
  - Fixes race condition where `status=sent` logs arrived seconds after correlation was marked complete
  - Improved logging to show how many logs were added to each correlation

#### Postfix Log Deduplication
- **UNIQUE Constraint Added**: Postfix logs now have database-level duplicate prevention
  - Automatic cleanup of existing duplicate logs on startup (keeps oldest entry)
  - Import process now silently skips duplicate logs (no error logging)
  - Batched deletion (1000 records at a time) to prevent database locks
  - Handles NULL `queue_id` values correctly using `COALESCE`
  - Prevents duplicate log imports when fetch job runs faster than log generation rate
  - Improved logging shows count of duplicates skipped during import

### Technical

#### New API Endpoints
```
GET  /api/dmarc/domains?days=30
GET  /api/dmarc/domains/{domain}/overview?days=30
GET  /api/dmarc/domains/{domain}/reports?days=30
GET  /api/dmarc/domains/{domain}/sources?days=30
POST /api/dmarc/upload
GET /api/dmarc/imap/status
POST /api/dmarc/imap/sync
GET /api/dmarc/imap/history
POST /api/settings/test/smtp
POST /api/settings/test/imap
```

---

## [1.4.8] - 2026-01-08

### Added

#### Automated Domains DNS Validation
- **Automated Background Checks**:
  - DNS checks run automatically every 6 hours via scheduler
  - Checks only active domains to optimize performance
  - Results cached with timestamps for quick display

- **Manual DNS Verification**:
  - **Global Check**: "Check Now" button in Domains Overview header
    - Updates all active domains simultaneously
    - Updates global "Last checked" timestamp
  - **Single Domain Check**: Individual "Check" button per domain
    - Updates only the specific domain without page refresh
    - Partial UI update for better UX
  - Toast notifications for user feedback on all check operations

- **DNS Check Results Display**:
  - Last check timestamp displayed in page header (global checks only)
  - Last check timestamp per domain in DNS Security Records section

#### Backend Infrastructure
- **New Database Table**: `domain_dns_checks`
  - Stores SPF, DKIM, DMARC validation results as JSONB
  - Includes `checked_at` timestamp and `is_full_check` flag
  - Automatic migration with PostgreSQL artifact cleanup
  
- **New API Endpoints**:
  - `GET /api/domains/all` - Fetch all domains with cached DNS results
  - `POST /api/domains/check-all-dns` - Trigger global DNS check (manual)
  - `POST /api/domains/{domain}/check-dns` - Check specific domain DNS

#### Frontend Enhancements
- **Responsive Design**: Mobile-optimized layout
  - Header elements stack vertically on mobile, horizontal on desktop
  - Centered content on mobile for better readability
  - Check button and timestamp properly aligned on all screen sizes

- **Toast Notifications**: User feedback system
  - Success, error, warning, and info message types
  - Color-coded with icons (✓, ✗, ⚠, ℹ)
  - Auto-dismiss after 4 seconds
  - Manual dismiss option

#### Background Jobs Monitoring & Enhanced UI
- **Real-time Status Tracking**: All background jobs now report execution status (running/success/failed/idle/scheduled), last run timestamp, and error messages
- **Enhanced Visual Design**: 
  - Compact mobile-optimized layout
  - Full-color status badges (solid green/blue/red/gray/purple backgrounds with white text)
  - Icon indicators: ⏱ interval, 📅 schedule, 🗂 retention, ⏳ max age, 📋 pending items
  - Always-visible last run timestamps
- **Complete Job Coverage**: All 7 background jobs now visible in UI (previously only 5 were displayed):
  - Fetch Logs, Complete Correlations, Update Final Status, Expire Correlations, Cleanup Logs, Check App Version, DNS Check

### Changed

#### Queue and Quarantine Page
- **Display Order**: Quarantine page now displays newest messages first
  - Messages sorted by creation timestamp in descending order (newest → oldest)
  - Backend sorting ensures consistent ordering

#### Dashboard - Recent Activity
- **Layout Improvement**: Reorganized Status & Direction display for better readability
  - Status and Direction badges now displayed on first line, right-aligned
  - Timestamp moved to second line below badges

### Background Jobs and Status Page
- Background job status badges now use consistent full-color styling across all themes
- Check App Version and DNS Check jobs now properly displayed in Status page
- Simplified function signatures by removing redundant description parameters

---

## [1.4.7] - 2026-01-06

### Added

#### Domains Management Feature
- **Complete Domains Manager**: New comprehensive interface for Viewing Mailcow domains
  - Real-time DNS security validation (SPF, DKIM, DMARC)
  - Summary statistics dashboard (Total, Active, Inactive domains)
  - Search and filter functionality

#### Domain Information Display
- **Core Statistics**:
  - Mailboxes: used/max with available count
  - Aliases: used/max with available count
  - Storage: used/max (or unlimited)
  - Total message count
  - Created date
  
- **Relay Configuration**:
  - Backup MX status (`backupmx`)
  - Relay All Recipients status (`relay_all_recipients`)
  - Relay Unknown Only status (`relay_unknown_only`)

#### DNS Security Validation
- **Automated DNS Checks**:
  - **SPF (Sender Policy Framework)**:
    - Detects all policy types: `-all`, `~all`, `?all`, `+all`, and missing `all`
    - Color-coded status indicators
    - Policy-specific recommendations
  - **DKIM (DomainKeys Identified Mail)**:
    - Fetches configuration from Mailcow API
    - Queries DNS for actual DKIM record
    - Compares expected vs actual records
  - **DMARC (Domain-based Message Authentication)**:
    - Checks for existence at `_dmarc.domain.com`
    - Validates policy (p=reject/quarantine/none)
    - Recommendations for stricter policy

- **DNS Status Indicators**:
  - Color-coded icons: ✓ (green), ⚠ (amber), ✗ (red), ? (gray)

### Changed

#### Quarantine Page Enhancement
- **UI Redesign**: Completely redesigned Quarantine page to match Messages page layout and design
  - Changed from basic card layout to professional grid-based design
  - Added sender → recipient display with visual arrow indicator
  - Improved visual hierarchy with better spacing and organization
  - Added hover effects for better interactivity
  - Fully responsive design for mobile and desktop
  - Complete dark mode support

- **Additional Information Display**: Enhanced Quarantine page to show more useful information
  - **Recipient (rcpt)**: Now displayed next to sender with arrow (→) separator
  - **Spam Score**: Displayed in metadata row with red highlighting for scores >= 15
  - **Virus Flag**: Purple badge with 🦠 emoji appears when virus is detected
  - **Queue ID (qid)**: Displayed in metadata row for reference
  - **Action Badge**: Action (reject/quarantine) now shown as colored badge instead of plain text
  - **Result Count**: Added total count display in page header (e.g., "Quarantined Messages (3 results)")

### Fixed

#### Quarantine Timestamp Display
- **Timestamp Formatting**: Fixed timestamp display in Quarantine page to be consistent with other pages
  - Quarantine timestamps now properly formatted with UTC timezone indicator ('Z' suffix)
  - Backend endpoint `/api/quarantine` now processes timestamps before returning to frontend

### Technical

#### Backend (`domains.py`)
- **New API Router**: `/api/domains` endpoint
- **DNS Validation Functions**:
  - `check_spf_record()`: Enhanced SPF validation with comprehensive policy detection
  - `check_dkim_record()`: DKIM validation with flexible API response handling
  - `check_dmarc_record()`: DMARC validation with policy checking
- **Async Operations**: All DNS queries use async resolver for better performance
- **Error Handling**: Comprehensive try-except blocks with detailed logging

---

## [1.4.6] - 2026-01-05

### Added

#### Version Check Improvements
- **Periodic Version Check**: Version check now runs automatically every 6 hours (instead of only on container startup)
  - Background scheduler job checks for app updates from GitHub
  - Runs immediately on startup, then every 6 hours

- **Manual Version Check Button**: Added "Check Now" button in Settings page
  - Located next to "Latest Version" badge
  - Allows users to manually trigger version check at any time

#### Settings Page Enhancements
- **Version Information Improvements**:
  - Added last checked date display next to "Latest Version" in Settings page
  - Added clickable version number (Current Version) to view changelog in popup modal
  - Added changelog display in update notification area

- **Mailcow Connection Indicator**: Added connection status indicator in header next to application name
  - Green checkmark when connected to Mailcow
  - Red X when not connected
  - Status updates automatically via `/api/status/mailcow-connection` endpoint

### Changed

#### Version Check Behavior
- **Background Updates**: Version check endpoint now supports `force` parameter to bypass cache
- **UI Updates**: Version information updates in real-time without page refresh
  - Latest version display updates immediately
  - Badge status ("Update Available" / "Up to Date") updates dynamically
  - Update notification message appears/disappears based on check results

#### Settings Page Performance
- **Faster Loading**: Optimized Settings page loading time
  - Page now displays immediately with cached version info
  - Version information updates in background without blocking page display

#### Footer Updates
- **Update Available Button**: Made "Update Available" badge in footer clickable
  - Clicking the badge navigates to Settings page
  - Improved user experience for accessing update information

#### Timezone Handling
- **Consistent Timezone Display**: Fixed timezone handling across all endpoints
  - All timestamps now sent with UTC timezone indicator ('Z' suffix)
  - Time display respects timezone from ENV configuration (TZ variable)
  - Removed hardcoded locale preferences, uses browser's local settings

### Fixed

#### Security Tab
- **Unban Filter Accuracy**: Fixed Unban filter displaying Info results
  - Unban filter now only shows actual unban actions (not all info logs)
  - Removed backward compatibility code that incorrectly included all 'info' results
  - Added separate "Info" filter option in Netfilter action dropdown
  - Users can now filter by Info separately from Unban actions

---

## [1.4.5] - 2026-01-04

### Added

#### Version Check Improvements
- **Periodic Version Check**: Version check now runs automatically every 6 hours (instead of only on container startup)
  - Background scheduler job checks for app updates from GitHub
  - Runs immediately on startup, then every 6 hours
  - Ensures version information stays up-to-date without manual intervention
  - Version check job appears in Status page

- **Manual Version Check Button**: Added "Check Now" button in Settings page
  - Located next to "Latest Version" badge
  - Allows users to manually trigger version check at any time

### Changed

#### Version Check Behavior
- **Background Updates**: Version check endpoint now supports `force` parameter to bypass cache
- **UI Updates**: Version information updates in real-time without page refresh
  - Latest version display updates immediately
  - Badge status ("Update Available" / "Up to Date") updates dynamically
  - Update notification message appears/disappears based on check results

---

## [1.4.4] - 2026-01-04

### Added

#### Email Direction Detection
- **Internal Email Detection**: Added new "internal" direction for emails delivered locally
  - Internal emails require ALL of the following conditions:
    - `relay=dovecot` in Postfix logs (indicates local delivery)
    - Sender domain is in local domains list
    - Recipient domain(s) are in local domains list
  - Prevents inbound emails from external domains being incorrectly marked as internal
  - More accurate than domain-only detection (handles cases where domain mailboxes exist on different servers)
  - Direction is determined after Postfix logs are available (not during initial import)
  - Added "Internal" option to direction filter in Messages page
  - Internal direction displayed with green badge in UI
  - Backend API now tracks internal statistics (`internal_24h` in dashboard stats endpoint)

#### Background Jobs
- **Final Status Update Job**: Added new background job to update final status for correlations
  - Handles cases where Postfix logs arrive after initial correlation
  - Runs at `CORRELATION_CHECK_INTERVAL` frequency (default: 120 seconds)
  - Only checks correlations within `MAX_CORRELATION_AGE_MINUTES` window
  - Prevents emails from remaining without final status when logs arrive late
  - Job appears in Status page with pending items count
  - Respects correlation age limits to avoid infinite checking

### Fixed

#### Messages Page
- **Auto-Refresh Behavior**: Fixed auto-refresh disrupting user's search and pagination
  - Auto-refresh now skips when user has active search or filters
  - Auto-refresh skips when user is not on first page
  - Prevents results from changing while user is browsing/searching
  - Only refreshes when viewing default first page with no filters

- **Spam Filter**: Fixed spam filter not showing results
  - Spam filter now checks both `final_status='spam'` and `is_spam=True` from Rspamd
  - Previously only checked `final_status`, missing emails marked as spam by Rspamd but delivered
  - Now correctly shows all spam emails regardless of delivery status

#### Message Correlation & Display
- **Missing Postfix Logs**: Fixed issue where Postfix logs weren't displayed in Logs tab after correlation was marked complete
  - Now queries all Postfix logs with matching `queue_id` directly from database
  - Ensures all logs are displayed even if they arrive after correlation is marked complete
  - Applied fix to both `/api/message/{correlation_key}/details` and `/api/logs/message/{correlation_key}` endpoints

- **Security Tab Events**: Fixed Security tab in Message Details not showing events from sender's IP address
  - Now uses IP address from Rspamd log to fetch all Netfilter security events for that IP
  - Removed time window restrictions - shows all security events for the sender's IP
  - Displays up to 100 most recent security events to avoid overwhelming the UI

#### UI Improvements
- **Email Subject Truncation**: Fixed long email subjects pushing status indicators off-screen
  - Changed Messages page layout from flex to grid for better control
  - Applied fix to both main Messages page and Recent Activity on Dashboard

- **Email Address Display**: Fixed email addresses with `+` (plus signs) being truncated
  - In Logs tab: Now uses recipients from Postfix logs (which include full addresses with `+`)
  - In Overview tab: Prioritizes recipients from Postfix logs over correlation recipients
  - Postfix logs contain complete addresses while Rspamd may truncate them
  - Fallback to correlation recipients if Postfix logs unavailable

- **Mail Details Display**: Replaced "Total Delay" with "Relay" in Logs tab Mail Details section
  - Relay information is more useful for troubleshooting delivery issues
  - Shows the server where email was delivered (e.g., `dovecot` for local delivery)

- **Message Details Modal Layout**: Improved Overview tab layout for better space utilization
  - Removed "First Seen" field (redundant information)
  - Reduced spacing between sections for more compact display
  - "Additional Details" section always visible at bottom (no scrolling needed)

- **Correlation Status Display**: Simplified status badge in Messages page
  - Changed from "[OK] Linked" / "[...] Pending" to single status badge with emoji
  - Displays email delivery status: ✓ Delivered, ↩ Bounced, ✗ Rejected, ⏳ Deferred, ⚠ Spam, ⏸ Expired
  - If email has final status (delivered/bounced/etc), shows that status
  - If correlation is complete but no final status yet, shows "✓ Linked"
  - If correlation is incomplete (waiting for Postfix logs), shows "⏳ Pending"
  - Removed separate "final_status" badge (now combined into single status indicator)

### Changed

#### Security Tab
- **Result Count Display**: Fixed incorrect result count in Security tab header
  - Resolves issue where count showed only items on current page instead of total results
  
- **Banning/Unbanning Event Classification**: Fixed incorrect categorization of security events
  - "Unbanning" events were incorrectly classified as "banned" instead of "unban"
  - "Banning" events now correctly classified as "ban" (instead of "banned")
  - Improved detection logic using word boundaries to prevent false matches (e.g., "unbanning" containing "banning")
  - Unbanning events now properly displayed with green "UNBAN" badge
  - Banning events now properly displayed with red "BAN" badge
  - Replaced single "Banned" option with distinct "BAN" and "UNBAN" filters

---

## [1.4.3] - 2026-01-01

### Changed

#### Configuration
- **Automatic Domain Detection**: Removed `MAILCOW_LOCAL_DOMAINS` environment variable requirement
  - Active domains are now automatically fetched from Mailcow API (`/api/v1/get/domain/all`)
  - Only active domains are used
  - Domains are cached on application startup
  - No manual domain configuration needed anymore

#### UI Improvements
- **Local Domains Display**: Enhanced domains display in Settings page
  - Changed from comma-separated list to grid layout (columns)
  - Scrollable container for many domains

#### Code Quality
- **Code Cleanup**: Removed unnecessary comments from codebase
  - Removed verbose comments that don't add value
  - Cleaned up phase markers and redundant inline comments
  - Improved code readability

### Fixed

#### Security Tab
- **Timestamp Formatting**: Fixed timestamp display in Security tab to match Messages page format
  - All timestamps now properly formatted with UTC timezone ('Z' suffix)
  - Consistent date/time display across all tabs
- **Banned Filter**: Fixed filter not working correctly for "Banning" messages
  - Now correctly identifies "Banning" (present tense) messages as banned actions
  - Uses priority field ("crit") to determine ban status when message parsing is ambiguous
  - Added support for CIDR notation in ban messages (e.g., "Banning 3.134.148.0/24")
- **View Consistency**: Removed old table view that was sometimes displayed
  - Only card-based view is now used consistently
  - Smart refresh now uses same rendering function as initial load
- **Duplicate Log Prevention**: Fixed duplicate security events appearing in Security tab
  - Added deduplication logic based on message + time + priority combination
  - Frontend filters duplicates before display (handles legacy data)
  - Backend import now checks database for existing logs with same message + time + priority before inserting
  - Prevents duplicate entries from being stored in database during import

#### Import Status
- **Last Fetch Run Time**: Added tracking of when imports run (not just when data is imported)
  - Status page now shows "Last Fetch Run" (when import job ran) separate from "Last Import" (when data was actually imported)
  - Resolves confusion when imports run but no new logs are available
  - All three log types (Postfix, Rspamd, Netfilter) now track fetch run times

#### Netfilter Logging
- **Enhanced Logging**: Added detailed debug logs for Netfilter import process
  - Logs show when fetch starts, how many logs received, how many imported, and how many skipped as duplicates
  - Better error tracking for troubleshooting import delays
- **Import Deduplication**: Improved duplicate detection during Netfilter log import
  - Now checks database for existing logs with same message + time + priority before inserting
  - Uses combination of message + time + priority as unique identifier (instead of time + IP + message)
  - Prevents duplicate entries from being stored in database

### Added

#### Version Management
- **VERSION File**: Version number now managed in single `VERSION` file instead of hardcoded in multiple places
  - Supports both Docker and development environments

#### Footer
- **Application Footer**: Added footer to all pages with:
  - Application name and current version
  - "Update Available" badge when new version is detected

#### Settings Page
- **Version Information Section**: Added version display in Settings page
  - Shows current installed version
  - Shows latest available version from GitHub
  - Displays "Update Available" or "Up to Date" status
  - Link to release notes when update is available

---

## [1.4.2] - 2025-12-31

### Fixed

#### Authentication
- **Login Page Visibility**: Login page now automatically redirects to main app when authentication is disabled
  - When `AUTH_ENABLED=false`, users are no longer shown the login page
  - Direct access to main application without authentication check
  - Logout button is hidden when authentication is disabled

---

## [1.4.0] - 2025-12-31

### Added

#### Security
- **Built-in HTTP Basic Authentication**: Optional authentication system to protect all pages and API endpoints
  - Dedicated login page (`/login`) with modern UI and dark mode support
  - Credentials stored in browser session storage (cleared on browser close)
  - Automatic redirect to login when authentication required
  - All API endpoints protected when authentication is enabled
  - Health check endpoint (`/api/health`) remains accessible for Docker monitoring
  - Logout functionality with automatic redirect to login
- **Authentication Configuration**: New environment variables:
  - `AUTH_ENABLED` (default: false) - Enable/disable authentication
  - `AUTH_USERNAME` (default: admin) - Authentication username
  - `AUTH_PASSWORD` (required if enabled) - Authentication password
- **Settings Page Enhancement**: Authentication status now displayed in Settings page with visual indicator (enabled/disabled badge)

### Changed

#### Documentation
- Updated README.md with comprehensive authentication documentation
- Updated GETTING_STARTED.md with authentication setup instructions
- Added authentication information to Settings page display

### Fixed

#### Infrastructure
- **Docker Healthcheck**: Health check endpoint now accessible without authentication to allow Docker health monitoring
- **Multi-Platform Docker Images**: Docker images now support both AMD64 and ARM64 architectures
  - Images automatically work on Raspberry Pi and other ARM-based devices

### Technical

#### New Configuration Options
```env
# Authentication (optional)
AUTH_ENABLED=false
AUTH_USERNAME=admin
AUTH_PASSWORD=
```

#### API Changes
- `GET /login` - New login page endpoint (public access)
- `GET /api/settings/info` - Now returns authentication status and username

#### Frontend Changes
- Created dedicated `login.html` page with authentication form
- Added authentication state management in JavaScript
- All API calls now use `authenticatedFetch()` wrapper
- Automatic redirect to login page when authentication required
- Logout functionality redirects to login page
- Login page supports dark mode with automatic theme detection

#### Backend Changes
- Added `BasicAuthMiddleware` for global authentication enforcement
- Created `/login` endpoint for login page
- Modified root endpoint to allow access (JavaScript handles redirect)
- Health check endpoint excluded from authentication requirements

#### Infrastructure Changes
- **GitHub Actions Workflow**: Updated Docker build to support multi-platform (linux/amd64, linux/arm64)
- **Docker Image Tagging**: Simplified tagging strategy - only `latest` and version tags (removed `main` tag)
- Docker images now built for both x86_64 and ARM64 architectures simultaneously

---

## [1.3.0] - 2025-12-25

### Added

#### UI Enhancements
- **Result Count Display**: Messages, Security, and Queue pages now show total result count in header (e.g., "All Messages (1,234 results)")
- **Delivery Error Summary**: Logs tab now displays prominent error box at top when delivery fails, extracting error reason from "said:" pattern
- **Security Tab Indicator**: Green/red dot indicator showing if there are security events in the last 24 hours
- **Multiple Recipients Display**: Messages with multiple recipients now show all recipients in Overview and Logs tabs
- **Expired Correlations Counter**: Status page shows count of expired (incomplete) correlations

#### New Features
- **Messages CSV Export**: Added missing `/api/export/messages/csv` endpoint with full filtering support
- **Separate Fetch Parameters**: New ENV variables for granular control:
  - `FETCH_COUNT_POSTFIX` (default: 500)
  - `FETCH_COUNT_RSPAMD` (default: 500)
  - `FETCH_COUNT_NETFILTER` (default: 500)
- **Correlation Expiration System**: Correlations older than `MAX_CORRELATION_AGE_MINUTES` marked as "expired" instead of deleted
- **IP/User Search**: Messages page now supports filtering by IP address and authenticated user

#### Backend Improvements
- **Three-Layer Blacklist Protection**: Blacklist filtering at API fetch, database insert, and display levels
- **Separate Correlation Expiration Job**: Dedicated background job for marking old incomplete correlations
- **Startup Cleanup**: Automatic cleanup of blacklisted entries on container start

### Changed

#### UI Reorganization
- **Postfix Tab → Logs Tab**: Renamed for clarity
- **Security Page Overhaul**: Changed from table layout to card-based UI with better visual hierarchy
- **Settings → Status Migration**: Moved system info, import status, and background jobs to Status page
- **Dashboard Quick Search**: Simplified to single search field (removed separate log type selector)
- **Dashboard Statistics**: Now uses MessageCorrelation table for accurate message counts

#### Backend Changes
- **Postfix Log Deduplication**: Main list now groups by Queue-ID, showing one row per message
- **Rspamd Symbol Options**: Now displays symbol options (e.g., RCVD_COUNT shows actual count)
- **Correlation Expiration Logic**: Changed from deletion to "expired" status marking

### Fixed

#### Critical Fixes
- **UniqueViolation Race Condition**: Fixed database race condition when multiple correlations created simultaneously
- **BCC Blacklist Problem**: Fixed issue where BCC copies bypassed blacklist filtering
- **Queue ID Blacklist Filtering**: Now properly filters queue entries by blacklisted sender/recipient
- **Messages Export**: Fixed empty CSV export (endpoint was missing)

#### UI Fixes
- **Timezone Errors**: All timestamps now properly formatted with UTC indicator
- **Dashboard Timestamp Formatting**: Fixed incorrect date display in recent activity
- **Settings Page Timestamps**: Fixed timestamp display in import status section
- **JavaScript Syntax Errors**: Fixed various JS errors that broke page functionality
- **Emoji Cleanup**: Removed emoji characters that caused encoding issues in logs

#### Data Accuracy
- **Incomplete Correlation Cleanup**: Fixed correlations stuck in incomplete state
- **Postfix Logs Display**: Fixed cases where Postfix logs weren't showing in message details
- **Duplicate Prevention**: Enhanced deduplication in both correlation and display layers

### Technical

#### New Configuration Options
```env
# Separate fetch counts per log type
FETCH_COUNT_POSTFIX=500
FETCH_COUNT_RSPAMD=500
FETCH_COUNT_NETFILTER=500

# Correlation expiration (minutes)
MAX_CORRELATION_AGE_MINUTES=10

# Correlation check interval (seconds)
CORRELATION_CHECK_INTERVAL=120
```

#### Database Changes
- Added `is_expired` field to MessageCorrelation model
- Added indexes for IP and user queries on RspamdLog

#### API Changes
- `GET /api/export/messages/csv` - New endpoint for messages export
- `GET /api/messages` - Added `ip` and `user` query parameters
- `GET /api/stats/dashboard` - Now returns accurate counts from correlations

---

## [1.2.0] - 2025-12-22

### Fixed
- **CRITICAL: Rspamd-Postfix Correlation**
  - Postfix logs now visible in message details
  - Rspamd logs now correctly find and join Postfix correlations
  - Fixed: Rspamd doesn't have Queue-ID, must search Postfix to find it

### Changed
- `correlate_rspamd_log()` - Complete rewrite
  - Now searches Postfix logs to find Queue-ID
  - Method 1: Search by message-id → get Queue-ID from Postfix
  - Method 2: Search by sender+recipient+time → get Queue-ID from Postfix
  - Then attaches to correlation with that Queue-ID

### Technical
- Rspamd logs now actively query Postfix logs table
- Queue-ID extracted from matching Postfix log
- Correlation found/created with that Queue-ID
- Ensures Rspamd and Postfix logs are properly linked

## [1.1.1] - 2025-12-22

### Fixed
- **CRITICAL: Correlation Logic Completely Rewritten**
  - Queue-ID is now the PRIMARY correlation key (not secondary!)
  - Message-ID moved to fallback (only used if no Queue-ID)
  - Fixes cases where messages still appeared as duplicates even after v1.1.0
  - Resolves issue where message-id log line and delivery log lines created separate correlations

### Changed
- `correlate_postfix_log()` - Complete rewrite of priority logic
- Queue-ID now checked FIRST and returns immediately if found
- Message-ID and sender+recipient+time are now pure fallbacks

### Technical
- Old: Message-ID → Queue-ID → fallback
- New: Queue-ID → Message-ID (fallback) → sender+recipient+time (fallback)
- Reason: Queue-ID is the definitive Postfix identifier for a message

## [1.1.0] - 2025-12-22

### Fixed
- **Duplicate Message Entries**: Single emails no longer appear multiple times in Messages view
  - Issue occurred when emails were sent to multiple recipients
  - Each Postfix delivery log was creating a separate correlation
  - Now all deliveries with same Queue-ID correctly attach to single correlation

### Added
- Automatic database migration system
- `migrations.py` module for database maintenance tasks
- Automatic duplicate correlation cleanup on startup
- Migration runs seamlessly without user intervention

### Changed
- Improved Queue-ID correlation logic in `correlate_postfix_log()`
- When Queue-ID exists but no correlation found, immediately creates new correlation with that Queue-ID
- Prevents fallback to methods that could create duplicates
- All documentation now in English only

### Performance
- Migration adds <5 seconds to startup time (one-time per container lifecycle)
- Improved query performance due to fewer duplicate records
- No ongoing performance penalty

## [1.0.0] - 2025-12-17

### Added
- Initial release of Mailcow Logs Viewer
- Dashboard with real-time statistics
- Postfix log viewing and search
- Rspamd spam analysis with direction detection (inbound/outbound)
- Netfilter authentication failure tracking
- Real-time mail queue monitoring
- Real-time quarantine monitoring
- Message correlation across different log sources
- CSV export functionality for all log types
- Background scheduler for periodic log fetching
- Automatic log cleanup based on retention policy
- Pagination for large datasets
- Docker Compose setup with PostgreSQL
- Traefik integration support
- Health check endpoints
- API documentation

### Features
- **Log Collection**: Automatically fetches logs from Mailcow API
- **Smart Correlation**: Links related logs based on message id
- **Direction Detection**: Accurately detects inbound vs outbound emails
- **Duplicate Prevention**: Avoids storing duplicate log entries
- **Search & Filter**: Advanced filtering across all log types
- **Statistics**: Dashboard with 24h/7d/30d metrics
- **Export**: CSV export with applied filters
- **Auto-cleanup**: Removes old logs based on retention policy
- **Responsive UI**: Modern interface built with Tailwind CSS

### Technical
- Python 3.11 + FastAPI backend
- PostgreSQL 15 for data storage
- SQLAlchemy ORM with JSONB support
- APScheduler for background jobs
- Retry logic with exponential backoff
- Comprehensive error handling
- Structured logging
- Docker containerization

### Configuration
- Environment-based configuration
- Configurable fetch interval
- Configurable retention period
- Configurable local domains
- Timezone support
- Debug mode

### Documentation
- Comprehensive README
- Quick start guide
- Project structure documentation
- API documentation
- Deployment guide
- Troubleshooting guide

---

## Contributing

Contributions are welcome: open an issue or a pull request on [GitHub](https://github.com/ShlomiPorush/mailcow-logs-viewer).

## Support

For issues, questions, or feature requests, please open an issue on GitHub.
