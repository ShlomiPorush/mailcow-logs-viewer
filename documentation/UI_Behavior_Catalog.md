# UI Behavior Catalog

The web UI has grown over many releases. Next to the pages and buttons that everyone sees, it carries a long tail of small behaviors that no mockup shows and nobody remembers: a value that copies on click, a tooltip that explains an abbreviation, the wording of a confirmation, a flag next to an IP address, the text of an empty list.

This catalog lists them, so that a redesign keeps every one of them on purpose or drops it on purpose, never by accident.

## How to use it during a redesign

1. Redesign one page at a time.
2. Before the page is considered done, go through its rows in every table below (use the Page column).
3. For each row, either confirm it still works in the new design, or record the decision to drop or change it in the pull request.
4. Check the invariants below on every page.
5. When the code changes, regenerate the tables: `node .github/scripts/ui-catalog.cjs --write`. A row that disappears from the tables without a decision is a regression.

Pages, modals, actions, handler functions, API calls, form fields, drop-down options and the settings on the Settings page are also guarded automatically by `.github/tests/ui-inventory.test.cjs` against `ui-inventory.baseline.json`, and `backend/tests/test_settings_ui_coverage.py` fails when an editable setting has no place on the Settings page. This catalog covers what those tests cannot: how things look and behave, and what the UI shows when a feature is off or not configured.

## Invariants for every page

- **Everything is served locally.** The browser loads no external resource: no CDN, no remote web fonts, no remote images. Chart.js, marked, DOMPurify, the Markdown CSS, Scalar (the API reference at `/docs`, `api-docs.html`, which turns off every Scalar feature that talks to scalar.com), the design system (`assets/css/ui.css`), its fonts (`assets/fonts/`, with their OFL licences), the compiled utility classes (`assets/css/utilities.css`) and the flag images live under `frontend/assets/`. A redesign that adds a font or a library must add it as a local file; `.github/tests/local-assets.test.cjs` fails on any external script, stylesheet, image or font. (The in-app help pages are fetched by the backend from GitHub, see `backend/app/routers/documentation.py`; the browser still only talks to the app.)
- **Light and dark theme.** The theme toggle is stored in `localStorage` ("theme") and every page, modal and badge has a dark variant. Until someone picks Light or Dark, the theme follows the system's preference. The base colors of each theme are settings (Settings > Application > Light colors and Dark colors, `color_light_*` and `color_dark_*`): the server adds them to every page it serves as a `<style id="theme-colors">` block that sets the `--ui-*` color tokens (`backend/app/theme_colors.py`). Each group offers ready palettes (`SETTINGS_PALETTES` in `frontend/settings.js`, the first is the default) and Custom, which shows the six color fields; a palette only fills those fields, and the card that matches the saved colors is picked. Unsaved colors paint the page at once (`settingsPreviewColors` rewrites the same style block); Discard or leaving the page puts the saved colors back. Status colors are not settings.
- **Desktop and mobile.** The sidebar (desktop) carries the brand, a server card (connection indicator, mailcow host, problem count, opens Status), the pages grouped as Mail, Protection and Server with counters (Queue and Quarantine items, failed logins in 24 h on Security, DMARC insights, problems on Status, from `loadNavCounters`), and at the bottom the versions, the update links and the tools (theme, Logout, GitHub, container logs). Below 1100 px it is an icon rail where counters become dots. On phones (below 760 px) a top bar shows the page name, the Needs attention bell (`attnWindowOpen`) and the theme button (`placeShellUtilities` moves it there), and a bottom tab bar (Dashboard, Messages, Security, Status with a problems dot, More) opens every page in a sheet (`toggleMobileMenu`, `navigateToMobile`). On phones a filter panel keeps its search field and opens the other filters on demand. Every page must stay usable on a phone. There is no Refresh button: the open page updates by itself (`registerPageRefresh`, each page at its own cadence), draws only what changed and never what the user is working in, and a hidden browser tab reads nothing until it is shown again. A new page registers its refresh, or is listed with the reason it has none in `.github/tests/page-refresh-coverage.test.cjs` (About and Logs, which streams live); that test fails otherwise.
- **Escaping.** Anything that comes from the server or from mail headers is rendered through `escapeHtml`, and values placed inside inline handlers through `escapeJsArg` (see `frontend/utils.js`). New markup must keep this; mail headers are attacker-controlled.
- **Mail content keeps its own direction.** Subjects, addresses and quarantine rule values can be in Hebrew or Arabic, so the element that shows them carries `dir="auto"`, and `copyableText` wraps its text in `<bdi>`. The browser then lays out each value in its own direction without moving the text around it (scores, arrows, the copy icon). A rule in the `<style>` block of `index.html` keeps `[dir="auto"]` aligned left, so a Hebrew subject stays next to its label instead of jumping to the far edge. Keep this on every place that shows mail content.
- **Country flags are PNG images, never emoji.** Most use is on desktop, and Windows does not render flag emoji (it shows two letters instead). The images live in `frontend/assets/flags/` in three sizes.
- **Markdown keeps its styling.** Help pages and changelogs are rendered by `renderMarkdown` (marked, then DOMPurify, `frontend/utils.js`) into a `.markdown-body` element inside `#changelog-content` or `.update-changelog-content`. Their look comes from the local `github-markdown.min.css` plus the overrides in the `<style>` block of `index.html` (the `.markdown-body` rules, about lines 270 to 470), which also carry the dark theme. A redesign that renames these containers or drops those rules breaks every help page and changelog, even though nothing else changes.
- **Dates follow the app timezone and the date and time format.** Every date and time is written by the helpers in `frontend/utils.js` (`formatTime`, `formatDay`, `formatDayMonth`, `formatDayKey`, `formatClock`), in `appTimezone` (`TZ`, UTC when unset) and in the order and clock of `DATE_FORMAT` and `TIME_FORMAT` (Settings > Application > Time; `browser` follows the browser's language). Dates are numbers, never month names; axes and list rows leave out the year, ranges and titles keep it. A list cell with a time names its instant in `<time datetime>`, so it sorts by the instant. A check in `.github/tests/date-time-format.test.cjs` fails when a page formats a date on its own. Counts use thousands separators (`toLocaleString()`).
- **Custom branding.** The header title and logo come from settings (`app_title`, `app_logo_url`, see `/api/info`): a custom logo replaces the default icon (`#app-logo`, `#default-logo`) and the title can differ per installation. The footer repeats the title.
- **Sidebar indicators.** The server card holds the mailcow connection indicator (`#mailcow-connection-indicator`) and the problem count; the sidebar foot holds the account button (`#ui-account-btn`, which opens the account menu with the theme, the language, the documentation links, the container log and Sign out), the theme button, the app version and mailcow version on one line, and the app and mailcow update links (the app link opens its update dialog, the mailcow link the mailcow update dialog). There is no page footer. Each is easy to lose in a new layout.
- **Status indicators inside tabs.** The Security tab of the message details shows a red count of the message's security events, and nothing when there are none.
- **Dashboard.** Mail flow has three periods (24 hours in hourly bars, 7 days in 6-hour bars, 30 days in daily bars, in the app's time zone), each figure compared with the period before. Mail flow and the alert window's chart zoom in time: drag across bars, Ctrl+wheel or a trackpad pinch, a pinch on a phone, or the buttons under the chart; a sideways drag moves a zoomed chart. Under each chart an overview strip shows the whole period with a window over the part shown: drag the window, drag an edge or click beside it; for the keyboard its edges are sliders (arrows by one bar, Page Up and Page Down by a bigger step, Home and End). Every change snaps to the chart's bars (whole hours of the app's zone on the Dashboard, quarters in the alert window), except where the data ends. View these messages, or the Messages figure, opens Messages for the picked bar, or for the time shown. In a narrow panel (a phone) the period picker sits beside the title in short words (24h, 7d, 30d), the title names only a picked bar's or a zoom's span (its days without the year) with Clear as a × beside it, and the row with View these messages is gone. Mail flow keeps one size in every state: logs older than the retention are a shaded part of the chart. Needs attention is as tall as its items up to 380 px (340 px on phones); past that they scroll inside it, with a line that counts them, and at the end of the list the page scrolls on. The alert window keeps Dismiss and Open in Messages (or Security) in a footer that stays while its content scrolls. Dismiss and Dismiss all act at once and offer Undo for 10 seconds (`offerAlertUndo`); Dismiss all names its count and leaves an alert that arrived later open, and an alert another tab dismissed says "Already dismissed". Mail storage, To review and Banned now show their last 7 days as a line under the figure (hourly samples kept 90 days, the Trend Samples job on Status): no line until a day of samples, a break where an hour has no sample, and a card whose source did not answer says Unknown.
- **Messages and the reading pane.** The Messages page has three columns from 1280 px: facets (Outcome and Direction with counts from `/api/messages/facets`, which counts exactly as the list does, the time presets and a custom range, More filters with sender, recipient, user and IP, Export CSV), the list, and the reading pane. From 1000 px the facets become chips above the list; below that the list stands alone and a message opens as a full-screen dialog. A list row shows sender, time (time of day for today, date before), subject, the outcome tag, direction, recipient, spam, folder and deliveries; queue ID, message ID, score, user and IP are in the reading pane. On a wide screen the first message opens in the pane and the open row is marked; the smart refresh keeps running while a message is docked. The list updates by itself with every filter: at the edge where new mail lands (the top, newest first; the end of the whole list, oldest first) it takes new messages in; anywhere else it stays and offers "N new messages" at that edge (`renderMessagesNew`), counted by `/api/messages/new` against the watermark the list came with. A time preset runs up to now at every request. The pane (`#message-modal`, docked as `ui-docked`) shows the subject, From/To/When and the outcome above the tabs (`renderMessageHeader`), and the Overview tab tells "What happened" as steps built from the Postfix, Rspamd and Dovecot logs (`buildDeliverySteps`), then Identifiers. Every id, tab and handler is the same as a dialog (`message-details.js`). The list loads one list at a time: new filters, a new order or the auto refresh drop what an older list still had on its way; the next page starts after the last message shown (a cursor, so nothing is skipped or shown twice), and a next page that failed waits for Try again. Sort, beside the search, is one button that turns the time order around (Newest first, Oldest first), its arrow showing which. The details scroll as one, with the tabs and the timeline's head pinned at the top. With several recipients, To is one line with "All N recipients", the outcome counts recipients with a count per other status that opens those recipients (not when the message as a whole was rejected, spam or discarded, or nothing is logged per recipient yet), and the Logs tab has a Recipients list (search, a count per status, problems first with their server, reason and attempts, six rows then Show all). A click on a recipient, or a pick in Recipient in the timeline's head, shows only its lines; with no recipient picked, a status or a search in the list narrows the timeline the same way; the lines of the whole message stay, dimmed and marked "All recipients".
- **Outbound > Queue and Quarantine tables.** One row per item with the actions at the end of the row and the bulk actions (Select All, the Selected actions, Flush All or Release All, Delete All) above the table. A queue row shows every recipient, the sender, how long ago it was queued, the queue ID and the last response per recipient; with several recipients Suppress opens a menu of them. A quarantine row shows Release, Not spam, Spam, Rule and Delete as buttons (only Details without the Read-Write key); the subject also opens Details. On phones the rows stack.
- **Status.** Key figures on top (containers running, blocklists listing you, mail storage used with amber above 75% and red above 90%, this app's version with the update link to Settings); the blocklists figure hides with the `blacklist` feature like its section. Containers are a grid with stopped ones first and in red. Blocklists are a table per monitored host with the listing lists named, Check now per host (`checkHost`) and Check Now for all with its progress bar (`checkBlacklists`); "All N lists" opens every result and stays open across refreshes. Background jobs are a table grouped by category with how often they run, the last result (feature off and disabled explain a missing Run), the last run, errors under the row and Run (`triggerBackgroundJob`). Log import, message linking with the recent incomplete ones, the mailcow system (with the mailcow update) and storage follow.
- **Domains.** A table with one row per domain: mailboxes and aliases under the name (with "open for the fix" when SPF, DKIM or DMARC has an error or a warning), a result per DNS check, as a word on wide screens and on a phone as an icon (check for OK, exclamation mark for a warning, cross for an error, each named for screen readers; SPF, DKIM, DMARC, TLSA, MTA-STS; the tooltip gives the message) and storage; on a phone the checks are two even lines of three, each name beside its result, and storage is only in the details, where each fact takes one line. There is no MX check, so there is no MX column. A row opens its details (`toggleDomainDetails`): the domain facts, the DNS records with View Record, Checked IPs, warnings, info and Expected Value, Check for this domain (`checkSingleDomainDNS`, which re-renders the row open) and the alias domains. The head keeps Last checked and Check Now (`checkAllDomainsDNS`, on the title line on a phone); search and "Show only domains with issues" filter the rows (`filterDomains`).
- **DMARC.** One page for DMARC and TLS, no tabs. All domains: the last 30 days in figures, messages per day across the domains, a domains table (policy, pass rate, TLS-RPT, encrypted, failing senders; a row opens the domain) and, beside it, a To do list built from the records, the failing senders and DMARC Insights. A domain: messages per day (a day opens its reports), a calendar with one square per day over the reports kept (its colour follows the day's pass rate and grows stronger with more mail, a day without reports is an empty square, a day before the retention is hatched, a day opens its reports; one Tab stop, arrows by day and by week, Home, End and Enter; on a phone it scrolls sideways from the newest weeks), the mail flow (domain, senders, reporting receivers), senders grouped by network and failing first (a row opens the sender), daily reports, and TLS (figures, chart, a row per receiver); beside it To do and Records, where SPF and DKIM open a window with how much mail passed and each sender's share, weakest first (a sender opens its details), and DMARC opens a window with the record, its settings, the current record under its own heading, the record check's notes as a coloured box, the three policies as a choice in their colours (None red, Quarantine amber, Reject green; `dmarcPickPolicy`; the next stricter one picked first) showing what the picked one would do and its record to copy. Rates show green from 95%, amber from 80%, red below. Old addresses (/dmarc/tls, /dmarc/<domain>/sources) open the matching screen. Breadcrumbs lead back. Upload Report shows only when manual upload is enabled, Fetch reports (pulls them from the IMAP mailbox) only when IMAP is enabled, with the last fetch and View History; on a phone Fetch reports and an Upload Report icon sit on the title line, and the last fetch and Manage Reports are one line of links under the description. To do uses the dashboard's alert rows. On a phone a domain card puts each figure's name beside its value; a domain leaves out the mail flow (the Senders table says the same) and its Daily reports start folded, and a record window puts each fact's name beside its value. On a phone the sender, report day and TLS day pages show their figures with each name beside its value, two to a line, and their tables as lists (the name and its count on a line, then the details and the results as coloured tags, then who reported it). The fetch history, Manage Reports and the record windows are dialogs. Manage Reports lists the reports by domain (sortable columns, Delete all per domain with the counts in the confirmation) above all reports, paged, with a search by domain or reporter that filters them on the server (`searchReportsManagement`) and column headers that sort them on the server across pages (`sortReportsManagement`); deletion shows only when allowed.
- **Mailbox Stats and Rate Limits.** One page with three tabs (Statistics, Rate Limits, Forwarding; Statistics and Forwarding hide with Mailbox Stats, Rate Limits with its own feature). Statistics: key figures for the chosen period, search with the Sort button, the period picker (presets and a custom range), domain, Active Only and Hide Zero Activity behind the Filters icon, and Clear filters, then a table of mailboxes; a row opens quota, messages, dates, rate limit, access with last logins, counts that open Messages filtered on the address, and the aliases with their own clickable counts. On a phone a mailbox shows its address with the activity chart, storage and aliases, services and four figures; the counts are two lists (Traffic, Sent mail) with every count still opening Messages; an alias shows only its non-zero counts and a tap (`toggleMailboxAlias`) opens all of them. Forwarding: the aliases and mailbox rules that send mail outside the server, with the address, type, targets and last forwarded time. Rate Limits: the activity chart with its window, Blocked senders (search, Reset counter, a sender opens its refused messages) and Configured limits (All, Mailboxes, Domains, search, Apply to filtered, Edit per row). Without the Read-Write key the editing and Reset counter are removed and a locked area says why.
- **Outbound and Rspamd.** Outbound has the tabs Queue and Suppressions; a tab whose feature is off is hidden, and a page with one tab left shows no tab bar (`TAB_FEATURES`, `applyTabFeatures`). The Rspamd page holds the maps, with its own feature. Old addresses (`/queue`, `/spam-filter`, `/spam-filter/maps`) and history entries open the new place (`canonicalRoute`). Open in Rspamd, in the More menu of Suppressions, opens the Recipient Denylist there (`openRspamdMap`). Suppressions: key figures, a filter bar (search, reason, state, Clear) with Add Suppression and a More menu (Export CSV, Import CSV), and a table with the address (domain patterns shown as the domain), reason and source tags, bounces, expiry, Rspamd sync state, age and Edit, Disable or Enable, Delete. Add and Edit are v3 dialogs. Rspamd: maps grouped by category as rows that open the editor (Regex Wizard for regex maps, Validate with line errors and warnings, Save Changes); without Rspamd configured a locked area leads to Settings, without the Read-Write key a locked area says maps are read-only.
- **Settings.** Version Information (current version opens its changelog, the latest version with Up to Date or Update Available, Last checked and Check Now, the update note with the changelog) and Configuration (mailcow URL, server IP, authentication, local domains) as key and value panels; local domains as chips when there are any. With editing off, a locked area explains it and the runtime values, SMTP and DMARC status show read-only with Test SMTP and Test IMAP. With editing on, Edit configuration has the categories as a side menu (a picker on narrow screens), groups of fields, a mark on values that differ from their default, Reset to default or Clear, fields locked by ENV, the feature toggles (disabling one warns that its data is deleted), status facts on the SMTP, DMARC IMAP and GeoIP tabs, and the alert destinations with a v3 dialog.
- **Shared dialogs and notices.** Confirmations (`showConfirmModal`) are a v3 dialog in the current theme: the confirm button is red for destructive actions; Escape, Cancel and a click outside cancel. A click outside closes a dialog only when the press started outside too (`uiBackdropClick`), so a text selection that ends there keeps it open; a click that ends a text selection in a list row leaves the row closed (`uiRowHeld`). Dialogs, sheets and the phone menus are layers (`router.js`): Escape and Back close only the top one, focus moves into a layer and back to what opened it, and the page behind is inert. A dialog with typed fields does not close on a click outside and asks "Discard your changes?" before dropping them; leaving a page with unsaved changes asks "Leave without saving?" (`uiConfirmLeave`), and the browser asks when the tab closes. Toasts (`showToast`) sit at the bottom corner (above the tab bar on phones) with a tone per type and close by themselves after four seconds, waiting while the pointer or the focus is on them; a toast can carry an action (Undo, Retry, Refresh) and stays while it runs. Every list whose column headers hide on phones has one Sort button at every size, beside its search or at the end of its header row: a menu with Sort by and Order (worded per column), the same order as the headers, Default order where the list names no default column, and a dot when the order is not the default; Manage Reports has no Sort button (its headers sort) and the Status import table does not sort. Filters on Security, the mail queue and Mailbox Stats is a funnel icon with the number in use. The browser tab names the page and its tab; Back and Forward return a page to where it was scrolled. Hover styles apply only where a pointer can hover; spacing follows the reading direction (charts and the DMARC calendar stay left to right); animations stay under reduced motion. Every popup has one look on a desktop and on a phone. A dialog built in JavaScript comes from `uiDialog` (`utils.js`): a head with its title and an X (a question has none), a body that scrolls, the actions in a foot, and a set width (`sm`, `md` or `wide`). The dialogs in `index.html`, the container log included, have the same frame. On a phone every dialog is a bottom sheet, and a pull down closes it (a question as Cancel). Sheets come from `uiSheetShow`, drop-downs from `uiPicker`, row menus from `uiMenu` and notices from `showToast`, all with the same X (`UI_CLOSE_ICON`). `.github/tests/popups.test.cjs` fails on a popup built any other way: dialog or menu markup outside these builders, a `<dialog>` or popover element, fixed positioning, a CSS class that floats on its own, or the browser's `alert`, `confirm` or `prompt`. `popups.a11y.cjs` opens every dialog and checks its frame, the click outside, the pull down and the question before dropping changes. The Logs page keeps its toggles (Pause, Live, Auto-scroll, Wrap), service list and quick filters as `aria-pressed` and `aria-current` states. On the Logs page and in the container log a click on a line selects the whole line, with Copy at its end (`data-line-select`). On the Logs page selecting text turns Auto-scroll off and keeps new lines from trimming the selected ones, and lines that arrive meanwhile show "N new lines" at the newest edge, which goes there and turns Auto-scroll on; the container log pauses its refresh while text is selected in it or it is scrolled up from its newest line. A disabled feature shows a locked area with Go to Dashboard.
- **Badges** use the recipes in `APP_COLORS` (soft fill plus a subtle border, squared corners, not rounded pills). Pages already on the v3 design use `uiStatusTag` and `uiDirectionTag` (`frontend/utils.js`) instead: the tone follows the meaning (delivered and sent green, deferred amber, bounced and rejected red, spam its own colour, anything else neutral) and the text is the status itself.
- **Cache busting.** A local CSS or JS link with an empty `?v=` gets a hash of the file's content from the server, so a changed file always gets a new URL.
- **Utility classes are compiled, not generated in the browser.** The Tailwind utilities the markup still uses are built once into `assets/css/utilities.css` (`bash .github/scripts/build-utilities-css.sh`, Tailwind 3.4.19). After adding or changing a utility class, rebuild it; CI fails when the file does not match the markup. A class assembled at runtime (`bg-${color}-100`) must be in the safelist of `.github/tailwind/tailwind.config.cjs` (`utilities-css.test.cjs` checks this). New UI is built on the `ui-` components instead.

## Manual checks per behavior

| Behavior | What to check |
|---|---|
| Click to copy | Hovering the value (with a pointer) shows a faint background and a copy icon. Clicking copies the exact value (not the truncated display), the icon turns into a check mark for 1.5 s, and a toast says "Copied: <value>". The Clipboard API only works in a secure context (HTTPS or localhost); on plain HTTP the click says "Copying needs HTTPS. Select the text and copy it yourself." |
| Tooltips | Hovering shows the same text as before. Dynamic tooltips show the full value where the cell truncates it. |
| Toasts | One toast at a time (a new one replaces the old), bottom of the screen, colour by type (success, error, warning, info), disappears after about 4 s, waiting while the pointer or the focus is on it. Undo after Dismiss on the Dashboard stays 10 s; Retry and Refresh stay until used or closed; a toast stays while its action runs. The wording is part of the product; keep it. |
| Confirmation dialogs | Every action listed here still asks first, with the same title and message, and Escape/Enter still work where noted under keyboard handling. |
| Country flags | The flag image appears next to IP addresses where listed, at the listed size, with no emoji fallback and no external image source. Check on Windows. |
| Markdown | Open a help page, the changelog from the footer, and the update changelog in Settings, in light and dark theme. Headings, paragraphs, nested lists (three levels), inline code, code blocks, tables, block quotes and links all look as before, the background stays transparent, and nothing is unreadable in dark mode. |
| Controls wired in JavaScript | Each listed button, tab or form still reacts. These are invisible to the automatic inventory test. |
| Filters and view options | Every drop-down keeps its options in the same order and wording, the Sort button and the column headers show the same order, and filtering or sorting still changes the list. |
| Charts | The chart renders with data, hover shows its tooltip, and it is readable in both themes. Mail flow and the alert window's chart zoom with a drag, Ctrl+wheel, a pinch and the buttons, keep their size, and the strip under them follows the zoom. |
| Colour thresholds | The value changes colour at the listed threshold (for example storage above 75% and above 90%). |
| Dates and numbers | Times are in the app's `TZ` (UTC when unset), written as Date Format and Time Format say; large counts keep their separators. |
| Help topics | Each help button opens the listed topic. |
| Empty states | An empty list shows its sentence, not a blank area or a broken table. |
| Loading states | A spinner or "Loading..." appears while data loads; the page never shows stale data without an indicator. |
| Persisted preferences | The preference survives a reload. |
| Auto refresh | The page refreshes on its own at the listed interval, and stops when you leave it. |
| Address bar | The URL changes as listed, so the view can be bookmarked, shared and reloaded. |
| Keyboard | Escape closes only the top layer; Enter still confirms where noted; sortable headers and rows that open on click work with Enter and Space; the strip's edges move with the arrows, Page Up, Page Down, Home and End; the DMARC calendar is one Tab stop with arrows by day and by week. |
| Gated states | Each state in the next section still appears under its condition, with the same explanation and the same way out (a link or the place to configure it). Run the browser pass in both modes (see below). |

## Gated and conditional states

Many parts of the UI change with the configuration: a feature can be turned off, a key or password can be missing, settings can be read-only. These states are easy to miss in a redesign because a normal test instance never shows them. Each row names the condition, what the user sees and where it is rendered.

### Global (navigation, header, footer)

| Condition | What the user sees | Rendered by |
|---|---|---|
| A feature is listed in `disabled_features` (`/api/info`; env `DISABLED_FEATURES`: netfilter, queue, quarantine, suppressions, rspamd, domains, dmarc, mailbox-stats, rate-limits, logs, blacklist, devices; the old `spam-filter` means suppressions and rspamd) | Its entry disappears from the sidebar, the phone tab bar and the sheet; Outbound goes only when both its features are off, otherwise only the tab goes; a group whose pages are all off loses its heading | `applyFeatureToggles` (`tab-<id>`, `tabbar-<id>`, `mobile-tab-<id>`, `[data-nav-group]`) |
| Only `mailbox-stats` is disabled, `rate-limits` is on | The tab stays and is relabelled "Rate Limits"; the Statistics and Forwarding views and the view switcher are hidden | `applyFeatureToggles`, `setNavTabLabel` |
| Both `mailbox-stats` and `rate-limits` are disabled | The tab is hidden | `applyFeatureToggles` |
| `rate-limits` is disabled | The Rate Limits view button is hidden and the page falls back to Statistics | `applyFeatureToggles`, `mailboxStatsSwitchView` |
| The URL of a disabled feature is opened directly | The page is replaced by "{Label} is disabled", "This feature has been turned off by the administrator in Settings → Features." and a Go to Dashboard button; the URL stays | `switchTab` |
| `auth_enabled` | Sign out is shown in the account menu; without it the auth check is skipped | `checkAuthentication`, `#logout-btn` |
| mailcow connection (`/api/status/mailcow-connection`) | Header indicator: green "Connected to mailcow", red "Not connected to mailcow", or grey "Connection status unknown" | `#mailcow-connection-indicator` |
| App update available (`/api/status/app-version`) | Footer badge "Update Available" that opens the changelog modal | `#update-badge` |
| mailcow update available (`/api/status/version`) | Footer link with the title "Update available: {version}", opens the mailcow update modal | `#mailcow-update-badge` |

### Login page (`login.html`)

| Condition | What the user sees | Rendered by |
|---|---|---|
| Authentication is off | Redirect to the app | inline script |
| `oauth2_enabled` (`/api/auth/provider-info`) | The OAuth2 button with the provider name | `#oauth2-section` |
| `basic_auth_enabled` is false | The username and password form is hidden | `#login-form` |
| Both methods on | An "OR" separator between them | `#auth-separator` |
| `?error=` in the URL | A red error box, with its own text for `oauth2_error`, `invalid_state`, `missing_code`, `no_token`, `session_capacity` ("Login capacity reached..."), `sign_in_changed` ("Sign-in settings just changed...") and `server_error` | `#login-error` |

### Missing Read-Write mailcow API key (`MAILCOW_API_KEY_RW`)

The same missing key is handled in two ways today. Some pages explain it; others hide their controls without a word.

| Page | What the user sees | Rendered by |
|---|---|---|
| Security, Settings, Fail2ban card | Locked area "Editing Fail2ban is locked": editing needs a Read-Write API key (`MAILCOW_API_KEY_RW`), configure it in Settings → mailcow → Connection, with an Open Settings button. The fields stay visible and disabled | `securityCardHtml`, `uiLocked` |
| Security, Lists | Locked area "The lists are read-only here" says why and where to configure the key. Add and Remove are gone; Remove on a ban a rule wrote stays, because it goes through the rule | `renderSecurityLists`, `uiLocked` |
| Security, Settings, rule cards | Ban in Watch first / Ban is disabled with the title "Banning needs the Read-Write API key"; the rules can still watch | `securityCardBody` |
| Security, netfilter log | Ban and Unban buttons are removed from the rows, and a locked area "Ban and Unban are locked" above the list says why and where to configure the key | `renderNetfilterData`, `uiLocked` |
| Security, Overview | Ban, Allow, Unban and Ban permanently are removed from the address rows, and a locked area "Ban, Allow and Unban are locked" above the list says why and where to configure the key. The Ban button on a rule's catch (it shows the rule's ban length, Ban 1w or Ban 30d) needs the key too; Dismiss and Undo stay | `securityDescribe`, `renderSecurityOverview`, `uiLocked` |
| Security, Overview | Until the Fail2ban data has loaded the Banned count shows "-", Fail2ban in the Protection row shows "?", and Ban and Allow are not offered. When mailcow does not answer, a note under the filters says its bans are not shown and nothing can be banned from here | `securityDescribe`, `securityProtections`, `renderSecurityOverview` |
| Security, Settings, Outgoing spam card | Locked area "Abuse protection controls are locked" above the activity, which stays readable; all actions hidden. Without the Read-Write key it says the key is needed, with Open Settings; when the protection is off it points to the card's own switch | `renderSmtpAbusePanel`, `uiLocked` |
| Outbound, Queue | Toolbar, checkboxes and Retry/Hold/Unhold/Delete are gone, and a locked area "Queue actions are locked" says why and where to configure the key. Suppress stays | `applyQueueFilters`, `uiLocked` |
| Quarantine | Bulk and per-item Release/Delete/Learn, the details modal actions and the whole Auto-Rules section are hidden, and a locked area "Quarantine actions are locked" names them and where to configure the key. Details stays | `renderQuarantineData`, `initQuarantineRules`, `uiLocked` |
| Rspamd | Locked area "Read-Only Mode": MAILCOW_API_KEY_RW is not configured, you can view maps but cannot save changes, with Open Settings (the Save button of the map editor itself is not gated) | `renderRspamdMapsList` |
| Mailbox Stats, Rate Limits | Locked area "Editing rate limits is locked" with the Read-Write key sentence and Open Settings; Edit, Apply to filtered, the bulk panel and Reset counter are hidden | `renderRateLimitReadOnlyNotice` |

The v3 redesign replaces these with one consistent locked-area component that says what is missing and where to configure it (decided 2026-09-25): `uiLocked(title, text)` in `frontend/utils.js`, styled by `.ui-locked`, always with an Open Settings button. Pages move to it as they are redesigned; the rows above say which already use it.

### Features that are off or not configured

| Page | Condition | What the user sees | Rendered by |
|---|---|---|---|
| Dashboard | `blacklist` disabled | The blacklist card is hidden | `#dashboard-blacklist-card` |
| Dashboard | Unacknowledged alerts of Security, Domains and DMARC & TLS | Rows in Needs attention with a severity tag, the time, Show activity or an Open button for the alert's page, and Dismiss where the user can act in its area; a Dismiss all alerts button in the panel head counts the alerts the user can dismiss | `loadDashboardSecurityAlerts`, `openStoredAlert` |
| Dashboard | A server check needs a look | Needs attention lists mailcow not reachable, a blocklist listing, stopped containers, DMARC insights and app or mailcow updates, each with a button to where it is handled; with nothing, "Nothing needs attention right now."; a check that could not run keeps what it showed and says "Some checks could not run." with Retry | `loadDashboardAttention` |
| Every page with the top bar, and every page on a phone | Needs attention has items | The header bell counts every open item (red for a failing one or a critical alert, amber for warnings, plain for news, a grey dot when a check could not run) and opens the same rows in a window under it, a sheet on a phone; desktop Messages has no top bar and no bell | `updateAttentionBell`, `attnWindowOpen` |
| Message details | `netfilter` disabled | The Security tab of the modal is hidden | `#modal-tab-netfilter` |
| Security, Settings, Outgoing spam card | SMTP abuse protection off | The card's switch is off, and inside "Automatic protection is off." with a locked area that points to the switch When editing settings is off, the switch is disabled and a locked area "Editing settings is off" says how to turn it on | `securityCardHtml`, `renderSmtpAbusePanel` |
| Security, Settings, Countries card | No GeoIP | The switch is disabled, the card shows "Needs GeoIP" and a locked area "Needs GeoIP"; the Overview's Protection row shows a cross with "needs GeoIP" | `securityCardHtml`, `securityProtections` |
| Security | No GeoIP data | "No country data for these IPs; check Settings > GeoIP." (also shown when GeoIP is set up but the listed addresses have no country) | `#country-chart-empty` |
| Rspamd | `RSPAMD_PASSWORD` missing | Locked area "Rspamd Not Configured" with the message and a Go to Settings button | `loadRspamdMaps` |
| DMARC | Manual upload disabled | The Upload Report button is hidden | `updateDmarcControls` |
| DMARC | IMAP sync disabled | The Fetch reports button and the last sync line are hidden | `updateDmarcControls` |
| DMARC | Report deletion disabled | Locked area "Deleting reports is off" in Manage Reports with Open Settings, and no Delete or Delete all buttons | `renderReportsDomains`, `renderReportsManagementTable` |
| DMARC | Policy insights available | No banner: a domain whose policy only monitors gets a To do item with the first recommendation as its text, and the sidebar counter and Needs attention on the Dashboard count the domains with insights | `dmarcHomeTasks`, `loadNavCounters`, `loadDashboardAttention` |
| Mailbox Stats | Domain limits unreadable | Amber strip "Domain limits could not be read from mailcow: {error}" | `renderRateLimitConfigCard` |
| Logs | Raw log collection off | Locked area "Live Log Viewer is Disabled" with the place to enable it (Settings → Logs) and Open Settings | `loadLogViewer` |
| Logs | No services enabled | Locked area "No log services available" with "Enable services in Settings → Logs." and Open Settings | `loadLogViewer` |
| Logs | WebSocket state | Green, yellow or red dot with Connected, Paused or Disconnected | `updateWsIndicator` |
| Status | `blacklist` disabled | The IP Blacklist Monitor section is hidden | `#blacklist-section` |
| Status | A job's feature is off | Job card faded with a "feature off" badge, no Run button | `renderJobCard` |
| Status | A job is disabled for another reason | The Run button is hidden and a "disabled" tag explains it (tooltip: turned off in its settings) | `renderJobCard` |
| Status | A job is running | Run button disabled, "Job is running" | `renderJobCard` |

### Settings

| Condition | What the user sees | Rendered by |
|---|---|---|
| `SETTINGS_EDIT_VIA_UI_ENABLED` is off | Read-only cards with the current values, under a locked area "Editing settings is off" that says to set `SETTINGS_EDIT_VIA_UI_ENABLED=true` in `.env` and run `docker compose up -d`; the search in the top bar shows no settings | `renderSettings`, `uiLocked`, `gsOff` |
| Editing is on | "Edit configuration" with the note "Priority: Default → DB → ENV. Environment variables always override DB values and cannot be changed from here." | `renderSettings` |
| Settings not migrated yet | Only a "Migrate Settings from ENV" button with a short explanation, no Save button; the form fields are read-only until the migration | `renderSettings` |
| A key is set by an environment variable | The field is disabled, with a lock icon and "Controlled by ENV variable - cannot be changed from here." | `renderSettingsEditField` |
| `DISABLED_FEATURES` or `RAW_LOGS_SERVICES` set by the environment | Switches disabled, "Set by ENV (DISABLED_FEATURES), change it there" or "Set by ENV (RAW_LOGS_SERVICES), change it there" | `renderSettingsEditField` |
| A Logs service another page reads (`raw_logs_required` in `/api/settings/info`) | Its row says "Always collected for <pages>"; switching it off only hides it on the Logs page | `renderSettingsEditField` |
| A value differs from its default | Amber highlight with "Reset to default" or "Clear" | `renderSettingsEditField` |
| A feature is disabled | Its Settings tab is hidden | `SETTINGS_TAB_FEATURE_MAP` |
| Saving settings | The page reloads, with "Features updated - reloading..." or "Settings saved - reloading...", only when features, the app title or logo, Basic Auth or OAuth2, or the mailcow URL changed: the rest of the app reads them once at page load. Any other save refreshes Settings in place with "Settings saved" | `renderSettings` (`SETTINGS_READ_AT_PAGE_LOAD`) |
| mailcow Read-Write API key and Rspamd password | Each: "Not checked", "Not configured", "Accepted" or a red "Rejected", "Read-only key", "Redirected", "Connection error", "Unexpected answer" whose tooltip says what to fix, and when it was last checked; checked right after a new or changed key, password or URL is saved (the message is shown again after the page reloads), and from Validate | `renderCredentialStatus`, `validateCredential` |
| GeoIP | With MaxMind as the source, "Not checked", "Not configured", "License valid" or a red error; database "Databases ready", "Database check failed" with Repair, "Not checked", "Not installed" or "Not configured" | `renderMaxMindStatus`, `renderGeoIPDbStatus` |
| Turning Basic Auth on without a password | A toast, then the "Verify Credentials" modal | `renderSettings` |
| Disabling a feature that has data | The warning "Disabling a feature permanently deletes its stored data." and a confirmation modal before the purge | `showFeatureDisableConfirmModal` |
| Notification destination disabled or failing | Faded card with a "disabled" tag, a coloured status dot and the last error | `renderNotificationChannels` |

### Checking the gated states in a browser

`UI_SMOKE=1 bash .github/scripts/smoke.sh <image>` runs the browser pass twice: once with every feature on and settings editable, and once locked, with every feature in `DISABLED_FEATURES` and `SETTINGS_EDIT_VIA_UI_ENABLED` off. Both runs have no Read-Write key, no Rspamd password and GeoIP off, so the locked banners above render in both.

## How this catalog was checked

The tables are generated from the code. On 2026-09-24 the catalog was also compared against a running instance with real data: every page, every sub-tab and view switch, the Settings tabs and the detail views were opened in a headless browser (read-only: no save, delete, ban, release or run). That pass added the controls wired in JavaScript, the drop-down options, charts, colour thresholds, tooltips set from JavaScript, and the timezone, header and footer invariants. No data from that instance is recorded here.

<!-- generated:start (node .github/scripts/ui-catalog.cjs --write) -->

## Reference tables

Generated from the code. Do not edit by hand; run `node .github/scripts/ui-catalog.cjs --write` after a change.

| Behaviour | Count |
|---|---|
| [Click to copy](#click-to-copy) | 22 |
| [Tooltips](#tooltips) | 292 |
| [Toasts](#toasts) | 197 |
| [Confirmation dialogs](#confirmation-dialogs) | 40 |
| [Country flags](#country-flags) | 7 |
| [Markdown rendering](#markdown-rendering) | 4 |
| [Controls wired in JavaScript](#controls-wired-in-javascript) | 83 |
| [Filters, sorting and view options](#filters-sorting-and-view-options) | 10 |
| [Charts](#charts) | 1 |
| [Colour thresholds](#colour-thresholds) | 0 |
| [Help topics](#help-topics) | 17 |
| [Empty states](#empty-states) | 39 |
| [Loading states](#loading-states) | 29 |
| [Persisted preferences](#persisted-preferences) | 9 |
| [Auto refresh and timers](#auto-refresh-and-timers) | 9 |
| [Address bar and deep links](#address-bar-and-deep-links) | 2 |
| [Keyboard handling](#keyboard-handling) | 19 |
| [Badge colours](#badge-colours) | 11 |

### Click to copy

Fields that copy their value on click (hover shows a copy icon and "Click to copy").

| Page | What | Code |
|---|---|---|
| Shell | copyToClipboard: `${escapeHtml(JSON.stringify(text))}` | `frontend/agents.js:97` (agentsConnectHelp) |
| Message details | copies: `host` | `frontend/message-details.js:421` (renderRelay) |
| Message details | copies: `qid` | `frontend/message-details.js:868` (buildDeliverySteps) |
| Message details | copies: `data.queue_id` | `frontend/message-details.js:959` (renderOverviewTab) |
| Message details | copies: `data.message_id` | `frontend/message-details.js:960` (renderOverviewTab) |
| Security | copies: `a.ip` | `frontend/security.js:381` (securityRow) |
| Outbound | copies: `qid` | `frontend/app.js:3732` (drawQueueRows) |
| Quarantine | copies: `data.subject \|\| '-'` | `frontend/app.js:4230` (renderQuarantineDetailContent) |
| Status | copies: `item.message_id \|\| 'N/A'` | `frontend/app.js:5768` (renderStatusCorrelation) |
| Domains | copies: `aliasDomain.domain_name` | `frontend/domains.js:344` (renderAliasDomain) |
| Domains | copies: `check.dkim_domain` | `frontend/domains.js:372` (renderDNSCheck) |
| Domains | copies: `check.record \|\| check.actual_record` | `frontend/domains.js:373` (renderDNSCheck) |
| Domains | copies: `check.expected_record` | `frontend/domains.js:395` (renderDNSCheck) |
| DMARC | copyToClipboard: `'${escapeJsArg(text)}'` | `frontend/dmarc.js:718` (dmarcCopyBlock) |
| Mailbox stats | copies: `event.qid` | `frontend/rate-limits.js:532` (renderRateLimitEventRow) |
| Settings | copyToClipboard: `oauth2TestDetailsText(details)` | `frontend/settings.js:281` (showOAuth2VerifyModal) |
| Shared | copies: `ip` | `frontend/app.js:6032` (renderGeoIPInfo) |
| Shared | copies: `ip` | `frontend/app.js:6038` (renderGeoIPInfo) |
| Shared | copyToClipboard: `'${safeText}'` | `frontend/utils.js:808` (copyableText) |
| Shared | copies: `text` | `frontend/utils.js:869` (uiEntity) |
| Shared | copyToClipboard: `copy.dataset.entityCopy` | `frontend/utils.js:895` (uiEntityAttr) |
| app.js (mixed) | copyToClipboard: `field.value` | `frontend/users.js:270` (usersWirePassword) |

### Tooltips

Native `title` tooltips. Dynamic ones show the expression that builds the text.

| Page | What | Code |
|---|---|---|
| Shell | "Click to copy" | `frontend/entity-card.js:164` (entityCardHeader) |
| Shell | "Dashboard" | `frontend/index.html:380` |
| Shell | "Needs attention" | `frontend/index.html:387` |
| Shell | "Search" | `frontend/index.html:389` |
| Shell | "Needs attention" | `frontend/index.html:407` |
| Shell | "Collapse menu" | `frontend/index.html:416` |
| Shell | "Server status" | `frontend/index.html:417` |
| Shell | "mailcow connection status" | `frontend/index.html:418` |
| Shell | "Dashboard" | `frontend/index.html:429` |
| Shell | "Messages" | `frontend/index.html:433` |
| Shell | "Outbound" | `frontend/index.html:434` |
| Shell | "Quarantine" | `frontend/index.html:435` |
| Shell | "Security" | `frontend/index.html:439` |
| Shell | "Rspamd" | `frontend/index.html:440` |
| Shell | "DMARC &amp; TLS" | `frontend/index.html:441` |
| Shell | "Status" | `frontend/index.html:445` |
| Shell | "Domains" | `frontend/index.html:446` |
| Shell | "Mailbox Stats" | `frontend/index.html:447` |
| Shell | "Devices" | `frontend/index.html:448` |
| Shell | "Logs" | `frontend/index.html:449` |
| Shell | "Settings" | `frontend/index.html:452` |
| Shell | "About" | `frontend/index.html:453` |
| Shell | "Account menu" | `frontend/index.html:458` |
| Shell | "Theme" | `frontend/index.html:463` |
| Shell | "Close" | `frontend/index.html:1441` |
| Shell | set in JS: "Theme: {0}. Switch to {1}" | `frontend/app.js:6181` (showThemeControls) |
| Shell | set in JS: dynamic: `problems.join(', ')` | `frontend/app.js:877` (loadNavCounters) |
| Shell | set in JS: "Connected to mailcow" | `frontend/app.js:908` (loadMailcowConnectionStatus) |
| Shell | set in JS: "Not connected to mailcow" | `frontend/app.js:916` (loadMailcowConnectionStatus) |
| Shell | set in JS: "Connection status unknown" | `frontend/app.js:931` (loadMailcowConnectionStatus) |
| Shell | set in JS: dynamic: ``Update available: v${data.latest_version}`` | `frontend/app.js:952` (loadAppVersionStatus) |
| Shell | set in JS: dynamic: ``Update available: ${data.latest_version}`` | `frontend/app.js:1054` (loadMailcowVersionStatus) |
| Shell | set in JS: dynamic: `label` | `frontend/app.js:6431` (syncNavToggle) |
| Dashboard | "Earlier" | `frontend/app.js:2996` (mailFlowFoot) |
| Dashboard | "Zoom out" | `frontend/app.js:2997` (mailFlowFoot) |
| Dashboard | "Zoom in (or pinch, drag across bars, Ctrl+wheel)" | `frontend/app.js:2998` (mailFlowFoot) |
| Dashboard | "Later" | `frontend/app.js:2999` (mailFlowFoot) |
| Dashboard | "Reset zoom" | `frontend/app.js:3000` (mailFlowFoot) |
| Dashboard | dynamic: `${escapeHtml(mailFlowSpan(b.s, b.e))}: ${Number(b.messages).toLocaleString()}...` | `frontend/app.js:3041` (renderMailFlowChart) |
| Dashboard | "Logs older than the retention days are cleaned up" | `frontend/app.js:3045` (renderMailFlowChart) |
| Dashboard | "Dismiss" | `frontend/index.html:559` |
| Dashboard | "Help - Dashboard" | `frontend/index.html:565` |
| Dashboard | "Clear" | `frontend/index.html:588` |
| Dashboard | "Opens these messages. Each message counts once, as on the Messages page; a message to three recipients is o..." | `frontend/index.html:591` |
| Dashboard | set in JS: "" | `frontend/app.js:2870` (mailFlowFiguresUnknown) |
| Dashboard | set in JS: dynamic: `text` | `frontend/app.js:3095` (renderMailFlowStats) |
| Dashboard | set in JS: dynamic: `lines.filter(Boolean).join(', ')` | `frontend/app.js:3112` (renderMailFlowStats) |
| Messages | dynamic: `${escapeHtml(msg.sender \|\| '')}` | `frontend/app.js:1331` (renderMessageRow) |
| Messages | dynamic: `${escapeHtml(msg.recipient \|\| '')}` | `frontend/app.js:1334` (renderMessageRow) |
| Messages | dynamic: `${escapeHtml(msg.subject \|\| 'No subject')}` | `frontend/app.js:1336` (renderMessageRow) |
| Messages | "Matched whole, not as a part of a longer value" | `frontend/app.js:4791` (updateMessagesFilterState) |
| Messages | "Remove this filter" | `frontend/app.js:4792` (updateMessagesFilterState) |
| Messages | "Help - Messages" | `frontend/index.html:630` |
| Messages | "Filter by sender, recipient, user or IP" | `frontend/index.html:670` |
| Messages | set in JS: dynamic: `messagesNoId ? '' : 'Messages without a usable Message-ID could not be linked...` | `frontend/app.js:1492` (renderMessagesNoId) |
| Messages | set in JS: dynamic: `asc ? 'Oldest first. Click for newest first' : 'Newest first. Click for oldes...` | `frontend/app.js:1555` (renderMessagesSort) |
| Message details | "Show every recipient" | `frontend/message-details.js:316` (renderLogTimeline) |
| Message details | "This delivery attempt never reached a final outcome" | `frontend/message-details.js:380` (renderRelatedDeliveries) |
| Message details | "Click to copy" | `frontend/message-details.js:421` (renderRelay) |
| Message details | dynamic: `Show the logs of ${escapeHtml(r.address)}` | `frontend/message-details.js:732` (renderRecipientRows) |
| Message details | dynamic: `Open the delivery to ${escapeHtml(r.address)}` | `frontend/message-details.js:765` (renderOtherDeliveryRecipients) |
| Message details | "Open Spam Analysis" | `frontend/message-details.js:826` (renderMessageHeader) |
| Message details | dynamic: `${escapeHtml(hasSubject ? data.subject : 'No subject')}` | `frontend/message-details.js:834` (renderMessageHeader) |
| Message details | "Security events" | `frontend/message-details.js:1233` (updateSecurityTabIndicator) |
| Message details | set in JS: dynamic: `== step.title) { prev.count = (prev.count \|\| 1) + 1` | `frontend/message-details.js:915` (buildDeliverySteps) |
| Security | dynamic: `${escapeHtml(log.message \|\| '')}` | `frontend/app.js:1711` (renderNetfilterData) |
| Security | dynamic: `Unban ${escapeHtml(log.ip)}` | `frontend/app.js:1714` (renderNetfilterData) |
| Security | dynamic: `Put ${escapeHtml(fail2banEntry(log.ip))} on the denylist; it stays until removed` | `frontend/app.js:1715` (renderNetfilterData) |
| Security | "Show the log line" | `frontend/app.js:1716` (renderNetfilterData) |
| Security | "Matched whole, not as a part of a longer value" | `frontend/app.js:3457` (renderNetfilterExact) |
| Security | "Remove this filter" | `frontend/app.js:3457` (renderNetfilterExact) |
| Security | dynamic: `${escapeHtml(item.message \|\| '')}` | `frontend/entity-card.js:965` (entitySecurityRow) |
| Security | "Help - Security" | `frontend/index.html:752` |
| Security | "Addresses that are not banned" | `frontend/index.html:761` |
| Security | "Filters" | `frontend/index.html:788` |
| Security | dynamic: `${escapeHtml(`${name}: ${label}${note ? `, ${note}` : ''}`)}` | `frontend/security.js:242` (securityProtectionButton) |
| Security | "Lift the ban; the rule leaves it alone for a week" | `frontend/security.js:279` (securityDescribe) |
| Security | "Not an attack: the rule leaves it alone for a week" | `frontend/security.js:280` (securityDescribe) |
| Security | dynamic: `Remove ${escapeHtml(a.listedAs)} from the allowlist` | `frontend/security.js:287` (securityDescribe) |
| Security | dynamic: `Remove ${escapeHtml(a.listedAs)} from the denylist` | `frontend/security.js:294` (securityDescribe) |
| Security | dynamic: `Unban ${escapeHtml(a.ip)}` | `frontend/security.js:310` (securityDescribe) |
| Security | dynamic: `Unban ${escapeHtml(a.bannedThrough)}` | `frontend/security.js:318` (securityDescribe) |
| Security | "Put it on the denylist" | `frontend/security.js:319` (securityDescribe) |
| Security | dynamic: `Unban ${escapeHtml(fail2banBare(a.f2b.network \|\| a.ip))}` | `frontend/security.js:327` (securityDescribe) |
| Security | "Put it on the denylist" | `frontend/security.js:328` (securityDescribe) |
| Security | dynamic: `${escapeHtml(length.title)}` | `frontend/security.js:351` (securityDescribe) |
| Security | dynamic: `Put ${escapeHtml(fail2banEntry(a.ip))} on the denylist; it stays until removed` | `frontend/security.js:358` (securityDescribe) |
| Security | dynamic: `Add ${escapeHtml(fail2banEntry(a.ip))} to the allowlist` | `frontend/security.js:359` (securityDescribe) |
| Security | dynamic: `Attempts ${securityWindowText()}` | `frontend/security.js:365` (securityAttempts) |
| Security | dynamic: `${escapeHtml(country)}` | `frontend/security.js:369` (securityPlaceFlag) |
| Security | dynamic: `${escapeHtml(formatTime(h.last_seen))}` | `frontend/security.js:422` (securityDetail) |
| Security | dynamic: `${escapeHtml([a.city, a.country].filter(Boolean).join(', '))}` | `frontend/security.js:436` (securityDetail) |
| Security | dynamic: `${escapeHtml(`${n.asn_org}: ${n.attempts.toLocaleString()} attempts from ${n....` | `frontend/security.js:578` (securityNetworkRows) |
| Security | "The oldest log line kept" | `frontend/security.js:647` (renderSecurityOverview) |
| Security | "Show every country" | `frontend/security.js:656` (renderSecurityOverview) |
| Security | "Show every network" | `frontend/security.js:657` (renderSecurityOverview) |
| Security | dynamic: `${Number(n).toLocaleString()} ${label}` | `frontend/security.js:714` (securityCountryBars) |
| Security | dynamic: `${escapeHtml(`${r.country_name}: ${r.attempts.toLocaleString()} attempts from...` | `frontend/security.js:717` (securityCountryBars) |
| Security | "Watched by the Countries rule" | `frontend/security.js:718` (securityCountryBars) |
| Security | dynamic: `Replace it with ${escapeHtml(old.address)}/128` | `frontend/security.js:793` (renderSecurityLists) |
| Security | "Lift the ban; the rule leaves it alone for a week" | `frontend/security.js:809` (renderSecurityLists) |
| Security | "Record matching IPs without banning them" | `frontend/security.js:1182` (securityCardBody) |
| Security | dynamic: `${caps.can_ban ? 'Add matching IPs to the Fail2ban denylist' : 'Banning requi...` | `frontend/security.js:1183` (securityCardBody) |
| Security | "Remove" | `frontend/security.js:1193` (securityCardBody) |
| Security | dynamic: `${escapeHtml(String(s.tries))} tries from ${escapeHtml(String(s.addresses))} ...` | `frontend/security.js:1199` (securityCardBody) |
| Security | "Remove" | `frontend/security.js:1213` (securityCardBody) |
| Security | dynamic: `${escapeHtml(String(s.tries))} failed logins` | `frontend/security.js:1222` (securityCardBody) |
| Security | "Help - Outgoing spam" | `frontend/security.js:1257` (securityCardHtml) |
| Security | dynamic: `${escapeHtml(disabled ? why : on ? `Turn ${name} off` : `Turn ${name} on`)}` | `frontend/security.js:1276` (securityToggle) |
| Outbound | "Retry delivery of every message in the queue" | `frontend/app.js:3703` (drawQueueRows) |
| Outbound | dynamic: `Suppress ${escapeHtml(recipients[0].email)}` | `frontend/app.js:3725` (drawQueueRows) |
| Outbound | dynamic: `${escapeHtml(formatTime(queued))}` | `frontend/app.js:3732` (drawQueueRows) |
| Outbound | "Retry delivery" | `frontend/app.js:3741` (drawQueueRows) |
| Outbound | "Release from hold" | `frontend/app.js:3743` (drawQueueRows) |
| Outbound | "Hold message" | `frontend/app.js:3744` (drawQueueRows) |
| Outbound | "Delete from queue" | `frontend/app.js:3745` (drawQueueRows) |
| Outbound | "Help - Outbound" | `frontend/index.html:827` |
| Outbound | "Filters" | `frontend/index.html:848` |
| Outbound | "More" | `frontend/index.html:875` |
| Outbound | "Sync with Rspamd is off" | `frontend/spam_filter.js:645` (renderSuppressionItem) |
| Outbound | "Synced to Rspamd" | `frontend/spam_filter.js:648` (renderSuppressionItem) |
| Outbound | dynamic: `${suppressionSyncLocked() ? 'Not synced: syncing to Rspamd needs the Read-Wri...` | `frontend/spam_filter.js:649` (renderSuppressionItem) |
| Outbound | "Waiting to be removed from Rspamd" | `frontend/spam_filter.js:651` (renderSuppressionItem) |
| Outbound | dynamic: `${escapeHtml(s.email)}` | `frontend/spam_filter.js:663` (renderSuppressionItem) |
| Outbound | dynamic: `${escapeHtml(s.notes)}` | `frontend/spam_filter.js:666` (renderSuppressionItem) |
| Outbound | "Edit suppression" | `frontend/spam_filter.js:675` (renderSuppressionItem) |
| Outbound | dynamic: `${s.active ? 'Deactivate' : 'Reactivate'}` | `frontend/spam_filter.js:676` (renderSuppressionItem) |
| Outbound | "Delete permanently" | `frontend/spam_filter.js:677` (renderSuppressionItem) |
| Outbound | dynamic: `${escapeHtml(tip)}` | `frontend/spam_filter.js:724` (suppressionSourceTag) |
| Outbound | "Recorded" | `frontend/spam_filter.js:750` (blockEventHtml) |
| Outbound | set in JS: dynamic: `[name, sub && sub !== name ? sub : '', appTitleText].filter(Boolean).join(' · ')` | `frontend/app.js:556` (queueDocumentTitle) |
| Quarantine | "View details" | `frontend/app.js:4002` (drawQuarantineRows) |
| Quarantine | dynamic: `${escapeHtml(formatTime(item.created))}` | `frontend/app.js:4008` (drawQuarantineRows) |
| Quarantine | "Release message" | `frontend/app.js:4011` (drawQuarantineRows) |
| Quarantine | "Release and train as not spam" | `frontend/app.js:4012` (drawQuarantineRows) |
| Quarantine | "Delete and train as spam" | `frontend/app.js:4013` (drawQuarantineRows) |
| Quarantine | "Create an auto-rule from this message" | `frontend/app.js:4014` (drawQuarantineRows) |
| Quarantine | "Delete message" | `frontend/app.js:4015` (drawQuarantineRows) |
| Quarantine | "View details" | `frontend/app.js:4016` (drawQuarantineRows) |
| Quarantine | dynamic: `${escapeHtml(opts)}` | `frontend/app.js:4214` (renderQuarantineDetailContent) |
| Quarantine | "Delete & train as Spam" | `frontend/app.js:4265` (renderQuarantineDetailContent) |
| Quarantine | "Release & train as Not Spam" | `frontend/app.js:4266` (renderQuarantineDetailContent) |
| Quarantine | dynamic: `${escapeHtml(`Look for` | `frontend/app.js:4377` (loadQuarantineRules) |
| Quarantine | dynamic: `${rule.enabled ? 'Click to disable this rule' : 'Click to enable this rule'}` | `frontend/app.js:4378` (loadQuarantineRules) |
| Quarantine | "Edit" | `frontend/app.js:4380` (loadQuarantineRules) |
| Quarantine | "Delete" | `frontend/app.js:4381` (loadQuarantineRules) |
| Quarantine | dynamic: `${escapeHtml(m.subject \|\| '')}` | `frontend/app.js:4658` (testQuarantineRules) |
| Quarantine | dynamic: `${escapeHtml(log.sender \|\| '')} → ${escapeHtml(log.recipient \|\| '')}` | `frontend/app.js:4727` (loadQuarantineRuleHistory) |
| Quarantine | "Help - Quarantine" | `frontend/index.html:918` |
| Rspamd | "Help - Rspamd" | `frontend/index.html:985` |
| Rspamd | dynamic: `${escapeHtml(displayDesc)}` | `frontend/spam_filter.js:118` (renderRspamdMapsList) |
| Rspamd | "Close" | `frontend/spam_filter.js:187` (openMapEditor) |
| Status | "Click to view changelog" | `frontend/about.js:124` (aboutVersionPanel) |
| Status | dynamic: `Stop counting and alerting on ${escapeHtml(c.name)}` | `frontend/app.js:5170` (renderStatusAttention) |
| Status | dynamic: `Keep checking ${escapeHtml(r.name)} but never count or alert on it` | `frontend/app.js:5177` (renderStatusAttention) |
| Status | dynamic: `Stop counting and alerting on ${escapeHtml(c.name)}` | `frontend/app.js:5305` (loadStatusContainers) |
| Status | dynamic: `${escapeHtml(c.ignored ? 'Ignored: shown here but never counted or alerted' :...` | `frontend/app.js:5308` (loadStatusContainers) |
| Status | dynamic: `Look up on ${escapeHtml(r.name)}` | `frontend/app.js:5649` (renderBlacklistStatus) |
| Status | dynamic: `${r.ignored ? 'Count and alert on this list again' : 'Keep checking this list...` | `frontend/app.js:5652` (renderBlacklistStatus) |
| Status | "Run Check for this Host" | `frontend/app.js:5676` (renderBlacklistStatus) |
| Status | dynamic: `${escapeHtml(detail(r))}` | `frontend/app.js:5691` (renderBlacklistStatus) |
| Status | dynamic: `${escapeHtml(formatTime(correlation.last_update))}` | `frontend/app.js:5758` (renderStatusCorrelation) |
| Status | "Help - Status" | `frontend/index.html:1003` |
| Status | "Help - IP Blacklist Monitor" | `frontend/index.html:1047` |
| Domains | dynamic: `${escapeHtml(`${label}: ${check.message \|\| 'Not checked'}`)}` | `frontend/domains.js:221` (dnsStatusTag) |
| Domains | dynamic: `${dns.checked_at ? escapeHtml(formatTime(dns.checked_at)) : ''}` | `frontend/domains.js:230` (renderDomainDnsSection) |
| Domains | "Check DNS for this domain" | `frontend/domains.js:233` (renderDomainDnsSection) |
| Domains | dynamic: `${escapeHtml(text)}` | `frontend/domains.js:356` (getAliasStatusIcon) |
| Domains | "Help - Domains Information" | `frontend/index.html:1076` |
| DMARC | "This domain is not on this server." | `frontend/dmarc.js:30` (dmarcNotOnServer) |
| DMARC | dynamic: `${escapeHtml(words + maybe)}` | `frontend/dmarc.js:337` (dmarcCalendarCard) |
| DMARC | dynamic: `${escapeHtml(formatTime(sync.started_at))}` | `frontend/dmarc.js:1103` (updateDmarcControls) |
| DMARC | "Delete all reports of this domain" | `frontend/dmarc.js:1294` (renderReportsDomains) |
| DMARC | "Another report has the same report ID and different content." | `frontend/dmarc.js:1426` (renderReportsManagementTable) |
| DMARC | "Delete report" | `frontend/dmarc.js:1429` (renderReportsManagementTable) |
| DMARC | "Help - DMARC Information" | `frontend/index.html:1099` |
| DMARC | "Upload Report" | `frontend/index.html:1109` |
| DMARC | set in JS: "Fetching reports needs IMAP set up in Settings" | `frontend/dmarc.js:1087` (updateDmarcControls) |
| DMARC | set in JS: "" | `frontend/dmarc.js:1095` (updateDmarcControls) |
| Mailbox stats | "Help - Mailbox Statistics" | `frontend/index.html:1136` |
| Mailbox stats | "Filters" | `frontend/index.html:1165` |
| Mailbox stats | "Open these messages" | `frontend/mailbox-stats.js:355` (mailboxStatLink) |
| Mailbox stats | "mailcow does not let it sign in. Mail is still delivered to it." | `frontend/mailbox-stats.js:387` (mailboxStateTags) |
| Mailbox stats | "A shared mailbox: people open it from their own mailbox, it has no login of its own" | `frontend/mailbox-stats.js:388` (mailboxStateTags) |
| Mailbox stats | dynamic: `${escapeHtml(tip)}` | `frontend/mailbox-stats.js:404` (mailboxServices) |
| Mailbox stats | dynamic: `${escapeHtml(label)}` | `frontend/mailbox-stats.js:416` (mailboxSparkline) |
| Mailbox stats | dynamic: `${escapeHtml(tip)}` | `frontend/mailbox-stats.js:452` (openMailboxActivity) |
| Mailbox stats | "When this app first read the mailbox from mailcow" | `frontend/mailbox-stats.js:574` (renderMailboxStatsAccordion) |
| Mailbox stats | "When this app last read the mailbox from mailcow" | `frontend/mailbox-stats.js:574` (renderMailboxStatsAccordion) |
| Mailbox stats | "Address on a mailcow alias domain that points at this mailbox" | `frontend/mailbox-stats.js:603` (renderMailboxStatsAccordion) |
| Mailbox stats | "Resetting a counter needs the Read-Write API key (MAILCOW_API_KEY_RW)" | `frontend/rate-limits.js:157` |
| Mailbox stats | set in JS: dynamic: `isRateLimits ? 'Help - Rate Limits' : 'Help - Mailbox Statistics'` | `frontend/mailbox-stats.js:67` (mailboxStatsSwitchView) |
| Logs | "Help - Logs" | `frontend/index.html:1263` |
| Logs | "Pause/Resume live updates" | `frontend/index.html:1285` |
| Logs | "Live mode - show latest logs" | `frontend/index.html:1289` |
| Logs | "Auto-scroll to new entries" | `frontend/index.html:1292` |
| Logs | "Toggle sort order (newest at bottom / newest at top)" | `frontend/index.html:1295` |
| Logs | "Toggle word wrap" | `frontend/index.html:1306` |
| Logs | "Clear display" | `frontend/index.html:1309` |
| Logs | "Search" | `frontend/index.html:1316` |
| Logs | "Clear search" | `frontend/index.html:1317` |
| Logs | "From date" | `frontend/index.html:1332` |
| Logs | "To date" | `frontend/index.html:1334` |
| Logs | "Go to the newest line and turn auto-scroll on" | `frontend/index.html:1354` |
| Logs | dynamic: `${escapeHtml(f.description \|\| '')}` | `frontend/logs-viewer.js:183` (loadSmartFilters) |
| Logs | "Clear all filters" | `frontend/logs-viewer.js:1134` (updateFilterBadge) |
| Logs | set in JS: dynamic: `LOGS_NOT_PERMITTED` | `frontend/logs-viewer.js:787` (logsNotPermitted) |
| Settings | "Help - Settings" | `frontend/index.html:1392` |
| Settings | "Last delivery succeeded" | `frontend/notifications.js:59` (renderNotificationChannels) |
| Settings | "Last delivery failed" | `frontend/notifications.js:61` (renderNotificationChannels) |
| Settings | "Not used yet" | `frontend/notifications.js:62` (renderNotificationChannels) |
| Settings | dynamic: `${escapeHtml(ch.last_error)}` | `frontend/notifications.js:70` (renderNotificationChannels) |
| Settings | "Set by an environment variable, change it there" | `frontend/settings.js:744` (settingsBounceChoice) |
| Settings | "Differs from the default" | `frontend/settings.js:745` (settingsBounceChoice) |
| Settings | "Set by an environment variable, change it there" | `frontend/settings.js:1041` (settingsBounceCodes) |
| Settings | "Differs from the default" | `frontend/settings.js:1042` (settingsBounceCodes) |
| Settings | "Remove" | `frontend/settings.js:1080` (settingsShowCodes) |
| Settings | "Set by an environment variable, change it there" | `frontend/settings.js:1826` (renderSettingsEditField) |
| Settings | "Differs from the default" | `frontend/settings.js:1876` (renderSettingsEditField) |
| Settings | "Differs from the default" | `frontend/settings.js:1910` (renderSettingsEditField) |
| Settings | dynamic: `${escapeHtml(known[1])}` | `frontend/settings.js:3084` (renderCredentialStatus) |
| Settings | dynamic: `${escapeHtml(CREDENTIAL_CHECKS[name].missing)}` | `frontend/settings.js:3094` (credentialValidateButton) |
| Settings | "Add a MaxMind account ID and license key first" | `frontend/settings.js:3157` (maxmindValidateButton) |
| Settings | "' + uiEntityAttr(e.name) + '" | `frontend/settings.js:3306` (settingsFolderRows) |
| Settings | "' + uiEntityAttr(f.name) + '" | `frontend/settings.js:3447` (settingsFolderPicker) |
| Settings | set in JS: dynamic: `locked ? why : ''` | `frontend/settings.js:1685` (settingsLockPasswordRemove) |
| Shared | dynamic: `${direction}` | `frontend/utils.js:121` (uiDirectionTag) |
| Shared | dynamic: `${escapeHtml(title)}` | `frontend/utils.js:137` (uiCorrelationTag) |
| Shared | dynamic: `${escapeHtml(label)}` | `frontend/utils.js:443` (uiMenu) |
| Shared | dynamic: `${escapeHtml(title)}` | `frontend/utils.js:738` (uiTime) |
| Shared | dynamic: `Open the card of this ${what}` | `frontend/utils.js:877` (uiEntity) |
| Shared | "Copy" | `frontend/utils.js:878` (uiEntity) |
| Shared | "Close" | `frontend/utils.js:943` (uiEntityAttr) |
| Shared | "Close" | `frontend/utils.js:1034` (uiEntityAttr) |
| Shared | "The feature this job belongs to is turned off in Settings" | `frontend/utils.js:1311` (uiEntityAttr) |
| Shared | dynamic: `${escapeHtml(job.disabled_reason \|\| 'This job is turned off in its settings...` | `frontend/utils.js:1313` (uiEntityAttr) |
| Shared | dynamic: `${escapeHtml(job.description)}` | `frontend/utils.js:1338` (uiEntityAttr) |
| Shared | dynamic: `${job.last_run ? escapeHtml(formatTime(job.last_run)) : ''}` | `frontend/utils.js:1340` (uiEntityAttr) |
| Shared | dynamic: `${isRunning ? 'Job is running' : 'Run this job now'}` | `frontend/utils.js:1344` (uiEntityAttr) |
| Shared | dynamic: `${escapeHtml(job.disabled_reason \|\| '')}` | `frontend/utils.js:1347` (uiEntityAttr) |
| Shared | dynamic: `${said}` | `frontend/utils.js:1357` (uiEntityAttr) |
| Shared | "Close" | `frontend/utils.js:1972` (uiEntityAttr) |
| Shared | dynamic: `${escapeHtml(label)}` | `frontend/utils.js:2782` (uiEntityAttr) |
| Shared | set in JS: dynamic: `formatTime(iso)` | `frontend/utils.js:560` (uiAgo) |
| Shared | set in JS: dynamic: `job.cut ? job.full : job.btn.dataset.fitTitle` | `frontend/utils.js:1404` (uiEntityAttr) |
| Shared | set in JS: dynamic: `said` | `frontend/utils.js:1778` (uiEntityAttr) |
| Shared | set in JS: "Copy line" | `frontend/utils.js:1870` (uiEntityAttr) |
| Shared | set in JS: dynamic: `name` | `frontend/utils.js:2215` (uiEntityAttr) |
| app.js (mixed) | dynamic: `${escapeHtml(`Details from ${agent.publisher}`)}` | `frontend/agents.js:63` (agentsIdentity) |
| app.js (mixed) | dynamic: `${escapeHtml(row.detail)}` | `frontend/agents.js:177` (agentsActivityRow) |
| app.js (mixed) | dynamic: `${escapeHtml(tip)}` | `frontend/alert-activity.js:139` (alertActivityChart) |
| app.js (mixed) | "Earlier" | `frontend/alert-activity.js:150` (alertActivityChart) |
| app.js (mixed) | "Zoom out" | `frontend/alert-activity.js:151` (alertActivityChart) |
| app.js (mixed) | "Zoom in (or pinch, drag across columns, Ctrl+wheel)" | `frontend/alert-activity.js:152` (alertActivityChart) |
| app.js (mixed) | "Later" | `frontend/alert-activity.js:153` (alertActivityChart) |
| app.js (mixed) | "Reset zoom" | `frontend/alert-activity.js:154` (alertActivityChart) |
| app.js (mixed) | dynamic: `${escapeHtml(r.name)}` | `frontend/alert-activity.js:220` (alertActivityList) |
| app.js (mixed) | "What happened before and around this alert" | `frontend/app.js:2362` (attentionAlertRows) |
| app.js (mixed) | "Dismiss alert" | `frontend/app.js:2374` (attentionAlertRows) |
| app.js (mixed) | "Close" | `frontend/app.js:2695` (attnWindowOpen) |
| app.js (mixed) | dynamic: `Look up on ${escapeHtml(r.name)}` | `frontend/app.js:5159` (blocklistLookupLink) |
| app.js (mixed) | dynamic: `${escapeHtml(titles[act])}` | `frontend/entity-card.js:417` (entityCardActionsHtml) |
| app.js (mixed) | "Turned off" | `frontend/entity-card.js:630` (entityTabCount) |
| app.js (mixed) | "Could not be read" | `frontend/entity-card.js:631` (entityTabCount) |
| app.js (mixed) | dynamic: `${escapeHtml(gsActTitle(item, act))}` | `frontend/search.js:379` (gsActsHtml) |
| app.js (mixed) | set in JS: dynamic: `label` | `frontend/app.js:401` (setNavTabLabel) |
| app.js (mixed) | set in JS: dynamic: `title \|\| ''` | `frontend/app.js:775` (setNavCount) |
| app.js (mixed) | set in JS: dynamic: ``Connect an agent - ${data.app_title \|\| 'mailcow Logs Viewer'}`` | `frontend/authorize.js:144` (consentRender) |
| Not rendered (possible dead code) | "Close" | `frontend/session-guard.js:396` (sessionGuardNotice) |
| about | "Help - About" | `frontend/index.html:1378` |
| Devices | dynamic: `SOGo answered HTTP ${Number(status)}` | `frontend/devices.js:119` (deviceStatusTag) |
| Devices | dynamic: `${escapeHtml(network)}` | `frontend/devices.js:127` (deviceLocation) |
| Devices | dynamic: `${escapeHtml(`Device ID ${d.device_id}${d.model ? ` (reported as ${d.device_t...` | `frontend/devices.js:143` (renderDeviceRow) |
| Devices | dynamic: `${escapeHtml(DEVICE_CLIENT_NOTE[client] \|\| 'Recognised from how the app nam...` | `frontend/devices.js:143` (renderDeviceRow) |
| Devices | "Help - Devices" | `frontend/index.html:1223` |
| Devices | set in JS: dynamic: `data.last_run ? formatTime(data.last_run) : ''` | `frontend/devices.js:68` (renderDevicesSummary) |
| Modal: alert-activity-modal | dynamic: `${escapeHtml(s.name)}` | `frontend/alert-activity.js:294` (renderAlertActivity) |
| Modal: alert-activity-modal | "Close" | `frontend/index.html:1527` |
| Modal: alert-activity-modal | "Dismiss the alert" | `frontend/index.html:1531` |
| Modal: changelog-modal | "Close" | `frontend/index.html:1460` |
| Modal: container-logs-modal | "Close" | `frontend/index.html:1477` |
| Modal: dmarc-record-modal | "Close" | `frontend/index.html:1575` |
| Modal: dmarc-reports-management-modal | "Close" | `frontend/index.html:1551` |
| Modal: dmarc-sync-history-modal | "Close" | `frontend/index.html:1515` |
| Modal: mailbox-activity-modal | "Close" | `frontend/index.html:1541` |
| Modal: message-modal | "Close" | `frontend/index.html:1413` |

### Toasts

Transient notifications from `showToast(message, type)` (utils.js). Type defaults to info.

| Page | What | Code |
|---|---|---|
| Shell | dynamic: ``The card could not be read again. ${problem \|\| ''}`.trim()` [error] | `frontend/entity-card.js:102` (entityCardLoad) |
| Messages | "Please select both start and end dates" [warning] | `frontend/app.js:4896` (applyMessagesCustomDateRange) |
| Messages | "Start date must be before end date" [warning] | `frontend/app.js:4904` (applyMessagesCustomDateRange) |
| Security | dynamic: `lifted.map(fail2banBare).join(', ') + ' queued for unbanning'` [success] | `frontend/app.js:1763` (unbanIP) |
| Security | dynamic: `'Could not unban the IP: ' + actionErrorText(res, result)` [error] | `frontend/app.js:1770` (unbanIP) |
| Security | dynamic: `'Could not unban the IP: ' + uiErrorText(err)` [error] | `frontend/app.js:1777` (unbanIP) |
| Security | dynamic: `result.msg` [success] | `frontend/app.js:1817` (unbanAllFail2ban) |
| Security | dynamic: `'Unban all: ' + result.msg` [error] | `frontend/app.js:1818` (unbanAllFail2ban) |
| Security | dynamic: `result.already ? result.msg : `IP ${ip} added to the denylist`` [success] | `frontend/app.js:1851` (banIP) |
| Security | dynamic: `'Could not ban the IP: ' + actionErrorText(response, result)` [error] | `frontend/app.js:1858` (banIP) |
| Security | dynamic: `'Could not ban the IP: ' + uiErrorText(err)` [error] | `frontend/app.js:1865` (banIP) |
| Security | "Already dismissed" [info] | `frontend/app.js:3180` (acknowledgeSecurityAlert) |
| Security | dynamic: ``Could not dismiss the alert: ${uiSentence(uiErrorText(e))}`` [error] | `frontend/app.js:3183` (acknowledgeSecurityAlert) |
| Security | "Already dismissed" [info] | `frontend/app.js:3202` (acknowledgeAllSecurityAlerts) |
| Security | dynamic: ``Could not dismiss the alerts: ${uiSentence(uiErrorText(e))}`` [error] | `frontend/app.js:3206` (acknowledgeAllSecurityAlerts) |
| Security | dynamic: ``Could not load the history: ${uiErrorText(error)}`` [error] | `frontend/security.js:95` (loadSecurityHistory) |
| Security | dynamic: ``${entry} removed from the ${label}`` [success] | `frontend/security.js:852` (securityRemoveFromList) |
| Security | dynamic: ``Could not remove ${entry}: ${uiErrorText(error)}`` [error] | `frontend/security.js:856` (securityRemoveFromList) |
| Security | dynamic: ``${entry} replaced with ${single} on the ${label}`` [success] | `frontend/security.js:878` (securityRepairListEntry) |
| Security | dynamic: ``Could not repair ${entry}: ${uiErrorText(error)}`` [error] | `frontend/security.js:880` (securityRepairListEntry) |
| Security | dynamic: ``Saved ${list}`` [success] | `frontend/security.js:1031` (saveSecuritySettings) |
| Security | dynamic: ``Could not save Fail2ban settings: ${uiErrorText(error)}`` [error] | `frontend/security.js:1050` (saveSecurityF2b) |
| Security | dynamic: ``Could not save outgoing spam settings: ${uiErrorText(error)}`` [error] | `frontend/security.js:1069` (saveSecurityAbuse) |
| Security | dynamic: ``Could not ${action} SMTP: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/smtp-abuse.js:193` (smtpAbuseAction) |
| Security | dynamic: `action === 'block' ? 'SMTP disabled' : 'SMTP re-enabled'` [success] | `frontend/smtp-abuse.js:196` (smtpAbuseAction) |
| Security | dynamic: ``Could not ${action} SMTP: ${uiErrorText(e)}`` [error] | `frontend/smtp-abuse.js:199` (smtpAbuseAction) |
| Security | dynamic: ``Could not save the allowlist: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/smtp-abuse.js:228` (saveSmtpAbuseWhitelist) |
| Security | "Allowlist saved" [success] | `frontend/smtp-abuse.js:232` (saveSmtpAbuseWhitelist) |
| Security | dynamic: ``Could not save the allowlist: ${uiErrorText(e)}`` [error] | `frontend/smtp-abuse.js:236` (saveSmtpAbuseWhitelist) |
| Security | "Allowlist entry removed" [success] | `frontend/smtp-abuse.js:251` (removeSmtpAbuseWhitelist) |
| Security | dynamic: ``Could not remove the allowlist entry: ${uiErrorText(e)}`` [error] | `frontend/smtp-abuse.js:254` (removeSmtpAbuseWhitelist) |
| Outbound | dynamic: `mailcowWords(result.msg) \|\| `${labels[action] \|\| action} completed`` [success] | `frontend/app.js:3852` (queueAction) |
| Outbound | dynamic: ``Queue action failed: ` + actionErrorText(res, result)` [error] | `frontend/app.js:3856` (queueAction) |
| Outbound | dynamic: ``Queue action failed: ` + uiErrorText(err)` [error] | `frontend/app.js:3859` (queueAction) |
| Outbound | dynamic: `mailcowWords(result.msg) \|\| 'Message deleted from queue'` [success] | `frontend/app.js:3882` (queueDeleteRequest) |
| Outbound | dynamic: `'Failed to delete from queue: ' + actionErrorText(res, result)` [error] | `frontend/app.js:3886` (queueDeleteRequest) |
| Outbound | dynamic: `'Failed to delete from queue: ' + uiErrorText(err)` [error] | `frontend/app.js:3889` (queueDeleteRequest) |
| Outbound | "This address is already suppressed" [error] | `frontend/spam_filter.js:941` (createSuppression) |
| Outbound | dynamic: ``Suppression added: ${email}`` [success] | `frontend/spam_filter.js:947` (createSuppression) |
| Outbound | dynamic: `uiErrorText(error)` [error] | `frontend/spam_filter.js:957` (createSuppression) |
| Outbound | "Please set an expiry date" [error] | `frontend/spam_filter.js:1043` (saveEditSuppression) |
| Outbound | "Suppression updated" [success] | `frontend/spam_filter.js:1059` (saveEditSuppression) |
| Outbound | dynamic: `uiErrorText(error)` [error] | `frontend/spam_filter.js:1065` (saveEditSuppression) |
| Outbound | dynamic: ``Suppression ${newActive ? 'activated' : 'deactivated'}`` [success] | `frontend/spam_filter.js:1083` (toggleSuppression) |
| Outbound | dynamic: `uiErrorText(error)` [error] | `frontend/spam_filter.js:1088` (toggleSuppression) |
| Outbound | dynamic: ``Suppression deleted: ${email}`` [success] | `frontend/spam_filter.js:1100` (deleteSuppression) |
| Outbound | dynamic: `uiErrorText(error)` [error] | `frontend/spam_filter.js:1105` (deleteSuppression) |
| Outbound | dynamic: `text` [info] | `frontend/spam_filter.js:1121` (autoSyncToRspamd) |
| Outbound | dynamic: ``Imported ${result.imported} suppressions (${result.skipped} skipped)`` [success] | `frontend/spam_filter.js:1157` (importSuppressions) |
| Outbound | dynamic: `'Import failed: ' + uiErrorText(error)` [error] | `frontend/spam_filter.js:1162` (importSuppressions) |
| Quarantine | dynamic: `mailcowWords(result.msg) \|\| `Message(s) ${actionLabels[action] \|\| action}...` [success] | `frontend/app.js:4144` (quarantineAction) |
| Quarantine | dynamic: ``Failed to ${action} message(s): ` + actionErrorText(res, result)` [error] | `frontend/app.js:4148` (quarantineAction) |
| Quarantine | dynamic: ``Failed to ${action} message(s): ` + uiErrorText(err)` [error] | `frontend/app.js:4151` (quarantineAction) |
| Quarantine | "Rule not found" [error] | `frontend/app.js:4398` (showEditQuarantineRuleModal) |
| Quarantine | dynamic: `doneMessage \|\| (isEdit ? 'Rule updated' : 'Rule created')` [success] | `frontend/app.js:4578` (_submitQuarantineRule) |
| Quarantine | dynamic: `'Failed to save rule: ' + uiErrorText(err)` [error] | `frontend/app.js:4581` (_submitQuarantineRule) |
| Quarantine | "Rule not found" [error] | `frontend/app.js:4588` (repairQuarantineRule) |
| Quarantine | "Rule deleted" [success] | `frontend/app.js:4603` (deleteQuarantineRule) |
| Quarantine | dynamic: `'Failed to delete rule: ' + uiErrorText(err)` [error] | `frontend/app.js:4606` (deleteQuarantineRule) |
| Quarantine | dynamic: ``Rule ${rule.enabled ? 'enabled' : 'disabled'}`` [success] | `frontend/app.js:4620` (toggleQuarantineRule) |
| Quarantine | dynamic: `'Failed to toggle rule: ' + uiErrorText(err)` [error] | `frontend/app.js:4623` (toggleQuarantineRule) |
| Quarantine | "Testing rules against quarantine..." [info] | `frontend/app.js:4633` (testQuarantineRules) |
| Quarantine | dynamic: ``No matches found (${data.total_quarantine} quarantine items checked)`` [info] | `frontend/app.js:4640` (testQuarantineRules) |
| Quarantine | dynamic: `'Test failed: ' + uiErrorText(err)` [error] | `frontend/app.js:4692` (testQuarantineRules) |
| Rspamd | dynamic: ``Could not check the map: ${uiErrorText(error)}`` [error] | `frontend/spam_filter.js:306` (validateMapContent) |
| Rspamd | dynamic: ``Cannot save: ${valData.errors.length} validation error(s). Fix them first.`` [error] | `frontend/spam_filter.js:347` (saveMapContentOnce) |
| Rspamd | dynamic: `'Validation failed: ' + uiErrorText(e)` [error] | `frontend/spam_filter.js:352` (saveMapContentOnce) |
| Rspamd | "Map saved" [success] | `frontend/spam_filter.js:366` (saveMapContentOnce) |
| Rspamd | dynamic: ``Map saved (${entries}). It is opened again to show it as saved.`` [success] | `frontend/spam_filter.js:386` (saveMapContentOnce) |
| Rspamd | dynamic: ``Map saved (${entries}). ${result.normalized_entries} bare address entr${resu...` [success] | `frontend/spam_filter.js:399` (saveMapContentOnce) |
| Rspamd | dynamic: ``Map saved successfully (${entries})`` [success] | `frontend/spam_filter.js:401` (saveMapContentOnce) |
| Rspamd | dynamic: `'Failed to save map: ' + uiErrorText(error)` [error] | `frontend/spam_filter.js:409` (saveMapContentOnce) |
| Rspamd | dynamic: ``Pattern added: ${pattern}`` [success] | `frontend/spam_filter.js:1295` (regexWizardAdd) |
| Status | dynamic: `ignored ? `${container.replace('-mailcow', '')} is ignored. It no longer coun...` [success] | `frontend/app.js:5258` (setContainerIgnored) |
| Status | dynamic: ``Could not change the container: ${uiErrorText(e)}`` [error] | `frontend/app.js:5262` (setContainerIgnored) |
| Status | "Starting blacklist check..." [info] | `frontend/app.js:5469` (checkBlacklists) |
| Status | "Blacklist check completed" [success] | `frontend/app.js:5510` (checkBlacklists) |
| Status | dynamic: `body.message \|\| 'A blocklist check is already running. Try again when it is...` [warning] | `frontend/app.js:5532` (checkBlacklists) |
| Status | dynamic: ``Check completed for ${host}`` [success] | `frontend/app.js:5544` (checkBlacklists) |
| Status | dynamic: ``Failed to check: ${uiErrorText(error)}`` [error] | `frontend/app.js:5553` (checkBlacklists) |
| Status | dynamic: ``Job "${displayName}" is already running`` [warning] | `frontend/app.js:5951` (runBackgroundJob) |
| Status | dynamic: ``Job "${displayName}" cannot run now. ${detail.replace(/^The job cannot run\\...` [warning] | `frontend/app.js:5955` (runBackgroundJob) |
| Status | dynamic: ``Job "${displayName}" started successfully`` [success] | `frontend/app.js:5961` (runBackgroundJob) |
| Status | dynamic: ``Failed to start job: ${uiErrorText(error)}`` [error] | `frontend/app.js:5969` (runBackgroundJob) |
| Domains | "DNS check already in progress" [warning] | `frontend/domains.js:407` (checkAllDomainsDNS) |
| Domains | dynamic: ``Checked ${result.domains_checked} domains`` [success] | `frontend/domains.js:427` (checkAllDomainsDNS) |
| Domains | dynamic: ``Not every domain was checked: ${why}`` [error] | `frontend/domains.js:431` (checkAllDomainsDNS) |
| Domains | dynamic: ``Failed to check DNS: ${uiErrorText(error)}`` [error] | `frontend/domains.js:435` (checkAllDomainsDNS) |
| Domains | "DNS check already in progress" [warning] | `frontend/domains.js:447` (checkSingleDomainDNS) |
| Domains | dynamic: ``Checking DNS for ${domainName}...`` [info] | `frontend/domains.js:452` (checkSingleDomainDNS) |
| Domains | dynamic: ``DNS checked for ${domainName}`` [success] | `frontend/domains.js:463` (checkSingleDomainDNS) |
| Domains | dynamic: ``Failed to check DNS for ${domainName}: ${uiApiErrorText(result, result.messa...` [error] | `frontend/domains.js:477` (checkSingleDomainDNS) |
| Domains | dynamic: ``Failed to check DNS for ${domainName}: ${uiErrorText(error)}`` [error] | `frontend/domains.js:481` (checkSingleDomainDNS) |
| DMARC | "Manual upload is disabled" [error] | `frontend/dmarc.js:1025` (uploadDmarcReport) |
| DMARC | dynamic: ``${reportType} report uploaded: ${count} ${countLabel}`` [success] | `frontend/dmarc.js:1038` (uploadDmarcReport) |
| DMARC | dynamic: ``${reportType} report already exists`` [warning] | `frontend/dmarc.js:1042` (uploadDmarcReport) |
| DMARC | dynamic: ``Failed to upload report: ${uiErrorText(error)}`` [error] | `frontend/dmarc.js:1047` (uploadDmarcReport) |
| DMARC | "Fetching reports needs IMAP set up in Settings" [error] | `frontend/dmarc.js:1123` (triggerDmarcSync) |
| DMARC | "Reports are already being fetched" [info] | `frontend/dmarc.js:1139` (triggerDmarcSync) |
| DMARC | "Fetching reports from the mailbox" [success] | `frontend/dmarc.js:1141` (triggerDmarcSync) |
| DMARC | dynamic: ``Could not start fetching reports: ${uiErrorText(error)}`` [error] | `frontend/dmarc.js:1155` (triggerDmarcSync) |
| DMARC | "Report deletion is disabled" [error] | `frontend/dmarc.js:1317` (deleteDomainReports) |
| DMARC | dynamic: ``Deleted ${reportsCount(result.dmarc_reports, 'DMARC')} and ${reportsCount(re...` [success] | `frontend/dmarc.js:1323` (deleteDomainReports) |
| DMARC | dynamic: ``${domain} has no reports left`` [info] | `frontend/dmarc.js:1325` (deleteDomainReports) |
| DMARC | dynamic: ``Failed to delete the reports: ${uiErrorText(error)}`` [error] | `frontend/dmarc.js:1330` (deleteDomainReports) |
| DMARC | "Report deletion is disabled" [error] | `frontend/dmarc.js:1448` (deleteReport) |
| DMARC | dynamic: ``${reportType.toUpperCase()} report deleted`` [success] | `frontend/dmarc.js:1456` (deleteReport) |
| DMARC | dynamic: ``Failed to delete report: ${uiErrorText(error)}`` [error] | `frontend/dmarc.js:1461` (deleteReport) |
| Mailbox stats | "The mailbox could not be loaded. Try again in a moment." [error] | `frontend/mailbox-stats.js:503` (openMailboxFor) |
| Mailbox stats | "This mailbox is not in Mailbox Stats yet. Its statistics are fetched from mailcow every few minutes." [warning] | `frontend/mailbox-stats.js:509` (openMailboxFor) |
| Mailbox stats | "Please select both start and end dates" [error] | `frontend/mailbox-stats.js:704` (applyCustomDateRange) |
| Mailbox stats | "Start date must be before end date" [error] | `frontend/mailbox-stats.js:712` (applyCustomDateRange) |
| Mailbox stats | dynamic: ``Could not reset the counter: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/rate-limits.js:560` (resetRateLimitCounter) |
| Mailbox stats | dynamic: ``${user} can send again`` [success] | `frontend/rate-limits.js:564` (resetRateLimitCounter) |
| Mailbox stats | dynamic: ``Could not reset the counter: ${uiErrorText(error)}`` [error] | `frontend/rate-limits.js:571` (resetRateLimitCounter) |
| Mailbox stats | "Enter how many messages to allow, as a whole number" [error] | `frontend/rate-limits.js:842` (applyRateLimitBulk) |
| Mailbox stats | dynamic: ``Could not apply the rate limit: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/rate-limits.js:874` (applyRateLimitBulk) |
| Mailbox stats | dynamic: ``Nothing was changed${tail}`` [warning] | `frontend/rate-limits.js:914` (applyRateLimitBulk) |
| Mailbox stats | dynamic: `value === 0 ? `Limit removed from ${changed}${tail}` : `Limit set on ${change...` [success] | `frontend/rate-limits.js:917` (applyRateLimitBulk) |
| Mailbox stats | dynamic: ``Could not apply the rate limit: ${uiErrorText(error)}`` [error] | `frontend/rate-limits.js:922` (applyRateLimitBulk) |
| Mailbox stats | dynamic: ``Could not save the rate limit: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/rate-limits.js:1053` (submitRateLimit) |
| Mailbox stats | dynamic: `value === 0 ? `${name} now sends without a limit` : `${name} is limited to ${...` [success] | `frontend/rate-limits.js:1058` (submitRateLimit) |
| Mailbox stats | dynamic: ``Could not save the rate limit: ${uiErrorText(error)}`` [error] | `frontend/rate-limits.js:1086` (submitRateLimit) |
| Logs | dynamic: `LOGS_NOT_PERMITTED` [error] | `frontend/logs-viewer.js:789` (logsNotPermitted) |
| Settings | dynamic: ``Could not save the destination: ${uiHttpErrorText(response.status, detail)}`` [error] | `frontend/notifications.js:222` (saveNotificationChannel) |
| Settings | dynamic: `isNew ? 'Destination added' : 'Destination updated'` [success] | `frontend/notifications.js:225` (saveNotificationChannel) |
| Settings | dynamic: ``Could not save the destination: ${uiErrorText(e)}`` [error] | `frontend/notifications.js:229` (saveNotificationChannel) |
| Settings | "Destination deleted" [success] | `frontend/notifications.js:245` (deleteNotificationChannel) |
| Settings | dynamic: ``Could not delete the destination: ${uiErrorText(e)}`` [error] | `frontend/notifications.js:248` (deleteNotificationChannel) |
| Settings | "Save your mailcow or Rspamd connection changes first. Then change Sync with Rspamd." [error] | `frontend/settings.js:1233` (settingsRspamdTransition) |
| Settings | dynamic: `bad.length === 1 ? `${name}: ${first.validationMessage}` : `${bad.length} fie...` [error] | `frontend/settings.js:2047` (settingsCheckFields) |
| Settings | "Set a password before enabling Basic Auth." [error] | `frontend/settings.js:2591` (renderSettings) |
| Settings | dynamic: ``Sync with Rspamd is still off. ${settingsErrorText(res, body)}`` [error] | `frontend/settings.js:2641` (renderSettings) |
| Settings | dynamic: ``Sync with Rspamd is still off: ${uiErrorText(freshErr)}`` [error] | `frontend/settings.js:2645` (renderSettings) |
| Settings | dynamic: `...checkToast` [info] | `frontend/settings.js:2672` (renderSettings) |
| Settings | "Basic Auth enabled." [success] | `frontend/settings.js:2674` (renderSettings) |
| Settings | dynamic: ``Purging data for ${purgeableNewlyDisabled.length} disabled feature(s)...`` [info] | `frontend/settings.js:2685` (renderSettings) |
| Settings | dynamic: `featuresChanged ? 'Features updated - reloading...' : 'Settings saved - reloa...` [success] | `frontend/settings.js:2714` (renderSettings) |
| Settings | "Settings saved" [success] | `frontend/settings.js:2719` (renderSettings) |
| Settings | dynamic: `'Could not save settings: ' + uiErrorText(err)` [error] | `frontend/settings.js:2723` (renderSettings) |
| Settings | dynamic: `'Could not migrate settings: ' + uiErrorText(err)` [error] | `frontend/settings.js:2740` (renderSettings) |
| Settings | "MaxMind license is valid" [success] | `frontend/settings.js:2947` (validateMaxMindLicense) |
| Settings | dynamic: `'Could not validate the MaxMind license: ' + (result.failure \|\| result.error)` [error] | `frontend/settings.js:2949` (validateMaxMindLicense) |
| Settings | dynamic: `'Could not validate the MaxMind license: ' + uiErrorText(error)` [error] | `frontend/settings.js:2958` (validateMaxMindLicense) |
| Settings | "GeoIP download check started..." [info] | `frontend/settings.js:3015` (repairGeoIPDatabase) |
| Settings | "The repair is taking longer than expected. Check Status for progress." [warning] | `frontend/settings.js:3017` (repairGeoIPDatabase) |
| Settings | dynamic: `run.error + (result && result.valid ? ' Previously installed data is still in...` [error] | `frontend/settings.js:3031` (repairGeoIPDatabase) |
| Settings | "GeoIP database check passed." [success] | `frontend/settings.js:3033` (repairGeoIPDatabase) |
| Settings | "Database check still failed after the download. Check the application logs." [error] | `frontend/settings.js:3035` (repairGeoIPDatabase) |
| Settings | dynamic: `'Could not repair the GeoIP databases: ' + uiErrorText(error)` [error] | `frontend/settings.js:3040` (repairGeoIPDatabase) |
| Settings | dynamic: `...toast` [info] | `frontend/settings.js:3123` (validateCredential) |
| Settings | dynamic: `...toast` [info] | `frontend/settings.js:3130` (validateCredential) |
| Settings | dynamic: `String(toast[0])` [toast[1] === 'suc...] | `frontend/settings.js:3144` (showSettingsToastAfterReload) |
| Shared | "Download started." [success] | `frontend/export.js:30` (exportCSV) |
| Shared | dynamic: `uiErrorText(error)` [error] | `frontend/export.js:33` (exportCSV) |
| Shared | "Your access changed." [info] | `frontend/utils.js:192` (appAccessCheck) |
| Shared | dynamic: `UI_NOT_PERMITTED` [error] | `frontend/utils.js:218` (uiNotPermitted) |
| Shared | "Copying needs HTTPS. Select the text and copy it yourself." [error] | `frontend/utils.js:781` (copyToClipboard) |
| Shared | dynamic: `label ? `${label} copied` : 'Copied: ' + text` [success] | `frontend/utils.js:785` (copyToClipboard) |
| Shared | "Failed to copy" [error] | `frontend/utils.js:799` (copyToClipboard) |
| Shared | "Could not copy. Press Ctrl+C to copy the selected line." [error] | `frontend/utils.js:1913` (uiEntityAttr) |
| Shared | "Line copied" [success] | `frontend/utils.js:1914` (uiEntityAttr) |
| app.js (mixed) | dynamic: ``Could not save the change: ${text}`` [error] | `frontend/agents.js:277` (saveAgentAccess) |
| app.js (mixed) | "Access changed" [success] | `frontend/agents.js:284` (saveAgentAccess) |
| app.js (mixed) | "Agent disconnected" [success] | `frontend/agents.js:303` (disconnectAgent) |
| app.js (mixed) | dynamic: ``Could not disconnect the agent: ${uiErrorText(e)}`` [error] | `frontend/agents.js:305` (disconnectAgent) |
| app.js (mixed) | "All agents disconnected" [success] | `frontend/agents.js:322` (disconnectAllAgents) |
| app.js (mixed) | dynamic: ``Could not disconnect all agents: ${uiErrorText(e)}`` [error] | `frontend/agents.js:324` (disconnectAllAgents) |
| app.js (mixed) | "Could not sign out. Try again in a moment." [error] | `frontend/app.js:135` (handleLogout) |
| app.js (mixed) | dynamic: `result.already ? result.msg : `IP ${ip} added to the allowlist`` [success] | `frontend/app.js:1890` (allowIP) |
| app.js (mixed) | dynamic: `'Could not add the IP to the allowlist: ' + actionErrorText(res, result)` [error] | `frontend/app.js:1896` (allowIP) |
| app.js (mixed) | dynamic: `'Could not add the IP to the allowlist: ' + uiErrorText(err)` [error] | `frontend/app.js:1898` (allowIP) |
| app.js (mixed) | dynamic: ``${name} is not in the domain list any more.`` [info] | `frontend/app.js:2404` (showAlertDomain) |
| app.js (mixed) | dynamic: `message` [success] | `frontend/app.js:3211` (offerAlertUndo) |
| app.js (mixed) | dynamic: `message` [warning] | `frontend/app.js:3215` (offerAlertsRefresh) |
| app.js (mixed) | "Needs attention is up to date" [success] | `frontend/app.js:3217` (offerAlertsRefresh) |
| app.js (mixed) | dynamic: `back ? `${back} in Needs attention` : 'Nothing to undo: dismissed again, or y...` [back ? 'success' ...] | `frontend/app.js:3241` (undoAlertDismissal) |
| app.js (mixed) | dynamic: ``Could not undo: ${uiSentence(uiErrorText(e))}`` [error] | `frontend/app.js:3243` (undoAlertDismissal) |
| app.js (mixed) | dynamic: `ignored ? `${data.name} is ignored for every address.` : `${data.name} counts...` [success] | `frontend/app.js:5720` (setBlocklistIgnored) |
| app.js (mixed) | dynamic: ``Could not change the blocklist: ${uiErrorText(e)}`` [error] | `frontend/app.js:5724` (setBlocklistIgnored) |
| app.js (mixed) | dynamic: `result.message \|\| 'A blocklist check is already running. Try again when it ...` [warning] | `frontend/entity-card.js:604` (entityCardCheckRbl) |
| app.js (mixed) | dynamic: ``Could not check ${value} against the blocklists. ${problem \|\| (result && r...` [error] | `frontend/entity-card.js:609` (entityCardCheckRbl) |
| app.js (mixed) | dynamic: ``Blocklist check done for ${value}`` [success] | `frontend/entity-card.js:611` (entityCardCheckRbl) |
| app.js (mixed) | "No such country. Pick one from the list, or type its two-letter code." [error] | `frontend/protection.js:188` (addProtectionCountry) |
| app.js (mixed) | "Protection rules saved" [success] | `frontend/protection.js:217` (saveProtectionRules) |
| app.js (mixed) | dynamic: ``Could not save the rules: ${uiErrorText(error)}`` [error] | `frontend/protection.js:220` (saveProtectionRules) |
| app.js (mixed) | dynamic: `done(data)` [success] | `frontend/protection.js:233` (protectionHitAction) |
| app.js (mixed) | dynamic: ``Could not ${action === 'ban' ? 'ban' : action}: ${uiErrorText(error)}`` [error] | `frontend/protection.js:240` (protectionHitAction) |
| app.js (mixed) | dynamic: ``Could not change the access: ${uiHttpErrorText(response.status, body)}`` [error] | `frontend/users.js:520` (setUsersDefault) |
| app.js (mixed) | dynamic: `value === 'none' ? 'Only users on the list can sign in now' : 'Access changed'` [success] | `frontend/users.js:532` (setUsersDefault) |
| app.js (mixed) | "Someone else changed this access since. It is shown as it is now." [info] | `frontend/users.js:533` (setUsersDefault) |
| app.js (mixed) | dynamic: ``Could not change the access: ${uiErrorText(e)}`` [error] | `frontend/users.js:535` (setUsersDefault) |
| app.js (mixed) | dynamic: ``Could not save the user: ${text}`` [error] | `frontend/users.js:717` (saveUser) |
| app.js (mixed) | dynamic: `userId == null ? `${usersName(saved) \|\| 'User'} added` : 'Changes saved'` [success] | `frontend/users.js:725` (saveUser) |
| app.js (mixed) | dynamic: ``Could not delete the user: ${uiHttpErrorText(response.status, answer)}`` [error] | `frontend/users.js:752` (deleteUser) |
| app.js (mixed) | dynamic: ``${name} deleted`` [success] | `frontend/users.js:754` (deleteUser) |
| app.js (mixed) | dynamic: ``Could not delete the user: ${uiErrorText(e)}`` [error] | `frontend/users.js:757` (deleteUser) |

### Confirmation dialogs

Every action that asks before it acts. Losing one turns a guarded action into a one-click action.

| Page | What | Code |
|---|---|---|
| Security | showConfirmModal: dynamic: `{ title: 'Unban IP', message: 'Unban ' + ip + '? If it is part of a network b...` | `frontend/app.js:1749` (unbanIP) |
| Security | showConfirmModal: dynamic: `{ title: 'Unban all?', message: `Fail2ban lifts its ${bans}, and those addres...` | `frontend/app.js:1798` (unbanAllFail2ban) |
| Security | showConfirmModal: dynamic: `{ title: 'Ban IP', message: `Add ${ipWithMask} to the Fail2ban denylist? It s...` | `frontend/app.js:1834` (banIP) |
| Security | showConfirmModal: dynamic: `{ title: `Remove from the ${label}`, message: `Remove ${entry} from the Fail2...` | `frontend/security.js:844` (securityRemoveFromList) |
| Security | showConfirmModal: dynamic: `{ title: 'Repair the entry', message: `Replace ${entry} with ${single} on the...` | `frontend/security.js:870` (securityRepairListEntry) |
| Security | showConfirmModal: dynamic: `{ title: action === 'block' ? 'Disable SMTP' : 'Re-enable SMTP', message: `${...` | `frontend/smtp-abuse.js:177` (smtpAbuseAction) |
| Security | showConfirmModal: dynamic: `{ title: 'Remove from the allowlist', message: `Remove ${email} from the allo...` | `frontend/smtp-abuse.js:246` (removeSmtpAbuseWhitelist) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Retry delivery', message: `Retry delivery of ${ids.length} message(...` | `frontend/app.js:3798` (queueBulkRetry) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Delete messages', message: `Permanently delete ${ids.length} messag...` | `frontend/app.js:3805` (queueBulkDelete) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Delete message', message: 'Delete this message from the queue? This...` | `frontend/app.js:3822` (queueDeleteItem) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Flush queue', message: 'Flush (retry delivery of) ALL messages in t...` | `frontend/app.js:3827` (queueFlushAll) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Delete all', message: 'Permanently delete ALL messages from the que...` | `frontend/app.js:3832` (queueDeleteAll) |
| Outbound | showConfirmModal: dynamic: `{ title: 'Delete suppression', message: `Delete suppression for ${email}? Thi...` | `frontend/spam_filter.js:1094` (deleteSuppression) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Delete message', message: 'Delete this quarantined message permanen...` | `frontend/app.js:4065` (quarantineDelete) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Not spam', message: 'Release this message and train Rspamd that it ...` | `frontend/app.js:4070` (quarantineLearnHam) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Mark as spam', message: 'Delete this message and train Rspamd that ...` | `frontend/app.js:4075` (quarantineLearnSpam) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Release messages', message: `Release ${ids.length} quarantined mess...` | `frontend/app.js:4082` (quarantineBulkRelease) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Delete messages', message: `Permanently delete ${ids.length} quaran...` | `frontend/app.js:4089` (quarantineBulkDelete) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Not spam', message: `Release ${ids.length} message(s) and train Rsp...` | `frontend/app.js:4096` (quarantineBulkLearnHam) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Mark as spam', message: `Delete ${ids.length} message(s) and train ...` | `frontend/app.js:4103` (quarantineBulkLearnSpam) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Release all', message: `Release ALL ${allIds.length} quarantined me...` | `frontend/app.js:4110` (quarantineReleaseAll) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Delete all', message: `Permanently delete ALL ${allIds.length} quar...` | `frontend/app.js:4117` (quarantineDeleteAll) |
| Quarantine | showConfirmModal: dynamic: `{ title: 'Delete rule', message: `Delete rule "${ruleName}"? This cannot be u...` | `frontend/app.js:4597` (deleteQuarantineRule) |
| Status | showConfirmModal: dynamic: `{ title: `Run ${job.name}`, message: `${job.name} runs once now, outside its ...` | `frontend/search.js:603` (gsRunJob) |
| DMARC | showConfirmModal: dynamic: `{ title: 'Delete all reports', message: `Delete all reports for ${domain}?\\n...` | `frontend/dmarc.js:1306` (deleteDomainReports) |
| DMARC | showConfirmModal: dynamic: `{ title: 'Delete report', message: `Delete this ${reportType.toUpperCase()} r...` | `frontend/dmarc.js:1438` (deleteReport) |
| Mailbox stats | showConfirmModal: dynamic: `{ title: 'Reset rate limit counter', message: `Let ${user} send again straigh...` | `frontend/rate-limits.js:544` (resetRateLimitCounter) |
| Mailbox stats | showConfirmModal: dynamic: `{ title: value === 0 ? 'Remove rate limits' : 'Apply rate limit', message: va...` | `frontend/rate-limits.js:850` (applyRateLimitBulk) |
| Mailbox stats | showConfirmModal: dynamic: `{ title: 'Remove rate limit', message: `Remove the rate limit on ${name}? It ...` | `frontend/rate-limits.js:1023` (removeRateLimit) |
| Settings | showConfirmModal: dynamic: `{ title: 'Delete destination', message: `Delete "${channel ? channel.name : '...` | `frontend/notifications.js:235` (deleteNotificationChannel) |
| Settings | showFeatureDisableConfirmModal: dynamic: `confirmNewlyDisabled` | `frontend/settings.js:2626` (renderSettings) |
| Settings | showConfirmModal: dynamic: `{ title: 'Migrate settings from ENV', message: 'Copy the current environment ...` | `frontend/settings.js:2729` (renderSettings) |
| Shared | showConfirmModal: dynamic: `{ title: 'Discard your changes?', message: 'What you changed in this window i...` | `frontend/utils.js:1161` (uiEntityAttr) |
| Shared | showConfirmModal: dynamic: `{ title: 'Leave without saving?', message: `You have ${changes}. Leaving drop...` | `frontend/utils.js:1278` (uiEntityAttr) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: 'Disconnect agent', message: `Disconnect "${agent ? agent.name : 'th...` | `frontend/agents.js:293` (disconnectAgent) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: 'Disconnect all agents', message: `Disconnect ${uiCountLabel(count, ...` | `frontend/agents.js:312` (disconnectAllAgents) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: 'Allow IP', message: `Add ${ipWithMask} to the Fail2ban allowlist? I...` | `frontend/app.js:1877` (allowIP) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: allow ? 'Switch to an allowlist' : 'Switch to a denylist', message: ...` | `frontend/protection.js:158` (setProtectionCountryListType) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: 'Your own access', message: warning.message, confirmText: warning.co...` | `frontend/users.js:406` (usersAskSelf) |
| app.js (mixed) | showConfirmModal: dynamic: `{ title: 'Delete user', message: `${self ? self.message : message} This canno...` | `frontend/users.js:744` (deleteUser) |

### Country flags

PNG flags served locally from `frontend/assets/flags/<size>/<cc>.png` (sizes 16x12, 24x18, 48x36), no emoji and no external source.

| Page | What | Code |
|---|---|---|
| Message details | getFlagUrl(place.country_code, '16x12') | `frontend/message-details.js:951` (renderOverviewTab) |
| Message details | getFlagUrl(place.country_code, '16x12') | `frontend/message-details.js:951` (renderOverviewTab) |
| Security | getFlagUrl(code, '16x12') | `frontend/security.js:103` (securityFlag) |
| Shared | getFlagUrl(rspamdData.country_code, size) | `frontend/app.js:6035` (renderGeoIPInfo) |
| Shared | getFlagUrl(record.country_code, size) | `frontend/app.js:6074` (renderGeoIPForDMARC) |
| app.js (mixed) | getFlagUrl(geo.country_code, '16x12') | `frontend/entity-card.js:224` (entityCardFacts) |
| Devices | getFlagUrl(d.country_code, '16x12') | `frontend/devices.js:125` (deviceLocation) |

### Markdown rendering

Places that render Markdown (help pages, changelogs) through `renderMarkdown` (marked, then DOMPurify) into a `.markdown-body` element.

| Page | What | Code |
|---|---|---|
| Status | renders `versionInfo.changelog` | `frontend/about.js:182` (wireVersionPanel) |
| Settings | renders `versionInfo.changelog` | `frontend/settings.js:2158` (updateVersionInfoUI) |
| Modal: changelog-modal | renders `markdownContent` | `frontend/app.js:984` (showMarkdownModal) |
| Modal: changelog-modal | renders `changelog` | `frontend/app.js:5988` (showChangelogModal) |

### Controls wired in JavaScript

Buttons, tabs and fields whose behavior is attached with `addEventListener` instead of an inline handler. The automatic inventory test does not see these, so they need a manual check.

| Page | What | Code |
|---|---|---|
| Shell | change on `px)')` | `frontend/app.js:618` (loadAppInfo) |
| Shell | change on `px)')` | `frontend/app.js:619` (loadAppInfo) |
| Shell | click on `document` | `frontend/router.js:658` |
| Messages | click on `document` | `frontend/app.js:4923` |
| Messages | input on `input` | `frontend/search.js:815` (initGlobalSearch) |
| Messages | click on `panel` | `frontend/search.js:863` (initGlobalSearch) |
| Message details | click on `messageModal` | `frontend/message-details.js:1258` |
| DMARC | click on `modal` | `frontend/dmarc.js:1175` (showDmarcSyncHistory) |
| Settings | click on `cancelBtn` | `frontend/settings.js:202` (showBasicAuthVerifyModal) |
| Settings | click on `confirmBtn` | `frontend/settings.js:203` (showBasicAuthVerifyModal) |
| Settings | click on `document.getElementById('oauth2-verify-cancel')` | `frontend/settings.js:339` (showOAuth2VerifyModal) |
| Settings | click on `confirmBtn` | `frontend/settings.js:340` (showOAuth2VerifyModal) |
| Settings | click on `cancelBtn` | `frontend/settings.js:372` (showFeatureDisableConfirmModal) |
| Settings | click on `confirmBtn` | `frontend/settings.js:373` (showFeatureDisableConfirmModal) |
| Settings | click on `overlay` | `frontend/settings.js:379` (showFeatureDisableConfirmModal) |
| Settings | input on `el` | `frontend/settings.js:2031` (settingsCheckFields) |
| Settings | click on `btn` | `frontend/settings.js:2444` (renderSettings) |
| Settings | change on `tabSelect` | `frontend/settings.js:2463` (renderSettings) |
| Settings | click on `btn` | `frontend/settings.js:2469` (renderSettings) |
| Settings | change on `cb` | `frontend/settings.js:2496` (renderSettings) |
| Settings | input on `form` | `frontend/settings.js:2542` (renderSettings) |
| Settings | change on `form` | `frontend/settings.js:2543` (renderSettings) |
| Settings | input on `form` | `frontend/settings.js:2546` (renderSettings) |
| Settings | change on `form` | `frontend/settings.js:2551` (renderSettings) |
| Settings | input on `form` | `frontend/settings.js:2552` (renderSettings) |
| Settings | change on `form` | `frontend/settings.js:2554` (renderSettings) |
| Settings | input on `form` | `frontend/settings.js:2555` (renderSettings) |
| Settings | change on `form` | `frontend/settings.js:2562` (renderSettings) |
| Settings | input on `form` | `frontend/settings.js:2569` (renderSettings) |
| Settings | click on `btn` | `frontend/settings.js:2570` (renderSettings) |
| Settings | click on `closeBtn` | `frontend/settings.js:2801` (showGeoIPSetupModal) |
| Settings | click on `foot.querySelector('[data-folders-close]')` | `frontend/settings.js:3332` (settingsChooseFolders) |
| Settings | click on `foot.querySelector('[data-folders-close]')` | `frontend/settings.js:3336` (settingsChooseFolders) |
| Settings | click on `foot.querySelector('[data-folders-close]')` | `frontend/settings.js:3463` (settingsFolderPicker) |
| Settings | change on `tree` | `frontend/settings.js:3480` (settingsFolderPicker) |
| Settings | click on `apply` | `frontend/settings.js:3506` (settingsFolderPicker) |
| Shared | click on `document` | `frontend/utils.js:500` (uiInitHelp) |
| Shared | click on `document` | `frontend/utils.js:903` (uiEntityAttr) |
| Shared | click on `button` | `frontend/utils.js:949` (uiEntityAttr) |
| Shared | click on `dialog.querySelector('[data-dialog-x]')` | `frontend/utils.js:1043` (uiEntityAttr) |
| Shared | click on `backdrop` | `frontend/utils.js:1044` (uiEntityAttr) |
| Shared | click on `overlay` | `frontend/utils.js:1107` (uiEntityAttr) |
| Shared | click on `cancelBtn` | `frontend/utils.js:1108` (uiEntityAttr) |
| Shared | click on `okBtn` | `frontend/utils.js:1109` (uiEntityAttr) |
| Shared | click on `overlay` | `frontend/utils.js:1135` (uiEntityAttr) |
| Shared | click on `overlay.querySelector('[data-cancel]')` | `frontend/utils.js:1136` (uiEntityAttr) |
| Shared | click on `btn` | `frontend/utils.js:1137` (uiEntityAttr) |
| Shared | input on `field` | `frontend/utils.js:1195` (uiEntityAttr) |
| Shared | click on `document` | `frontend/utils.js:1668` (uiEntityAttr) |
| Shared | click on `document` | `frontend/utils.js:1856` (uiEntityAttr) |
| Shared | click on `copy` | `frontend/utils.js:1874` (uiEntityAttr) |
| Shared | click on `document` | `frontend/utils.js:2143` (uiEntityAttr) |
| Shared | click on `box` | `frontend/utils.js:2387` (uiEntityAttr) |
| Shared | click on `document` | `frontend/utils.js:2957` (uiEntityAttr) |
| Shared | input on `document` | `frontend/utils.js:2979` (uiEntityAttr) |
| app.js (mixed) | change on `modal.querySelector('.ui-consent-areas')` | `frontend/agents.js:233` (editAgentAccess) |
| app.js (mixed) | change on `px)')` | `frontend/app.js:2669` (startAttention) |
| app.js (mixed) | click on `el` | `frontend/app.js:2697` (attnWindowOpen) |
| app.js (mixed) | click on `changelogModal` | `frontend/app.js:6156` |
| app.js (mixed) | click on `changelogContent` | `frontend/app.js:6164` |
| app.js (mixed) | click on `el` | `frontend/app.js:6379` (showNavFlyout) |
| app.js (mixed) | click on `item` | `frontend/app.js:6402` (initNavFlyouts) |
| app.js (mixed) | change on `host` | `frontend/authorize.js:80` (consentRenderAreas) |
| app.js (mixed) | click on `button` | `frontend/authorize.js:115` (consentRenderPeriods) |
| app.js (mixed) | submit on `consentEl('consent-form')` | `frontend/authorize.js:251` (consentLoad) |
| app.js (mixed) | click on `consentEl('consent-deny')` | `frontend/authorize.js:252` (consentLoad) |
| app.js (mixed) | click on `consentEl('consent-view-all')` | `frontend/authorize.js:253` (consentLoad) |
| app.js (mixed) | click on `consentEl('consent-clear')` | `frontend/authorize.js:254` (consentLoad) |
| app.js (mixed) | click on `card` | `frontend/entity-card.js:1071` |
| app.js (mixed) | click on `stay` | `frontend/session-guard.js:330` (sessionGuardAsk) |
| app.js (mixed) | click on `signOut` | `frontend/session-guard.js:331` (sessionGuardAsk) |
| app.js (mixed) | click on `user-edit-pw-generate')` | `frontend/users.js:258` (usersWirePassword) |
| app.js (mixed) | input on `length` | `frontend/users.js:259` (usersWirePassword) |
| app.js (mixed) | input on `field` | `frontend/users.js:263` (usersWirePassword) |
| app.js (mixed) | click on `copy` | `frontend/users.js:270` (usersWirePassword) |
| app.js (mixed) | change on `field` | `frontend/users.js:279` (usersWireForm) |
| app.js (mixed) | input on `field` | `frontend/users.js:280` (usersWireForm) |
| app.js (mixed) | input on `modal` | `frontend/users.js:282` (usersWireForm) |
| app.js (mixed) | change on `modal` | `frontend/users.js:283` (usersWireForm) |
| app.js (mixed) | click on `modal` | `frontend/users.js:284` (usersWireForm) |
| app.js (mixed) | click on `user-edit-level')` | `frontend/users.js:620` (editUser) |
| app.js (mixed) | change on `grid` | `frontend/users.js:643` (editUser) |
| Not rendered (possible dead code) | click on `toast.querySelector('button')` | `frontend/session-guard.js:398` (sessionGuardNotice) |

### Filters, sorting and view options

Drop-down lists in the page markup with their options. The option wording and order are part of the product.

| Page | What | Code |
|---|---|---|
| Messages | `messages-filter-direction`: All Directions / Inbound / Outbound / Internal | `frontend/index.html:677` |
| Messages | `messages-filter-status`: All Statuses / Delivered / Deferred / Bounced / Rejected / Spam / Discarded (Sieve) | `frontend/index.html:683` |
| Security | `netfilter-filter-action`: All actions / BAN / UNBAN / Warning / Info | `frontend/index.html:778` |
| Security | `netfilter-filter-country`: All countries | `frontend/index.html:785` |
| Outbound | `suppression-filter-reason`: All Reasons / Hard Bounce / Soft Bounce / Deferred Stuck / Rejected / Manual | `frontend/index.html:886` |
| Outbound | `suppression-filter-active`: Active Only / All / Inactive / Expired | `frontend/index.html:895` |
| Mailbox stats | `mailbox-stats-domain-filter`: All Domains | `frontend/index.html:1189` |
| Logs | `logs-fontsize`: 10px / 11px / 12px / 13px / 14px / 16px | `frontend/index.html:1298` |
| Devices | `devices-type-filter`: All device types | `frontend/index.html:1242` |
| Devices | `devices-seen-filter`: Any time / Seen in 24 hours / New this week / Not seen for 30 days | `frontend/index.html:1245` |

### Charts

Chart.js charts (local library). Check hover tooltips, legend and both themes.

| Page | What | Code |
|---|---|---|
| Mailbox stats | bar chart on `canvas.getContext('2d')` | `frontend/rate-limits.js:250` (renderRateLimitChart) |

### Colour thresholds

Values whose colour changes at a threshold (for example storage turns yellow and red, a high spam score turns red).

| Page | What | Code |
|---|---|---|

### Help topics

In-app help buttons; the topic is the Markdown file name under documentation/HelpDocs.

| Page | What | Code |
|---|---|---|
| Dashboard | topic "Dashboard" | `frontend/index.html:565` |
| Messages | topic "Messages" | `frontend/index.html:630` |
| Security | topic "Security" | `frontend/index.html:752` |
| Security | topic "Abuse_Protection" | `frontend/security.js:1257` (securityCardHtml) |
| Outbound | topic "Outbound" | `frontend/index.html:827` |
| Quarantine | topic "Quarantine" | `frontend/index.html:918` |
| Rspamd | topic "Rspamd" | `frontend/index.html:985` |
| Status | topic "Status" | `frontend/index.html:1003` |
| Status | topic "IP_Blacklist_Monitor" | `frontend/index.html:1046` |
| Domains | topic "Domains" | `frontend/index.html:1075` |
| DMARC | topic "DMARC" | `frontend/index.html:1098` |
| Mailbox stats | topic "Mailbox_Stats" | `frontend/index.html:1134` |
| Mailbox stats | topic dynamic: `'${isRateLimits ? 'Rate_Limits' : 'Mailbox_Stats'}'` | `frontend/mailbox-stats.js:66` (mailboxStatsSwitchView) |
| Logs | topic "Logs" | `frontend/index.html:1263` |
| Settings | topic "Settings" | `frontend/index.html:1392` |
| about | topic "About" | `frontend/index.html:1378` |
| Devices | topic "Devices" | `frontend/index.html:1223` |

### Empty states

Text shown when a list or panel has nothing to show.

| Page | What | Code |
|---|---|---|
| Shell | "No changelog available" | `frontend/app.js:1040` (loadMailcowVersionStatus) |
| Message details | "No modal data available" | `frontend/message-details.js:55` (switchModalTab) |
| Message details | "No delivery logged yet" | `frontend/message-details.js:729` (renderRecipientRows) |
| Message details | "No delivery steps recorded yet" | `frontend/message-details.js:923` (renderDeliverySteps) |
| Message details | "No Postfix delivery logs available" | `frontend/message-details.js:984` (renderPostfixTab) |
| Message details | "No Postfix delivery logs available" | `frontend/message-details.js:991` (renderPostfixTab) |
| Message details | "No spam analysis data available" | `frontend/message-details.js:1127` (renderSpamTab) |
| Security | "No trap names yet" | `frontend/security.js:1193` (securityCardBody) |
| Security | "No matching entries" | `frontend/smtp-abuse.js:156` (renderSmtpAbusePanel) |
| Quarantine | "No actions recorded yet" | `frontend/app.js:4720` (loadQuarantineRuleHistory) |
| Status | "No changelog available" | `frontend/about.js:168` (wireVersionPanel) |
| Status | "No container information available" | `frontend/app.js:5319` (loadStatusContainers) |
| Status | "No changelog available" | `frontend/app.js:5352` (loadStatusSystem) |
| Domains | "No domains with DNS issues found" | `frontend/domains.js:194` (filterDomains) |
| Domains | "No domains found matching" | `frontend/domains.js:195` (filterDomains) |
| DMARC | "No mail in the last 30 days', dmarcTag('mut', 'No data" | `frontend/dmarc.js:612` (dmarcRecordsCard) |
| DMARC | "No signed mail in the reports" | `frontend/dmarc.js:616` (dmarcRecordsCard) |
| DMARC | "No mail in the last 30 days, so the reports cannot tell yet" | `frontend/dmarc.js:752` (dmarcPolicyPlan) |
| DMARC | "No signed mail in the reports" | `frontend/dmarc.js:812` (dmarcDmarcRecord) |
| DMARC | "No fetches yet" | `frontend/dmarc.js:1183` (showDmarcSyncHistory) |
| DMARC | "No reports found" | `frontend/dmarc.js:1400` (renderReportsManagementTable) |
| Logs | "No log services available" | `frontend/logs-viewer.js:72` (loadLogViewer) |
| Logs | "No log entries found" | `frontend/logs-viewer.js:428` (renderLogEntries) |
| Settings | "No destinations added yet" | `frontend/notifications.js:85` (renderNotificationChannels) |
| Settings | "No logs available" | `frontend/notifications.js:258` (testNotificationChannel) |
| Settings | "No logs available" | `frontend/notifications.js:276` (testNotificationChannelDraft) |
| Settings | "No passing DKIM signature found" | `frontend/settings.js:951` |
| Settings | "No acceptable DKIM signature found" | `frontend/settings.js:952` |
| Settings | "No valid author-matched DKIM signature found" | `frontend/settings.js:952` |
| Settings | "No logs available" | `frontend/settings.js:3195` (testSmtpConnection) |
| Settings | "No logs available" | `frontend/settings.js:3220` (testImapConnection) |
| app.js (mixed) | "No agents connected yet" | `frontend/agents.js:146` (renderAgentsPanel) |
| app.js (mixed) | "No activity yet" | `frontend/agents.js:191` (loadAgentActivity) |
| app.js (mixed) | "No changelog available" | `frontend/app.js:973` (showAppUpdateModal) |
| app.js (mixed) | "No changelog available" | `frontend/app.js:2594` (attentionCheckItems) |
| app.js (mixed) | "No users yet" | `frontend/users.js:497` (usersPanelHtml) |
| Devices | "No ActiveSync devices yet" | `frontend/devices.js:95` (renderDevicesList) |
| Modal: changelog-modal | "No changelog available" | `frontend/app.js:5990` (showChangelogModal) |
| Modal: container-logs-modal | "No logs available" | `frontend/app.js:6266` (fetchContainerLogs) |

### Loading states

Functions that render a spinner or "Loading..." while data is fetched.

| Page | What | Code |
|---|---|---|
| Shell | 1 loading indicator(s) | `frontend/entity-card.js:37` (openEntityCard) |
| Dashboard | 1 loading indicator(s) | `frontend/app.js:2883` (loadMailFlowChart) |
| Messages | 1 loading indicator(s) | `frontend/app.js:5042` (loadMessages) |
| Message details | 1 loading indicator(s) | `frontend/message-details.js:97` (viewMessageDetails) |
| Security | 1 loading indicator(s) | `frontend/app.js:3491` (loadNetfilterLogs) |
| Security | 1 loading indicator(s) | `frontend/security.js:423` (securityDetail) |
| Security | 1 loading indicator(s) | `frontend/security.js:571` (securityNetworkPanel) |
| Security | 1 loading indicator(s) | `frontend/security.js:583` (securityHistoryRows) |
| Security | 1 loading indicator(s) | `frontend/security.js:635` (renderSecurityOverview) |
| Security | 1 loading indicator(s) | `frontend/security.js:727` (securityCountryPanel) |
| Security | 1 loading indicator(s) | `frontend/security.js:743` (renderSecurityCountries) |
| Security | 1 loading indicator(s) | `frontend/security.js:771` (renderSecurityLists) |
| Security | 2 loading indicator(s) | `frontend/security.js:1245` (securityCardHtml) |
| Security | 1 loading indicator(s) | `frontend/smtp-abuse.js:56` (renderSmtpAbusePanel) |
| Outbound | 1 loading indicator(s) | `frontend/app.js:3587` (loadQueue) |
| Quarantine | 1 loading indicator(s) | `frontend/app.js:3920` (loadQuarantine) |
| Quarantine | 1 loading indicator(s) | `frontend/app.js:4712` (loadQuarantineRuleHistory) |
| Status | 3 loading indicator(s) | `frontend/about.js:200` (wireVersionPanel) |
| Status | 1 loading indicator(s) | `frontend/app.js:5189` (renderStatusAttention) |
| Status | 2 loading indicator(s) | `frontend/app.js:5461` (checkBlacklists) |
| Status | 1 loading indicator(s) | `frontend/app.js:5927` (triggerBackgroundJob) |
| DMARC | 1 loading indicator(s) | `frontend/dmarc.js:702` (openDmarcRecord) |
| Logs | 1 loading indicator(s) | `frontend/logs-viewer.js:1031` (loadDateRangeLogs) |
| Settings | 2 loading indicator(s) | `frontend/settings.js:2761` (showGeoIPSetupModal) |
| Settings | 1 loading indicator(s) | `frontend/settings.js:2923` (validateMaxMindLicense) |
| Settings | 1 loading indicator(s) | `frontend/settings.js:3005` (repairGeoIPDatabase) |
| Shared | 1 loading indicator(s) | `frontend/utils.js:274` (uiRetrying) |
| app.js (mixed) | 1 loading indicator(s) | `frontend/entity-card.js:1041` (entityDmarc) |
| Modal: alert-activity-modal | 1 loading indicator(s) | `frontend/alert-activity.js:20` (openAlertActivity) |

### Persisted preferences

Settings the browser remembers between visits.

| Page | What | Code |
|---|---|---|
| Shell | localStorage getItem "theme" | `frontend/app.js:6163` (themeChoice) |
| Shell | localStorage setItem "theme" | `frontend/app.js:6193` (chooseTheme) |
| Shell | localStorage getItem "navCollapsed" | `frontend/index.html:17` |
| Logs | localStorage getItem "logsNewestFirst" | `frontend/logs-viewer.js:6` |
| Logs | localStorage setItem "logsNewestFirst" | `frontend/logs-viewer.js:490` (toggleLogSortOrder) |
| app.js (mixed) | localStorage getItem "theme" | `frontend/api-docs.html:12` |
| app.js (mixed) | localStorage setItem "navCollapsed" | `frontend/app.js:6437` (toggleNavCollapsed) |
| app.js (mixed) | localStorage getItem "theme" | `frontend/authorize.html:15` |
| app.js (mixed) | localStorage getItem "theme" | `frontend/updating.html:11` |

### Auto refresh and timers

Background refreshes and polling.

| Page | What | Code |
|---|---|---|
| Status | every 1000 ms | `frontend/app.js:5493` (checkBlacklists) |
| Shared | every 30000 ms | `frontend/utils.js:562` (uiAgo) |
| app.js (mixed) | every PAGE_REFRESH_TICK ms | `frontend/app.js:817` (startNavCounters) |
| app.js (mixed) | every PAGE_REFRESH_TICK ms | `frontend/app.js:1133` (startPageRefresh) |
| app.js (mixed) | every ATTENTION_ALERTS_EVERY ms | `frontend/app.js:2667` (startAttention) |
| app.js (mixed) | every ENTITY_RBL_POLL.every ms | `frontend/entity-card.js:566` (entityCardCheckRbl) |
| app.js (mixed) | every 1000 ms | `frontend/session-guard.js:348` (sessionGuardAsk) |
| app.js (mixed) | every SESSION_GUARD_TICK ms | `frontend/session-guard.js:429` (sessionGuardInit) |
| Modal: container-logs-modal | every 2000 ms | `frontend/app.js:6306` (loadContainerLogs) |

### Address bar and deep links

Places that change the URL so a view can be bookmarked or shared.

| Page | What | Code |
|---|---|---|
| Shell | pushState | `frontend/router.js:68` (routerPush) |
| Shell | replaceState | `frontend/router.js:72` (routerReplace) |

### Keyboard handling

Key handlers; the keys are read from the handler body.

| Page | What | Code |
|---|---|---|
| Shell | keydown | `frontend/router.js:274` |
| Shell | keydown | `frontend/router.js:293` |
| Messages | keydown | `frontend/search.js:816` (initGlobalSearch) |
| Messages | keydown | `frontend/search.js:892` (initGlobalSearch) |
| Message details | keydown | `frontend/message-details.js:1265` |
| Settings | keydown: Enter | `frontend/settings.js:205` (showBasicAuthVerifyModal) |
| Settings | keydown: Enter | `frontend/settings.js:375` (showFeatureDisableConfirmModal) |
| Shared | keydown | `frontend/utils.js:507` (uiInitHelp) |
| Shared | keydown | `frontend/utils.js:1051` (uiEntityAttr) |
| Shared | keyup | `frontend/utils.js:1052` (uiEntityAttr) |
| Shared | keydown | `frontend/utils.js:1090` (uiEntityAttr) |
| Shared | keyup | `frontend/utils.js:1091` (uiEntityAttr) |
| Shared | keydown | `frontend/utils.js:1676` (uiEntityAttr) |
| Shared | keydown | `frontend/utils.js:2623` (uiEntityAttr) |
| Shared | keydown: ArrowDown, ArrowUp, Escape | `frontend/utils.js:2987` (uiEntityAttr) |
| app.js (mixed) | keydown: ArrowDown, ArrowUp, Escape | `frontend/app.js:6356` (showNavFlyout) |
| app.js (mixed) | keydown | `frontend/app.js:6403` (initNavFlyouts) |
| app.js (mixed) | keydown | `frontend/authorize.js:116` (consentRenderPeriods) |
| app.js (mixed) | keydown: Escape, Tab | `frontend/session-guard.js:332` (sessionGuardAsk) |

### Badge colours

Named colour recipes in `APP_COLORS` (utils.js). Badges are squared, soft fill plus subtle border.

| Page | What | Code |
|---|---|---|
| Shared | directions.inbound | `frontend/utils.js` (APP_COLORS) |
| Shared | directions.outbound | `frontend/utils.js` (APP_COLORS) |
| Shared | directions.internal | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.delivered | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.sent | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.deferred | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.bounced | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.rejected | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.spam | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.discarded | `frontend/utils.js` (APP_COLORS) |
| Shared | statuses.expired | `frontend/utils.js` (APP_COLORS) |

<!-- generated:end -->
