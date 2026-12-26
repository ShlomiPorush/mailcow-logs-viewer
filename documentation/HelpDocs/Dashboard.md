# Dashboard

![Dashboard](../../images/docs/dashboard-light.webp#gh-light-mode-only)
![Dashboard](../../images/docs/dashboard-dark.webp#gh-dark-mode-only)

## Needs attention

The bell in the header opens the same list from other pages. On a wide screen the Messages page has no header bar, so no bell.

Server checks cover an unreachable mailcow API, blocklisted sending addresses, stopped containers, mail storage over 90% used, a mail server TLS certificate that expires soon or has expired, a server address whose reverse DNS is missing or does not match, mailboxes at 95% of their quota or more, DMARC recommendations and available app or mailcow updates. An unreachable API means logs and server data may be out of date.

DMARC attention means a stricter policy is recommended, the pass rate is low or new failing senders were found.

A Fail2ban warning about a whole IPv6 `/32` network identifies an entry an earlier version wrote for a single address. Review it under [Entries tagged Whole network](Security.md#entries-tagged-whole-network).

Blocklist, Fail2ban, DMARC and mailbox checks are omitted while their respective features are off, and so are the TLS certificate and reverse DNS checks while **Domains** is off.

### Alerts

The Dashboard shows up to 20 undismissed alerts, newest first, each with one line of what happened; **Show activity** also says what to do:

- **Outbound volume spike** means a mailbox sent far more than its usual rate.
- **Authentication failure burst** means many failed logins for one username in a short time.
- **SMTP disabled (abuse protection)** means outgoing spam protection stopped the mailbox from sending. See [Outgoing spam](Abuse_Protection.md).

Alerts that also go by email or to your destinations open their page instead of activity:

- **Possible stolen password** and **Protection rules could not ban addresses** open **To review** on [Security](Security.md).
- **DNS changes detected** opens the domain on [Domains](Domains.md).
- **DMARC & TLS report import errors** opens **Fetch history** on [DMARC & TLS](DMARC.md).

Each alert belongs to Security, Domains or DMARC & TLS. A user sees the alerts of the areas they can view, and dismisses those of the areas they can act in.

Dismissal hides an alert; **Undo** in the message that follows brings it back for 10 seconds. **Dismiss all** dismisses every alert you can dismiss that was open when the list was loaded, not one that arrives later. Dismissing a protection alert here does not dismiss its entry on the Security page or change a ban. A later incident can raise another after the cooldown. Volume spike and login burst alerts also go by email and to destinations that receive security alerts; see [Notifications](../Notifications.md).

### Show activity

**Show activity** compares the mailbox's sending or the username's failed logins around the alert with earlier activity.

![Show activity window](../../images/docs/dashboard-alert-activity-light.webp#gh-light-mode-only)
![Show activity window](../../images/docs/dashboard-alert-activity-dark.webp#gh-dark-mode-only)

The check window comes from the alert, or from the outgoing spam block, rather than today's settings. Volume spike alerts also supply their original baseline period; other alerts use the current **Learn usual sending over (days)**. **Unknown** means the app cannot recover the original window.

The hourly rate is the alert-window count converted to an hour, not a separate count. For SMTP blocks it is compared with the sending limit; for volume spikes, with the mailbox's usual rate. Login bursts show the threshold and the number of distinct source addresses.

Sending alerts open on the baseline view, login alerts on 24 hours. Views up to 2 days use 15-minute bars. Longer views use hours, or several hours per bar for baselines longer than 7 days. The chart extends 2 hours after the alert, or up to now for a recent one, and highlights its window when known. The chart zooms like [Mail flow](#mail-flow). Selecting a bar shows its count.

**Around the alert** covers one check window before the alert to an hour after it, or 60 minutes before when the window is unknown. Sending alerts group recipient domains, delivery results and subjects; login alerts group source addresses, countries and networks. Missing logs may have expired under retention settings.

Compare recipients, subjects and results with the user's normal sending. Failed logins from one address may be a device with an old password; many addresses can indicate a distributed attack.

**Open in Messages** filters by **Authenticated User**, including mail sent from aliases, and by the time of **Around the alert**, or of the selected bar. **Open in Security** filters Events by username. Dismissing an SMTP block alert does not restore sending; use [Outgoing spam](Abuse_Protection.md).

## Mail flow

The figures cover the chosen period: 24 hours in hourly bars, 7 days in 6-hour bars, or 30 days in daily bars. The current bar is still running.

| Figure | What it counts |
|---|---|
| **Messages** | Messages first seen in the period, each counted once as on the Messages page. A message to three recipients is one message and three deliveries. |
| **Blocked** | Deliveries that bounced, were rejected or were marked as spam. The percentage uses deliveries, not unique messages. |
| **Deferred** | Deliveries still waiting to be retried. |
| **Auth Fails** | Failed mail logins that mailcow's Fail2ban counted. Since mailcow 2026-11 these are IMAP, POP3, Sieve and SMTP logins; before, SMTP only. |

The smaller figures give the period before, for comparison, plus the delivery count under Messages. **(partial)** means that period starts before the log retention period, so its older logs may be deleted. The bars count Rspamd scans, split into clean and spam.

Selecting a bar changes the figures to that bar. **View these messages**, or the **Messages** figure, applies its time to Messages and clears its other filters. Messages lists every message with a delivery in that time, so it can show more than the bar, which counts each message once, at its earliest delivery. Selecting the same bar again, or **Clear**, restores the period. On a phone the period buttons read 24h, 7d and 30d, the **Messages** figure stands for **View these messages**, and **Clear** is the × beside the title. A shaded part of the chart is older than the log retention period.

To zoom in time, drag across bars, use Ctrl and the mouse wheel or a trackpad pinch, or pinch on a phone. On a zoomed chart, drag sideways to move it. The strip under the chart shows the whole period with the span shown: drag its window or its edges, or click beside it. Its edges also move with the arrow keys. The buttons under the chart do the same, and **Reset zoom** returns to the period. **View these messages** with no bar selected opens all the time shown.

## Security

**To review** counts addresses that tried to log in during the last 24 hours and are not banned. **Banned now** counts those of them banned by Fail2ban or the protection rules. Both say **Unknown** when Fail2ban does not answer.

**Protection N of M on** counts enabled protections. A tick means at least one bans; an eye means the enabled protections only watch. Expand the count for individual states and unmet requirements, such as MaxMind GeoIP or a read-write key for outgoing spam protection.

## Server health

- **Containers** turns red when one is stopped; ignored containers are counted separately.
- **Background jobs** counts healthy jobs out of those running. Failed jobs turn the card red; jobs off with their feature are separate.
- **Mail storage** turns amber above 75% and red above 90%.
- **Message linking** is the share of messages whose logs are fully linked. Amber means some are incomplete.
- **Blocklists** uses the last check. **Unknown** or **No check yet** is not a clean result.
- **Update check failed** means the app could not reach GitHub to check its version.

Mail storage, To review and Banned now show their last 7 days as a small line under the figure. The app samples them once an hour and keeps 90 days; the line appears once there is a day of samples. A break in the line is an hour whose source did not answer. **Unknown** on Mail storage or Message linking means mailcow, or the count, did not answer.

See [Status](Status.md) and [About](About.md) for details.

## Settings that change this page

- **Settings** > **Anomaly detection** enables volume spike and login burst alerts and sets their limits. It is off by default (`ANOMALY_DETECTION_ENABLED`).
- **Settings** > **Outgoing spam** controls the protection that raises SMTP disabled alerts.
- **Settings** > **Features** hides the Security panel and stops its sidebar failed-login count when Security is off. **Blocklists** controls the Blocklists card and attention row; DMARC & TLS controls the DMARC row.
- **Settings** > **Notifications** selects destinations for security alerts.

## When something is missing

- **All figures are 0 with no recent activity.** Logs have not been imported, or mailcow is unreachable. Check **Settings** > **mailcow**.
- **No volume spike or login burst alerts appear.** Anomaly detection is off by default. The other alerts appear without it.
- **An alert you see has no Dismiss.** You can view its area but not act in it.
- **A card shows "-".** Data has not loaded, or mailcow did not answer.
- **Show activity says "Could not load the activity".** Try again; the message includes the server's answer.

## How the security alerts are decided

Anomaly detection runs every check interval (15 minutes by default) and looks back one check interval from the time it runs.

**Outbound volume spike** counts authenticated submissions for the mailbox that logged in, including mail sent from aliases. Forged external senders do not count. All conditions must hold:

- At least **Minimum messages before a volume alert** were sent in the window (default 30).
- The hourly rate is at least **Sending rate multiplier** times the usual rate over **Learn usual sending over (days)** (defaults 5 and 7). A mailbox with no history counts as 1 message an hour.
- The burst does not match time slots on at least two earlier baseline days. A slot includes the check window plus an hour on either side; at least half the current volume counts as similar.

The alert is **CRITICAL** at twice the multiplier, otherwise **WARNING**.

**Authentication failure burst** triggers at **Failed logins before an alert** failed logins per username in the window (default 20). It is **CRITICAL** at three times the threshold.

The same mailbox or username cannot alert again for the same reason for **Wait before repeating an alert (hours)** (default 6). Anomaly detection never blocks anything. [Outgoing spam protection](Abuse_Protection.md) handles sending blocks.
