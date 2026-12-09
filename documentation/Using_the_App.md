# Using the app

## Sidebar

- The server card at the top shows the mailcow connection and the number of problems. A problem is a lost connection to mailcow, a stopped container or a listing on a blocklist. The card opens [Status](HelpDocs/Status.md).
- The counters next to the pages count messages in the queue, quarantined messages, failed logins of the last 24 hours (**Security**), DMARC domains with a recommendation (**DMARC & TLS**) and problems (**Status**). They update every 5 minutes and when you press **Refresh**.
- **Container log**, for admins in the account menu at the bottom, shows the last 500 lines of this app's own log. Look there first when something in the app fails.

## Refresh

**Refresh** reloads the open page and the sidebar counters; on DMARC & TLS it also clears cached report figures. The Dashboard, Messages, Security, Outbound, Quarantine, Status and Settings pages also update every 30 seconds while they are open, except while message details are open in a window over the page. Other pages update when reopened or refreshed manually.

## Feature switches

Turning a feature off under **Settings** > **Features** hides its page and asks before deleting feature data, such as Security logs, DMARC and TLS reports or quarantine rules; jobs and data needed by other enabled features stay. See [Settings](HelpDocs/Settings.md#features).

## Signing in and out

Sign-in is set up in **Settings** > **Authentication**; see [Sign-in](OAuth2_Configuration.md). When a session expires, you return to the page you were on after you sign in again. Restarting or updating the app signs everyone out.

With no sign-in configured, the Dashboard shows **Authentication is off**. **Dismiss** hides the banner in this browser, for setups where a reverse proxy in front of the app already signs users in.

## The read-write API key

Changing mailcow needs the read-write API key (`MAILCOW_API_KEY_RW`): queue and quarantine actions, bans, rate limits and Rspamd maps. Without it, these areas show a lock and **Open Settings**, and the data stays readable. Add the key under **Settings** > **mailcow**.

## Time zone

The app works in one time zone: `TZ` in `.env`, or **Time zone** under **Settings** > **Application**, for example `Europe/Berlin`. Times on screen, what counts as a day, times you type, emails, CSV exports and scheduled jobs all follow it. The time zone of your browser and of the containers does not matter. Without a time zone the app uses UTC, so set the one your mailcow server uses.

**Date format** and **Time format**, in the same place, set how dates and times are written on every page and in emails: for example `14/10/2026` or `2026-10-14`, and `13:05` or `1:05 PM`. **Browser** follows the language of your browser; emails then use `DD/MM/YYYY` and the 24-hour clock. The date fields you type in are the browser's own and keep its format.

## Language

Once the app has a second language, each person picks one with **Language** in the account menu at the bottom of the sidebar, or on the sign-in page. **Automatic** follows the first language of your browser if the app has it, and the system language if not. A user under **Settings** > **Users** keeps the choice on every browser; anyone else keeps it in this browser.

The system language, **Language** under **Settings** > **Application** or `APP_LANGUAGE` in `.env`, is the language of notifications and of the app for anyone who has not picked one. Help pages, this documentation and data from mailcow stay in English. To add a language, see [Translating](Translating.md).

## Copying

Values with a copy icon copy on click. The browser allows this only over HTTPS or on `localhost`; over plain HTTP, select the text and copy it yourself.
