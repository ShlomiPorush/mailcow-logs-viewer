# Translating

The app shows its pages, the messages its server sends back, and its notifications in every language that a volunteer translates. English is the source and the fallback: any text that a translation leaves out appears in English.

A language joins the app when someone translates it and keeps it up to date as the English text changes. A machine or AI translation is fine as a first draft. A native speaker of the language reviews it before it is merged.

Some text stays in English in every language:

- the help pages, this documentation site and the API reference
- the connection for AI agents
- data from mailcow and Rspamd, such as log lines, folder names and the error text that mailcow sends

Right-to-left languages, such as Hebrew and Arabic, can be translated, but the layout stays left to right for now.

## Create the language file

1. Download [`en.json`](https://raw.githubusercontent.com/ShlomiPorush/mailcow-logs-viewer/main/frontend/i18n/en.json). It holds every English text of the app.
2. Save it under the language tag of your language, such as `de.json` or `pt-BR.json`. The app does not load a file with any other name.
3. Translate each value. Keep each key exactly as it is, because the app looks the text up by its English key, for example `"Settings": "Einstellungen"`.
4. Delete the keys that you do not translate. The app shows them in English, and the command in [Keep the translation up to date](#keep-the-translation-up-to-date) lists them for you later.

Each translation is one line. A translation with a line break shows in English.

Write mailcow with a lowercase m, as the mailcow team asks, also at the start of a sentence and in the app's name, mailcow Logs Viewer.

### Keep the placeholders

Text in braces, such as `{0}`, `{1}` or `{minutes}`, is replaced with a value: a number, a name or an input field. Keep each placeholder of the key exactly once in the translation. You can move it anywhere in the sentence. If the placeholders of a translation differ from those of its key, the app shows that text in English.

```json
"Added by {0}, until {1}": "Bis {1}, hinzugefügt von {0}",
```

### Give each plural form

A key that joins two English texts with `|` is a count. Its value has one text for each plural form of your language: `zero`, `one`, `two`, `few`, `many` and `other`. The [Unicode plural rules](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html) list the forms that each language uses. A form can leave out the number, as `one` does here:

```json
"Activity, last day|Activity, last {0} days": {
	"one": "Aktivität, letzter Tag",
	"other": "Aktivität, letzte {0} Tage"
},
```

If a form is missing, the app shows the English text for that number. A language without plural forms can give plain text instead of the forms.

Some other texts put a number into a sentence that has one form for every number, such as `Banned by Fail2ban {0} times in {1} days`. Write them so that they read right with any number, for example `Fail2ban-Sperren: {0}, Zeitraum in Tagen: {1}`.

## Try it on your own server

The app reads the language files when it starts. To try yours, put it next to `docker-compose.yml` and mount it into the `app` service:

```yaml
    volumes:
      - mailcowlogs_data:/app/data
      - ./de.json:/app/frontend/i18n/de.json:ro
```

Run `docker compose up -d`. After each change to the file, run `docker compose restart app`. Once a release includes your language, remove the line again, so that the mounted file does not hide newer translations.

With a second language present, **Language** appears in the account menu at the bottom of the sidebar and on the sign-in page. The menu lists each language by its own name, such as **Deutsch**.

If the app skips something in your file, it writes a warning to its log at start. Read the log with `docker compose logs app`:

- `Translation de.json is not offered: ...` means that the app ignores the whole file. The rest of the line names the problem, such as a JSON syntax error, an empty value, or a file name that is not a language tag.
- `Translation de.json: 3 texts are shown in English because their {...} placeholders differ from the English text` means that 3 translations lost or changed a placeholder.
- `Translation de.json: 2 texts are shown in English because they contain a line break or a character that cannot be sent` means that 2 translations need to be one line.

## Keep the translation up to date

When the English text changes, `en.json` changes with it, and a new or reworded text shows in English until you translate it. To list the keys that your file is missing, put the new `en.json` and your file in one folder and run this command there with [Node.js](https://nodejs.org/):

```sh
node -e "const e=require('./en.json'),t=require('./de.json');for(const k in e)if(!(k in t))console.log(k)"
```

To list the keys in your file that the app no longer uses, run this command, and then delete those keys:

```sh
node -e "const e=require('./en.json'),t=require('./de.json');for(const k in t)if(!(k in e))console.log(k)"
```

## Send the translation

Open a pull request that adds or changes only your file in `frontend/i18n`, one language per pull request. The CI checks that the file is valid JSON, that each value is text or plural forms, and that the file name is a language tag.
