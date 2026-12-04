# Translations

Each language is one JSON file in this folder, named by its language tag, such as `de.json` or `pt-BR.json`. English is the source language and the fallback: any text that a file does not translate shows in English.

## Add or update a language

1. Copy `en.json` to `<tag>.json`, or open the existing file.
2. Translate the values. Keep each key exactly as it is.
3. Keep every placeholder in braces, such as `{0}`, `{1}` or `{minutes}`, exactly once. They are filled in with values, names or input fields, and you can move them within the sentence. A text whose placeholders differ from the English text shows in English.
4. For a value that is an object, such as `"message|messages": {"one": "message", "other": "messages"}`, give the plural forms your language uses: `zero`, `one`, `two`, `few`, `many` and `other`. They follow the [Unicode plural rules](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html).
5. Some text keeps one form for every number, such as `{0} minutes` or `{0}: {1} messages, {2} spam`. Write it so that it reads right with any number, for example `Сообщений: {0}`.
6. Remove keys that you do not translate, or leave them out. A file may be incomplete.

The language menu appears in the app once a second language file exists. It lists each language by its own name.

## For developers

- `en.json` is generated from the code. Do not edit it by hand. After you change interface text, run `node .github/scripts/i18n-keys.cjs`. The CI fails while `en.json` is out of date.
- In JavaScript, use `i18n.t('Text {0}', value)` for plain text and `i18n.th('Text {0}', value)` for HTML. `i18n.th` escapes the text and every value. To insert markup that the code built safely, pass it as `i18n.markup(html)`.
- For counts, use `uiCountLabel(count, 'message', 'messages')`, which returns plain text, or `i18n.tn(count, '{0} message', '{0} messages', count)` for a sentence. The catalog key of a count is both texts joined by `|`.
- For a label that is defined in one place and shown in another, wrap the definition in `i18n.mark('Label')` and show it with `i18n.t(label)`.
- Keys are trimmed text with single spaces. Do not build a key from pieces: pass the whole sentence with `{0}` placeholders.
- Text in the static HTML is translated when the page loads. Mark data, such as addresses, folder names and log lines, with `translate="no"` so that it is never translated.
- A change to English text never requires a change to another language in the same pull request.
