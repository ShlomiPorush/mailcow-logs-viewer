// Browser fixtures must load the same localization scripts as the app.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const sources = ['core.js', 'en.js', 'ru.js'].map(name =>
    fs.readFileSync(path.join(__dirname, '../../frontend/i18n', name), 'utf8'));

function loadI18n(window) {
    for (const source of sources) {
        const script = window.document.createElement('script');
        script.textContent = source;
        window.document.head.appendChild(script);
    }
    assert.equal(window.eval('i18n.language()'), 'en');
}

module.exports = { loadI18n };
