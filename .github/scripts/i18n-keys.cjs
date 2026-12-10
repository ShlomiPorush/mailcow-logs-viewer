#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND = path.join(ROOT, 'frontend');
const BACKEND = path.join(ROOT, 'backend', 'app');
const KEY_FILE = path.join(FRONTEND, 'i18n', 'en.json');
const PAGES = ['index.html', 'login.html', 'authorize.html'];
const PAGE_ATTRIBUTES = ['title', 'aria-label', 'placeholder', 'alt', 'data-short', 'data-picker-label', 'data-picker-search'];
const SKIPPED_TAGS = new Set(['script', 'style', 'code', 'pre', 'textarea']);
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rarr: '→', larr: '←', middot: '·', hellip: '…', mdash: '—', ndash: '–', times: '×', copy: '©', rsaquo: '›', lsaquo: '‹', raquo: '»', laquo: '«' };

function normalize(text) {
    return String(text).replace(/\s+/g, ' ').trim();
}

function lineOf(text, index) {
    return text.slice(0, index).split('\n').length;
}

function readQuoted(text, i) {
    const quote = text[i];
    for (let j = i + 1; j < text.length; j++) {
        if (text[j] === '\\') j++;
        else if (text[j] === quote) return j + 1;
        else if (quote !== '`' && text[j] === '\n') break;
        else if (quote === '`' && text[j] === '$' && text[j + 1] === '{') j = readNested(text, j + 2, '}') - 1;
    }
    throw new Error(`unterminated string at line ${lineOf(text, i)}`);
}

const OPENERS = { '(': ')', '[': ']', '{': '}' };
function readNested(text, i, closer) {
    while (i < text.length) {
        const ch = text[i];
        if (ch === '\'' || ch === '"' || ch === '`') i = readQuoted(text, i);
        else if (OPENERS[ch]) i = readNested(text, i + 1, OPENERS[ch]);
        else if (ch === closer) return i + 1;
        else if (ch === '/' && /[(,=:[!&|?{};]\s*$/.test(text.slice(Math.max(0, i - 20), i)) && text[i + 1] !== '/' && text[i + 1] !== '*') i = readRegex(text, i);
        else i++;
    }
    throw new Error(`unclosed ${closer} at line ${lineOf(text, i)}`);
}

function readRegex(text, i) {
    let inClass = false;
    for (let j = i + 1; j < text.length; j++) {
        if (text[j] === '\\') j++;
        else if (text[j] === '[') inClass = true;
        else if (text[j] === ']') inClass = false;
        else if (text[j] === '/' && !inClass) return j + 1;
        else if (text[j] === '\n') break;
    }
    return i + 1;
}

function callArguments(text, open) {
    const args = [];
    let start = open + 1;
    let i = start;
    while (i < text.length) {
        const ch = text[i];
        if (ch === '\'' || ch === '"' || ch === '`') i = readQuoted(text, i);
        else if (OPENERS[ch]) i = readNested(text, i + 1, OPENERS[ch]);
        else if (ch === ',' || ch === ')') {
            const arg = text.slice(start, i).trim();
            if (arg) args.push({ text: arg, at: start });
            if (ch === ')') return args;
            start = ++i;
        } else i++;
    }
    throw new Error(`unclosed call at line ${lineOf(text, open)}`);
}

function literalValue(arg) {
    const source = arg.text;
    if (!/^(['"`])[\s\S]*\1$/.test(source)) return null;
    if (readQuoted(source, 0) !== source.length) return null;
    if (source[0] === '`' && source.includes('${')) return { error: 'a key cannot contain ${...}: pass values as {0}, {1}' };
    return { value: vm.runInNewContext(source) };
}

function keyChecker(file, text, errors) {
    return (arg, value, where) => {
        if (value !== normalize(value) || !value) {
            errors.push(`${file}:${lineOf(text, arg.at)}: ${where} key must be trimmed text with single spaces: ${JSON.stringify(value)}`);
            return null;
        }
        return value;
    };
}

function addPlural(file, text, at, name, oneKey, manyKey, plurals, errors) {
    if (oneKey.includes('|') || manyKey.includes('|')) {
        errors.push(`${file}:${lineOf(text, at)}: ${name} text cannot contain "|"`);
        return;
    }
    plurals.set(`${oneKey}|${manyKey}`, { one: oneKey, other: manyKey });
}

function pyReadString(text, i) {
    const quote = text[i];
    const end = text.startsWith(quote.repeat(3), i) ? quote.repeat(3) : quote;
    for (let j = i + end.length; j < text.length; j++) {
        if (text[j] === '\\') j++;
        else if (end.length === 1 && text[j] === '\n') break;
        else if (text.startsWith(end, j)) return j + end.length;
    }
    throw new Error(`unterminated string at line ${lineOf(text, i)}`);
}

function pyCallArguments(text, open) {
    const args = [];
    let start = open + 1;
    let depth = 0;
    const push = i => {
        const arg = text.slice(start, i).trim();
        if (arg) args.push({ text: arg, at: start + text.slice(start, i).search(/\S/) });
    };
    for (let i = start; i < text.length;) {
        const ch = text[i];
        if (ch === '"' || ch === "'") {
            i = pyReadString(text, i);
            continue;
        }
        if (ch === '#') {
            const newline = text.indexOf('\n', i);
            i = newline < 0 ? text.length : newline;
            continue;
        }
        if ('([{'.includes(ch)) depth++;
        else if (')]}'.includes(ch)) {
            if (depth === 0) {
                push(i);
                return args;
            }
            depth--;
        } else if (ch === ',' && depth === 0) {
            push(i);
            start = i + 1;
        }
        i++;
    }
    throw new Error(`unclosed call at line ${lineOf(text, open)}`);
}

const PY_ESCAPES = { '\\': '\\', "'": "'", '"': '"' };
function pyLiteral(source) {
    let value = '';
    let i = 0;
    let parts = 0;
    while (i < source.length) {
        const gap = /^(?:\s|\\\n|#[^\n]*)*/.exec(source.slice(i))[0];
        i += gap.length;
        if (i >= source.length) break;
        const opening = /^([A-Za-z]{0,2})(['"])/.exec(source.slice(i));
        if (!opening) return parts ? { error: 'a key must be plain string literals only' } : null;
        if (opening[1]) return { error: /f/i.test(opening[1]) ? 'a key cannot be an f-string: pass values as {0}, {1}' : 'a key must be a plain string literal, without a prefix' };
        const start = i;
        const end = pyReadString(source, i);
        if (source.startsWith(opening[2].repeat(3), start)) return { error: 'a key cannot be a triple-quoted string' };
        const body = source.slice(start + 1, end - 1);
        for (let j = 0; j < body.length; j++) {
            if (body[j] !== '\\') {
                value += body[j];
                continue;
            }
            const escaped = PY_ESCAPES[body[j + 1]];
            if (escaped === undefined) return { error: `a key can only escape \\\\, \\' and \\": ${JSON.stringify(body)}` };
            value += escaped;
            j++;
        }
        i = end;
        parts++;
    }
    return parts ? { value } : null;
}

function scanPython(file, text, keys, plurals, errors) {
    const add = keyChecker(file, text, errors);
    for (const match of text.matchAll(/\bi18n\.(t|tn|mark_n|mark)\s*\(/g)) {
        const name = `i18n.${match[1]}`;
        const plural = { tn: 1, mark_n: 0 }[match[1]];
        const args = pyCallArguments(text, match.index + match[0].length - 1);
        const hidden = (plural === undefined ? args.slice(0, 1) : args.slice(plural, plural + 2)).find(arg => /^\(|^\w+\s*=(?!=)/.test(arg.text));
        if (hidden) {
            errors.push(`${file}:${lineOf(text, hidden.at)}: ${name} takes its texts as plain positional arguments, not in brackets or by name`);
            continue;
        }
        if (plural !== undefined) {
            const one = args[plural] && pyLiteral(args[plural].text);
            const many = args[plural + 1] && pyLiteral(args[plural + 1].text);
            if (!one || !many || one.error || many.error) {
                errors.push(`${file}:${lineOf(text, match.index)}: ${name} needs its singular and plural text as plain string literals`);
                continue;
            }
            const oneKey = add(args[plural], one.value, name);
            const manyKey = add(args[plural + 1], many.value, name);
            if (oneKey && manyKey) addPlural(file, text, match.index, name, oneKey, manyKey, plurals, errors);
            continue;
        }
        const first = args[0];
        const literal = first && pyLiteral(first.text);
        if (!literal) continue;
        if (literal.error) {
            errors.push(`${file}:${lineOf(text, first.at)}: ${literal.error}`);
            continue;
        }
        const key = add(first, literal.value, name);
        if (key && !keys.has(key)) keys.set(key, `${file}:${lineOf(text, first.at)}`);
    }
}

function pythonFiles(dir) {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === '__pycache__') continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) out.push(...pythonFiles(full));
        else if (entry.name.endsWith('.py')) out.push(full);
    }
    return out.sort();
}

function scanScript(file, text, keys, plurals, errors) {
    const add = keyChecker(file, text, errors);
    for (const match of text.matchAll(/\bi18n\.(t|th|mark)\(/g)) {
        const [first] = callArguments(text, match.index + match[0].length - 1);
        if (!first) continue;
        const literal = literalValue(first);
        if (!literal) continue;
        if (literal.error) {
            errors.push(`${file}:${lineOf(text, first.at)}: ${literal.error}`);
            continue;
        }
        const key = add(first, literal.value, `i18n.${match[1]}`);
        if (key && !keys.has(key)) keys.set(key, `${file}:${lineOf(text, first.at)}`);
    }
    if (file !== 'i18n.js' && file !== 'utils.js') {
        for (const match of text.matchAll(/\bi18n\.plural\(/g)) {
            errors.push(`${file}:${lineOf(text, match.index)}: use uiCountLabel or i18n.tn, not i18n.plural`);
        }
    }
    for (const match of text.matchAll(/\b(uiCountLabel|i18n\.tn)\(/g)) {
        if (/function\s+$/.test(text.slice(Math.max(0, match.index - 10), match.index))) continue;
        const name = match[1];
        const args = callArguments(text, match.index + match[0].length - 1);
        const one = args[1] && literalValue(args[1]);
        const many = args[2] && literalValue(args[2]);
        if (!one || !many || one.error || many.error) {
            errors.push(`${file}:${lineOf(text, match.index)}: ${name} needs its singular and plural text as literal strings`);
            continue;
        }
        const oneKey = add(args[1], one.value, name);
        const manyKey = add(args[2], many.value, name);
        if (oneKey && manyKey) addPlural(file, text, match.index, name, oneKey, manyKey, plurals, errors);
    }
}

function decode(text) {
    return text.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (whole, name) => {
        if (name[0] === '#') return String.fromCodePoint(name[1].toLowerCase() === 'x' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10));
        const known = ENTITIES[name.toLowerCase()];
        if (known === undefined) throw new Error(`unknown HTML entity ${whole}`);
        return known;
    });
}

function attributes(source) {
    const out = new Map();
    for (const m of source.matchAll(/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>][^\s>]*)))?/g)) {
        out.set(m[1].toLowerCase(), decode(m[2] ?? m[3] ?? m[4] ?? ''));
    }
    return out;
}

function scanPage(file, html, keys) {
    const start = html.search(/<body\b/i);
    const end = html.search(/<\/body>/i);
    if (start < 0 || end < start) throw new Error(`${file}: no <body>`);
    const body = html.slice(start, end);
    const skipped = [];
    let text = '';
    const flush = () => {
        if (!skipped.length) {
            const key = normalize(decode(text));
            if (/\p{L}/u.test(key) && !keys.has(key)) keys.set(key, file);
        }
        text = '';
    };
    const tag = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s=>/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>][^\s>]*))?)*)\s*(\/?)>/y;
    for (let i = 0; i < body.length;) {
        if (body[i] !== '<') {
            text += body[i++];
            continue;
        }
        if (body.startsWith('<!--', i)) {
            flush();
            const close = body.indexOf('-->', i + 4);
            i = close < 0 ? body.length : close + 3;
            continue;
        }
        tag.lastIndex = i;
        const m = tag.exec(body);
        if (!m) {
            text += body[i++];
            continue;
        }
        flush();
        i = tag.lastIndex;
        const [, closing, rawName, rawAttrs, selfClosing] = m;
        const name = rawName.toLowerCase();
        if (closing) {
            if (skipped.length && skipped[skipped.length - 1].name === name) skipped[skipped.length - 1].depth -= 1;
            if (skipped.length && skipped[skipped.length - 1].depth === 0) skipped.pop();
            continue;
        }
        const attrs = attributes(rawAttrs);
        const skip = SKIPPED_TAGS.has(name) || attrs.get('translate') === 'no';
        if (!skipped.length && !skip) {
            for (const attr of PAGE_ATTRIBUTES) {
                const key = attrs.has(attr) ? normalize(attrs.get(attr)) : '';
                if (/\p{L}/u.test(key) && !keys.has(key)) keys.set(key, file);
            }
        }
        if (name === 'script' || name === 'style') {
            const close = body.toLowerCase().indexOf(`</${name}>`, i);
            i = close < 0 ? body.length : close + name.length + 3;
            continue;
        }
        if (VOID_TAGS.has(name) || selfClosing) continue;
        if (skipped.length && skipped[skipped.length - 1].name === name) skipped[skipped.length - 1].depth += 1;
        else if (skip) skipped.push({ name, depth: 1 });
    }
    flush();
}

function collect(dir = FRONTEND, backend = BACKEND) {
    const keys = new Map();
    const plurals = new Map();
    const errors = [];
    const files = fs.readdirSync(dir).filter(f => f.endsWith('.js') || PAGES.includes(f)).sort();
    for (const file of files) {
        const text = fs.readFileSync(path.join(dir, file), 'utf8');
        try {
            scanScript(file, text, keys, plurals, errors);
            if (file.endsWith('.html')) scanPage(file, text, keys);
        } catch (error) {
            errors.push(`${file}: ${error.message}`);
        }
    }
    for (const full of backend ? pythonFiles(backend) : []) {
        const file = path.relative(path.dirname(backend), full).split(path.sep).join('/');
        try {
            scanPython(file, fs.readFileSync(full, 'utf8'), keys, plurals, errors);
        } catch (error) {
            errors.push(`${file}: ${error.message}`);
        }
    }
    const catalog = {};
    for (const key of keys.keys()) catalog[key] = key;
    for (const [key, forms] of plurals) catalog[key] = forms;
    return { catalog: Object.fromEntries(Object.entries(catalog).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))), errors };
}

function serialize(catalog) {
    return JSON.stringify(catalog, null, 2) + '\n';
}

module.exports = { collect, serialize, KEY_FILE };

if (require.main === module) {
    const { catalog, errors } = collect();
    if (errors.length) {
        console.error(errors.join('\n'));
        process.exit(1);
    }
    const text = serialize(catalog);
    if (process.argv.includes('--lint')) {
        console.log(`${Object.keys(catalog).length} keys, no errors`);
    } else if (process.argv.includes('--check')) {
        const current = fs.existsSync(KEY_FILE) ? fs.readFileSync(KEY_FILE, 'utf8') : '';
        if (current !== text) {
            console.error('frontend/i18n/en.json is out of date; run: node .github/scripts/i18n-keys.cjs');
            process.exit(1);
        }
    } else {
        fs.mkdirSync(path.dirname(KEY_FILE), { recursive: true });
        fs.writeFileSync(KEY_FILE, text);
        console.log(`${Object.keys(catalog).length} keys written to ${path.relative(ROOT, KEY_FILE)}`);
    }
}
