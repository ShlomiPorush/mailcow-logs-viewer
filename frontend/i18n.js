const i18n = (() => {
    const PAGE_ATTRIBUTES = ['title', 'aria-label', 'placeholder', 'alt', 'data-short', 'data-picker-label', 'data-picker-search'];
    const SKIPPED_TAGS = new Set(['SCRIPT', 'STYLE', 'CODE', 'PRE', 'TEXTAREA']);
    const PLURAL_FORMS = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);
    const ONE_YEAR = 60 * 60 * 24 * 365;
    const hasDocument = typeof document !== 'undefined' && !!document && typeof document.getElementById === 'function';
    const root = hasDocument ? document.documentElement : null;
    const lang = (root && root.lang) || 'en';

    function readCatalog() {
        const block = hasDocument ? document.getElementById('i18n-catalog') : null;
        if (!block || lang === 'en') return {};
        try {
            const parsed = JSON.parse(block.textContent);
            return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
        } catch (e) {
            return {};
        }
    }
    const catalog = readCatalog();
    const translated = Object.keys(catalog).length > 0;

    let pluralRules = null;
    function pluralForm(count) {
        if (!pluralRules) {
            try { pluralRules = new Intl.PluralRules(lang); } catch (e) { pluralRules = new Intl.PluralRules('en'); }
        }
        return pluralRules.select(count);
    }

    function normalize(text) {
        return String(text).replace(/\s+/g, ' ').trim();
    }

    function lookup(key) {
        const value = Object.hasOwn(catalog, key) ? catalog[key] : undefined;
        return typeof value === 'string' && value ? value : key;
    }

    function escape(text) {
        return String(text).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[ch]);
    }

    function fill(message, args, each) {
        return message.replace(/\{(\d+)\}/g, (whole, index) => (index < args.length ? each(args[index]) : whole));
    }

    class Markup {
        constructor(html) { this.html = String(html); }
    }

    function t(key, ...args) {
        return fill(lookup(key), args, String);
    }

    function th(key, ...args) {
        return fill(escape(lookup(key)), args, arg => (arg instanceof Markup ? arg.html : escape(arg)));
    }

    function plural(count, one, many) {
        const key = `${one}|${many}`;
        const value = Object.hasOwn(catalog, key) ? catalog[key] : undefined;
        if (typeof value === 'string' && value) return value;
        if (value && typeof value === 'object' && !Array.isArray(value)) {
            const form = value[pluralForm(count)];
            if (typeof form === 'string' && form) return form;
        }
        return count === 1 ? one : many;
    }

    function tn(count, one, many, ...args) {
        return fill(plural(count, one, many), args, String);
    }

    function translateText(node) {
        const raw = node.nodeValue;
        const key = normalize(raw);
        if (!key || !Object.hasOwn(catalog, key)) return;
        const value = lookup(key);
        if (value === key) return;
        node.nodeValue = raw.match(/^\s*/)[0] + value + raw.match(/\s*$/)[0];
    }

    function translateAttributes(el) {
        for (const name of PAGE_ATTRIBUTES) {
            const raw = el.getAttribute(name);
            if (raw === null) continue;
            const key = normalize(raw);
            if (key && Object.hasOwn(catalog, key)) el.setAttribute(name, lookup(key));
        }
    }

    function page(start = hasDocument ? document.body : null) {
        if (!translated || !start) return;
        const walker = document.createTreeWalker(start, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
            acceptNode(node) {
                if (node.nodeType !== Node.ELEMENT_NODE) return NodeFilter.FILTER_ACCEPT;
                if (SKIPPED_TAGS.has(node.tagName) || node.getAttribute('translate') === 'no') return NodeFilter.FILTER_REJECT;
                return NodeFilter.FILTER_ACCEPT;
            },
        });
        const texts = [];
        const elements = start.nodeType === Node.ELEMENT_NODE ? [start] : [];
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (node.nodeType === Node.TEXT_NODE) texts.push(node);
            else elements.push(node);
        }
        texts.forEach(translateText);
        elements.forEach(translateAttributes);
    }

    function languageName(code) {
        try {
            if (!Intl.DisplayNames.supportedLocalesOf([code]).length) return null;
            const name = new Intl.DisplayNames([code], { type: 'language', fallback: 'none' }).of(code);
            return name ? name.charAt(0).toLocaleUpperCase(code) + name.slice(1) : null;
        } catch (e) {
            return null;
        }
    }

    function languages() {
        const offered = ((root && root.dataset.languages) || 'en').split(/\s+/).filter(Boolean);
        return offered.map(code => ({ code, name: languageName(code) || code }));
    }

    function rememberInBrowser(code) {
        document.cookie = code
            ? `lang=${encodeURIComponent(code)}; path=/; max-age=${ONE_YEAR}; SameSite=Lax`
            : 'lang=; path=/; max-age=0; SameSite=Lax';
        return Promise.resolve(true);
    }

    function menus({ leave = () => Promise.resolve(true), saved = () => {}, server = false } = {}) {
        if (!hasDocument) return;
        const offered = languages();
        if (offered.length < 2) return;
        const automatic = root.dataset.languageAutomatic;
        const entries = automatic
            ? [{ code: '', name: i18n.t('Automatic ({0})', languageName(automatic) || automatic) }, ...offered]
            : offered;
        const savedCode = root.dataset.languageSaved;
        const current = !automatic ? lang : offered.some(({ code }) => code === savedCode) ? savedCode : '';
        const selects = [...document.querySelectorAll('select[data-lang-menu]')];
        const save = server ? i18nSaveLanguage : rememberInBrowser;
        selects.forEach(select => {
            select.replaceChildren(...entries.map(({ code, name }) => {
                const option = document.createElement('option');
                option.value = code;
                if (code) option.lang = code;
                option.textContent = name;
                return option;
            }));
            select.value = current;
            select.addEventListener('change', () => {
                const code = select.value;
                const restore = () => selects.forEach(other => { other.value = current; other.disabled = false; });
                Promise.resolve(leave()).then(ok => {
                    if (!ok) return restore();
                    selects.forEach(other => { other.disabled = true; });
                    return save(code).then(done => {
                        if (!done) {
                            restore();
                            if (typeof showToast === 'function') showToast(i18n.t('The language change was not confirmed. Try again.'), 'error');
                            return;
                        }
                        saved();
                        window.location.reload();
                    });
                });
            });
            (select.closest('[data-lang-field]') || select).classList.remove('hidden');
        });
    }

    return {
        lang,
        t,
        th,
        plural,
        tn,
        page,
        menus,
        languages,
        markup: html => new Markup(html),
        mark: text => text,
    };
})();

function i18nSaveLanguage(code) {
    return fetch('/api/auth/language', {
        method: 'PUT',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-UI-Language': i18n.lang },
        body: JSON.stringify({ language: code || null }),
    }).then(response => response.ok, () => false);
}

if (typeof document !== 'undefined' && document && document.body && typeof document.createTreeWalker === 'function') i18n.page();
