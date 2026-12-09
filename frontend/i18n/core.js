// Message keys are the original English UI text. Values from the server are arguments.
const i18n = (() => {
    const catalogs = new Map();
    const storageKey = 'mailcow.viewer.language';
    let preferred = 'en';
    try { preferred = localStorage.getItem(storageKey) || 'en'; } catch { /* Storage is optional. */ }

    function register(code, messages, plurals) {
        catalogs.set(code, { messages, plurals });
    }
    function language() {
        return catalogs.has(preferred) ? preferred : 'en';
    }
    function lookup(key) {
        for (const code of [language(), 'en']) {
            const messages = catalogs.get(code)?.messages;
            if (messages && Object.hasOwn(messages, key)) return messages[key];
        }
        return key;
    }
    function format(key, args, markup) {
        const message = lookup(key);
        // Original HTML literals already contain their entities. Only translated literals
        // need escaping. Each argument retains the escaping of its original call site.
        const text = markup && message !== key
            ? message.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
            : message;
        return args.length ? text.replace(/\{(\d+)\}/g, (slot, n) => n < args.length ? String(args[n]) : slot) : text;
    }
    function word(value, one, many) {
        const n = Number(value) || 0;
        const locale = language();
        const forms = catalogs.get(locale)?.plurals;
        const category = new Intl.PluralRules(locale).select(n);
        const word = forms && Object.hasOwn(forms, one) ? forms[one][category] || forms[one].other : (n === 1 ? one : many);
        return word;
    }
    function count(value, one, many) {
        return new Intl.NumberFormat(language()).format(Number(value) || 0) + ' ' + word(value, one, many);
    }
    function initialPage() {
        const lang = language();
        document.documentElement.lang = lang;
        // Run synchronously after the HTML and before application scripts populate it.
        // Never revisit a node after the app has put a subject, log or account name in it.
        if (lang !== 'en') {
            const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
            for (let node; (node = walker.nextNode());) {
                if (node.parentElement.matches('.demo-banner-text')) continue;
                if (node.parentElement.closest('script, style, code, pre, textarea, [translate="no"]')) continue;
                const text = node.nodeValue.trim();
                if (text) node.nodeValue = node.nodeValue.replace(text, () => lookup(node.parentElement.dataset.i18nKey || text));
            }
            for (const attr of ['title', 'aria-label', 'aria-description', 'placeholder', 'alt', 'data-short', 'data-picker-label', 'data-picker-search']) {
                document.querySelectorAll('[' + attr + ']').forEach(el => el.setAttribute(attr, lookup((attr === 'aria-label' && el.dataset.i18nAriaLabel) || el.getAttribute(attr))));
            }
        }
        document.querySelectorAll('[data-ui-language]').forEach(select => {
            select.value = lang;
            select.addEventListener('change', async () => {
                if (!catalogs.has(select.value)) return;
                if (typeof uiConfirmLeave === 'function' && !(await uiConfirmLeave(undefined, { keep: true }))) {
                    select.value = lang;
                    return;
                }
                try { localStorage.setItem(storageKey, select.value); } catch { select.value = lang; return; }
                location.reload();
            });
        });
    }
    return { register, language, initialPage, count, word, t: (key, ...args) => format(key, args, false),
        html: (key, ...args) => format(key, args, true) };
})();
