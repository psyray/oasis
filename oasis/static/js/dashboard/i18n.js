// UI language support for the OASIS dashboard.
//
// Sources (precedence): ?lang= query > localStorage oasis-ui-lang >
// server bootstrap (window.__OASIS_DASHBOARD__.uiLang) > 'en'.
// Server-rendered templates use Jinja t(); dynamic JS strings use
// DashboardApp.t(key, englishFallback). Polish assistant copy is merged
// over ASSISTANT_UI defaults when the resolved language is not 'en'.
(function () {
    if (typeof DashboardApp === 'undefined') {
        return;
    }

    DashboardApp.UI_LANG_STORAGE_KEY = DashboardApp.UI_LANG_STORAGE_KEY || 'oasis-ui-lang';

    DashboardApp.normLangCode = function (value) {
        return String(value || '').trim().toLowerCase().split('-')[0].split('_')[0];
    };

    DashboardApp.supportedUiLangs = function () {
        var codes = [];
        try {
            var sel = document.getElementById('ui-lang-select');
            if (sel && sel.options) {
                for (var i = 0; i < sel.options.length; i++) {
                    var c = DashboardApp.normLangCode(sel.options[i].value);
                    if (c && codes.indexOf(c) === -1) {
                        codes.push(c);
                    }
                }
            }
        } catch (_e0) {
        }
        if (codes.length === 0) {
            codes = ['en'];
        }
        return codes;
    };

    DashboardApp.isSupportedUiLang = function (code) {
        return DashboardApp.supportedUiLangs().indexOf(code) !== -1;
    };

    DashboardApp.resolveUiLang = function () {
        var normCode = DashboardApp.normLangCode;
        var q = '';
        try {
            var params = new URLSearchParams(window.location.search || '');
            q = params.get('lang') || params.get('ui_lang') || params.get('ui-lang') || '';
        } catch (_e) {
            q = '';
        }
        var qCode = normCode(q);
        if (qCode && DashboardApp.isSupportedUiLang(qCode)) {
            return qCode;
        }
        try {
            var stored = window.localStorage ? window.localStorage.getItem(DashboardApp.UI_LANG_STORAGE_KEY) : '';
            var sCode = normCode(stored);
            if (sCode && DashboardApp.isSupportedUiLang(sCode)) {
                return sCode;
            }
        } catch (_e2) {
            // ignore storage failures
        }
        var boot = (window.__OASIS_DASHBOARD__ || {}).uiLang || '';
        var bCode = normCode(boot);
        if (bCode && DashboardApp.isSupportedUiLang(bCode)) {
            return bCode;
        }
        return 'en';
    };

    DashboardApp.t = function (key, fallback) {
        var strings = (window.__OASIS_DASHBOARD__ || {}).uiStrings || {};
        var v = strings[key];
        if (typeof v === 'string' && v !== '') {
            return v;
        }
        return typeof fallback === 'string' ? fallback : String(key);
    };

    DashboardApp.persistUiLang = function (lang) {
        try {
            if (window.localStorage) {
                window.localStorage.setItem(DashboardApp.UI_LANG_STORAGE_KEY, lang);
            }
        } catch (_e) {
            // ignore storage failures
        }
    };

    // Merge Polish assistant copy (server bootstrap) over English defaults.
    try {
        var lang = DashboardApp.resolveUiLang();
        DashboardApp.persistUiLang(lang);
        if (lang && lang !== 'en') {
            var extra = (window.__OASIS_DASHBOARD__ || {}).uiAssistantStrings || {};
            if (extra && typeof extra === 'object' && Object.keys(extra).length > 0) {
                DashboardApp.ASSISTANT_UI = Object.assign({}, DashboardApp.ASSISTANT_UI || {}, extra);
            }
        }
    } catch (_e3) {
        // never break dashboard boot on i18n
    }

    try {
        var langSelect = document.getElementById('ui-lang-select');
        if (langSelect) {
            langSelect.addEventListener('change', function () {
                var code = DashboardApp.normLangCode(langSelect.value);
                if (!code || !DashboardApp.isSupportedUiLang(code)) {
                    return;
                }
                DashboardApp.persistUiLang(code);
                window.location.search = '?lang=' + encodeURIComponent(code);
            });
        }
    } catch (_e4) {
    }
})();
