// UI language support for the OASIS dashboard.
//
// The server resolves the language (?lang= > cookie > --ui-lang > OASIS_UI_LANG > en)
// and bootstraps the matching strings into window.__OASIS_DASHBOARD__. Server-rendered
// templates use Jinja t(); dynamic JS strings use DashboardApp.t(key, englishFallback).
// The header language selector is handled by ../ui-lang-switch.js.
(function () {
    if (typeof DashboardApp === 'undefined') {
        return;
    }

    const bootstrap = window.__OASIS_DASHBOARD__ || {};

    DashboardApp.t = function (key, fallback) {
        const value = (bootstrap.uiStrings || {})[key];
        if (typeof value === 'string' && value !== '') {
            return value;
        }
        return typeof fallback === 'string' ? fallback : String(key);
    };

    // Translated assistant copy overrides the English defaults.
    DashboardApp.ASSISTANT_UI = Object.assign(
        {},
        DashboardApp.ASSISTANT_UI || {},
        bootstrap.uiAssistantStrings || {}
    );
})();
