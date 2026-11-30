// Header language selector (every page, including login): reload with ?lang=<code>.
// The server validates the code and remembers it in a cookie.
(function () {
    const select = document.getElementById('ui-lang-select');
    if (!select) {
        return;
    }
    select.addEventListener('change', function () {
        const params = new URLSearchParams(window.location.search);
        params.delete('ui_lang');
        params.delete('ui-lang');
        params.set('lang', select.value);
        window.location.search = params.toString();
    });
})();
