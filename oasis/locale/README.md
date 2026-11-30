# OASIS interface languages

Dashboard UI, report templates, assistant panel and CLI help are translated
via one flat JSON file per language in this directory. English (`en.json`)
is the default and the fallback: any missing key falls back to English.

## Add a language (no code changes, standard tools only)

1. Copy `en.json` to `<code>.json` (e.g. `de.json`). Keep every key;
   translate only the values.
2. Validate JSON syntax: `python -m json.tool oasis/locale/<code>.json`.
3. Run the parity suite: `python -m pytest tests/test_ui_i18n.py -q`.
4. Restart the dashboard: the language appears automatically in the header
   dropdown, in `--ui-lang` choices and in the `/api/ui-strings` endpoint.

## Notes for translators

- Tone: formal "you" (French `vous`, Polish neutral, English neutral).
- French typography uses non-breaking spaces before `: ; ! ?` and `« »`;
  Polish keeps full diacritics (UTF-8 everywhere).
- CLI help values keep flags, env vars, model names and commands untranslated.
- The French translation (`fr.json`) was contributed as a tribute to the
  OASIS author for this wonderful software — merci !
