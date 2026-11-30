"""Tests for UI language support (locale-file i18n: en + pl + fr)."""
from __future__ import annotations

import json
import pathlib
import re
import unittest

from oasis.helpers import ui_i18n as I

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCALE_ROOT = REPO_ROOT / "oasis" / "locale"
TEMPLATE_ROOT = REPO_ROOT / "oasis" / "templates"
STATIC_JS_ROOT = REPO_ROOT / "oasis" / "static" / "js"


def _locale_codes():
    return sorted(p.stem for p in LOCALE_ROOT.glob("*.json"))


class TestUiLangHelpers(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(I.normalize_ui_lang("PL"), "pl")
        self.assertEqual(I.normalize_ui_lang("pl-PL"), "pl")
        self.assertEqual(I.normalize_ui_lang("FR"), "fr")
        self.assertEqual(I.normalize_ui_lang("xx"), "en")
        self.assertEqual(I.normalize_ui_lang(None), "en")

    def test_resolve_precedence(self):
        self.assertEqual(I.resolve_ui_lang("fr"), "fr")
        self.assertEqual(I.resolve_ui_lang(None, {"OASIS_UI_LANG": "fr"}), "fr")
        self.assertEqual(I.resolve_ui_lang(None, None, "fr"), "fr")
        self.assertEqual(I.resolve_ui_lang(None), "en")

    def test_supported_languages_autodiscovered(self):
        self.assertEqual(sorted(I.SUPPORTED_UI_LANGUAGES), _locale_codes())
        self.assertEqual(I.SUPPORTED_UI_LANGUAGES["fr"]["name"], "français")
        self.assertEqual(I.SUPPORTED_UI_LANGUAGES["pl"]["name"], "polski")

    def test_language_options(self):
        opts = I.language_options()
        self.assertEqual([o["code"] for o in opts], ["en", "fr", "pl"])

    def test_t_and_fallback(self):
        self.assertEqual(I.t("dashboard_header", "pl"), "Panel OASIS")
        self.assertEqual(I.t("dashboard_header", "en"), "OASIS Dashboard")
        self.assertEqual(I.t("dashboard_header", "xx"), "OASIS Dashboard")
        self.assertEqual(I.t("no_such_key", "pl", "fb"), "fb")
        self.assertEqual(I.t("no_such_key", "fr"), "no_such_key")

    def test_assistant_strings(self):
        self.assertEqual(I.get_assistant_ui_strings("pl").get("send"), "Wyślij")
        self.assertEqual(I.get_assistant_ui_strings("en").get("send"), "Send")
        self.assertTrue(len(I.get_assistant_ui_strings("en")) > 50)

    def test_cli_helpers(self):
        web_pl = I.cli_help("web", "pl")
        self.assertIn("interfejs", web_pl.lower())
        web_fr = I.cli_help("web", "fr")
        self.assertIn("interface web", web_fr.lower())
        self.assertEqual(I.cli_help("web", "en"), "Serve reports via a web interface")
        self.assertEqual(I.cli_group("web_interface", "en"), "Web Interface")
        self.assertTrue(I.cli_help("threshold", "en", default="0.5").endswith("(default: 0.5)"))

    def test_explain_texts(self):
        self.assertIn("embedding", I.get_explain_analysis("en").lower())
        self.assertIn("coverage", I.get_executive_summary_lead("en").lower())
        self.assertTrue(len(I.get_explain_executive_summary("fr")) > 100)


def _jinja_t_keys(text):
    keys = set()
    idx = 0
    while True:
        idx = text.find("t('", idx)
        if idx < 0:
            break
        prev = text[idx - 1] if idx > 0 else " "
        if prev == "t" and (idx < 2 or not (text[idx - 2].isalnum() or text[idx - 2] in "._")):
            # ``tf('key', ...)`` is found at its ``f``; see the needle below.
            prev = " "
        if prev.isalnum() or prev in "._":
            idx += 3
            continue
        key = text[idx + 3:].split("'", 1)[0]
        if key and all(c.isalnum() or c == "_" for c in key):
            keys.add(key)
        idx += 3
    return keys


def _jinja_tf_keys(text):
    return set(re.findall(r"(?<![\w.])tf\('(\w+)'", text))


def _dq_keys(text, prefix):
    keys = set()
    needle = prefix + '("'
    for chunk in text.split(needle)[1:]:
        key = chunk.split('"', 1)[0]
        if key and all(c.isalnum() or c == "_" for c in key):
            keys.add(key)
    needle2 = prefix + "('"
    for chunk in text.split(needle2)[1:]:
        key = chunk.split("'", 1)[0]
        if key and all(c.isalnum() or c == "_" for c in key):
            keys.add(key)
    return keys


class TestUiKeyCoverage(unittest.TestCase):
    @staticmethod
    def _template_keys():
        keys = set()
        for path in TEMPLATE_ROOT.rglob("*"):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            keys |= _jinja_t_keys(text) | _jinja_tf_keys(text)
        return keys

    def test_template_keys_covered_in_all_languages(self):
        template_keys = self._template_keys()
        self.assertTrue(len(template_keys) > 100)
        for code in _locale_codes():
            merged = set(I.get_ui_strings(code))
            missing = sorted(k for k in template_keys if k not in merged)
            self.assertEqual(missing, [], "missing " + code)

    def test_code_and_js_keys_covered(self):
        code_keys = set()
        repo = TEMPLATE_ROOT.parent
        for rel in ("report.py", "helpers/report_consolidation.py", "helpers/executive_summary.py"):
            text = (repo / rel).read_text(encoding="utf-8")
            code_keys |= _dq_keys(text, "_report_t(")
            code_keys |= _dq_keys(text, "_cons_t(")
            code_keys |= _dq_keys(text, "t_fmt(")
        code_keys |= _dq_keys((repo / "schemas" / "analysis.py").read_text(encoding="utf-8"), "_t(")
        js_keys = set()
        for path in STATIC_JS_ROOT.rglob("*.js"):
            js_keys |= _dq_keys(path.read_text(encoding="utf-8"), "DashboardApp.t(")
        en = set(I.get_ui_strings("en"))
        self.assertEqual(sorted(k for k in code_keys if k not in en), [])
        self.assertEqual(sorted(k for k in js_keys if k not in en), [])

    def test_cli_placeholders_formattable(self):
        fmt = dict(default="X", formats="X", tokens="X", supported="X", tags="X")
        for code in _locale_codes():
            table = I.get_ui_strings(code)
            cli_keys = [k for k in table if k.startswith("cli_help_")]
            self.assertTrue(len(cli_keys) > 50)
            for key in cli_keys:
                try:
                    table[key].format(**fmt)
                except (KeyError, IndexError, ValueError) as exc:
                    self.fail(code + "." + key + ": " + str(exc))

    def test_locale_files_valid_and_aligned(self):
        tables = {}
        for code in _locale_codes():
            with open(LOCALE_ROOT / (code + ".json"), encoding="utf-8") as fh:
                tables[code] = json.load(fh)
        en_keys = set(tables["en"])
        for code, table in tables.items():
            self.assertEqual(sorted(set(table) - en_keys), [], code)
            self.assertEqual(sorted(en_keys - set(table)), [], code)
            for key, value in table.items():
                self.assertIsInstance(value, str, (code, key))
                self.assertTrue(value.strip() != "", (code, key))

    def test_report_language_supports_polish(self):
        from oasis.config import LANGUAGES

        self.assertIn("pl", LANGUAGES)


def _read_locale(code):
    with open(LOCALE_ROOT / f"{code}.json", encoding="utf-8") as fh:
        return json.load(fh)


class TestLocaleParity(unittest.TestCase):
    def test_placeholder_names_match_english(self):
        def names(value):
            return sorted(re.findall(r"\{([A-Za-z_]\w*)\}", value))

        english = _read_locale("en")
        for code in _locale_codes():
            table = _read_locale(code)
            mismatches = {
                key: (names(value), names(table.get(key, "")))
                for key, value in english.items()
                if names(value) != names(table.get(key, ""))
            }
            self.assertEqual(mismatches, {}, code)

    def test_no_metadata_in_ui_strings(self):
        for code in _locale_codes():
            leaked = [k for k in I.get_ui_strings(code) if k.startswith("_meta")]
            self.assertEqual(leaked, [], code)

    def test_ui_strings_are_not_shared_between_callers(self):
        I.get_ui_strings("en")["asst_send"] = "changed"
        self.assertEqual(I.get_ui_strings("en")["asst_send"], "Send")

    def test_dashboard_payload_skips_server_only_keys(self):
        payload = I.get_dashboard_ui_strings("pl")
        self.assertIn("severity_high", payload)
        self.assertFalse([k for k in payload if k.startswith(("cli_", "explain_", "asst_"))])

    def test_assistant_keys_match_javascript_defaults(self):
        source = (STATIC_JS_ROOT / "dashboard" / "assistant-constants.js").read_text(
            encoding="utf-8"
        )
        block = source.split("DashboardApp.ASSISTANT_UI = {", 1)[1].split("\n};", 1)[0]
        defaults = dict(
            re.findall(r"^    ([A-Za-z]+):\s*'((?:[^'\\\n]|\\.)*)',", block, re.M)
        )
        self.assertTrue(len(defaults) > 50)
        self.assertEqual(I.get_assistant_ui_strings("en"), defaults)
        for code in _locale_codes():
            self.assertEqual(set(I.get_assistant_ui_strings(code)), set(defaults), code)

    def test_polish_keeps_diacritics(self):
        text = " ".join(_read_locale("pl").values())
        ascii_forms = re.findall(
            r"\b(?:domyslnie|jezyk\w*|haslo|wylacz\w*|wlacz\w*|sciez\w*|podatnosc\w*|raportow)\b",
            text,
            re.IGNORECASE,
        )
        self.assertEqual(ascii_forms, [])

    def test_similarity_thresholds_match_english(self):
        def thresholds(value):
            return sorted(set(v.replace(",", ".") for v in re.findall(r"\b0[.,]\d+", value)))

        english = _read_locale("en")
        for code in _locale_codes():
            table = _read_locale(code)
            for key in ("explain_analysis", "explain_executive_summary"):
                self.assertEqual(thresholds(table[key]), thresholds(english[key]), (code, key))


if __name__ == "__main__":
    unittest.main()
