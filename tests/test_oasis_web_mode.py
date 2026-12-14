"""Regression tests for OasisScanner web-only mode behavior."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oasis.oasis import OasisScanner


class TestOasisWebMode(unittest.TestCase):
    def test_web_mode_serves_ui_without_starting_scan_pipeline(self):
        scanner = OasisScanner()
        scanner.args = SimpleNamespace(
            web=True,
            debug=False,
            web_expose="local",
            web_password="secret",
            web_port=5000,
            input_path="test_files",
            output_format=["json"],
            language="en",
            ollama_url="http://localhost:11434",
        )

        scanner._init_arguments = MagicMock(return_value=True)
        scanner._init_ollama = MagicMock(return_value=True)
        scanner._init_processing = MagicMock(return_value=True)
        scanner._execute_requested_mode = MagicMock(return_value=0)

        with patch("oasis.oasis.Report") as report_cls, patch("oasis.oasis.WebServer") as web_cls:
            report_instance = MagicMock()
            report_cls.return_value = report_instance
            web_instance = MagicMock()
            web_cls.return_value = web_instance

            exit_code = scanner._init_oasis(args=scanner.args)

        self.assertEqual(exit_code, 0)
        scanner._init_ollama.assert_not_called()
        scanner._init_processing.assert_not_called()
        scanner._execute_requested_mode.assert_not_called()
        web_instance.run.assert_called_once()

    def test_keyboard_interrupt_marks_progress_aborted_before_exit(self):
        scanner = OasisScanner()
        scanner.report = MagicMock()
        scanner._init_oasis = MagicMock(side_effect=KeyboardInterrupt)
        scanner._save_cache_on_exit = MagicMock()

        exit_code = scanner.run(args=SimpleNamespace())

        self.assertEqual(exit_code, 1)
        scanner.report.mark_progress_aborted.assert_called_once()
        scanner._save_cache_on_exit.assert_called_once()


class TestDashboardUiLanguage(unittest.TestCase):
    def test_dashboard_language_dropdown_lists_all_languages(self):
        client, _ = self._make_client()
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('id="ui-lang-select"', html)
        self.assertIn('value="en"', html)
        self.assertIn('value="fr"', html)
        self.assertIn('value="pl"', html)
        self.assertIn("English", html)
        self.assertIn("polski", html)

    def test_dashboard_renders_french_with_lang_param(self):
        client, _ = self._make_client()
        resp = client.get("/?lang=fr")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Tableau de bord", html)
        self.assertNotIn("Filter by model", html)

    @staticmethod
    def _no_auth(f):
        return f

    def _make_client(self, ui_lang=None):
        from flask import Flask

        from oasis.report import Report
        from oasis.web import WebServer

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        inp = tmp / "scan_root"
        inp.mkdir()
        (inp / "app.py").write_text("line1\n", encoding="utf-8")
        report = Report(str(inp), ["json"])
        kwargs = {"web_password": "x"}
        if ui_lang is not None:
            kwargs["ui_lang"] = ui_lang
        server = WebServer(report, **kwargs)
        app = Flask(
            __name__,
            template_folder=str(ROOT / "oasis" / "templates"),
            static_folder=str(ROOT / "oasis" / "static"),
        )
        app.secret_key = "t"
        server.register_routes(app, server, self._no_auth)
        return app.test_client(), server

    def test_dashboard_renders_polish_with_lang_param(self):
        client, _ = self._make_client()
        resp = client.get("/?lang=pl")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Filtruj wg modelu", html)
        self.assertIn("Wyczyść wszystkie filtry", html)
        self.assertNotIn("Filter by model", html)

    def test_dashboard_defaults_to_english(self):
        client, _ = self._make_client()
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Filter by model", resp.get_data(as_text=True))

    def test_dashboard_honors_server_ui_lang(self):
        client, _ = self._make_client(ui_lang="pl")
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Panel OASIS", html)
        self.assertIn("Otwarty Automatyczny System Identyfikacji Słabości", html)

    def test_dashboard_header_title_localized(self):
        from oasis.helpers.ui_i18n import t

        client, _ = self._make_client(ui_lang="fr")
        html = client.get("/").get_data(as_text=True)
        self.assertIn(f'<h1 class="title">{t("dashboard_header", "fr")}</h1>', html)

    def test_login_header_title_localized(self):
        from oasis.helpers.ui_i18n import t

        client, server = self._make_client()
        with client.application.test_request_context("/login?lang=fr"):
            html = server._render_login_template().get_data(as_text=True)
        self.assertIn(f'<h1 class="title">{t("login_header", "fr")}</h1>', html)

    def test_date_filter_labels_localized_in_dashboard_html(self):
        import re

        from oasis.helpers.ui_i18n import t

        client, _ = self._make_client()
        html = client.get("/?lang=pl").get_data(as_text=True)
        start = re.search(r'<label for="date-start">([^<]*)</label>', html)
        end = re.search(r'<label for="date-end">([^<]*)</label>', html)
        apply = re.search(
            r'<button id="date-filter-apply" class="btn btn-primary">🔍 ([^<]*)</button>',
            html,
        )
        self.assertIsNotNone(start)
        self.assertIsNotNone(end)
        self.assertIsNotNone(apply)
        self.assertEqual(start.group(1).strip(), t("date_start", "pl"))
        self.assertEqual(end.group(1).strip(), t("date_end", "pl"))
        self.assertEqual(apply.group(1).strip(), t("date_apply", "pl"))

    def test_theme_toggle_strings_localized(self):
        import json
        import re

        from oasis.helpers.ui_i18n import t

        client, _ = self._make_client()
        html = client.get("/?lang=fr").get_data(as_text=True)
        dark = re.search(r'dark:\s*("(?:[^"\\]|\\.)*")', html)
        switch_dark = re.search(r'switchDark:\s*("(?:[^"\\]|\\.)*")', html)
        self.assertIsNotNone(dark)
        self.assertIsNotNone(switch_dark)
        self.assertEqual(json.loads(dark.group(1)), t("theme_dark", "fr"))
        self.assertEqual(json.loads(switch_dark.group(1)), t("theme_switch_dark", "fr"))
        self.assertIn("themeUi.switchDark", html)

    def test_dashboard_sets_ui_lang_cookie(self):
        client, _ = self._make_client()
        resp = client.get("/?lang=pl")
        self.assertEqual(resp.status_code, 200)
        cookies = resp.headers.getlist("Set-Cookie")
        self.assertTrue(any("oasis_ui_lang=pl" in c for c in cookies))

    def test_env_language_reaches_dashboard(self):
        with patch.dict("os.environ", {"OASIS_UI_LANG": "pl"}):
            client, server = self._make_client()
            self.assertEqual(server._resolve_request_ui_lang(), "pl")
            self.assertIn("Filtruj wg modelu", client.get("/").get_data(as_text=True))

    def test_server_ui_lang_overrides_env(self):
        with patch.dict("os.environ", {"OASIS_UI_LANG": "pl"}):
            _, server = self._make_client(ui_lang="fr")
            self.assertEqual(server._resolve_request_ui_lang(), "fr")

    def test_default_language_is_not_stored_in_cookie(self):
        client, _ = self._make_client(ui_lang="pl")
        self.assertEqual(client.get("/").headers.getlist("Set-Cookie"), [])

    def test_login_page_selector_works_and_remembers_choice(self):
        client, server = self._make_client()
        with client.application.test_request_context("/login?lang=pl"):
            response = server._render_login_template()
        html = response.get_data(as_text=True)
        self.assertIn('id="ui-lang-select"', html)
        self.assertIn("js/ui-lang-switch.js", html)
        self.assertTrue(
            any("oasis_ui_lang=pl" in c for c in response.headers.getlist("Set-Cookie"))
        )

    def test_resolve_request_ui_lang_precedence(self):
        client, server = self._make_client(ui_lang="en")
        app = client.application
        with app.test_request_context("/?lang=pl"):
            self.assertEqual(server._resolve_request_ui_lang(), "pl")
        with app.test_request_context("/", headers={"Cookie": "oasis_ui_lang=pl"}):
            self.assertEqual(server._resolve_request_ui_lang(), "pl")
        with app.test_request_context("/"):
            self.assertEqual(server._resolve_request_ui_lang(), "en")
        with app.test_request_context("/?lang=xx"):
            self.assertEqual(server._resolve_request_ui_lang(), "en")


if __name__ == "__main__":
    unittest.main()
