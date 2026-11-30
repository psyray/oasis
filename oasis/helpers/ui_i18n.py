"""UI language support for OASIS (interface translation).

Two language concepts exist in OASIS:

1. ``-l / --language`` (config.LANGUAGES): language of the report content
   enforced in the LLM prompt, plus the ``language`` field in reports. Report
   chrome (headings, table labels) follows it when a locale file exists.
2. Interface language: translation of the web dashboard and CLI help. Default
   ``en``, selected with ``--ui-lang`` / ``OASIS_UI_LANG``; the dashboard also
   accepts ``?lang=`` (remembered in a cookie). CLI help follows
   ``OASIS_UI_LANG`` only.

Every language is one flat JSON file in ``oasis/locale``; missing keys fall
back to English.

Stdlib only, safe to import from config / web / CLI / Jinja.
"""

from __future__ import annotations

import json
import os
from contextvars import ContextVar, Token
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Mapping, Optional

DEFAULT_UI_LANG = "en"

UI_LANG_ENV_VAR = "OASIS_UI_LANG"
UI_LANG_QUERY_PARAMS = ("lang", "ui_lang", "ui-lang")
UI_LANG_COOKIE_NAME = "oasis_ui_lang"

# Locale key namespaces.
ASSISTANT_KEY_PREFIX = "asst_"
_META_KEY_PREFIX = "_meta"
# Strings the browser never reads: kept out of the dashboard page payload.
_SERVER_ONLY_KEY_PREFIXES = (ASSISTANT_KEY_PREFIX, "cli_", "explain_", "executive_summary_")

LOCALE_DIR = Path(__file__).resolve().parent.parent / "locale"

_ENGLISH_NAMES = {
    "en": "English",
    "pl": "Polish",
    "fr": "French",
    "de": "German",
    "es": "Spanish",
    "it": "Italian",
    "pt": "Portuguese",
    "ru": "Russian",
    "zh": "Chinese",
    "ja": "Japanese",
}


@lru_cache(maxsize=None)
def _load_table(code: str) -> Dict[str, str]:
    try:
        with open(LOCALE_DIR / f"{code}.json", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items()}


def available_ui_languages() -> List[str]:
    """Locale codes found on disk, English first."""
    try:
        codes = sorted(p.stem for p in LOCALE_DIR.glob("*.json") if p.is_file())
    except OSError:
        codes = []
    return [DEFAULT_UI_LANG] + [c for c in codes if c != DEFAULT_UI_LANG]


def _build_supported() -> Dict[str, Dict[str, str]]:
    return {
        code: {
            "name": _load_table(code).get("_meta_native_name", code),
            "english_name": _ENGLISH_NAMES.get(code, code),
            "html_lang": code,
        }
        for code in available_ui_languages()
    }


SUPPORTED_UI_LANGUAGES: Dict[str, Dict[str, str]] = _build_supported()


def language_options() -> List[Dict[str, str]]:
    return [
        {"code": code, "name": meta["name"]}
        for code, meta in SUPPORTED_UI_LANGUAGES.items()
    ]


def primary_language_subtag(value: object) -> str:
    """Lower-cased primary subtag (``fr_CA`` -> ``fr``); empty string when unset."""
    if value is None:
        return ""
    return str(value).strip().lower().replace("_", "-").split("-", 1)[0]


def supported_ui_lang(value: object) -> Optional[str]:
    """Supported UI language code for ``value``, or ``None`` when there is none."""
    code = primary_language_subtag(value)
    return code if code in SUPPORTED_UI_LANGUAGES else None


def normalize_ui_lang(value: object) -> str:
    """Normalize any input to a supported UI language code (fallback en)."""
    return supported_ui_lang(value) or DEFAULT_UI_LANG


def resolve_ui_lang(
    explicit: object = None,
    env: Optional[Mapping[str, str]] = None,
    query: object = None,
) -> str:
    """Resolve UI language: explicit value > ``query`` > ``OASIS_UI_LANG`` > en."""
    if isinstance(query, Mapping):
        query = next((query[k] for k in UI_LANG_QUERY_PARAMS if query.get(k)), None)
    environ = os.environ if env is None else env
    for candidate in (explicit, query, environ.get(UI_LANG_ENV_VAR)):
        if code := supported_ui_lang(candidate):
            return code
    return DEFAULT_UI_LANG


_render_lang: ContextVar[str] = ContextVar("oasis_render_lang", default=DEFAULT_UI_LANG)


def set_render_lang(lang: object) -> Token:
    """Pin the ambient render language (thread/async safe); returns a reset token."""
    return _render_lang.set(normalize_ui_lang(lang))


def reset_render_lang(token: Token) -> None:
    _render_lang.reset(token)


def ambient_render_lang() -> str:
    return _render_lang.get()


def t(key: str, lang: object = None, fallback: str = "") -> str:
    """Translate ``key``; ``lang=None`` uses the ambient render language."""
    code = ambient_render_lang() if lang is None else normalize_ui_lang(lang)
    for table in (_load_table(code), _load_table(DEFAULT_UI_LANG)):
        if key in table:
            return table[key]
    return fallback or key


def t_fmt(key: str, lang: object = None, fallback: str = "", **kwargs: object) -> str:
    """:func:`t` followed by ``str.format``; a malformed translation is returned as is."""
    text = t(key, lang, fallback)
    if not kwargs:
        return text
    try:
        return text.format(**kwargs)
    except (KeyError, IndexError, ValueError):
        return text


@lru_cache(maxsize=None)
def _merged_strings(code: str) -> Dict[str, str]:
    merged = {**_load_table(DEFAULT_UI_LANG), **_load_table(code)}
    return {k: v for k, v in merged.items() if not k.startswith(_META_KEY_PREFIX)}


def get_ui_strings(lang: object = None) -> Dict[str, str]:
    """All translations for ``lang`` (English fallback, metadata removed)."""
    return dict(_merged_strings(normalize_ui_lang(lang)))


def get_dashboard_ui_strings(lang: object = None) -> Dict[str, str]:
    """Subset of :func:`get_ui_strings` that dashboard JavaScript may read."""
    return {
        k: v
        for k, v in get_ui_strings(lang).items()
        if not k.startswith(_SERVER_ONLY_KEY_PREFIXES)
    }


def get_assistant_ui_strings(lang: object = None) -> Dict[str, str]:
    """Assistant panel copy keyed like ``DashboardApp.ASSISTANT_UI``."""
    prefix_len = len(ASSISTANT_KEY_PREFIX)
    return {
        k[prefix_len:]: v
        for k, v in get_ui_strings(lang).items()
        if k.startswith(ASSISTANT_KEY_PREFIX)
    }


def get_explain_analysis(lang: object = None) -> str:
    return t("explain_analysis", lang)


def get_explain_executive_summary(lang: object = None) -> str:
    return t("explain_executive_summary", lang)


def get_executive_summary_lead(lang: object = None) -> str:
    return t("executive_summary_lead", lang)


def cli_help(suffix: str, lang: object = None, **fmt: object) -> str:
    return t_fmt(f"cli_help_{suffix}", lang, **fmt)


def cli_group(slug: str, lang: object = None) -> str:
    return t(f"cli_group_{slug}", lang)
