"""UI language support for OASIS (interface translation).

Two language concepts exist in OASIS:

1. ``-l / --language`` (config.LANGUAGES): language of the report content
   enforced in the LLM prompt, plus the ``language`` field in reports.
2. Interface language (this module): translation of the web dashboard,
   templates, CLI help and explanatory report texts. Default ``en``,
   switchable via ``--ui-lang`` / ``OASIS_UI_LANG`` / ``?lang=`` /
   localStorage. Extend by adding entries to ``UI_STRINGS`` and
   ``SUPPORTED_UI_LANGUAGES``.

Stdlib only, safe to import from config / web / CLI / Jinja.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Mapping, Optional

DEFAULT_UI_LANG = "en"


UI_LANG_ENV_VAR = "OASIS_UI_LANG"
UI_LANG_QUERY_PARAMS = ("lang", "ui_lang", "ui-lang")
UI_LANG_COOKIE_NAME = "oasis_ui_lang"
UI_LANG_STORAGE_KEY = "oasis-ui-lang"


def normalize_ui_lang(value: object) -> str:
    """Normalize any input to a supported UI language code (fallback en)."""
    if value is None:
        return DEFAULT_UI_LANG
    code = str(value).strip().lower().replace("_", "-").split("-")[0]
    if code in SUPPORTED_UI_LANGUAGES:
        return code
    return DEFAULT_UI_LANG


def resolve_ui_lang(explicit: object = None, env: Optional[Mapping[str, str]] = None, query: object = None) -> str:
    """Resolve UI language: explicit CLI value > ?lang= > OASIS_UI_LANG > en."""
    if explicit is not None and str(explicit).strip():
        cand = str(explicit).strip().lower().replace("_", "-").split("-")[0]
        if cand in SUPPORTED_UI_LANGUAGES:
            return cand
    if query is not None:
        q = ""
        if isinstance(query, Mapping):
            for key in UI_LANG_QUERY_PARAMS:
                if query.get(key):
                    q = str(query.get(key))
                    break
        else:
            q = str(query)
        if q.strip():
            cand = q.strip().lower().replace("_", "-").split("-")[0]
            if cand in SUPPORTED_UI_LANGUAGES:
                return cand
    environ = env if env is not None else os.environ
    try:
        env_val = environ.get(UI_LANG_ENV_VAR, "")
    except (AttributeError, TypeError):
        # Non-mapping env override: ignore and fall through to the default.
        env_val = ""
    if env_val and str(env_val).strip():
        cand = str(env_val).strip().lower().replace("_", "-").split("-")[0]
        if cand in SUPPORTED_UI_LANGUAGES:
            return cand
    return DEFAULT_UI_LANG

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

_TABLES: Dict[str, Dict[str, str]] = {}


def _load_table(code: str) -> Dict[str, str]:
    if code in _TABLES:
        return _TABLES[code]
    table: Dict[str, str] = {}
    try:
        path = LOCALE_DIR / f"{code}.json"
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            table = {str(k): str(v) for k, v in data.items()}
    except (OSError, ValueError):
        table = {}
    _TABLES[code] = table
    return table


def _en_table() -> Dict[str, str]:
    return _load_table(DEFAULT_UI_LANG)


def available_ui_languages() -> list:
    try:
        codes = sorted(p.stem for p in LOCALE_DIR.glob("*.json") if p.is_file())
    except OSError:
        codes = []
    if DEFAULT_UI_LANG not in codes:
        codes = [DEFAULT_UI_LANG] + codes
    else:
        codes = [DEFAULT_UI_LANG] + [c for c in codes if c != DEFAULT_UI_LANG]
    return codes


def _build_supported() -> Dict[str, Dict[str, str]]:
    supported: Dict[str, Dict[str, str]] = {}
    for code in available_ui_languages():
        table = _load_table(code)
        supported[code] = {
            "name": table.get("_meta_native_name", code),
            "english_name": _ENGLISH_NAMES.get(code, code),
            "html_lang": code,
        }
    return supported


SUPPORTED_UI_LANGUAGES: Dict[str, Dict[str, str]] = _build_supported()

LANGUAGE_NATIVE_NAMES: Dict[str, str] = {
    code: meta["name"] for code, meta in SUPPORTED_UI_LANGUAGES.items()
}


def language_options() -> list:
    return [
        {"code": code, "name": meta["name"]}
        for code, meta in SUPPORTED_UI_LANGUAGES.items()
    ]


def t(key: str, lang: object = None, fallback: str = "") -> str:
    code = normalize_ui_lang(lang) if lang is not None else ambient_render_lang()
    table = _load_table(code)
    if key in table:
        return table[key]
    en = _en_table()
    if key in en:
        return en[key]
    return fallback if fallback != "" else key


def t_fmt(key: str, lang: object = None, fallback: str = "", **kwargs: object) -> str:
    text = t(key, lang, fallback if fallback != "" else key)
    if not kwargs:
        return text
    try:
        return text.format(**kwargs)
    except (KeyError, IndexError, ValueError):
        return text


def get_ui_strings(lang: object = None) -> Dict[str, str]:
    code = normalize_ui_lang(lang)
    merged = dict(_en_table())
    if code != DEFAULT_UI_LANG:
        table = _load_table(code)
        merged.update({k: v for k, v in table.items() if not k.startswith("_meta")})
    else:
        merged = {k: v for k, v in merged.items() if not k.startswith("_meta")}
    return merged


ASSISTANT_KEY_SET = frozenset({
    "panelSummary", "assistantLeadExecutive", "sessionLabel", "sessionAriaLabel",
    "newChat", "deleteOne", "deleteAll", "ragLabel", "expandLabel",
    "findingRefIntro", "findingFileLabel", "findingChunkLabel",
    "findingFindingLabel", "findingNoneOption", "ariaFindingFile",
    "ariaFindingChunk", "ariaFindingFinding", "findingVulnReportLabel",
    "ariaFindingVulnReport", "chipFalsePositive", "chipNextChecks",
    "chipPreconditions", "chipQueryFalsePositive", "chipQueryNextChecks",
    "chipQueryPreconditions", "chipExploit", "chipHttpRequest",
    "chipQueryExploit", "chipQueryHttpRequest", "inputPlaceholder", "send",
    "sessionSelectPlaceholder", "sessionSelectEmpty", "sessionMetaSuffix",
    "confirmDeleteSession", "confirmDeleteAll", "chatModelLabel",
    "contextSingleVuln", "contextExecutiveAggregate", "budgetHintPrefix",
    "chatModelsUnavailable", "msgLabelUser", "msgLabelAssistant",
    "msgLabelReasoning", "questionsIndexTitle", "ariaQuestionsIndex",
    "jumpToQuestion", "copyCode", "copiedCode", "validateButton",
    "validateRunning", "validateHeader", "validateStatusLabel",
    "validateConfidenceLabel", "validateFamilyLabel", "validateEvidenceHeader",
    "validateEntryPointsLabel", "validatePathsLabel", "validateFlowsLabel",
    "validateMitigationsLabel", "validateControlsLabel", "validateConfigLabel",
    "validateEmpty", "validateErrorPrefix", "validateMissingScanRoot",
    "codebaseUnavailableShort", "codebaseUnavailableDetail",
    "ragUnavailableTitle", "ragUnavailableDetail", "validateTargetScopeLabel",
    "validateTargetIncomplete", "findingPickerLabel", "ariaFindingPicker",
    "findingPickerEmpty", "validateScanTimeOrigin", "validateScanTimeTitle",
    "validateGenerateNarrative", "validateGenerating",
})


def get_assistant_ui_strings(lang: object = None) -> Dict[str, str]:
    code = normalize_ui_lang(lang)
    en = _en_table()
    merged = {k: en[k] for k in ASSISTANT_KEY_SET if k in en}
    if code != DEFAULT_UI_LANG:
        table = _load_table(code)
        for key in ASSISTANT_KEY_SET:
            if key in table:
                merged[key] = table[key]
    return merged


def get_explain_analysis(lang: object = None) -> str:
    return t("explain_analysis", lang)


def get_explain_executive_summary(lang: object = None) -> str:
    return t("explain_executive_summary", lang)


def get_executive_summary_lead(lang: object = None) -> str:
    return t("executive_summary_lead", lang)


def assistant_system_intro(lang: object = None) -> str:
    return t("assistant_system_intro", lang)


def cli_help(suffix: str, lang: object = None, **fmt: object) -> str:
    return t_fmt("cli_help_" + str(suffix), lang, **fmt)


def cli_group(slug: str, lang: object = None) -> str:
    return t("cli_group_" + str(slug), lang)


try:
    from contextvars import ContextVar as _ContextVar
except Exception:  # pragma: no cover
    _ContextVar = None  # type: ignore

_render_lang = _ContextVar("oasis_render_lang", default="en") if _ContextVar else None


def set_render_lang(lang: object):
    """Pin the ambient render language (thread/async safe); returns a reset token."""
    code = normalize_ui_lang(lang)
    if _render_lang is not None:
        return _render_lang.set(code)
    return None


def reset_render_lang(token) -> None:
    if _render_lang is not None and token is not None:
        try:
            _render_lang.reset(token)
        except (ValueError, LookupError):
            # Token from another context: nothing to reset.
            pass


def ambient_render_lang() -> str:
    if _render_lang is not None:
        try:
            return normalize_ui_lang(_render_lang.get())
        except (ValueError, TypeError, AttributeError):
            pass
    return DEFAULT_UI_LANG

