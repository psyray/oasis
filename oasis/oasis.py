import argparse
import logging
import os
import sys
from pathlib import Path
import time
import traceback
from typing import Callable, List, Optional, Union, cast
from copy import deepcopy


# Import from configuration
from .config import (
    DEFAULT_ARGS,
    EMBEDDING_DETECTED_CHUNK_SIZE_MIN,
    EMBEDDING_MAX_CHUNK_CHARS,
    LANGUAGES,
    LLM_PROVIDER_CHOICES,
    MAX_CHUNK_SIZE,
    MODEL_EMOJIS,
    REPORT,
    validate_report_dashboard_formats,
)

# Import from other modules
from .helpers.ui_i18n import (
    SUPPORTED_UI_LANGUAGES,
    cli_group,
    cli_help,
    language_options,
    resolve_ui_lang,
    t as ui_t,
)
from .tools import generate_timestamp, setup_logging, logger, display_logo, get_vulnerability_mapping
from .backends import create_embed_model_manager, create_model_manager
from .helpers.report_consolidation import write_consolidated_report
from .ollama_manager import OllamaManager  # noqa: F401  (compat: tests patch this symbol)
from .embedding import EmbeddingManager
from .analyze import SecurityAnalyzer, EmbeddingAnalyzer
from .helpers.embedding import (
    EmbedModelValueError,
    parse_embed_models_csv,
    resolve_embed_models,
)
from .helpers.ignore_markers import DEFAULT_INLINE_IGNORE_TOKENS
from .helpers.langgraph_cli import LG_PIPELINE_INFO, cli_bold, cli_emit_section_banner
from .helpers.ci_gate import (
    EXIT_FINDINGS_ABOVE_THRESHOLD,
    evaluate_fail_on_gate,
    log_fail_on_gate,
    normalize_severity,
)
from .helpers.report_project import validate_project_alias_for_cli
from .helpers.report_diff import write_diff_artifacts
from .helpers.suppressions import (
    count_suppressed_findings,
    load_suppressions,
    write_suppression_candidates,
)
from .report import Report
from .web import WebServer

class OasisScanner:
    """Main class for OASIS - Open Automated Security Intelligence Scanner"""
    
    def __init__(self):
        """Initialize the OASIS scanner"""
        self.args = None
        self.ollama_manager = None
        self.embedding_manager = None
        self.output_dir = None
        self.valid_input_files = None
        self.embed_models = [DEFAULT_ARGS["EMBED_MODEL"]]
        self.primary_embed_model = DEFAULT_ARGS["EMBED_MODEL"]
        self.chunk_size_is_manual = False
        self._pending_exit_code = None

    @staticmethod
    def _parse_embed_models_csv(value: str) -> list[str]:
        """
        Parse comma-separated embedding model values into a normalized list.
        """
        return parse_embed_models_csv(value)

    @staticmethod
    def _embed_model_cli_type(value: str) -> list[str]:
        """
        argparse ``type`` for ``--embed-model``.
        """
        try:
            return OasisScanner._parse_embed_models_csv(value)
        except EmbedModelValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc

    @staticmethod
    def _project_name_cli_type(value: str) -> str:
        """argparse ``type`` for ``--project-name``."""
        try:
            return validate_project_alias_for_cli(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc

    @staticmethod
    def _parse_yes_no_flag(value: str) -> bool:
        """
        Parse yes/no CLI values into booleans.

        Args:
            value: String value provided by user

        Returns:
            True for yes, False for no
        """
        normalized_value = value.strip().lower()
        if normalized_value == "yes":
            return True
        if normalized_value == "no":
            return False
        raise argparse.ArgumentTypeError("Expected 'yes' or 'no'")

    @staticmethod
    def _language_help_text(lang: object = "en") -> str:
        """
        Build help text for language flag, including supported codes.
        """
        supported = ", ".join(
            f"{meta.get('name', code)} ({code})"
            for code, meta in LANGUAGES.items()
        )
        return cli_help("language", lang, supported=supported)

    # Chunk size strategy (embedding text window):
    # - ``chunk_size_is_manual`` is set in ``_init_arguments`` when the user passes ``--chunk-size``.
    # - ``_resolve_effective_chunk_size_for_model`` chooses: manual path → configured positive size
    #   (via ``_resolve_chunk_size_fallback``), else auto path → ``_detect_chunk_size_for_model``
    #   (Ollama probe, clamped to ``EMBEDDING_DETECTED_CHUNK_SIZE_*``, with safe fallbacks).
    # - Audit mode resolves once from the first embed model and reuses that size for every model in the run.

    @staticmethod
    def _resolve_chunk_size_fallback(configured_chunk_size: Optional[int]) -> int:
        if isinstance(configured_chunk_size, int) and configured_chunk_size > 0:
            return configured_chunk_size
        return MAX_CHUNK_SIZE

    @staticmethod
    def _log_chunk_size_fallback(
        embed_model: str,
        configured_chunk_size: Optional[int],
        fallback_chunk_size: int,
        reason: str,
        *,
        detected_chunk_size: Optional[int] = None,
    ) -> None:
        logger.warning(
            "Chunk size detection fallback for %s: configured=%r detected=%r reason=%s using=%s",
            embed_model,
            configured_chunk_size,
            detected_chunk_size,
            reason,
            fallback_chunk_size,
        )

    def _detect_chunk_size_for_model(
        self,
        embed_model: str,
        configured_chunk_size: Optional[int] = None,
    ) -> int:
        effective_fallback_chunk_size = self._resolve_chunk_size_fallback(configured_chunk_size)
        try:
            detected_chunk_size = self.embed_model_manager.detect_optimal_chunk_size(embed_model)
        except Exception as exc:
            self._log_chunk_size_fallback(
                embed_model,
                configured_chunk_size,
                effective_fallback_chunk_size,
                f"exception: {str(exc)}",
            )
            return effective_fallback_chunk_size

        if not isinstance(detected_chunk_size, int) or detected_chunk_size <= 0:
            self._log_chunk_size_fallback(
                embed_model,
                configured_chunk_size,
                effective_fallback_chunk_size,
                "invalid non-positive integer",
                detected_chunk_size=detected_chunk_size,
            )
            return effective_fallback_chunk_size

        if detected_chunk_size < EMBEDDING_DETECTED_CHUNK_SIZE_MIN:
            self._log_chunk_size_fallback(
                embed_model,
                configured_chunk_size,
                effective_fallback_chunk_size,
                f"below minimum {EMBEDDING_DETECTED_CHUNK_SIZE_MIN}",
                detected_chunk_size=detected_chunk_size,
            )
            return effective_fallback_chunk_size

        if detected_chunk_size > EMBEDDING_MAX_CHUNK_CHARS:
            logger.debug(
                "Clamping detected chunk size for %s from %s to %s characters",
                embed_model,
                detected_chunk_size,
                EMBEDDING_MAX_CHUNK_CHARS,
            )
            return EMBEDDING_MAX_CHUNK_CHARS

        return detected_chunk_size

    def _resolve_effective_chunk_size_for_model(
        self,
        embed_model: str,
        *,
        configured_chunk_size: Optional[int],
        chunk_size_is_manual: bool,
    ) -> int:
        if chunk_size_is_manual:
            return self._resolve_chunk_size_fallback(configured_chunk_size)
        return self._detect_chunk_size_for_model(
            embed_model,
            configured_chunk_size=configured_chunk_size,
        )

    def _log_chat_model_contexts(self, models: list) -> bool:
        """Log resolved chat-model contexts and reject embedding-only models early."""
        for model in dict.fromkeys(m for m in models if m):
            get_mode = getattr(self.ollama_manager, "get_model_mode", None)
            if callable(get_mode):
                try:
                    mode = get_mode(model)
                except (ConnectionError, RuntimeError, ValueError, OSError) as exc:
                    logger.debug("Could not resolve model mode for %s: %s", model, exc)
                    mode = None
                if mode == "embedding":
                    logger.error(
                        "Model %r is an embedding model (mode=embedding); use it with -em, not -m/-sm.",
                        model,
                    )
                    return False
            try:
                resolver = getattr(
                    self.ollama_manager, "get_effective_context_token_count_with_source", None
                )
                if not callable(resolver):
                    return True
                resolve_context = cast(
                    Callable[[str], tuple[Optional[int], str]], resolver
                )
                tokens, source = resolve_context(model)
            except (ConnectionError, RuntimeError, ValueError, OSError) as exc:
                logger.warning(
                    "Could not detect context length for chat model %s: %s", model, exc
                )
                continue
            if tokens:
                logger.info(
                    "Model %s context (%s, tokens): %s", model, source or "unknown", tokens
                )
            else:
                logger.warning("Could not detect context length for chat model %s", model)
        return True

    @staticmethod
    def _parse_output_formats_list(raw: str) -> list:
        """
        Normalize comma-separated ``--output-format`` values to canonical ``REPORT['OUTPUT_FORMATS']`` strings.

        Tokens are stripped and matched case-insensitively. Unknown tokens raise ValueError.
        """
        allowed = REPORT["OUTPUT_FORMATS"]
        canon = {}
        for f in allowed:
            key = str(f).lower()
            if key not in canon:
                canon[key] = f
        tokens = [t.strip() for t in raw.split(",") if t.strip()]
        if not tokens:
            return list(allowed)
        out = []
        seen: set[str] = set()
        unknown = []
        for t in tokens:
            key = t.lower()
            if key not in canon:
                unknown.append(t)
                continue
            c = canon[key]
            if c in seen:
                continue
            seen.add(c)
            out.append(c)
        if unknown:
            allowed_s = ", ".join(allowed)
            unk_s = ", ".join(unknown)
            raise ValueError(
                f"Unknown output format(s): {unk_s}. Use 'all' or one or more of: {allowed_s}"
            )
        return out

    @staticmethod
    def _output_format_cli_type(value: str) -> list:
        """
        argparse ``type`` for ``--output-format``: returns a canonical list of format strings.
        """
        if not isinstance(value, str):
            raise argparse.ArgumentTypeError("--output-format must be a string")
        s = value.strip()
        if s.lower() == "all":
            return list(REPORT["OUTPUT_FORMATS"])
        try:
            return OasisScanner._parse_output_formats_list(s)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc

    def setup_argument_parser(self):
        """
        Configure and return argument parser

        Returns:
            Argument parser
        """
        class CustomFormatter(argparse.RawDescriptionHelpFormatter):
            def _split_lines(self, text, width):
                if text.startswith('Vulnerability types'):
                    return text.splitlines()
                if '\n' in text:
                    lines = []
                    for part in text.splitlines():
                        if not part.strip():
                            lines.append('')
                            continue
                        lines.extend(super()._split_lines(part, width))
                    return lines
                return super()._split_lines(text, width)

        # The parser exists before arguments are read, so help follows OASIS_UI_LANG only.
        cli_lang = resolve_ui_lang()

        def help_text(key: str, **values: object) -> str:
            # argparse %-formats help strings.
            return cli_help(key, cli_lang, **values).replace("%", "%%")

        def group_title(slug: str) -> str:
            return cli_group(slug, cli_lang)

        parser = argparse.ArgumentParser(
            description='🏝️  ' + ui_t('cli_description', cli_lang),
            formatter_class=CustomFormatter
        )
        
        # Input/Output Options
        io_group = parser.add_argument_group(group_title('input_output_options'))
        io_group.add_argument(
            '-i',
            '--input',
            dest='input_path',
            type=str,
            help=help_text('input'),
        )
        io_group.add_argument(
            '-pn',
            '--project-name',
            dest='project_name',
            type=OasisScanner._project_name_cli_type,
            default=None,
            help=help_text('project_name'),
        )
        io_group.add_argument(
            '--diff-against',
            dest='diff_against',
            type=str,
            default=None,
            metavar='PATH',
            help=help_text('diff_against'),
        )
        io_group.add_argument(
            '-of',
            '--output-format',
            type=OasisScanner._output_format_cli_type,
            default=DEFAULT_ARGS['OUTPUT_FORMAT'],
            help=help_text('output_format', formats=', '.join(REPORT['OUTPUT_FORMATS']), default=DEFAULT_ARGS['OUTPUT_FORMAT']),
        )
        io_group.add_argument('-x', '--extensions', type=str,
                            help=help_text('extensions'))
        io_group.add_argument(
            '-l', '--language',
            dest='language',
            type=str,
            default='en',
            help=self._language_help_text(cli_lang),
        )
        
        # Analysis Configuration
        analysis_group = parser.add_argument_group(group_title('analysis_configuration'))
        analysis_group.add_argument(
            '-eat',
            '--embeddings-analyze-type',
            choices=['file', 'function'],
            default=DEFAULT_ARGS['EMBEDDING_ANALYSIS_TYPE'],
            help=help_text('embeddings_analyze_type', default=DEFAULT_ARGS['EMBEDDING_ANALYSIS_TYPE']),
        )
        analysis_group.add_argument(
            '--langgraph-max-expand',
            dest='langgraph_max_expand_iterations',
            type=int,
            default=2,
            metavar='N',
            help=help_text('langgraph_max_expand'),
        )
        analysis_group.add_argument(
            '--validate-findings',
            dest='validate_findings',
            action='store_true',
            default=True,
            help=help_text('validate_findings'),
        )
        analysis_group.add_argument(
            '--no-validate-findings',
            dest='validate_findings',
            action='store_false',
            help=help_text('no_validate_findings'),
        )
        analysis_group.add_argument(
            '--validate-findings-budget',
            dest='validate_findings_budget',
            type=float,
            default=120.0,
            metavar='SEC',
            help=help_text('validate_findings_budget'),
        )
        analysis_group.add_argument(
            '--validate-findings-narrative',
            dest='validate_findings_narrative',
            action='store_true',
            default=False,
            help=help_text('validate_findings_narrative'),
        )
        analysis_group.add_argument(
            '--inline-ignore',
            dest='inline_ignore',
            action='store_true',
            default=True,
            help=help_text('inline_ignore'),
        )
        analysis_group.add_argument(
            '--no-inline-ignore',
            dest='inline_ignore',
            action='store_false',
            help=help_text('no_inline_ignore'),
        )
        analysis_group.add_argument(
            '--inline-ignore-tokens',
            dest='inline_ignore_tokens',
            type=str,
            default=None,
            metavar='CSV',
            help=help_text('inline_ignore_tokens', tokens=','.join(DEFAULT_INLINE_IGNORE_TOKENS)),
        )
        analysis_group.add_argument(
            '--poc-hints',
            dest='poc_hints',
            action='store_true',
            help=help_text('poc_hints'),
        )
        analysis_group.add_argument(
            '--poc-assist',
            dest='poc_assist',
            action='store_true',
            help=help_text('poc_assist'),
        )
        analysis_group.add_argument(
            '--custom-instructions',
            dest='custom_instructions',
            default=None,
            metavar='TEXT',
            help=help_text('custom_instructions'),
        )
        analysis_group.add_argument(
            '--custom-instructions-file',
            dest='custom_instructions_file',
            default=None,
            metavar='PATH',
            help=help_text('custom_instructions_file'),
        )
        analysis_group.add_argument(
            '--suppressions-file',
            dest='suppressions_file',
            type=str,
            default=None,
            metavar='PATH',
            help=help_text('suppressions_file'),
        )
        analysis_group.add_argument(
            '--write-suppression-candidates',
            dest='write_suppression_candidates',
            action='store_true',
            help=help_text('write_suppression_candidates'),
        )
        analysis_group.add_argument(
            '--fail-on',
            dest='fail_on',
            type=str,
            default=None,
            metavar='SEVERITY',
            help=help_text('fail_on'),
        )
        analysis_group.add_argument('-t', '--threshold', type=float, default=DEFAULT_ARGS['THRESHOLD'], 
                                    help=help_text('threshold', default=DEFAULT_ARGS['THRESHOLD']))
        analysis_group.add_argument('-v', '--vulns', type=str, default=DEFAULT_ARGS['VULNS'], 
                                    help=self.get_vulnerability_help(cli_lang))
        analysis_group.add_argument('-ch', '--chunk-size', type=int,
                                    help=help_text('chunk_size', default=DEFAULT_ARGS['CHUNK_SIZE']))
        
        # Model Selection
        model_group = parser.add_argument_group(group_title('model_selection'))
        model_group.add_argument('-m', '--models', type=str,
                                help=help_text('models'))
        model_group.add_argument('-sm', '--scan-model', dest='scan_model', type=str,
                                help=help_text('scan_model'))
        model_group.add_argument('-mt', '--model-thinking', dest='model_thinking', type=self._parse_yes_no_flag, default=False, metavar='yes|no',
                                help=help_text('model_thinking'))
        model_group.add_argument('-smt', '--small-model-thinking', dest='small_model_thinking', type=self._parse_yes_no_flag, default=False, metavar='yes|no',
                                help=help_text('small_model_thinking'))
        model_group.add_argument(
            '-em',
            '--embed-model',
            type=OasisScanner._embed_model_cli_type,
            default=[DEFAULT_ARGS['EMBED_MODEL']],
            help=help_text('embed_model', default=DEFAULT_ARGS['EMBED_MODEL']),
        )
        model_group.add_argument('-lm', '--list-models', action='store_true',
                                help=help_text('list_models'))
        model_group.add_argument(
            '--provider',
            dest='provider',
            choices=LLM_PROVIDER_CHOICES,
            default=None,
            metavar='{ollama,openai}',
            help=help_text('provider'),
        )
        model_group.add_argument(
            '--api-base',
            dest='api_base',
            type=str,
            default=None,
            metavar='URL',
            help=help_text('api_base'),
        )
        model_group.add_argument(
            '--api-key',
            dest='api_key',
            type=str,
            default=None,
            metavar='KEY',
            help=help_text('api_key'),
        )
        model_group.add_argument(
            '--embed-provider',
            dest='embed_provider',
            choices=LLM_PROVIDER_CHOICES,
            default=None,
            metavar='{ollama,openai}',
            help=help_text('embed_provider'),
        )
        model_group.add_argument(
            '--embed-api-base',
            dest='embed_api_base',
            type=str,
            default=None,
            metavar='URL',
            help=help_text('embed_api_base'),
        )
        model_group.add_argument(
            '--embed-api-key',
            dest='embed_api_key',
            type=str,
            default=None,
            metavar='KEY',
            help=help_text('embed_api_key'),
        )
        model_group.add_argument(
            '-rm',
            '--report-model',
            dest='report_model',
            type=str,
            default=None,
            metavar='MODEL',
            help=help_text('report_model'),
        )
        
        # Cache Management
        cache_group = parser.add_argument_group(group_title('cache_management'))
        cache_group.add_argument('-cce', '--clear-cache-embeddings', action='store_true',
                                help=help_text('clear_cache_embeddings'))
        cache_group.add_argument('-ccs', '--clear-cache-scan', action='store_true',
                                help=help_text('clear_cache_scan'))
        cache_group.add_argument('-cd', '--cache-days', type=int, default=DEFAULT_ARGS['CACHE_DAYS'], 
                                help=help_text('cache_days', default=DEFAULT_ARGS['CACHE_DAYS']))
        
        # Web Interface
        web_group = parser.add_argument_group(group_title('web_interface'))
        web_group.add_argument('-w', '--web', action='store_true',
                            help=help_text('web'))
        web_group.add_argument('-we', '--web-expose', dest='web_expose', type=str, default='local',
                            help=help_text('web_expose'))
        web_group.add_argument('-wpw', '--web-password', dest='web_password', type=str,
                            help=help_text('web_password'))
        web_group.add_argument('-wp', '--web-port', dest='web_port', type=int, default=5000,
                            help=help_text('web_port'))
        web_group.add_argument(
            '--ui-lang', '--ui-language', dest='ui_lang', type=str, default=None,
            choices=sorted(SUPPORTED_UI_LANGUAGES),
            metavar='{' + ','.join(sorted(SUPPORTED_UI_LANGUAGES)) + '}',
            help=help_text(
                'ui_language',
                supported=', '.join(
                    f"{opt['name']} ({opt['code']})" for opt in language_options()
                ),
            ),
        )
        web_group.add_argument(
            '--web-ollama-url',
            dest='web_ollama_url',
            default=None,
            metavar='URL',
            help=help_text('web_ollama_url'),
        )
        web_group.add_argument(
            '--web-provider',
            dest='web_provider',
            choices=LLM_PROVIDER_CHOICES,
            default=None,
            metavar='{ollama,openai}',
            help=help_text('web_provider'),
        )
        web_group.add_argument(
            '--web-api-base',
            dest='web_api_base',
            type=str,
            default=None,
            metavar='URL',
            help=help_text('web_api_base'),
        )
        web_group.add_argument(
            '--web-api-key',
            dest='web_api_key',
            type=str,
            default=None,
            metavar='KEY',
            help=help_text('web_api_key'),
        )
        web_group.add_argument(
            '--web-embed-provider',
            dest='web_embed_provider',
            choices=LLM_PROVIDER_CHOICES,
            default=None,
            metavar='{ollama,openai}',
            help=help_text('web_embed_provider'),
        )
        web_group.add_argument(
            '--web-embed-api-base',
            dest='web_embed_api_base',
            type=str,
            default=None,
            metavar='URL',
            help=help_text('web_embed_api_base'),
        )
        web_group.add_argument(
            '--web-embed-api-key',
            dest='web_embed_api_key',
            type=str,
            default=None,
            metavar='KEY',
            help=help_text('web_embed_api_key'),
        )
        web_group.add_argument(
            '--web-embed-model',
            dest='web_embed_model',
            default=None,
            metavar='MODEL',
            help=help_text('web_embed_model'),
        )
        _rag = parser.add_mutually_exclusive_group()
        _rag.add_argument(
            '--web-assistant-rag',
            dest='web_assistant_rag',
            action='store_true',
            help=help_text('web_assistant_rag'),
        )
        _rag.add_argument(
            '--no-web-assistant-rag',
            dest='web_assistant_rag',
            action='store_false',
            help=help_text('no_web_assistant_rag'),
        )
        parser.set_defaults(web_assistant_rag=True)
        
        # Logging and Debug
        logging_group = parser.add_argument_group(group_title('logging_and_debug'))
        logging_group.add_argument('-d', '--debug', action='store_true',
                                help=help_text('debug'))
        logging_group.add_argument('-s', '--silent', action='store_true',
                                help=help_text('silent'))
        
        # Special Modes
        special_group = parser.add_argument_group(group_title('special_modes'))
        special_group.add_argument('-a', '--audit', action='store_true',
                                help=help_text('audit'))
        special_group.add_argument('-ol', '--ollama-url', dest='ollama_url', type=str, 
                                help=help_text('ollama_url'))
        special_group.add_argument('-V', '--version', action='store_true',
                                help=help_text('version'))
        update_group = special_group.add_mutually_exclusive_group()
        update_group.add_argument(
            '--check-update',
            dest='check_update',
            action='store_true',
            help=help_text('check_update'),
        )
        update_group.add_argument(
            '--self-update',
            dest='self_update',
            action='store_true',
            help=help_text('self_update'),
        )

        return parser

    _REMOVED_LEGACY_ANALYSIS_FLAGS = frozenset({"--adaptive", "-ad", "--analyze-type", "-at"})

    @staticmethod
    def removed_cli_flag_error(argv: Optional[List[str]] = None) -> Optional[str]:
        """
        Return an error message if argv uses removed adaptive / standard-vs-deep flags, else None.

        These options were removed in favor of LangGraph-only orchestration; callers should drop
        them and use ``--langgraph-max-expand``, PoC flags, and ``--embeddings-analyze-type``.
        """
        tokens = argv if argv is not None else sys.argv[1:]
        body = (
            "OASIS uses LangGraph-only orchestration. Remove this flag from scripts or CI.\n"
            "See README (LangGraph pipeline). Related CLI: --langgraph-max-expand, "
            "--poc-hints, --poc-assist; embedding segmentation: --embeddings-analyze-type / -eat "
            "(file or function)."
        )
        for tok in tokens:
            if tok in OasisScanner._REMOVED_LEGACY_ANALYSIS_FLAGS:
                return f"error: {tok} was removed.\n{body}"
            if tok.startswith("--analyze-type=") or tok.startswith("-at="):
                return f"error: --analyze-type was removed ({tok!r}).\n{body}"
        return None

    def get_vulnerability_help(self, lang: object = "en") -> str:
        """
        Generate help text for vulnerability arguments

        Returns:
            Help text for vulnerability arguments
        """
        vuln_map = get_vulnerability_mapping()
        tags = "\n".join(
            f"  {tag:<8} - {vuln['name']}" for tag, vuln in vuln_map.items()
        )
        return cli_help("vulns", lang, tags=tags)

    def run_analysis_mode(self, main_models, scan_model, vuln_mapping):
        """
        Run the security analysis with specified models
        
        Args:
            main_models: List of main models for deep analysis
            scan_model: Model for initial scanning
            vuln_mapping: Vulnerability mapping
            
        Returns:
            True if successful, False otherwise
        """
        # Get vulnerabilities to check
        vulnerabilities, invalid_tags = SecurityAnalyzer.get_vulnerabilities_to_check(self.args, vuln_mapping)
        if invalid_tags:
            return False

        cli_emit_section_banner(
            logger, "🚀", "Security analysis", f"starting at {generate_timestamp()}"
        )
        start_time = time.time()
        logger.info(LG_PIPELINE_INFO)

        # Process all main models one by one
        for i, main_model in enumerate(main_models):
            cli_emit_section_banner(
                logger,
                "⚙️",
                "Analysis pass",
                f"{i + 1}/{len(main_models)} · {cli_bold(main_model)}",
            )
            
            # Create analyzer with current main model and scan model
            security_analyzer = SecurityAnalyzer(
                args=self.args,
                llm_model=main_model,
                embedding_manager=self.embedding_manager,
                ollama_manager=self.ollama_manager,
                scan_model=scan_model[0]
            )
            
            # Set the current model for report generation
            self.report.current_model = main_model
            self.report.set_executive_summary_models(
                scan_model=scan_model[0] if scan_model else None,
                embedding_model=getattr(self.embedding_manager, "embedding_model", None),
            )

            # Process analysis with selected model
            try:
                security_analyzer.process_analysis_with_model(
                    vulnerabilities, 
                    self.args, 
                    self.report
                )
            except Exception as e:
                logger.exception(f"Error during security analysis with {main_model}: {str(e)}")
                # Continue with next model instead of failing completely
                continue
        
        # Report generation complete
        self.report.report_generated(report_type='Security', report_structure=True)
        
        logger.info(f"\nAnalysis completed successfully at {generate_timestamp()}, duration: {time.time() - start_time:.2f} seconds")

        return True

    def handle_audit_mode(self, vuln_mapping):
        """Handle audit mode - analyze embeddings distribution only."""
        """
        Handle audit mode - analyze embeddings distribution only

        Args:
            vuln_mapping: Vulnerability mapping
        """
        # Get vulnerabilities to check
        vulnerabilities, invalid_tags = SecurityAnalyzer.get_vulnerabilities_to_check(self.args, vuln_mapping)
        if invalid_tags:
            return False
        if not vulnerabilities:
            logger.warning("No vulnerabilities selected for audit mode; nothing to analyze.")
            return True

        embed_models = list(self.embed_models or [DEFAULT_ARGS["EMBED_MODEL"]])
        self.report.models = list(embed_models)
        self.report.create_report_directories(
            self.args.input_path,
            models=embed_models,
            project_name=getattr(self.args, "project_name", None),
        )
        base_embedding_manager = EmbeddingManager(self.args, self.embed_model_manager)
        prepared_input_files = base_embedding_manager.prepare_input_files(
            self.args,
            files_to_analyze=self.valid_input_files,
        )
        if not prepared_input_files:
            logger.error("No valid files available for audit mode")
            return False

        configured_chunk_size = getattr(self.args, "chunk_size", None)
        chunk_size_is_manual = bool(getattr(self, "chunk_size_is_manual", False))
        # Manual chunk-size path shares fallback behavior with _resolve_chunk_size_fallback:
        # non-int or non-positive values fall back to MAX_CHUNK_SIZE.
        if chunk_size_is_manual and not (
            isinstance(configured_chunk_size, int) and configured_chunk_size > 0
        ):
            logger.warning(
                "Invalid manual --chunk-size (%r) provided in audit mode; "
                "falling back to MAX_CHUNK_SIZE. Audit windows may be larger "
                "than requested.",
                configured_chunk_size,
            )
        use_detected_chunk_size = not chunk_size_is_manual
        if use_detected_chunk_size and len(embed_models) > 1:
            logger.info(
                "Audit mode uses one detected chunk size from the first embedding model (%s) "
                "for all audit embedding models to keep run semantics consistent.",
                embed_models[0],
            )
        # Keep audit semantics aligned with non-audit mode: one resolved chunk size reused for run.
        audit_chunk_size = (
            self._resolve_effective_chunk_size_for_model(
                embed_models[0],
                configured_chunk_size=configured_chunk_size,
                chunk_size_is_manual=chunk_size_is_manual,
            )
        )
        total_embed_models = len(embed_models)
        for index, embed_model in enumerate(embed_models):
            cli_emit_section_banner(
                logger,
                "🧪",
                "Audit embedding model",
                f"{index + 1}/{total_embed_models} · {cli_bold(embed_model)}",
            )
            model_args = deepcopy(self.args)
            model_args.embed_model = embed_model
            model_args.chunk_size = audit_chunk_size
            model_embedding_manager = EmbeddingManager(model_args, self.embed_model_manager)
            model_embedding_manager.process_input_files(
                model_args,
                files_to_analyze=prepared_input_files,
                pre_parsed=True,
            )

            embedding_analyzer = EmbeddingAnalyzer(model_embedding_manager, self.ollama_manager)
            analyzer_results = embedding_analyzer.analyze_all_vulnerabilities(vulnerabilities)
            analyzer_results["vulnerability_statistics"] = embedding_analyzer.generate_vulnerability_statistics(
                analyzer_results
            )

            self.report.current_model = embed_model
            self.report.generate_audit_report(analyzer_results, model_embedding_manager)

        # Report generation
        self.report.report_generated(report_type='Audit', report_structure=True)

        logger.info(f'Audit completed successfully at {generate_timestamp()}')

        return True

    def run(self, args=None):
        """
        Run the OASIS scanner with the provided or parsed args

        Args:
            args: Arguments
        """
        try:
            return self._init_oasis(args)
        except KeyboardInterrupt:
            try:
                if hasattr(self, "report") and self.report and hasattr(self.report, "mark_progress_aborted"):
                    self.report.mark_progress_aborted()
            except Exception:
                logger.debug("Failed to publish aborted progress state", exc_info=True)
            logger.info(f"\nProcess interrupted by user at {generate_timestamp()}. Exiting...")
            self._save_cache_on_exit()
            return 1
        except Exception as e:
            logger.exception(f"An unexpected error occurred: {str(e)}")
            if logger.isEnabledFor(logging.DEBUG):
                logger.exception(f"Full error trace: {traceback.format_exc()}", exc_info=True)
            return 1

    def _init_oasis(self, args):
        # Parse and validate arguments
        init_result = self._init_arguments(args)

        if self._pending_exit_code is not None:
            return int(self._pending_exit_code)

        # Handle special early termination cases
        if init_result is None:
            return 0  # Success exit code for commands like --list-models
        elif init_result is False:
            return 1  # Error exit code for validation failures

        # Initialize report with language settings
        self.report = Report(
            self.args.input_path, 
            self.args.output_format,
            language=getattr(self.args, 'language', 'en')
        )

        suppressions_file = getattr(self.args, "suppressions_file", None)
        if suppressions_file:
            self.report.suppressed_registry = load_suppressions(Path(suppressions_file))
            logger.info(
                "Suppressions registry: %d fingerprint(s) loaded from %s",
                len(self.report.suppressed_registry),
                suppressions_file,
            )

        web_server = None
        if self.args.web:
            self._warn_web_mode_ignores_scan_flags()
            web_server = WebServer(
                self.report,
                debug=self.args.debug,
                web_expose=self.args.web_expose,
                web_password=self.args.web_password,
                web_port=self.args.web_port,
                web_ollama_url=getattr(self.args, "web_ollama_url", None) or os.environ.get("OASIS_WEB_OLLAMA_URL"),
                web_provider=getattr(self.args, "web_provider", None),
                web_api_base=getattr(self.args, "web_api_base", None),
                web_api_key=getattr(self.args, "web_api_key", None),
                web_embed_model=getattr(self.args, "web_embed_model", None),
                web_embed_provider=getattr(self.args, "web_embed_provider", None),
                web_embed_api_base=getattr(self.args, "web_embed_api_base", None),
                web_embed_api_key=getattr(self.args, "web_embed_api_key", None),
                web_assistant_rag=bool(getattr(self.args, "web_assistant_rag", True)),
                ui_lang=getattr(self.args, "ui_lang", None),
                default_ollama_url=getattr(self.args, "ollama_url", None),
                default_provider=getattr(self.args, "provider", None),
                default_api_base=getattr(self.args, "api_base", None),
                default_api_key=getattr(self.args, "api_key", None),
                default_embed_provider=getattr(self.args, "embed_provider", None),
                default_embed_api_base=getattr(self.args, "embed_api_base", None),
                default_embed_api_key=getattr(self.args, "embed_api_key", None),
            )
            self.report.set_progress_notifier(web_server.emit_scan_progress)

            # In web mode, only serve the UI (no scan execution).
            web_server.run()
            return 0

        # Initialize Ollama and check connection
        if not self._init_ollama(self.args.ollama_url):
            return 1

        # Audit mode builds embeddings per embedding model inside handle_audit_mode.
        # Skip the generic pre-indexing pass to avoid duplicate startup embedding.
        if getattr(self.args, "audit", False):
            return self._execute_requested_mode()

        return self._execute_requested_mode() if self._init_processing() else 1

    def _warn_web_mode_ignores_scan_flags(self) -> None:
        """Warn when scan-oriented flags are passed with --web UI-only mode."""
        ignored_flags: list[str] = []
        if getattr(self.args, "audit", False):
            ignored_flags.append("--audit")
        if getattr(self.args, "models", None):
            ignored_flags.append("--models")
        if getattr(self.args, "scan_model", None):
            ignored_flags.append("--scan-model")
        if float(getattr(self.args, "threshold", DEFAULT_ARGS["THRESHOLD"])) != float(DEFAULT_ARGS["THRESHOLD"]):
            ignored_flags.append("--threshold")
        if str(getattr(self.args, "vulns", DEFAULT_ARGS["VULNS"])) != str(DEFAULT_ARGS["VULNS"]):
            ignored_flags.append("--vulns")
        if getattr(self.args, "extensions", None):
            ignored_flags.append("--extensions")
        if ignored_flags:
            logger.warning(
                "Web mode serves the dashboard only; scan-related options are ignored: %s",
                ", ".join(ignored_flags),
            )
            
    def _init_arguments(self, args) -> Union[bool, None]:
        """
        Initialize and validate arguments
        
        Returns:
            None: For successful early termination cases (like --list-models)
            True: If arguments are valid and processing should continue
            False: If arguments are invalid and program should exit with error
        """
        # Parse command line arguments if not provided
        if args is None:
            if legacy_err := OasisScanner.removed_cli_flag_error():
                print(legacy_err, file=sys.stderr)
                sys.exit(2)
            parser = self.setup_argument_parser()
            self.args = parser.parse_args()
        else:
            self.args = args

        # Handle special cases that should terminate early
        if self.args.version:
            # Import here to avoid circular imports
            from .__init__ import __version__
            print(f"OASIS - Open Automated Security Intelligence Scanner v{__version__}")
            return None

        if getattr(self.args, "check_update", False):
            from .helpers.cli_update import print_check_update

            self._pending_exit_code = print_check_update()
            return None

        if getattr(self.args, "self_update", False):
            from .helpers.cli_update import run_self_update

            self._pending_exit_code = run_self_update()
            return None

        from .helpers.cli_update import maybe_emit_update_banner

        maybe_emit_update_banner(silent=bool(self.args.silent))

        if self.args.list_models:
            # Setup minimal logging without file creation
            setup_logging(debug=self.args.debug, silent=False, error_log_file=None)
            display_logo()
            return self._handle_list_models_and_exit()

        # Validate required argument combinations
        if self.args.silent and not self.args.models and not self.args.audit:
            return self._handle_argument_errors(
                "When using --silent mode, you must specify models with --models/-m or use --audit"
            )
        # Check for required input path for normal operation
        if not self.args.input_path:
            return self._handle_argument_errors("--input/-i is required")
        # Now setup full logging with appropriate paths
        self._setup_logging()

        validate_report_dashboard_formats()

        # Process output format (argparse usually supplies list via type=; support injected str)
        of_raw = self.args.output_format
        if isinstance(of_raw, list):
            self.args.output_format = of_raw
        elif isinstance(of_raw, str):
            try:
                self.args.output_format = OasisScanner._output_format_cli_type(of_raw)
            except argparse.ArgumentTypeError as exc:
                return self._handle_argument_errors(str(exc))
        else:
            return self._handle_argument_errors("Invalid --output-format / -of value")

        # Normalize embed-model input (argparse usually supplies list via type=; support injected str)
        em_raw = getattr(self.args, "embed_model", None)
        if not isinstance(em_raw, (list, tuple, str)) and em_raw is not None:
            return self._handle_argument_errors("Invalid --embed-model / -em value")

        try:
            self.args.embed_model, primary_embed_model = resolve_embed_models(em_raw)
            self.embed_models = list(self.args.embed_model)
            self.primary_embed_model = primary_embed_model
        except EmbedModelValueError as exc:
            return self._handle_argument_errors(str(exc))

        fail_on_raw = getattr(self.args, "fail_on", None)
        if fail_on_raw is not None:
            fail_on = normalize_severity(fail_on_raw)
            if fail_on is None:
                return self._handle_argument_errors(
                    "Invalid --fail-on value: expected one of critical, high, medium, low"
                )
            self.args.fail_on = fail_on
        self.chunk_size_is_manual = getattr(self.args, "chunk_size", None) is not None
        display_logo()
        return True

    def _init_ollama(self, ollama_url=None, check_embeddings=True):
        """
        Initialize Ollama and check connections

        Args:
            check_embeddings: Whether to check if embeddings are available
        Returns:
            True if Ollama is running and connected, False otherwise
        """
        # Initialize model backends: chat (scan/deep) and embedding, independently routed.
        # Embeddings follow the chat backend by default (--embed-* overrides win), so both
        # workloads can live on separate servers when explicitly configured.
        if ollama_url is None:
            ollama_url = self.args.ollama_url
        self.ollama_manager = create_model_manager(self.args, ollama_url=ollama_url)
        self.embed_model_manager = create_embed_model_manager(self.args, ollama_url=ollama_url)

        chat_target = str(
            getattr(self.ollama_manager, "api_url", None) or getattr(self.ollama_manager, "api_base", "") or ""
        )
        embed_target = str(
            getattr(self.embed_model_manager, "api_url", None) or getattr(self.embed_model_manager, "api_base", "") or ""
        )
        logger.info(
            f"{MODEL_EMOJIS['default']}Chat backend: {cli_bold(chat_target)} | "
            f"Embedding backend: {cli_bold(embed_target)} (independently routed)"
        )

        try:
            client_ready = self.ollama_manager.get_client() is not None
        except ConnectionError:
            client_ready = False
        if not client_ready:
            logger.error(
                "Chat backend is not reachable (%s). Please start it and try again.",
                chat_target or "unknown",
            )
            return False

        try:
            embed_client_ready = self.embed_model_manager.get_client() is not None
        except ConnectionError:
            embed_client_ready = False
        if not embed_client_ready:
            logger.error(
                "Embedding backend is not reachable (%s). Please start it and try again.",
                embed_target or "unknown",
            )
            return False

        if not check_embeddings:
            return True

        cli_emit_section_banner(
            logger, "🔌", "LLM backend & embed model", "connection, context length, chunk size, model availability"
        )

        # Check Ollama connection
        if not self.ollama_manager.check_connection():
            return False

        # Check embedding model availability
        embed_models = list(self.embed_models or [])
        primary_embed_model = self.primary_embed_model
        if not embed_models:
            embed_models, primary_embed_model = resolve_embed_models(getattr(self.args, "embed_model", None))
            self.embed_models = list(embed_models)
            self.primary_embed_model = primary_embed_model
        for embed_model in embed_models:
            if not self.embed_model_manager.ensure_model_available(embed_model):
                logger.error(
                    "Model %r not available on the embedding backend (%s) — aborting.",
                    embed_model,
                    embed_target or "unknown",
                )
                return False

        report_model = getattr(self.args, "report_model", None)
        if report_model and not self.ollama_manager.ensure_model_available(report_model):
            return False

        # Apply the class chunk-size strategy (documented above ``_resolve_chunk_size_fallback``).
        self.args.chunk_size = self._resolve_effective_chunk_size_for_model(
            primary_embed_model,
            configured_chunk_size=getattr(self.args, "chunk_size", None),
            chunk_size_is_manual=bool(getattr(self, "chunk_size_is_manual", False)),
        )
        if self.chunk_size_is_manual:
            logger.info(f"Using manual chunk size: {self.args.chunk_size}")

        return True

    def _init_processing(self):
        """
        Initialize embedding manager and process input files

        Returns:
            True if processing is successful, False otherwise
        """
        cli_emit_section_banner(
            logger, "📂", "Source index & embeddings", "parse tree, cache, vectorize new files"
        )

        # Initialize embedding manager (embedding backend, independently routed)
        self.embedding_manager = EmbeddingManager(self.args, self.embed_model_manager)
        self.report.embed_model = getattr(self.embedding_manager, "embedding_model", None)
        self.report.set_executive_summary_models(
            embedding_model=getattr(self.embedding_manager, "embedding_model", None)
        )
        self.valid_input_files = self.embedding_manager.process_input_files(self.args)
        return self.valid_input_files

    def _execute_requested_mode(self):
        """
        Execute requested analysis mode

        Returns:
            Exit code (0 for success, 1 for failure)
        """
        # Get vulnerability mapping for all modes
        vuln_mapping = get_vulnerability_mapping()

        # Determine and execute appropriate mode
        if self.args.audit:
            result = self.handle_audit_mode(vuln_mapping)
            return 0 if result else 1

        # Analysis mode
        return self._run_analysis_mode(vuln_mapping)

    def _run_analysis_mode(self, vuln_mapping):
        """
        Run security analysis with selected models

        Args:
            vuln_mapping: Vulnerability mapping
        """
        # Get available models
        available_models = self.ollama_manager.get_available_models()
        if not available_models:
            logger.error("No models available. Please check the LLM backend configuration (--provider / --api-base / --ollama-url).")
            return 1

        # Get selected models (either from args or interactive selection)
        selected_model_data = self.ollama_manager.select_analysis_models(self.args, available_models)
        if not selected_model_data:
            return 1
        
        # Extract the scan model and main models
        scan_model = selected_model_data['scan_model']
        main_models = selected_model_data['main_models']
        
        if not scan_model:
            logger.error("No scan model was selected.")
            return 1
            
        if isinstance(scan_model, list):
            scan_model_name = scan_model[0] if scan_model else None
        else:
            scan_model_name = scan_model

        if not scan_model_name:
            logger.error("No scan model was selected.")
            return 1

        if not main_models:
            logger.warning("No main models were selected, using scan model for deep analysis as well")
            main_models = [scan_model_name]
        
        # Store the scan model in the arguments
        self.args.scan_model = scan_model_name

        cli_emit_section_banner(
            logger, "🤖", "LLM selection", "scan model, deep model(s), thinking flags"
        )

        if not self._log_chat_model_contexts(
            [scan_model_name, *main_models, getattr(self.args, "report_model", None)]
        ):
            return 1

        # Log model selection information
        display_scan_model = self.ollama_manager.get_model_display_name(scan_model_name)
        display_main_models = ", ".join([self.ollama_manager.get_model_display_name(m) for m in main_models])
        if len(main_models) == 1 and scan_model_name == main_models[0]:
            logger.info(
                f"{MODEL_EMOJIS['default']}Using '{cli_bold(display_scan_model)}' for both scanning and deep analysis"
            )
        else:
            logger.info(
                f"{MODEL_EMOJIS['default']}Using '{cli_bold(display_scan_model)}' for scanning and "
                f"{cli_bold(display_main_models)} for deep analysis"
            )

        self.ollama_manager.configure_analysis_model_thinking(
            scan_model=scan_model_name,
            main_models=main_models,
            scan_model_thinking=self.args.small_model_thinking,
            main_model_thinking=self.args.model_thinking
        )
        if scan_model_name in main_models and self.args.small_model_thinking != self.args.model_thinking:
            logger.warning(
                "Scan and deep analysis share the same model; applying deep analysis thinking setting for that model."
            )
        logger.info(
            f"{MODEL_EMOJIS['default']}Model thinking: scan={self.args.small_model_thinking}, deep={self.args.model_thinking}"
        )

        # Create the report directories for all main models
        self.report.models = main_models
        self.report.create_report_directories(
            self.args.input_path,
            models=main_models,
            project_name=getattr(self.args, "project_name", None),
        )
        self.args.run_id = getattr(self.report, "output_dir_name", None)
        self._configure_run_error_logging()

        # Run analysis with all main models
        result = self.run_analysis_mode(main_models, [scan_model_name], vuln_mapping)
        if not result:
            return 1

        # Suppression registry hooks: candidate list + end-of-run summary
        if getattr(self.args, "write_suppression_candidates", False):
            try:
                candidates_count = write_suppression_candidates(Path(self.report.output_dir))
                logger.info("Suppression candidates: %d finding(s) listed", candidates_count)
            except OSError as exc:
                logger.warning("Suppression candidates generation failed: %s", exc)

        registry = getattr(self.report, "suppressed_registry", None)
        if registry:
            suppressed_count = count_suppressed_findings(Path(self.report.output_dir), registry)
            if suppressed_count:
                logger.info(
                    "Suppressed findings in this run: %d (exported with SARIF suppressions)",
                    suppressed_count,
                )

        # Consolidated multi-model report (issue #60): merge per-model findings
        # across the run and synthesize a narrative with the report model.
        if getattr(self.args, "report_model", None):
            try:
                consolidated_doc = write_consolidated_report(
                    Path(self.report.output_dir),
                    source_models=main_models,
                    backend=self.ollama_manager,
                    report_model=self.args.report_model,
                    language=getattr(self.args, "language", "en"),
                )
            except OSError as exc:
                logger.warning("Consolidated report generation failed: %s", exc)
            else:
                if consolidated_doc:
                    consolidated_counts = consolidated_doc.get("counts") or {}
                    logger.info(
                        "Consolidated report: %s group(s) across %s model(s) "
                        "(all=%s several=%s single=%s)",
                        consolidated_counts.get("total_groups"),
                        len(main_models),
                        consolidated_counts.get("confirmed_by_all"),
                        consolidated_counts.get("confirmed_by_several"),
                        consolidated_counts.get("single_model"),
                    )

        # Baseline diff report (when requested) — written before the CI gate so
        # an exit-3 threshold run still produces the diff artifacts.
        diff_against = getattr(self.args, "diff_against", None)
        if diff_against:
            try:
                diff_doc = write_diff_artifacts(Path(self.report.output_dir), Path(diff_against))
            except OSError as exc:
                logger.warning("Diff report generation failed: %s", exc)
            else:
                if diff_doc:
                    counts = diff_doc.get("counts") or {}
                    logger.info(
                        "Scan diff vs baseline: new=%s fixed=%s persistent=%s severity_changes=%s",
                        counts.get("new", 0),
                        counts.get("fixed", 0),
                        counts.get("persistent", 0),
                        counts.get("severity_changes", 0),
                    )

        # CI gate: exit non-zero when findings meet the severity threshold
        if getattr(self.args, "fail_on", None):
            gate = evaluate_fail_on_gate(self.report.output_dir, self.args.fail_on)
            log_fail_on_gate(gate)
            if gate.get("tripped"):
                return EXIT_FINDINGS_ABOVE_THRESHOLD

        # Output cache file location
        logger.info(f"\nCache file: {self.embedding_manager.cache_file}")
        return 0
        
    def _save_cache_on_exit(self):
        """
        Save cache when exiting due to interruption

        Args:
            None
        """
        try:
            if hasattr(self, 'embedding_manager') and self.embedding_manager:
                self.embedding_manager.save_cache()
                logger.info("Cache saved successfully.")
        except Exception:
            logger.error("Failed to save cache on interruption.")

    def _setup_logging(self):
        """
        Configure logging based on arguments

        Args:
            None
        """
        # Base logging initialization (console behavior, levels).
        # Run-specific error file logging is configured once report output_dir is known.
        setup_logging(debug=self.args.debug, silent=self.args.silent, error_log_file=None)

    def _configure_run_error_logging(self):
        """
        Configure run-specific error log file in security_reports/<run>/logs.
        """
        if not hasattr(self, "report") or not getattr(self.report, "output_dir", None):
            return

        logs_dir = self.report.output_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        run_id = getattr(self.report, "output_dir_name", generate_timestamp(for_file=True))
        log_file = logs_dir / f"oasis_errors_{run_id}.log"
        setup_logging(debug=self.args.debug, silent=self.args.silent, error_log_file=log_file)

    def _handle_argument_errors(self, arg0):
        setup_logging(debug=self.args.debug, silent=False, error_log_file=None)
        logger.error(arg0)
        return False


    def _handle_list_models_and_exit(self):
        """
        Handle --list-models option and return appropriate value for early termination
        
        Returns:
            None: Successfully listed models, program should exit with success code
            False: Error occurred, program should exit with error code
        """
        try:
            if not self._init_ollama(self.args.ollama_url, check_embeddings=False):
                logger.error(
                    "Cannot reach the LLM backend; check --provider / --api-base / --ollama-url and that the server is running."
                )
                return False

            logger.info("🔎 Querying available models from the LLM backend...")
            
            # Display formatted list of models
            available_models = self.ollama_manager.get_available_models(show_formatted=True)
            
            if not available_models:
                logger.error("No models available. Please check your LLM backend configuration.")
            
            # Indicate special case handling was successful
            return None  # Special return value to indicate early termination
        except Exception as e:
            return self._handle_model_list_error(e)
        
    def _handle_model_list_error(self, e):
        """
        Handle errors when listing models

        Args:
            e: Exception
        """
        logger.error(f"Error listing models: {str(e)}")
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("Full error:", exc_info=True)
        return False

def main():
    """
    Main entry point for the OASIS scanner

    Returns:
        Exit code (0 for success, 1 for failure)
    """
    scanner = OasisScanner()
    return scanner.run()

if __name__ == "__main__":
    sys.exit(main())