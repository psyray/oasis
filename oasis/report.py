import base64
import json
import logging
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup
import markdown
from markdown.extensions import Extension
from markdown.preprocessors import Preprocessor
from jinja2 import Environment, FileSystemLoader

# Import from configuration
from .config import REPORT, LANGUAGES
from .helpers.ui_i18n import (
    get_explain_analysis,
    get_explain_executive_summary,
    normalize_ui_lang,
    t as _report_t,
)

# Import from other modules
from .export import artifact_filename
from .export.vulnerability import write_vulnerability_artifacts
from .export.markdown_outputs import write_rendered_markdown_formats
from .export.writers import write_json_document, write_markdown_lines, write_utf8_text
from .schemas.analysis import (
    ChunkDeepAnalysis,
    FileReportEntry,
    VulnerabilityReportDocument,
    build_dashboard_stats,
    chunk_analysis_to_markdown,
)
from .schemas.audit_report import (
    AuditMetrics,
    AuditReportDocument,
    AuditVulnerabilitySection,
)
from .schemas.consolidated_report import ConsolidatedReportDocument

# Highest severity wins for consolidated group display (aligned with findings_dedupe ranking).
_CONSOLIDATED_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
from .tools import extract_clean_path, logger, sanitize_name, generate_timestamp
from .helpers.analysis_root_path import encode_analysis_root_for_storage
from .helpers.report_project import (
    log_input_path_project_naming_warnings,
    project_label_for_report_storage,
    project_slug_for_report_storage,
    validate_project_alias_for_cli,
)

# Package metadata (process constant; avoid lazy imports in hot paths)
from . import __version__ as oasis_version
from .helpers.langgraph_cli import langgraph_emit_report_delivery
from .helpers.dashboard import (
    EXEC_SUMMARY_EMBEDDING_TIER_ORDER,
    dashboard_reports_href,
    executive_summary_similarity_tier_id,
    preferred_detail_relative_path_and_format,
)
from .helpers.executive_summary import (
    build_executive_summary_html_view_model,
    executive_guidance_for_lang,
    executive_similarity_highlights_rows,
    executive_tier_definitions_payload,
)
from .helpers.report_jinja_filters import register_report_template_filters
from .helpers.progress import (
    SCAN_PROGRESS_EXTENDED_KEYS,
    SCAN_PROGRESS_NON_PARTIAL_STATUSES,
    SCAN_PROGRESS_STATUS_EXPLICIT,
    append_adaptive_subphases_markdown,
    append_pipeline_phases_markdown,
    notifier_vulnerability_counts,
    scan_progress_status_meta,
    scan_progress_tested_and_current,
    scan_progress_vulnerability_counts,
)


def progress_timestamp_iso() -> str:
    """UTC ISO-8601 timestamp used as incremental scan ``updated_at``.

    **Contract**

    - **Shape**: UTC with millisecond precision, ``Z`` suffix (never ``+00:00``). Built from
      :meth:`datetime.datetime.isoformat` + ``.replace("+00:00", "Z")``. Milliseconds reduce
      collisions when multiple updates occur within the same wall-clock second.
    - **Ordering**: for this shape, lexicographic string order matches chronological order.
      The dashboard (`DashboardApp.applyProgressPayload` in ``api.js``) compares incoming
      and previous ``updated_at`` strings without ``Date.parse`` to reject stale snapshots.
    - **Where written**: :func:`publish_incremental_summary` injects a default when callers
      omit ``updated_at``; final / milestone updates often pass ``updated_at=progress_timestamp_iso()``.

    If the format ever changes, update the client comparison (or switch both sides to a
    numeric epoch) so staleness detection stays correct.
    """
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _executive_unique_source_files_count(all_results: Dict[str, List[Dict]]) -> int:
    paths: set[str] = set()
    for rs in all_results.values():
        for r in rs:
            if fp := r.get("file_path"):
                paths.add(str(fp))
    return len(paths)


def executive_summary_progress_sidecar_path(json_path: Path) -> Path:
    """Sibling path for incremental scan progress JSON (does not replace canonical reports).

    Example: ``.../json/_executive_summary.json`` → ``.../json/_executive_summary.progress.json``.
    """
    return json_path.with_name(f"{json_path.stem}.progress{json_path.suffix}")


def is_executive_summary_progress_sidecar(path: Path) -> bool:
    """
    True for incremental progress sidecar files — not canonical vulnerability report JSON.

    Dashboard indexing must skip these so they are not opened as HTML/JSON reports.
    """
    return path.suffix.lower() == ".json" and path.stem.endswith(".progress")


class Report:
    """
    Class for generating security analysis reports in multiple formats

    Args:
        input_path: Path to the input file or directory
        output_format: List of output formats to generate
    """
    
    def __init__(self, input_path: str | Path, output_format: List[str], models: List[str] = None, 
                 current_model: str = None, language: str = 'en'):
        """
        Initialize the report generator
        
        Args:
            input_path: Path to the input file or directory
            output_format: List of output formats to generate
            models: List of models to generate reports for
            current_model: Current model being used
            language: Language code for reports (default: en)
        """
        if models is None:
            models = []

        # Initialize the report generator
        self.input_path = input_path
        self.output_format = output_format
        self.report_dirs = {}
        self.models = models
        self.current_model = current_model
        self.original_language = language
        normalized_language = str(language or "en").strip().lower()
        self.language_code = normalized_language.split("-", 1)[0].split("_", 1)[0] or "en"
        if self.language_code not in LANGUAGES:
            logger.warning(
                "Unsupported language code '%s' (normalized from %r); falling back to default language 'en'. Available languages: %s",
                self.language_code,
                self.original_language,
                ", ".join(sorted(LANGUAGES.keys())),
            )
            self.language_code = "en"
        self.language = LANGUAGES[self.language_code]
        self.progress_notifier = None
        self._notifying_progress = False
        self.embed_model: Optional[str] = None
        self._last_summary_results: Dict[str, List[Dict]] = {}
        self._last_summary_model_name: str = ""
        self._last_progress_payload: Dict[str, Any] = {}
        self._executive_summary_sidecar_write_failed = False
        self.executive_summary_scan_model: str = ""
        self.executive_summary_embedding_model: str = ""
        self.project: Optional[str] = None
        self.project_slug: Optional[str] = None
        # Suppressions registry (fingerprint → triage entry) loaded by OasisScanner when
        # --suppressions-file is provided; consumed by the SARIF export.
        self.suppressed_registry: Optional[Dict[str, Dict[str, str]]] = None
        self._initialize_project_metadata(input_path)


        # Configure the Jinja2 environment
        template_dir = Path(__file__).parent / 'templates'
        self.template_env = Environment(
            loader=FileSystemLoader(searchpath=str(template_dir)),
            autoescape=lambda template_name: bool(
                template_name
                and (
                    template_name.endswith(".html")
                    or template_name.endswith(".htm")
                    or template_name.endswith(".xml")
                    or template_name.endswith(".html.j2")
                    or template_name.endswith(".htm.j2")
                    or template_name.endswith(".xml.j2")
                )
            ),
        )
        register_report_template_filters(self.template_env)

        def _report_t(key, fallback=""):
            try:
                from .helpers.ui_i18n import t as _t
                return _t(key, None, fallback if fallback != "" else key)
            except (AttributeError, TypeError, ValueError):
                # Translation lookup must never break report rendering.
                return fallback if fallback != "" else key

        self.template_env.globals["t"] = _report_t
        self.template_env.globals["ui_lang_of"] = lambda doc=None: (
            str((doc or {}).get("language", "en")) if isinstance(doc, dict) else "en"
        )

    def _render_report_template(self, template_name: str, lang: object, **context) -> str:
        """Render a report Jinja template with the ambient UI language pinned.

        ``t()`` inside templates (including imported macros, which cannot see
        caller variables) resolves via a ContextVar, so concurrent renders in
        different languages stay isolated.
        """
        from .helpers.ui_i18n import reset_render_lang, set_render_lang
        template = self.template_env.get_template(template_name)
        token = set_render_lang(lang)
        try:
            return template.render(**context)
        finally:
            reset_render_lang(token)

    def set_progress_notifier(self, notifier) -> None:
        """Register an optional callback receiving real-time scan progress payloads."""
        self.progress_notifier = notifier

    def set_executive_summary_models(
        self,
        *,
        scan_model: Optional[str] = None,
        embedding_model: Optional[str] = None,
    ) -> None:
        """Persist model metadata used by executive-summary rendering."""
        if scan_model is not None:
            self.executive_summary_scan_model = str(scan_model or "")
        if embedding_model is not None:
            self.executive_summary_embedding_model = str(embedding_model or "")

    def mark_progress_aborted(self) -> None:
        """Publish an aborted progress snapshot after a user interruption.

        This method intentionally reuses ``generate_executive_summary`` so the
        persisted summary and notifier payload stay aligned.
        """
        if not self._last_progress_payload:
            return

        progress = dict(self._last_progress_payload)
        progress["status"] = "aborted"
        # Fresh timestamp so dashboard readers / Socket.IO dedupe see a new snapshot (status-only changes).
        progress["updated_at"] = progress_timestamp_iso()

        self.generate_executive_summary(
            self._last_summary_results,
            self._last_summary_model_name or self.current_model or "",
            progress=progress,
        )

    def ensure_directory(self, directory: Path) -> None:
        """
        Ensure directory exists

        Args:
            directory: Path to the directory
        """
        directory.mkdir(parents=True, exist_ok=True)
    
    def create_report_directories(
        self,
        input_path: str | Path,
        sub_dir: str = None,
        models: List[str] = None,
        project_name: str | None = None,
    ) -> Dict[str, Path]:
        """
        Create format-specific directories for reports
        
        Args:
            input_path: Path to the input file or directory
            sub_dir: Optional subdirectory name
            project_name: Optional explicit project alias overriding the -i derived name
            
        Returns:
            Dictionary of format-specific directory paths
        """
        if isinstance(input_path, str):
            input_path = Path(input_path)

        clean = extract_clean_path(input_path)
        clean_path = clean if isinstance(clean, Path) else Path(clean)
        log_input_path_project_naming_warnings(logger, clean_path)

        self.output_base_dir = input_path.resolve().parent / REPORT['OUTPUT_DIR']
        self.output_dir = self.get_output_directory(
            input_path,
            self.output_base_dir,
            project_name=project_name,
        )
        self.ensure_directory(self.output_base_dir)

        base_dir = self.output_dir
        if sub_dir:
            base_dir = base_dir / sub_dir
            self.ensure_directory(base_dir)

        models_dir = []
        if models:
            for model in models:
                model_dir = sanitize_name(model)
                models_dir.append(model_dir)
                self.report_dirs[model_dir] = {}

        # Create format-specific directories with only the requested formats
        for fmt in self.output_format:
            if fmt in REPORT['OUTPUT_FORMATS'] and models_dir:
                for model_dir in models_dir:
                    self.report_dirs[model_dir][fmt] = base_dir / model_dir / fmt
                    self.ensure_directory(self.report_dirs[model_dir][fmt])
                    
                    # Create language.txt file in the report directory
                    lang_file = self.report_dirs[model_dir][fmt].parent / 'language.txt'
                    with open(lang_file, 'w', encoding='utf-8') as f:
                        f.write(self.language_code)

        return self.report_dirs
    
    def create_header(self, title: str, model_name: Optional[str] = None) -> List[str]:
        """
        Create a standard report header
        
        Args:
            title: Report title
            model_name: Optional model name to include
            
        Returns:
            List of header lines
        """
        _pl = normalize_ui_lang(getattr(self, "language_code", "en")) == "pl"
        _date_label = "Data" if _pl else "Date"
        header = [
            f"# {title}",
            f"\n{_date_label}: {generate_timestamp()}"
        ]
        
        if model_name:
            header.append(f"\nModel: {model_name}")
            
        return header
    
    def _results_to_file_entries(self, results: List[Dict]) -> List[FileReportEntry]:
        analysis_notes_max_len = 2000
        truncation_suffix = " [truncated]"
        entries: List[FileReportEntry] = []
        for result in results:
            chunk_models: List[ChunkDeepAnalysis] = []
            for raw in result.get("structured_chunks") or []:
                try:
                    if isinstance(raw, dict):
                        raw_copy = dict(raw)
                        notes = raw_copy.get("notes")
                        truncated = bool(raw_copy.get("truncated", False))
                        if isinstance(notes, str) and len(notes) > analysis_notes_max_len:
                            raw_copy["notes"] = (
                                notes[: analysis_notes_max_len - len(truncation_suffix)]
                                + truncation_suffix
                            )
                            truncated = True
                        raw_copy["truncated"] = truncated
                        chunk_models.append(ChunkDeepAnalysis.model_validate(raw_copy))
                    else:
                        chunk_models.append(ChunkDeepAnalysis.model_validate(raw))
                except Exception:
                    raw_str = str(raw)
                    truncated = False
                    if len(raw_str) > analysis_notes_max_len:
                        raw_str = (
                            raw_str[: analysis_notes_max_len - len(truncation_suffix)]
                            + truncation_suffix
                        )
                        truncated = True
                    chunk_models.append(
                        ChunkDeepAnalysis(findings=[], notes=raw_str, truncated=truncated)
                    )
            if not chunk_models and result.get("analysis"):
                analysis_str = str(result["analysis"])
                truncated = False
                if len(analysis_str) > analysis_notes_max_len:
                    analysis_str = (
                        analysis_str[: analysis_notes_max_len - len(truncation_suffix)]
                        + truncation_suffix
                    )
                    truncated = True
                chunk_models.append(
                    ChunkDeepAnalysis(findings=[], notes=analysis_str, truncated=truncated)
                )
            entries.append(
                FileReportEntry(
                    file_path=result.get("file_path", "Unknown file"),
                    similarity_score=float(result.get("similarity_score", 0.0)),
                    chunk_analyses=chunk_models,
                    error=result.get("error"),
                )
            )
        return entries

    def _stored_analysis_root_value(self, root: Optional[Path]) -> Optional[str]:
        """Persist scan root relative to ``security_reports`` when ``output_base_dir`` is set."""
        if root is None:
            return None
        resolved = Path(root).resolve()
        base = getattr(self, "output_base_dir", None)
        if base is None:
            return str(resolved)
        try:
            return encode_analysis_root_for_storage(resolved, Path(base))
        except (ValueError, OSError):
            return str(resolved)

    def _build_vulnerability_document(
        self, vulnerability: Dict, results: List[Dict], model_name: str
    ) -> VulnerabilityReportDocument:
        vuln_name = vulnerability["name"]
        file_entries = self._results_to_file_entries(results)
        stats = self._compute_document_stats(file_entries)
        root = (
            Path(self.input_path).resolve() if getattr(self, "input_path", None) else None
        )
        return VulnerabilityReportDocument(
            title=(
                f"Analiza bezpiecze\u0144stwa: {vuln_name}"
                if normalize_ui_lang(getattr(self, "language_code", "en")) == "pl"
                else f"{vuln_name} Security Analysis"
            ),
            generated_at=generate_timestamp(),
            model_name=model_name,
            language=self.language_code,
            vulnerability_name=vuln_name,
            vulnerability=dict(vulnerability),
            files=file_entries,
            stats=stats,
            analysis_root=self._stored_analysis_root_value(root),
            embed_model=self.embed_model,
            project=self.project,
        )

    @staticmethod
    def _compute_document_stats(file_entries: List[FileReportEntry]):
        """Single source of truth for dashboard statistics aggregation."""
        return build_dashboard_stats(file_entries)

    def _render_vulnerability_inner_html(
        self,
        doc: VulnerabilityReportDocument,
        preview_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        return self._render_report_template(
            "reports/vulnerability_from_json.html.j2",
            getattr(doc, "language", None) or getattr(self, "language_code", "en"),
            document=doc.model_dump(mode="json"),
            preview=preview_context or {},
        )

    def _render_vulnerability_markdown_export(self, doc: VulnerabilityReportDocument) -> str:
        return self._render_report_template(
            "reports/vulnerability_export.md.j2",
            getattr(doc, "language", None) or getattr(self, "language_code", "en"),
            document=doc.model_dump(mode="json"),
        )

    def _render_audit_inner_html(
        self,
        doc: AuditReportDocument,
        preview_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        payload = doc.model_dump(mode="json")
        payload["explain_analysis_html"] = markdown.markdown(
            str(payload.get("explain_analysis") or ""),
            extensions=["tables", "fenced_code", "codehilite"],
        )
        return self._render_report_template(
            "reports/audit_from_json.html.j2",
            (payload.get("language") if isinstance(payload, dict) else None)
            or getattr(self, "language_code", "en"),
            document=payload,
            preview=preview_context or {},
        )

    def _render_executive_summary_inner_html(
        self,
        payload: Dict[str, Any],
        preview_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        safe_payload = build_executive_summary_html_view_model(
            payload,
            self,
            preview_context=preview_context,
        )
        return self._render_report_template(
            "reports/executive_summary_from_json.html.j2",
            (safe_payload.get("language") if isinstance(safe_payload, dict) else None)
            or (payload.get("language") if isinstance(payload, dict) else None)
            or getattr(self, "language_code", "en"),
            payload=safe_payload,
            preview=preview_context or {},
        )

    def _render_consolidated_inner_html(
        self,
        doc: ConsolidatedReportDocument,
        preview_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        payload = doc.model_dump(mode="json")
        groups = payload.get("groups") or []
        model_count = len(payload.get("source_models") or [])
        buckets: Dict[str, List[Dict[str, Any]]] = {"all": [], "several": [], "single": []}
        for group in groups:
            severities = [str(s).strip().lower() for s in (group.get("severity_by_model") or {}).values()]
            best = max(severities, key=lambda s: _CONSOLIDATED_SEVERITY_RANK.get(s, 0), default="")
            group["worst_severity"] = best.capitalize() if best else "-"
            seen = len(group.get("confirming_models") or [])
            bucket = "all" if seen >= model_count else ("single" if seen == 1 else "several")
            buckets[bucket].append(group)
        payload["confirmed_by_all_models"] = buckets["all"]
        payload["confirmed_by_several_models"] = buckets["several"]
        payload["single_model_groups"] = buckets["single"]
        narrative = payload.get("narrative")
        if narrative:
            for key in ("priorities_markdown", "guidance_markdown"):
                narrative[f"{key.removesuffix('_markdown')}_html"] = markdown.markdown(
                    str(narrative.get(key) or ""),
                    extensions=["tables", "fenced_code"],
                )
        payload["narrative"] = narrative
        return self._render_report_template(
            "reports/consolidated_from_json.html.j2",
            (payload.get("language") if isinstance(payload, dict) else None)
            or getattr(self, "language_code", "en"),
            document=payload,
            preview=preview_context or {},
        )

    def render_report_html_from_json_payload(
        self,
        payload: Dict,
        *,
        preview_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Render report HTML directly from canonical JSON payload.
        """
        pc = preview_context or {}
        report_type = payload.get("report_type")
        if report_type == "vulnerability":
            doc = VulnerabilityReportDocument.model_validate(payload)
            # Keep JSON payload and template rendering aligned on one stats helper.
            doc.stats = self._compute_document_stats(doc.files)
            inner_html = self._render_vulnerability_inner_html(doc, pc)
            return self.render_template(inner_html)
        if report_type == "executive_summary":
            return self.render_template(self._render_executive_summary_inner_html(payload, pc))
        if report_type == "audit":
            doc = AuditReportDocument.model_validate(payload)
            inner_html = self._render_audit_inner_html(doc, pc)
            return self.render_template(inner_html)
        if report_type == "consolidated":
            doc = ConsolidatedReportDocument.model_validate(payload)
            inner_html = self._render_consolidated_inner_html(doc, pc)
            return self.render_template(inner_html)
        raise ValueError(f"Unsupported canonical report type: {report_type}")

    def generate_vulnerability_report(
        self, vulnerability: Dict, results: List[Dict], model_name: str
    ) -> Dict[str, Path]:
        """
        Generate vulnerability report: canonical JSON plus Jinja-derived HTML/PDF and optional MD export.
        """
        vuln_name = vulnerability["name"]
        safe_name = vuln_name.lower().replace(" ", "_")
        output_files = self.filter_output_files(safe_name)
        doc = self._build_vulnerability_document(vulnerability, results, model_name)

        logger.debug("--------------------------------")
        logger.debug(f"Generating Vulnerability report for {', '.join(self.output_format)}, please wait...")

        inner_html = self._render_vulnerability_inner_html(doc)
        rendered_html = self.render_template(inner_html)
        md_body = ""
        if "md" in output_files:
            md_body = self._render_vulnerability_markdown_export(doc)

        written = write_vulnerability_artifacts(
            output_files,
            doc,
            rendered_html=rendered_html,
            md_body=md_body,
            logger=logger,
            safe_name_for_logs=safe_name,
            tool_version=oasis_version,
            suppressions=getattr(self, "suppressed_registry", None),
        )
        if missing := [k for k, p in written.items() if p is None]:
            logger.warning(
                "Some vulnerability report artifacts failed for %s (formats: %s)",
                safe_name,
                ", ".join(missing),
            )
        return {k: p for k, p in written.items() if p is not None}
    
    def _generate_and_save_report(self, output_files, report_content, report_type: str = None):
        """
        Write report content and convert to all configured formats.

        Markdown is the internal master format for PDF/HTML generation. When
        ``md`` is not among the requested output formats, this method is a
        no-op; callers that emit JSON directly (e.g. audit reports) handle
        their own format.

        Args:
            output_files: Dictionary of output file paths
            report_content: List of report content lines
            report_type: Type of report (Vulnerability, Audit, Executive Summary)
        """
        logger.debug("--------------------------------")
        logger.debug(f"Generating {report_type} report for {', '.join(self.output_format)}, please wait...")

        markdown_file = output_files.get("md")
        if markdown_file is None:
            logger.debug(
                "Skipping markdown generation for %s: 'md' not in requested output formats",
                report_type,
            )
            return

        # Write markdown
        write_markdown_lines(markdown_file, report_content, logger)

        # Convert to PDF and HTML
        self.convert_to_all_formats(markdown_file)

    def report_generated(self, report_type: str = None, report_structure: bool = False):
        """
        Log that a report has been generated

        Args:
            report_type: Type of report (Vulnerability, Audit, Executive Summary)
            report_structure: Whether to display the report structure
        """
        langgraph_emit_report_delivery(logger, report_type, str(self.output_dir))
        
        # Show report structure
        if report_structure:
            self.display_report_structure()


    def generate_audit_report(self, analyzer_results: Dict[str, Dict], 
                            embedding_manager) -> Dict[str, Path]:
        """
        Generate audit report from analyzer results
        
        Args:
            analyzer_results: Results from EmbeddingAnalyzer
            embedding_manager: EmbeddingManager instance
            
        Returns:
            Dictionary of report file paths
        """
        output_files = self.filter_output_files("audit_report")
        doc = self._build_audit_document(analyzer_results, embedding_manager)
        report = self._audit_report_markdown_lines_from_document(doc)

        if "json" in output_files:
            write_json_document(output_files["json"], doc)

        self._generate_and_save_report(output_files, report, report_type='Audit')

        return output_files

    def _build_audit_document(
        self, analyzer_results: Dict[str, Dict], embedding_manager
    ) -> AuditReportDocument:
        summary = self._audit_metrics_summary(analyzer_results)
        embeddings_info = embedding_manager.get_embeddings_info()
        vuln_stats = list(analyzer_results.get("vulnerability_statistics") or [])
        analyses: Dict[str, AuditVulnerabilitySection] = {
            name: AuditVulnerabilitySection.model_validate(raw)
            for name, raw in analyzer_results.items()
            if name != "vulnerability_statistics" and isinstance(raw, dict)
        }
        lang_raw = getattr(self, "language_code", None)
        language = (
            str(lang_raw).strip().lower().split("-", 1)[0].split("_", 1)[0] or "en"
            if isinstance(lang_raw, str) and lang_raw.strip()
            else "en"
        )
        scan_root = (
            Path(self.input_path).resolve() if getattr(self, "input_path", None) else None
        )
        return AuditReportDocument(
            generated_at=generate_timestamp(),
            language=language,
            project=getattr(self, "project", None),
            oasis_version=oasis_version,
            embedding_model=str(embedding_manager.embedding_model),
            total_files_analyzed=int(embeddings_info.get("total_files", 0)),
            explain_analysis=get_explain_analysis(
                getattr(self, "language_code", "en")
            ),
            audit_metrics=AuditMetrics.model_validate(summary) if summary else None,
            vulnerability_statistics=vuln_stats,
            analyses=analyses,
            analysis_root=self._stored_analysis_root_value(scan_root),
        )

    def _audit_report_markdown_lines_from_document(self, doc: AuditReportDocument) -> List[str]:
        report: List[str] = [
            "# " + _report_t("audit_title", getattr(self, "language_code", "en"), "Embeddings Distribution Analysis Report"),
            f"\n{_report_t('report_date', getattr(self, 'language_code', 'en'), 'Date')}: {doc.generated_at}",
            f"\n{_report_t('exec_embedding_model', getattr(self, 'language_code', 'en'), 'Embedding model:')} {doc.embedding_model}",
            f"\n{_report_t('audit_total_files', getattr(self, 'language_code', 'en'), 'Total Files Analyzed:')} {doc.total_files_analyzed}",
            doc.explain_analysis,
            '<div class="page-break"></div>',
        ]
        am = doc.audit_metrics.model_dump(exclude_none=False) if doc.audit_metrics else {}
        self._extend_audit_metrics_summary(report, am, lang=getattr(self, "language_code", "en"))
        wrapper: Dict[str, Any] = {"vulnerability_statistics": list(doc.vulnerability_statistics)}
        self._extend_audit_vulnerability_statistics(report, wrapper, lang=getattr(self, "language_code", "en"))
        self._extend_audit_analysis_sections(report, doc.analyses)
        return report

    @staticmethod
    def _extend_audit_metrics_summary(report: List[str], summary_metrics: Dict[str, Any], lang: str = "en") -> None:
        if not summary_metrics:
            return

        def _as_int(metric_name: str, fallback: int = 0) -> int:
            return int(summary_metrics.get(metric_name, fallback) or 0)

        def _as_float(metric_name: str) -> float | None:
            raw_value = summary_metrics.get(metric_name)
            if raw_value is None:
                return None
            try:
                numeric = float(raw_value)
            except (TypeError, ValueError):
                return None
            return numeric if math.isfinite(numeric) else None

        def _append_score_row(rows: List[str], label: str, metric_name: str) -> None:
            score_value = _as_float(metric_name)
            if score_value is None:
                return
            rows.append(f"| {label} | {score_value:.3f} |")

        total_items = int(summary_metrics.get("total_items", summary_metrics.get("count", 0)) or 0)
        scored_items = int(summary_metrics.get("scored_items", summary_metrics.get("count", 0)) or 0)
        has_scores = bool(summary_metrics.get("has_scores", _as_int("count") > 0))
        if not has_scores:
            report.extend(
                [
                    "\n## " + _report_t("audit_metrics_summary", lang, "Audit Metrics Summary") + "\n",
                    "> " + _report_t("audit_no_metrics", lang, "No audit metrics are available (no scored items)."),
                    f"> {_report_t('audit_total_items', lang, 'Total items')}: {total_items}",
                    f"> {_report_t('audit_scored', lang, 'Scored items')}: {scored_items}",
                ]
            )
            return
        summary_rows = [
            "\n## " + _report_t("audit_metrics_summary", lang, "Audit Metrics Summary") + "\n",
            "| " + _report_t("audit_tbl_metric", lang, "Metric") + " | " + _report_t("audit_tbl_value", lang, "Value") + " |",
            "|--------|-------|",
            f"| {_report_t('audit_count', lang, 'Count')} | {_as_int('count')} |",
            f"| {_report_t('audit_total_items', lang, 'Total items')} | {total_items} |",
            f"| {_report_t('audit_scored', lang, 'Scored items')} | {scored_items} |",
        ]
        _append_score_row(summary_rows, _report_t("audit_avg", lang, "Average similarity"), "avg_score")
        _append_score_row(summary_rows, _report_t("audit_median", lang, "Median similarity"), "median_score")
        _append_score_row(summary_rows, _report_t("audit_max", lang, "Maximum similarity"), "max_score")
        _append_score_row(summary_rows, _report_t("audit_min", lang, "Minimum similarity"), "min_score")
        summary_rows.extend(
            [
                f"| {_report_t('audit_high_m', lang, 'High matches (>= 0.8)')} | {_as_int('high')} |",
                f"| {_report_t('audit_med_m', lang, 'Medium matches (>= 0.6 and < 0.8)')} | {_as_int('medium')} |",
                f"| {_report_t('audit_low_m', lang, 'Low matches (>= 0.4 and < 0.6)')} | {_as_int('low')} |",
            ]
        )
        report.extend(summary_rows)

    @staticmethod
    def _extend_audit_vulnerability_statistics(
        report: List[str], analyzer_results: Dict[str, Dict], lang: str = "en"
    ) -> None:
        vuln_stats = analyzer_results.get("vulnerability_statistics", [])
        if not vuln_stats:
            return
        report.extend(
            [
                "\n## " + _report_t("audit_vuln_stats", lang, "Vulnerability Statistics") + "\n",
                "| " + _report_t("md_vuln_type", lang, "Vulnerability Type") + " | " + _report_t("audit_tbl_total", lang, "Total") + " | " + _report_t("severity_high", lang, "High") + " | " + _report_t("severity_medium", lang, "Medium") + " | " + _report_t("severity_low", lang, "Low") + " |",
                "|-------------------|-------|------|--------|-----|",
            ]
        )
        for stat in vuln_stats:
            if stat.get("is_total", False):
                report.append(
                    f"| **{stat['name']}** | **{stat['total']}** | **{stat['high']}** | **{stat['medium']}** | **{stat['low']}** |"
                )
                continue
            report.append(
                f"| {stat['name']} | {stat['total']} | {stat['high']} | {stat['medium']} | {stat['low']} |"
            )

    def _extend_audit_analysis_sections(
        self, report: List[str], analyses: Dict[str, AuditVulnerabilitySection]
    ) -> None:
        report.append("\n## " + _report_t("audit_analysis_results", getattr(self, "language_code", "en"), "Analysis Results") + "\n")
        for section_index, (vuln_name, section) in enumerate(analyses.items()):
            if section_index > 0:
                report.append("\n<div class=\"page-break\"></div>\n")
            self._extend_audit_vulnerability_result_section(report, vuln_name, section, lang=getattr(self, "language_code", "en"))

    @staticmethod
    def _extend_audit_vulnerability_result_section(
        report: List[str], vuln_name: str, section: AuditVulnerabilitySection, lang: str = "en"
    ) -> None:
        report.extend(
            [
                f"### {vuln_name}",
                "#### " + _report_t("audit_threshold_analysis", lang, "Threshold Analysis"),
                "| " + _report_t("audit_tbl_threshold", lang, "Threshold") + " | " + _report_t("audit_tbl_matching", lang, "Matching Items") + " | " + _report_t("audit_tbl_percentage", lang, "Percentage") + " |",
                "|-----------|----------------|------------|",
            ]
        )
        report.extend(
            f"| {row.threshold:.1f} | {row.matching_items} | {row.percentage:.1f}% |"
            for row in section.threshold_analysis
        )
        report.extend(
            [
                "\n#### " + _report_t("audit_top", lang, "Top Matches"),
                "| " + _report_t("audit_tbl_score", lang, "Score") + " | " + _report_t("audit_tbl_item", lang, "Item") + " |",
                "|-------|------|",
            ]
        )
        report.extend(
            f"| {result.similarity_score:.3f} | {result.item_id} |"
            for result in section.results[:10]
        )
        stats = section.statistics
        report.extend(
            [
                "\n#### " + _report_t("report_statistics", lang, "Statistics"),
                f"- **{_report_t('audit_avg', lang, 'Average similarity')}**: {stats.avg_score:.3f}",
                f"- **{_report_t('audit_median', lang, 'Median similarity')}**: {stats.median_score:.3f}",
                f"- **{_report_t('audit_max', lang, 'Maximum similarity')}**: {stats.max_score:.3f}",
                f"- **{_report_t('audit_min', lang, 'Minimum similarity')}**: {stats.min_score:.3f}",
            ]
        )

    @staticmethod
    def _audit_metrics_summary(analyzer_results: Dict[str, Dict]) -> Dict[str, Any]:
        """
        Build one comparable metrics summary from audit analyzer results.
        """
        def _as_float_score(value: Any) -> float | None:
            try:
                numeric = float(value)
            except (TypeError, ValueError):
                return None
            return numeric if math.isfinite(numeric) else None

        total_row = next(
            (
                row
                for row in analyzer_results.get("vulnerability_statistics", [])
                or []
                if row.get("is_total")
            ),
            None,
        )
        if total_row is None:
            return {}

        all_scores: List[float] = []
        for vuln_name, data in analyzer_results.items():
            if vuln_name == "vulnerability_statistics":
                continue
            if not isinstance(data, dict):
                continue
            for result in data.get("results", []) or []:
                score = _as_float_score(result.get("similarity_score"))
                if score is not None:
                    all_scores.append(score)

        if not all_scores:
            total_items = int(total_row.get("total", 0) or 0)
            return {
                "count": 0,
                "has_scores": False,
                "total_items": total_items,
                "scored_items": 0,
                "avg_score": 0.0,
                "median_score": 0.0,
                "max_score": 0.0,
                "min_score": 0.0,
                "high": int(total_row.get("high", 0) or 0),
                "medium": int(total_row.get("medium", 0) or 0),
                "low": int(total_row.get("low", 0) or 0),
            }

        scores_sorted = sorted(all_scores)
        mid = len(scores_sorted) // 2
        if len(scores_sorted) % 2 == 0:
            median = (scores_sorted[mid - 1] + scores_sorted[mid]) / 2
        else:
            median = scores_sorted[mid]

        total_items = int(total_row.get("total", len(all_scores)) or 0)
        scored_items = len(all_scores)
        return {
            "count": scored_items,
            "has_scores": True,
            "total_items": total_items,
            "scored_items": scored_items,
            "avg_score": float(sum(all_scores) / len(all_scores)),
            "median_score": float(median),
            "max_score": float(max(all_scores)),
            "min_score": float(min(all_scores)),
            "high": int(total_row.get("high", 0) or 0),
            "medium": int(total_row.get("medium", 0) or 0),
            "low": int(total_row.get("low", 0) or 0),
        }

    def _executive_summary_similarity_groups(
        self, all_results: Dict[str, List[Dict]]
    ) -> Dict[str, List[Dict[str, Any]]]:
        groups: Dict[str, List[Dict[str, Any]]] = {
            tier_id: [] for tier_id, _ in EXEC_SUMMARY_EMBEDDING_TIER_ORDER
        }
        for vuln_type, results in all_results.items():
            for result in results:
                score = result["similarity_score"]
                tier = executive_summary_similarity_tier_id(score)
                if tier not in groups:
                    continue
                groups[tier].append(
                    {
                        "vuln_type": vuln_type,
                        "file_path": result["file_path"],
                        "score": score,
                    }
                )
        return groups

    @staticmethod
    def _extend_executive_summary_vulnerability_table(
        report: List[str], all_results: Dict[str, List[Dict]], lang: str = "en"
    ) -> None:
        vulnerability_count = {vt: len(rs) for vt, rs in all_results.items()}
        report.extend(
            [
                "\n## " + _report_t("exec_vuln_summary", lang, "Vulnerability Summary"),
                "| " + _report_t("md_vuln_type", lang, "Vulnerability Type") + " | " + _report_t("md_files_analyzed", lang, "Files Analyzed") + " |",
                "|-------------------|----------------|",
            ]
        )
        report.extend(f"| {vuln_type} | {count} |" for vuln_type, count in vulnerability_count.items())

    def _extend_executive_summary_similarity_sections(
        self, report: List[str], similarity_groups: Dict[str, List[Dict[str, Any]]]
    ) -> None:
        for tier_id, tier_title in EXEC_SUMMARY_EMBEDDING_TIER_ORDER:
            findings = similarity_groups.get(tier_id) or []
            if not findings:
                continue
            report.extend(
                [
                    f"\n## {tier_title} — {len(findings)} {_report_t('md_matches', getattr(self, 'language_code', 'en'), 'matches')}",
                    "| " + _report_t("md_vuln_type", getattr(self, "language_code", "en"), "Vulnerability Type") + " | " + _report_t("tbl_file", getattr(self, "language_code", "en"), "File") + " | " + _report_t("tbl_similarity", getattr(self, "language_code", "en"), "Similarity") + " | " + _report_t("md_report_link", getattr(self, "language_code", "en"), "Report Link") + " |",
                    "|-------------------|------|------------|--------------|",
                ]
            )
            for finding in sorted(findings, key=lambda x: x["score"], reverse=True):
                stem = finding["vuln_type"].lower().replace(" ", "_")
                rel_path, _fmt = preferred_detail_relative_path_and_format(self, stem)
                href = dashboard_reports_href(rel_path)
                report.append(
                    f"| {finding['vuln_type']} | `{finding['file_path']}` | {finding['score']:.2f} | "
                    f"[Details]({href}) |"
                )

    def _get_executive_summary_model_names(self, model_name: object) -> tuple[str, str, str]:
        """Return normalized (deep, small, embedding) model names."""
        deep_model_name = str(model_name).strip()
        scan_model_name = str(getattr(self, "executive_summary_scan_model", "") or "").strip()
        embedding_model_name = str(getattr(self, "executive_summary_embedding_model", "") or "").strip()
        return deep_model_name, scan_model_name, embedding_model_name

    def _executive_summary_canonical_json_path(self, output_files: Dict[str, Path]) -> Optional[Path]:
        """``model_dir/json/_executive_summary.json`` for json-only and md-based layouts.

        JSON-only runs carry the json artifact in ``output_files`` directly; MD-based
        runs derive the path from the MD location (``model_dir/md/…``).
        """
        json_output = output_files.get("json")
        if json_output is not None:
            return Path(json_output)
        md_path = output_files.get("md")
        if md_path is None:
            return None
        if md_path.parent.name.lower() != "md":
            logger.warning(
                "Executive MD path not under a ``md`` folder (%s); skipping canonical JSON write",
                md_path,
            )
            return None
        model_dir = md_path.parent.parent
        return model_dir / "json" / artifact_filename("_executive_summary", "json")

    def _build_executive_summary_json_document(
        self,
        all_results: Dict[str, List[Dict]],
        model_name: str,
        deep_model_name: str,
        scan_model_name: str,
        embedding_model_name: str,
        similarity_groups: Dict[str, List[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """Structured canonical payload for dashboard/API (in addition to rendered Markdown)."""
        vuln_summary = {vt: len(rs) for vt, rs in all_results.items()}
        tier_counts = {
            tier_id: len(similarity_groups.get(tier_id) or [])
            for tier_id, _ in EXEC_SUMMARY_EMBEDDING_TIER_ORDER
        }
        deep_model = str(deep_model_name or "").strip()
        primary_model = deep_model or str(model_name or "").strip()
        exec_scan_root = (
            Path(self.input_path).resolve() if getattr(self, "input_path", None) else None
        )
        comparisons_total = sum(len(rs) for rs in all_results.values())
        return {
            "report_type": "executive_summary",
            "schema_version": 2,
            "model_name": primary_model,
            "deep_model": deep_model,
            "small_model": scan_model_name,
            "embedding_model": embedding_model_name,
            "title": _report_t("title_exec_summary", getattr(self, "language_code", "en"), "Executive Summary"),
            "generated_at": progress_timestamp_iso(),
            "oasis_version": oasis_version,
            "vulnerability_summary": vuln_summary,
            "similarity_tier_counts": tier_counts,
            "project": getattr(self, "project", None),
            "analysis_root": self._stored_analysis_root_value(exec_scan_root),
            "overview": {
                "vulnerability_types_count": len(all_results),
                "embedding_comparisons_total": comparisons_total,
                "unique_source_files": _executive_unique_source_files_count(all_results),
            },
            "language": normalize_ui_lang(getattr(self, "language_code", "en")),
            "guidance_id": self._executive_guidance_id(),
            "guidance_markdown": self._executive_guidance_markdown(),
            "tier_definitions": executive_tier_definitions_payload(),
            "similarity_highlights": executive_similarity_highlights_rows(similarity_groups),
        }

    def _executive_guidance_id(self) -> str:
        return executive_guidance_for_lang(
            getattr(self, "language_code", "en")
        )[0]

    def _executive_guidance_markdown(self) -> str:
        return executive_guidance_for_lang(
            getattr(self, "language_code", "en")
        )[1]

    def _persist_executive_summary_canonical_json(
        self,
        *,
        canonical_json_path: Path,
        all_results: Dict[str, List[Dict]],
        model_name: str,
        deep_model_name: str,
        scan_model_name: str,
        embedding_model_name: str,
        similarity_groups: Dict[str, List[Dict[str, Any]]],
        progress: Optional[Dict[str, Any]],
    ) -> None:
        try:
            self.ensure_directory(canonical_json_path.parent)
            exec_doc = self._build_executive_summary_json_document(
                all_results,
                model_name,
                deep_model_name,
                scan_model_name,
                embedding_model_name,
                similarity_groups,
            )
            if progress:
                exec_doc["progress"] = dict(self._last_progress_payload or {})
            write_utf8_text(
                canonical_json_path,
                json.dumps(exec_doc, indent=2, ensure_ascii=False),
            )
        except Exception:
            logger.warning("Failed to write canonical executive summary JSON", exc_info=True)

    def _persist_executive_summary_progress_sidecar(
        self,
        *,
        canonical_json_path: Path,
        progress: Dict[str, Any],
        model_name: str,
        deep_model_name: str,
        scan_model_name: str,
        embedding_model_name: str,
    ) -> None:
        try:
            progress_path = executive_summary_progress_sidecar_path(canonical_json_path)
            # Compatibility: keep legacy `model` as primary deep-model field for existing
            # consumers; newer readers can use explicit `deep_model`/`small_model`/`embedding_model`.
            prog_root = (
                Path(self.input_path).resolve()
                if getattr(self, "input_path", None)
                else None
            )
            doc = {
                "report_type": "executive_summary",
                "model": model_name,
                "deep_model": deep_model_name,
                "small_model": scan_model_name,
                "embedding_model": embedding_model_name,
                "progress": dict(self._last_progress_payload),
                "generated_at": progress_timestamp_iso(),
                "oasis_version": oasis_version,
                "project": getattr(self, "project", None),
                "analysis_root": self._stored_analysis_root_value(prog_root),
            }
            write_utf8_text(
                progress_path,
                json.dumps(doc, indent=2, ensure_ascii=False),
            )
        except Exception:
            if not self._executive_summary_sidecar_write_failed:
                self._executive_summary_sidecar_write_failed = True
                logger.warning(
                    "Failed to write executive summary progress sidecar JSON "
                    "(subsequent failures will be logged at debug level only)",
                    exc_info=True,
                )
            else:
                logger.debug(
                    "Failed to write executive summary progress sidecar JSON",
                    exc_info=True,
                )

    def generate_executive_summary(
        self,
        all_results: Dict[str, List[Dict]],
        model_name: str,
        progress: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Path]:
        """Generate executive summary markdown, canonical JSON, and optional progress sidecar."""
        output_files = self.filter_output_files("_executive_summary")
        self._last_summary_results = dict(all_results or {})
        self._last_summary_model_name = str(model_name or "")

        report = self.create_header(_report_t("title_exec_summary", getattr(self, "language_code", "en"), "Executive Summary"), model_name)
        explain_body = get_explain_executive_summary(
            getattr(self, "language_code", "en")
        ).strip()
        report.extend([
            "\n## " + _report_t("md_overview", getattr(self, "language_code", "en"), "Overview"),
            "\n" + _report_t("md_analyzed_types", getattr(self, "language_code", "en"), "Analyzed {n} vulnerability types across the codebase.").replace("{n}", str(len(all_results))),
            "\n## " + _report_t("md_how_to_read", getattr(self, "language_code", "en"), "How to read this executive summary"),
            f"\n{explain_body}",
        ])
        deep_model_name, scan_model_name, embedding_model_name = self._get_executive_summary_model_names(
            model_name
        )
        report.extend(
            [
                "\n## " + _report_t("exec_models_used", getattr(self, "language_code", "en"), "Models Used"),
                f"- {_report_t('exec_deep_model', getattr(self, 'language_code', 'en'), 'Deep model:')} {deep_model_name or 'N/A'}",
                f"- {_report_t('exec_small_model', getattr(self, 'language_code', 'en'), 'Small model:')} {scan_model_name or 'N/A'}",
                f"- {_report_t('exec_embedding_model', getattr(self, 'language_code', 'en'), 'Embedding model:')} {embedding_model_name or 'N/A'}",
            ]
        )

        if progress:
            self._append_scan_progress_section(progress, report)

        self._extend_executive_summary_vulnerability_table(report, all_results, lang=getattr(self, "language_code", "en"))
        similarity_groups = self._executive_summary_similarity_groups(all_results)
        self._extend_executive_summary_similarity_sections(report, similarity_groups)

        self._generate_and_save_report(output_files, report, report_type='Executive Summary')

        canonical_json_path = self._executive_summary_canonical_json_path(output_files)
        if canonical_json_path is not None:
            self._persist_executive_summary_canonical_json(
                canonical_json_path=canonical_json_path,
                all_results=all_results,
                model_name=model_name,
                deep_model_name=deep_model_name,
                scan_model_name=scan_model_name,
                embedding_model_name=embedding_model_name,
                similarity_groups=similarity_groups,
                progress=progress,
            )

        if progress and canonical_json_path:
            self._persist_executive_summary_progress_sidecar(
                canonical_json_path=canonical_json_path,
                progress=progress,
                model_name=model_name,
                deep_model_name=deep_model_name,
                scan_model_name=scan_model_name,
                embedding_model_name=embedding_model_name,
            )

        notifier = getattr(self, "progress_notifier", None)
        if progress and callable(notifier):
            self._notify_progress_update(progress=progress, model_name=model_name, notifier=notifier)

        return output_files

    def _append_scan_progress_section(self, progress, report):
        completed, total = scan_progress_vulnerability_counts(progress)
        is_partial, status_key, status_label = scan_progress_status_meta(progress)
        tested_vulnerabilities, current_vulnerability = scan_progress_tested_and_current(progress)

        report.extend(
            [
                "\n## " + _report_t("md_scan_progress", getattr(self, "language_code", "en"), "Scan Progress"),
                "| " + _report_t("md_status", getattr(self, "language_code", "en"), "Status") + " | " + _report_t("md_completed_vulns", getattr(self, "language_code", "en"), "Completed vulnerabilities") + " |",
                "|--------|----------------------------|",
                f"| {status_label} | {completed}/{total} |",
            ]
        )
        if current_vulnerability:
            report.append(f"- {_report_t('md_current_vuln', getattr(self, 'language_code', 'en'), 'Current vulnerability')}: {current_vulnerability}")
        if tested_vulnerabilities:
            report.append("- " + _report_t("md_tested_vulns", getattr(self, "language_code", "en"), "Tested vulnerabilities") + ": " + ", ".join(tested_vulnerabilities))

        append_pipeline_phases_markdown(report, progress.get("phases"))
        append_adaptive_subphases_markdown(report, progress.get("adaptive_subphases"))

        payload: Dict[str, Any] = {
            "completed_vulnerabilities": completed,
            "total_vulnerabilities": total,
            "is_partial": is_partial,
            "status": status_key,
            "current_vulnerability": current_vulnerability,
            "tested_vulnerabilities": tested_vulnerabilities,
        }
        for key in SCAN_PROGRESS_EXTENDED_KEYS:
            if key in progress:
                payload[key] = progress[key]
        self._last_progress_payload = payload

    def _build_progress_notifier_payload(
        self, progress: Dict[str, Any], model_name: str
    ) -> Dict[str, Any]:
        """Normalize scan progress fields for realtime notifier callbacks."""
        fallback_total = (
            (self._last_progress_payload or {}).get("total_vulnerabilities")
            if hasattr(self, "_last_progress_payload")
            else None
        )
        completed, total = notifier_vulnerability_counts(
            progress, fallback_total=fallback_total
        )

        out: Dict[str, Any] = {
            "completed_vulnerabilities": completed,
            "total_vulnerabilities": total,
            "is_partial": bool(progress.get("is_partial", False)),
            "status": str(
                progress.get("status")
                or ("in_progress" if progress.get("is_partial") else "complete")
            ),
            "model": model_name,
            "current_vulnerability": str(progress.get("current_vulnerability") or ""),
            "tested_vulnerabilities": [
                str(item).strip()
                for item in (progress.get("tested_vulnerabilities") or [])
                if str(item).strip()
            ],
        }
        for key in SCAN_PROGRESS_EXTENDED_KEYS:
            if key in progress:
                out[key] = progress[key]
        return out

    def _notify_progress_update(self, progress: Dict[str, Any], model_name: str, notifier) -> None:
        """Call progress notifier with a re-entrancy guard."""
        if getattr(self, "_notifying_progress", False):
            logger.debug("Skipping re-entrant progress notifier call")
            return
        try:
            self._notifying_progress = True
            notifier(self._build_progress_notifier_payload(progress, model_name))
        except Exception:
            logger.debug("Progress notifier failed", exc_info=True)
        finally:
            self._notifying_progress = False
    
    def convert_to_all_formats(self, markdown_file: Path) -> Dict[str, Path]:
        """
        Convert markdown file to PDF and HTML
        
        Args:
            markdown_file: Path to markdown file
            
        Returns:
            Dictionary of output files
        """
        # Set output file paths and filter by output format in one step
        output_files = self.filter_output_files(markdown_file.stem)

        try:
            html_content = self.read_and_convert_markdown(markdown_file)
            rendered_html = self.render_template(html_content)
            return write_rendered_markdown_formats(
                output_files,
                rendered_html,
                logger=logger,
                context_label=markdown_file.name,
            )
        except Exception as e:
            logger.exception(f"Error converting {markdown_file.name} to other formats: {e.__class__.__name__}: {str(e)}")
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug("Full error:", exc_info=True)

            return {
                "md": markdown_file,
                "pdf": None,
                "html": None,
            }

    def read_and_convert_markdown(self, markdown_file: Path) -> str:
        """
        Read markdown file and convert to HTML
        
        Args:
            markdown_file: Path to markdown file
            
        Returns:
            HTML content
        """
        # Read markdown content
        markdown_content = markdown_file.read_text(encoding="utf-8")

        # Parse HTML with Beautiful Soup and fix any issues
        soup = BeautifulSoup(markdown.markdown(markdown_content, extensions=['tables', 'fenced_code', 'codehilite']), 'html.parser')
        fixed_html = str(soup)

        # Convert markdown to HTML with page break extension, using the fixed HTML
        return markdown.markdown(
            fixed_html,
            extensions=['tables', 'fenced_code', 'codehilite', PageBreakExtension()]
        )
    
    def render_template(self, content: str, lang: object = None) -> str:
        """
        Render HTML content using Jinja2 template

        Args:
            content: HTML content to render
            lang: UI language for the outer wrapper (footer, chrome);
                defaults to this report's ``language_code``.

        Returns:
            Rendered HTML
        """
        from .helpers.ui_i18n import reset_render_lang, set_render_lang
        token = set_render_lang(
            lang if lang is not None else getattr(self, "language_code", "en")
        )
        try:
            return self._render_template_body(content)
        finally:
            reset_render_lang(token)

    def _render_template_body(self, content: str):
        try:
            # Get the absolute path of the logo
            images_dir = Path(__file__).parent / 'images'
            logo_path = images_dir / 'oasis-logo.jpg'
            
            # Encode the logo in base64
            encoded_string = base64.b64encode(logo_path.read_bytes()).decode("utf-8")
            
            # Create a data URL for the image
            logo_data_url = f"data:image/jpeg;base64,{encoded_string}"
            
            template = self.template_env.get_template('report_template.html')
            return template.render(content=content, logo_path=logo_data_url, background_color=REPORT['BACKGROUND_COLOR'])
        except Exception as e:
            logger.exception(f"Error rendering template: {str(e)}")
            # Fallback to basic HTML if template fails
            return f"<html><body>{content}</body></html>"
    
    def normalize_heading_levels(self, content: str, base_level: int = 5) -> str:
        """
        Adjust the markdown heading levels to start at a specified level
        
        Args:
            content: Markdown content to normalize
            base_level: Base level for the highest heading (default: 5)
            
        Returns:
            Content with normalized heading levels
        """
        lines = content.split('\n')
        result = []
        
        # Find the lowest heading level (less #)
        min_level = float('inf')
        for line in lines:
            if line.strip().startswith('#'):
                # Count the # at the beginning
                level = 0
                for char in line:
                    if char == '#':
                        level += 1
                    else:
                        break
                min_level = min(min_level, level)
        
        # If no heading found, return original content
        if min_level == float('inf'):
            return content
        
        # Normalize the headings
        for line in lines:
            if line.strip().startswith('#'):
                # Count the # at the beginning
                level = 0
                for char in line:
                    if char == '#':
                        level += 1
                    else:
                        break
                
                # Calculate the new level
                new_level = base_level + (level - min_level)
                # Rebuild the line with the correct number of #
                new_line = '#' * new_level + line[level:]
                result.append(new_line)
            else:
                result.append(line)
        
        return '\n'.join(result)
    
    def display_report_structure(self) -> None:
        """
        Display the structure of generated report files        
        """
        logger.info("\nGenerated files structure:")
        
        models = self.models or ['embed_model']
        for model in models:
            model_name = sanitize_name(model)
            if model_name == 'embed_model':
                model_dir = self.output_dir
                model_dir_name = self.output_dir_name
            else:
                model_dir = self.output_dir / model_name
                model_dir_name = model_name
            if not model_dir.is_dir():
                continue

            logger.info(f"\n{model_dir_name}/", extra={'emoji': False})
            for fmt_dir in model_dir.glob('*'):
                if not fmt_dir.is_dir():
                    continue
                    
                logger.info(f"  └── {fmt_dir.name}/", extra={'emoji': False})
                for report in fmt_dir.glob('*.*'):
                    logger.info(f"       └── {report.name}", extra={'emoji': False})
        
        logger.info("")

    def filter_output_files(self, safe_name: str) -> Dict[str, Path]:
        """
        Filter output files based on the output_format list

        Args:
            safe_name: Safe name for the report
            
        Returns:
            Dictionary of output files
        """
        model_name = sanitize_name(self.current_model)
        return {
            fmt: self.report_dirs[model_name][fmt] / artifact_filename(safe_name, fmt)
            for fmt in self.output_format
            if fmt in self.report_dirs[model_name]
        }

    def get_output_directory(
        self,
        input_path: str | Path,
        base_reports_dir: Path,
        project_name: str | None = None,
    ) -> Path:
        """
        Build ``security_reports/<project_slug>/<YYYYMMDD_HHMMSS>/`` with inner layout unchanged.

        ``output_dir_name`` is ``<project_slug>_<timestamp>`` for ``run_id`` and error logs
        (globally unique across project folders).
        """
        self._initialize_project_metadata(input_path, project_name=project_name)
        timestamp = generate_timestamp(for_file=True)
        self.output_dir_name = f"{self.project_slug}_{timestamp}"
        return base_reports_dir / self.project_slug / timestamp

    def _initialize_project_metadata(
        self,
        input_path: str | Path,
        project_name: str | None = None,
    ) -> None:
        """Derive stable project label and slug from input or explicit alias.

        Non-empty ``project_name`` must satisfy the same contract as ``--project-name``
        (:func:`~oasis.helpers.report_project.validate_project_alias_for_cli`); invalid
        values raise ``ValueError``.
        """
        normalized_project_name = str(project_name).strip() if project_name is not None else ""
        if normalized_project_name:
            self.project = validate_project_alias_for_cli(normalized_project_name)
        else:
            clean = extract_clean_path(input_path)
            clean_path = clean if isinstance(clean, Path) else Path(clean)
            self.project = project_label_for_report_storage(clean_path)
        self.project_slug = project_slug_for_report_storage(self.project)


def publish_incremental_summary(
    report: Report,
    llm_model: str,
    all_results: Dict[str, List[Dict]],
    *,
    completed_vulnerabilities: int,
    total_vulnerabilities: int,
    current_vulnerability: str | None,
    tested_vulnerabilities: List[str],
    **progress_extras: Any,
) -> None:
    """Centralize executive-summary updates for LangGraph and legacy incremental progress.

    ``total_vulnerabilities`` is the denominator for ``completed_vulnerabilities`` /
    ``is_partial`` for the **current** reporting step. LangGraph callers typically pass
    ``vulnerability_types_total`` and pipeline ``phases`` via ``progress_extras`` (see
    ``SCAN_PROGRESS_EXTENDED_KEYS``).

    Keyword arguments beyond the explicit parameters are merged only when the key is in
    ``SCAN_PROGRESS_EXTENDED_KEYS``, matching ``Report._append_scan_progress_section`` so
    arbitrary caller data cannot be persisted into executive-summary artifacts.

    If ``progress_extras`` includes a validated ``status`` string, it overrides the default
    ``in_progress`` / ``complete`` pair derived from counts; ``is_partial`` is then derived
    from that status (non-partial only for success-style terminals in
    ``SCAN_PROGRESS_NON_PARTIAL_STATUSES``). Invalid status values are ignored.
    """
    status_override = str(progress_extras.get("status") or "").strip()
    override_lower = status_override.lower()
    if status_override and override_lower in SCAN_PROGRESS_STATUS_EXPLICIT:
        effective_status = override_lower
        is_partial = effective_status not in SCAN_PROGRESS_NON_PARTIAL_STATUSES
    else:
        derived_status_key = (
            "in_progress" if completed_vulnerabilities < total_vulnerabilities else "complete"
        )
        effective_status = derived_status_key
        derived_partial = completed_vulnerabilities < total_vulnerabilities
        is_partial = derived_partial

    extras_allowed = {
        key: val
        for key, val in progress_extras.items()
        if key in SCAN_PROGRESS_EXTENDED_KEYS and val is not None
    }
    extras_allowed.pop("status", None)

    payload: Dict[str, Any] = {
        "completed_vulnerabilities": completed_vulnerabilities,
        "total_vulnerabilities": total_vulnerabilities,
        "is_partial": is_partial,
        "status": effective_status,
        "current_vulnerability": current_vulnerability,
        "tested_vulnerabilities": tested_vulnerabilities,
    }
    if "updated_at" not in extras_allowed:
        payload["updated_at"] = progress_timestamp_iso()
    payload |= extras_allowed
    report.generate_executive_summary(all_results, llm_model, progress=payload)


def build_adaptive_deep_phase_markdown(
    file_display_name: str,
    *,
    total_chunks: int,
    suspicious_count: int,
    medium_analyzed: int,
    medium_validation_errors: int,
    deep_analyzed: int,
    vulnerable_items: List[Tuple[Any, ChunkDeepAnalysis]],
    unparsed_deep_chunks: List[Dict[str, Any]],
    suspect_deep_count: int,
) -> str:
    """
    Legacy helper: adaptive-style deep-phase Markdown (unused by current GRAPH pipeline).

    ``vulnerable_items`` is a list of (chunk_idx, chunk_model) pairs for chunks with findings.
    """
    suspicious_pct = (suspicious_count / total_chunks * 100) if total_chunks else 0.0

    summary = f"""## Adaptive Security Analysis for {file_display_name}

### Analysis Summary:
- **Total code chunks analyzed**: {total_chunks}
- **Suspicious chunks identified**: {suspicious_count} ({suspicious_pct:.1f}%)
- **Context-sensitive chunks analyzed**: {medium_analyzed}
- **Medium-analysis validation errors**: {medium_validation_errors}
- **High-risk chunks deeply analyzed**: {deep_analyzed}
- **Vulnerable chunks found**: {len(vulnerable_items)}
- **Unparseable deep-analysis chunks**: {len(unparsed_deep_chunks)}
- **Potential vulnerabilities (parse-failure suspects)**: {suspect_deep_count}
"""
    report_parts: List[str] = [summary]

    if vulnerable_items:
        report_parts.append("\n## Identified Vulnerabilities\n")

        for i, (chunk_idx, chunk_model) in enumerate(vulnerable_items):
            analysis_body = chunk_analysis_to_markdown(chunk_model, chunk_idx)
            section_header = f"### Vulnerability #{i+1} - Chunk {chunk_idx+1}\n"
            report_parts.extend((section_header + analysis_body, "\n<div class=\"page-break\"></div>\n"))
    else:
        report_parts.append("\n## No vulnerabilities were found in the deep analysis phase.\n")

    if unparsed_deep_chunks:
        report_parts.append("\n## Unparseable deep analyses\n")
        for chunk in unparsed_deep_chunks:
            chunk_idx = chunk.get("chunk_idx", "unknown")
            raw = str(chunk.get("analysis", "") or "")
            note = raw if len(raw) <= 300 else f"{raw[:300]}... [truncated]"
            escaped_note = note.replace("```", "``\\`")
            report_parts.append(
                "- Chunk {idx}: structured deep analysis could not be parsed.\n\n"
                "  Notes (raw model output, truncated & escaped):\n\n"
                "  ```\n"
                "{note}\n"
                "  ```\n".format(
                    idx=chunk_idx,
                    note=escaped_note,
                )
            )

    return "\n".join(report_parts)


class PageBreakExtension(Extension):
    """
    Markdown extension to handle page breaks

    Args:
        md: Markdown instance
    """
    def extendMarkdown(self, md):
        md.preprocessors.register(PageBreakPreprocessor(md), 'page_break', 27)

class PageBreakPreprocessor(Preprocessor):
    """
    Preprocessor to convert marker to HTML

    Args:
        md: Markdown instance
    """
    def run(self, lines):
        new_lines = []
        for line in lines:
            if line.strip() == '<div class="page-break"></div>':
                new_lines.append('<div style="page-break-after: always"></div>')
            else:
                new_lines.append(line)
        return new_lines