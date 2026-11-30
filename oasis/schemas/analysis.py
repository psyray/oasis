"""
Pydantic models for Ollama structured outputs and canonical vulnerability reports.

All user-facing strings in instances should follow English prompts from the analyzer.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

# Bump when changing chunk or report shapes (cache invalidation).
ANALYSIS_SCHEMA_VERSION = 6


class FindingValidationSummary(BaseModel):
    """Compact deterministic verdict embedded per finding at scan time.

    Produced by the scan-time finding validator (``oasis.helpers.assistant.batch``);
    the full investigation evidence stays available on demand through the
    dashboard ``/api/assistant/investigate`` endpoint.
    """

    status: str = Field(description="Deterministic verdict status (e.g. confirmed_exploitable)")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = ""
    family: str = Field(default="", description="Validation family (flow/access/config)")
    validation_backend: str = Field(default="", description="Validator backend (graph/sequential)")


class ScanVerdict(BaseModel):
    """Structured response for lightweight scan (one chunk)."""

    verdict: Literal["SUSPICIOUS", "CLEAN", "ERROR"]


class MediumRiskAnalysis(BaseModel):
    """Adaptive pipeline medium-depth structured response."""

    risk_score: int = Field(ge=0, le=100, description="Risk score 0-100")
    analysis: str = Field(default="", description="Brief analysis text")
    validation_error: bool = Field(default=False, description="True when structured validation failed")


class VulnerabilityFinding(BaseModel):
    """Single finding aligned with deep analysis prompt intent."""

    title: str = Field(default="Vulnerability found", description="Short section title")
    vulnerable_code: str = Field(default="", description="Quoted vulnerable snippet")
    explanation: str = Field(default="", description="Why this is vulnerable")
    severity: Literal["Critical", "High", "Medium", "Low"] = Field(
        default="Medium", description="Severity for this finding"
    )
    impact: str = Field(default="", description="Potential impact")
    entry_point: str = Field(default="", description="Route, endpoint, or function entry")
    execution_path_diagram: str = Field(
        default="",
        description="ASCII flowchart for execution path (markdown-friendly text allowed)",
    )
    http_methods: List[str] = Field(default_factory=list)
    manipulable_parameters: List[str] = Field(default_factory=list)
    exploitation_steps: List[str] = Field(default_factory=list)
    example_payloads: List[str] = Field(default_factory=list)
    exploitation_conditions: str = Field(default="", description="Dependencies for exploitation")
    remediation: str = Field(default="", description="Remediation guidance")
    secure_code_example: str = Field(default="", description="Secure code example if any")
    snippet_start_line: Optional[int] = Field(
        default=None,
        description="1-based first line of vulnerable_code in the file when resolved in the chunk (tooling)",
    )
    snippet_end_line: Optional[int] = Field(
        default=None,
        description="1-based last line of vulnerable_code in the file when resolved in the chunk (tooling)",
    )
    http_raw_requests: List[str] = Field(
        default_factory=list,
        description=(
            "Optional raw HTTP request lines for Burp Suite / OWASP ZAP repeater "
            "(one full request per string when applicable)"
        ),
    )
    validation: Optional[FindingValidationSummary] = Field(
        default=None,
        description="Deterministic scan-time validation verdict, when the finding validator ran",
    )


class ChunkDeepAnalysis(BaseModel):
    """Structured deep analysis for one code chunk."""

    findings: List[VulnerabilityFinding] = Field(default_factory=list)
    start_line: Optional[int] = Field(
        default=None,
        description="1-based first line of this chunk in the source file (tooling; not from LLM)",
    )
    end_line: Optional[int] = Field(
        default=None,
        description="1-based last line of this chunk in the source file (tooling; not from LLM)",
    )
    notes: Optional[str] = Field(default=None, description="Optional analyst notes")
    validation_error: bool = Field(default=False, description="True when structured validation failed")
    potential_vulnerabilities: bool = Field(
        default=False,
        description="True when findings are unknown due to parse/validation failures",
    )
    truncated: bool = Field(default=False, description="True when notes were truncated for size limits")


class FileReportEntry(BaseModel):
    """One file row inside a vulnerability report document."""

    file_path: str
    similarity_score: float
    chunk_analyses: List[ChunkDeepAnalysis] = Field(default_factory=list)
    error: Optional[str] = None


class DashboardStats(BaseModel):
    """Precomputed stats for the web dashboard (no markdown parsing).

    Fields named *_risk hold **counts of LLM-assigned finding severities** from structured output,
    not embedding-similarity tiers (those appear only in the executive summary markdown).
    """

    files_analyzed: int = 0
    high_risk: int = Field(
        default=0,
        description="Number of findings with severity High (structured LLM output).",
    )
    medium_risk: int = Field(
        default=0,
        description="Number of findings with severity Medium (structured LLM output).",
    )
    low_risk: int = Field(
        default=0,
        description="Number of findings with severity Low (structured LLM output).",
    )
    critical_risk: int = Field(
        default=0,
        description="Number of findings with severity Critical (structured LLM output).",
    )
    total_findings: int = 0
    potential_findings: int = 0


class VulnerabilityReportDocument(BaseModel):
    """Canonical on-disk JSON for one vulnerability-type report."""

    schema_version: int = Field(default=ANALYSIS_SCHEMA_VERSION)
    report_type: Literal["vulnerability"] = "vulnerability"
    title: str
    generated_at: str
    model_name: str
    language: str = "en"
    vulnerability_name: str
    vulnerability: Dict[str, Any] = Field(default_factory=dict)
    files: List[FileReportEntry] = Field(default_factory=list)
    stats: DashboardStats = Field(default_factory=DashboardStats)
    analysis_root: Optional[str] = Field(
        default=None,
        description=(
            "Scanned project root path: relative to the security_reports directory for new reports; "
            "legacy reports may store an absolute path."
        ),
    )
    embed_model: Optional[str] = Field(
        default=None,
        description="Embedding model used during the scan when recorded",
    )
    project: Optional[str] = Field(
        default=None,
        description="Project label: scanned directory basename, or the folder name when --input is a file.",
    )


class DiffFindingRef(BaseModel):
    """One finding referenced in a diff report (baseline or current run)."""

    file_path: str
    vulnerability_name: str
    title: str = ""
    severity: str = ""
    snippet: str = ""
    fingerprint: str = Field(description="Stable content hash across runs (file + vuln type + snippet)")


class DiffSeverityChange(BaseModel):
    """Severity regression/upgrade for a finding present in both runs."""

    fingerprint: str
    file_path: str
    vulnerability_name: str
    title: str = ""
    baseline_severity: str = ""
    current_severity: str = ""


class DiffCounts(BaseModel):
    """Bucket sizes for a diff report."""

    new: int = 0
    fixed: int = 0
    persistent: int = 0
    severity_changes: int = 0


class DiffReportDocument(BaseModel):
    """Canonical diff report comparing a scan run against a baseline run.

    Buckets are computed from stable finding fingerprints: ``new`` findings
    appear only in the current run, ``fixed`` only in the baseline, and
    ``persistent`` in both. Severity changes are tracked separately and their
    findings remain listed under ``persistent``.
    """

    schema_version: int = Field(default=ANALYSIS_SCHEMA_VERSION)
    report_type: Literal["diff"] = "diff"
    title: str = "Scan diff report"
    generated_at: str
    baseline_path: str = Field(default="", description="Baseline run path provided via --diff-against")
    current_path: str = Field(default="", description="Current run output directory")
    new: List[DiffFindingRef] = Field(default_factory=list)
    fixed: List[DiffFindingRef] = Field(default_factory=list)
    persistent: List[DiffFindingRef] = Field(default_factory=list)
    severity_changes: List[DiffSeverityChange] = Field(default_factory=list)
    counts: DiffCounts = Field(default_factory=DiffCounts)



class Citation(BaseModel):
    """Source citation used by validation helpers to point at concrete code."""

    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    snippet: str = ""


class EntryPointHit(BaseModel):
    """One detected entry point (web route, CLI command, task handler)."""

    framework: str
    label: str = Field(default="", description="Short classifier tag (e.g. flask_route)")
    route: str = Field(default="", description="Path, URL or CLI token, if available")
    citation: Citation


class CallHop(BaseModel):
    """One step in a call chain from entry point to sink."""

    symbol: str
    citation: Citation


class ExecutionPath(BaseModel):
    """Ordered call chain from an entry point to a vulnerable sink."""

    entry_point: Optional[EntryPointHit] = None
    hops: List[CallHop] = Field(default_factory=list)
    reached_sink: bool = False


class TaintFlow(BaseModel):
    """Source → sink taint linkage used for the flow family."""

    source_kind: str
    sink_kind: str
    source_citation: Citation
    sink_citation: Citation


class MitigationHit(BaseModel):
    """Mitigation detected on the exploitation path."""

    kind: str
    citation: Citation
    nullifies: bool = Field(
        default=False,
        description="True when this mitigation is strong enough to neutralise the finding on its own.",
    )


class AuthzCheckHit(BaseModel):
    """Authentication / authorization control observed near the finding."""

    kind: str
    citation: Citation


class ControlCheck(BaseModel):
    """Result of testing whether a required control is present."""

    kind: str
    present: bool
    citations: List[Citation] = Field(default_factory=list)


class ConfigFinding(BaseModel):
    """Observation produced by the config / content-based family."""

    kind: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    citation: Citation


AssistantInvestigationStatus = Literal[
    "confirmed_exploitable",
    "likely_exploitable",
    "partial_mitigation",
    "fully_mitigated",
    "unreachable",
    "insufficient_signal",
    "error",
]


class InvestigationScope(BaseModel):
    """Resolved context used by the validation agent for a given request.

    Surfaced to the client so the verdict panel can show exactly which source
    file / line was analysed (the answer is otherwise opaque when indices alone
    are sent from the dashboard).
    """

    scan_root: str
    sink_file: Optional[str] = None
    sink_line: Optional[int] = None
    vulnerability_name: str
    family: Literal["flow", "access", "config"]


class AssistantInvestigationResult(BaseModel):
    """Deterministic verdict produced by the assistant validation LangGraph."""

    schema_version: int = Field(default=ANALYSIS_SCHEMA_VERSION)
    vulnerability_name: str
    family: Literal["flow", "access", "config"]
    status: AssistantInvestigationStatus
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = ""
    scope: Optional[InvestigationScope] = None
    entry_points: List[EntryPointHit] = Field(default_factory=list)
    execution_paths: List[ExecutionPath] = Field(default_factory=list)
    taint_flows: List[TaintFlow] = Field(default_factory=list)
    mitigations: List[MitigationHit] = Field(default_factory=list)
    authz_checks: List[AuthzCheckHit] = Field(default_factory=list)
    control_checks: List[ControlCheck] = Field(default_factory=list)
    config_findings: List[ConfigFinding] = Field(default_factory=list)
    citations: List[Citation] = Field(default_factory=list)
    budget_exhausted: bool = False
    errors: List[str] = Field(default_factory=list)
    narrative_markdown: str = Field(
        default="",
        description="Optional LLM-authored Markdown; must not override deterministic status.",
    )
    synthesis_model: Optional[str] = Field(
        default=None,
        description="Chat model used for narrative_markdown when synthesis succeeded.",
    )
    narrative_thought_segments: List[str] = Field(
        default_factory=list,
        description=(
            "Reasoning segments captured from the narrative synthesis call "
            "(``thinking`` channel or inline think tags); empty when thinking is off."
        ),
    )
    synthesis_error: Optional[str] = Field(
        default=None,
        description="Set when narrative synthesis was requested but failed or was skipped.",
    )
    validation_backend: Literal["graph", "sequential", "sequential_fallback"] = Field(
        default="sequential",
        description=(
            "How the validation pipeline ran: LangGraph when available, pure-Python "
            "sequential when not, or sequential after a compiled-graph runtime failure."
        ),
    )


class FindingValidationsSidecar(BaseModel):
    """On-disk scan-time finding validations (sibling of a vulnerability report JSON).

    Lives at ``<report_dir>/<stem>/finding_validations.json`` (next to the per-report
    chat directory) and maps the same stable ``finding_validation_storage_key`` keys
    used by chat sessions to full ``AssistantInvestigationResult`` payloads produced
    by the scan-time batch validation.
    """

    schema_version: int = Field(default=ANALYSIS_SCHEMA_VERSION)
    report_type: Literal["finding_validations"] = "finding_validations"
    generated_at: str
    vulnerability_name: str = ""
    validations: Dict[str, AssistantInvestigationResult] = Field(default_factory=dict)


ScanVerdict.model_rebuild()
VulnerabilityFinding.model_rebuild()
ChunkDeepAnalysis.model_rebuild()
FileReportEntry.model_rebuild()
VulnerabilityReportDocument.model_rebuild()
FindingValidationsSidecar.model_rebuild()
Citation.model_rebuild()
EntryPointHit.model_rebuild()
CallHop.model_rebuild()
ExecutionPath.model_rebuild()
TaintFlow.model_rebuild()
MitigationHit.model_rebuild()
AuthzCheckHit.model_rebuild()
ControlCheck.model_rebuild()
ConfigFinding.model_rebuild()
AssistantInvestigationResult.model_rebuild()


def build_dashboard_stats(files: List[FileReportEntry]) -> DashboardStats:
    """Aggregate severities from structured chunk analyses."""
    stats = DashboardStats()
    for entry in files:
        if entry.error:
            continue
        stats.files_analyzed += 1
        for chunk in entry.chunk_analyses:
            if chunk.potential_vulnerabilities:
                stats.potential_findings += 1
            for f in chunk.findings:
                stats.total_findings += 1
                sev = f.severity
                if sev == "Critical":
                    stats.critical_risk += 1
                elif sev == "High":
                    stats.high_risk += 1
                elif sev == "Medium":
                    stats.medium_risk += 1
                elif sev == "Low":
                    stats.low_risk += 1
    return stats


from oasis.helpers.ui_i18n import t as _t
from oasis.helpers.ui_i18n import t_fmt as _tf


def _chunk_source_line_hint(chunk: ChunkDeepAnalysis, lang: str = "en") -> str:
    if chunk.start_line is not None and chunk.end_line is not None:
        return _tf(
            "md_source_lines", lang,
            s=chunk.start_line, e=chunk.end_line,
            fallback=f" _(source lines {chunk.start_line}-{chunk.end_line})_",
        )
    return ""


def _markdown_for_chunk_without_findings(
    chunk: ChunkDeepAnalysis, chunk_index: int, line_hint: str, lang: str = "en"
) -> str:
    nl = chr(10)
    parts = [
        _tf("md_chunk_title", lang, n=chunk_index + 1, hint=line_hint,
            fallback="#### Chunk") + nl + nl
        + _t("md_no_vuln", lang) + nl
    ]
    if chunk.notes:
        parts.append(nl + "**" + _t("md_notes", lang) + "**: " + str(chunk.notes) + nl)
    return nl.join(parts)


def _markdown_sections_for_finding(
    finding: VulnerabilityFinding,
    finding_index: int,
    chunk_index: int,
    line_hint: str,
    lang: str = "en",
) -> List[str]:
    nl = chr(10)
    parts: List[str] = [
        f"#### {_t('md_finding', lang)} {finding_index + 1} "
        f"({_t('md_chunk_word', lang)} {chunk_index + 1}){line_hint}: {finding.title}" + nl,
        f"- **{_t('md_severity', lang)}**: {finding.severity}" + nl,
    ]
    if finding.vulnerable_code:
        parts.append("```" + nl + finding.vulnerable_code.strip() + nl + "```" + nl)
    parts.append(nl + str(finding.explanation) + nl)
    if finding.impact:
        parts.append(nl + "**" + _t("md_impact", lang) + "**" + ": " + str(finding.impact) + nl)
    if finding.entry_point:
        parts.append(nl + "**" + _t("md_entry_point", lang) + "**" + ": " + str(finding.entry_point) + nl)
    if finding.execution_path_diagram:
        parts.append(nl + "## " + _t("md_execution_path", lang) + nl + nl + "```" + nl + finding.execution_path_diagram.strip() + nl + "```" + nl)
    if finding.http_methods:
        parts.append(nl + "**" + _t("md_http_methods", lang) + "**" + ": " + ", ".join(finding.http_methods) + nl)
    if finding.manipulable_parameters:
        parts.append(nl + "**" + _t("md_parameters", lang) + "**" + ": " + ", ".join(finding.manipulable_parameters) + nl)
    if finding.exploitation_steps:
        parts.append(nl + "**" + _t("md_exploitation_steps", lang) + "**" + ":" + nl + nl.join("- " + s for s in finding.exploitation_steps) + nl)
    if finding.example_payloads:
        parts.append(nl + "**" + _t("md_example_payloads", lang) + "**" + ":" + nl + nl.join("- `" + p + "`" for p in finding.example_payloads) + nl)
    if finding.http_raw_requests:
        parts.append(
            nl + "**" + _t("md_http_raw", lang) + "**" + ":" + nl
            + nl.join("```http" + nl + h.strip() + nl + "```" for h in finding.http_raw_requests)
            + nl
        )
    if finding.exploitation_conditions:
        parts.append(nl + "**" + _t("md_conditions", lang) + "**" + ": " + str(finding.exploitation_conditions) + nl)
    if finding.remediation:
        parts.append(nl + "**" + _t("md_remediation", lang) + "**" + ": " + str(finding.remediation) + nl)
    if finding.secure_code_example:
        parts.append(nl + "**" + _t("md_secure_example", lang) + "**" + ":" + nl + "```" + nl + finding.secure_code_example.strip() + nl + "```" + nl)
    parts.append(nl + '<div class="page-break"></div>' + nl)
    return parts


def chunk_analysis_to_markdown(chunk: ChunkDeepAnalysis, chunk_index: int, lang: str = "en") -> str:
    """Render chunk structured analysis as Markdown for vulnerability report sections."""
    line_hint = _chunk_source_line_hint(chunk, lang)
    if not chunk.findings:
        return _markdown_for_chunk_without_findings(chunk, chunk_index, line_hint, lang)
    sections: List[str] = []
    for i, finding in enumerate(chunk.findings):
        sections.extend(_markdown_sections_for_finding(finding, i, chunk_index, line_hint, lang))
    return chr(10).join(sections)
