## 🚀 [Unreleased]

### ✨ Added

- 🌐 **UI i18n framework**: interface strings live in `oasis/locale/*.json` (one flat file per language, English fallback). The dashboard language is chosen with `?lang=`, the header selector, `--ui-lang` or `OASIS_UI_LANG`; CLI help follows `OASIS_UI_LANG`. Adding a language is copying `en.json` and translating the values, see `oasis/locale/README.md`.
- 🇵🇱 **Polish language support**: reports with `-l pl` (LLM responses, headings, table labels, Markdown/HTML), dashboard, assistant panel and CLI help. In Polish the product presents itself as **Otwarty Automatyczny System Identyfikacji Słabości**.
- 🇫🇷 **French language support — en hommage à l'auteur / w hołdzie twórcy**: dashboard, reports, assistant panel and CLI help. In French the product presents itself as **Outil d'Analyse et de Surveillance Intelligente de la Sécurité** (O.A.S.I.S.).
- 🧠 **Automatic model context detection for OpenAI-compatible servers**: context windows are discovered per model from LiteLLM `/model/info` and `/model_group/info` (`max_input_tokens`), LM Studio `/api/v0/models`, llama.cpp `/props` and vLLM model cards, with `OASIS_MODEL_CTX_TOKENS` (`model=tokens` CSV) overrides and `OASIS_OPENAI_CTX_TOKENS` as the global fallback. Chat model contexts are logged at startup and embedding-only models are rejected for `-m`/`-sm`.

### 🐛 Fixed

- 🗂️ **Assistant RAG cache resolution**: the dashboard assistant resolves chunk-size-tagged embedding caches, so RAG keeps its code context after automatic chunk sizing.
- 🧮 **Embedding context no longer conflates tokens and characters**: automatic chunk sizing converts context tokens to characters (`OASIS_EMBED_CHARS_PER_TOKEN`, `OASIS_EMBED_CTX_USAGE`, `OASIS_EMBEDDING_MAX_CHUNK_CHARS`, default 4096 characters), so large embedding contexts such as bge-m3's 8192 tokens are no longer capped to a token-sized character count; the embedding cache filename includes the chunk size so detection changes invalidate stale vectors.
- 🧩 **i18n completeness (follow-up to #63)**: localized dashboard/login header titles, date-filter labels, stats cards, theme-toggle labels, executive-summary tier names/headings and similarity-highlight labels, tier-count labels, scan-progress block, pipeline phase labels, legacy adaptive sub-phases, source-line notes, and report error messages (#64).

## 🚀 [0.7.0] - 2026-09-09

### ✨ Added

- 🤝 **OpenAI-compatible model backend (`--provider openai`)**: run the full pipeline against any OpenAI-compatible local server (vLLM, LiteLLM, LM Studio, llama.cpp, …) via `--provider openai --api-base https://your-server/v1` (optional `--api-key`); structured outputs use `response_format` schemas with schema-in-prompt fallback, context windows via `OASIS_OPENAI_CTX_TOKENS`. Env equivalents: `OASIS_LLM_PROVIDER`, `OASIS_OPENAI_BASE_URL`, `OASIS_OPENAI_API_KEY`.
- 🧱 **Model backend abstraction (`oasis/backends/`)**: provider-agnostic `ModelBackend` with `OllamaManager` (default) and `OpenAICompatManager`, resolved by a `create_model_manager` factory; `oasis.ollama_manager` stays as a compat shim.
- 🔀 **Independent embedding backend**: chat and embedding workloads are routed to separate backends — embeddings **inherit the chat backend configuration by default** (provider, base URL, API key), and explicit flags override to spread the workloads across servers (e.g. a dedicated RAG server). Flags: `--embed-provider` / `--embed-api-base` / `--embed-api-key` (env `OASIS_EMBED_*`), dashboard RAG follows with `--web-embed-provider` / `--web-embed-api-base` / `--web-embed-api-key` (env `OASIS_WEB_EMBED_*`, falling back to the scan-side embedding backend then the chat backend). Every embed model is checked against its backend at startup (`/v1/models` match for OpenAI-compatible servers, local pull for Ollama) — the run aborts with an explicit `Model not available` error otherwise; chunk-size detection and multiprocessing embedding workers run on the embedding backend, the startup log shows both routed backends, and a RAG backend failure at query time shows a ⚠️ notice on the affected assistant answer.
- 🧩 **Consolidated multi-model report (`-rm/--report-model`)**: after a multi-model run (`-m a,b`), findings from every model's canonical JSON are merged by stable fingerprint into `consolidated/consolidated_report.json` (+ Markdown sibling) bucketed by confirmation — confirmed by all / several / single-model, with per-model severities; the report model then synthesizes an executive narrative from a compact digest via structured output (it never re-detects findings; an LLM failure degrades to a narrative-less document). Digest budget: `OASIS_REPORT_CONSOLIDATION_DIGEST_MAX_CHARS` (default 24000). Single-model runs skip the feature (logged). The dashboard lists the report under the `Consolidated` pseudo-model and renders a dedicated JSON modal (TOC, summary buckets, narrative, group tables); the assistant stays off for this kind for now.
- 🧠 **Thinking control on OpenAI-compatible servers**: `-mt` / `-smt` map to vLLM-style `chat_template_kwargs.enable_thinking` — the default (thinking off) no longer lets reasoning burn the `max_tokens` budget; `OASIS_OPENAI_THINKING_KWARGS=auto|on|off`.
- 📡 **Streaming on OpenAI-compatible servers**: `stream: true` is now actually sent — the dashboard assistant no longer returns empty responses on these backends; reasoning deltas render as collapsible thought segments.
- 🌐 **Finding validation: broader language support**: the deterministic catalog now covers **Go, Rust, Kotlin, Scala, Java, Ruby** plus cross-language sinks (C#, Node.js sqlite3/mysql/child-process, JS templates, XML/deserialization); pattern catalog version bumps to **4** (entry-point caches invalidate automatically).
- 🛡️ **Scan-time finding validation (automatic)**: findings are validated after each deep pass and a verdict (`status` / `confidence` / `summary`) is embedded in the canonical reports with a color-coded **status badge**; full payloads persist as a **`finding_validations.json` sidecar** with a flat finding picker, **💬 Ask AI** buttons and Scan-time verdicts in the assistant. Flags: `--validate-findings` / `--no-validate-findings` (default: on), `--validate-findings-budget SEC`, `--validate-findings-narrative`; report schema version bumps to **6**.
- 🧪 **Realistic vulnerable test fixtures**: `test_files/realistic_app/` ships vulnerable mini-apps in Python, C#, Java, JS and PHP, each with safe twin variants to check false positives.
- 🧹 **Transverse finding deduplication**: duplicate deep-pass findings (same snippet fingerprint or overlapping line ranges) are merged before validation and report writing.
- 🧪 **E2E fixture check script (`scripts/e2e_fixture_scan.py`)**: dev gate that scans each fixture with the Injection family in an isolated workdir (optional `--scan-model` for a separate scan model) and prints a pass/fail table; requires a live LLM server, not part of the unittest suite.
- 🧹 **Suppression registry (`--suppressions-file`, `--write-suppression-candidates`)**: JSON registry keyed by finding fingerprints; matching findings get a native SARIF 2.1.0 `suppressions` entry.
- 🚫 **Inline ignore markers**: findings whose source lines carry an ignore marker — `# oasisignore` (OASIS-specific), `# noqa`, `# nosec`, `# nosemgrep` — are dropped after dedup, before validation and reports; chunk notes display the skip (`N finding(s) skipped via inline ignore marker`, original notes preserved). Flags: `--inline-ignore` / `--no-inline-ignore` (default: on), `--inline-ignore-tokens CSV` to customize the marker list. Markers on the line above the snippet are intentionally not honored; unreadable files fail open.
- 🤝 **CI gate (`--fail-on SEVERITY`)**: exits with code **3** on findings at or above a threshold (`critical|high|medium|low`); new README "CI integration" section.
- 🔄 **Scan diff vs baseline (`--diff-against PATH`)**: writes **`diff/diff_report.json`** + a Markdown sibling with **new / fixed / persistent** buckets, before the CI gate.
- ⏳ **Multi-model scan progress tabs**: the dashboard Scan progress card renders an **Overall** tab (aggregate bar + `X/N models complete`) plus one tab per deep model — emoji + display name, with current (⏳) / done (✓) / pending (grayed) states and per-model phase rows. Tabs auto-follow the model currently scanning and return to Overall when the run completes; `/api/progress` and the `scan_progress` socket event carry additive `models_progress` / `overall` payloads, the latest executive-summary sidecar is selected by its inner `updated_at` within a run (a second model can no longer be shadowed by the first model's "Complete"), and incoming findings refresh the filter option lists and the report view live. Run-level `logs/` directories are no longer mistaken for model directories.
- 🤝 **Consolidated report grouping & context**: findings quoted by different models with different amounts of surrounding context (same vulnerable line) now merge into one group — a deterministic snippet-containment pass on top of the exact fingerprint — instead of splitting into single-model buckets; the consolidated document also carries `project` / `analysis_root` (and the dashboard backfills it for artifacts written before), so its card no longer flags the scanned codebase as unreachable.
- 📦 **Self-hosted dashboard assets & deferred loading**: the socket.io client, marked and Chart.js are bundled locally (`static/js/vendor/`, no CDN dependency — `DASHBOARD_SOCKETIO_CLIENT_URL` default now points at the bundled file), and the dashboard modules ship as ordered `defer` scripts in the page (downloads run in parallel during parsing, execution stays in document order before DOMContentLoaded); the legacy sequential module injector remains only as fallback. Dashboard `onLoad` drops from ~2.3 s to ~0.5 s.
- ⚡ **Dashboard first-load performance**: concurrent report collections are single-flighted (three parallel `force=1` fetches plus the progress monitor share one directory walk instead of re-scanning concurrently — the GIL contention that inflated each call to ~1.5 s is gone), and the first load serves warm in-memory data instead of forcing a re-scan at boot (data is kept fresh by the progress monitor); explicit Reload links keep the forced refresh.

### 🐛 Fixed

- 📄 **`KeyError: 'md'` with JSON-only output**: report post-processing no longer assumes `output_files['md']` exists.
- 🛡️ **Assistant finding validation: PHP support + reliable sink anchoring**: procedural PHP findings are no longer scored `unreachable`; companion fixes for relative `file_path` resolution, ripgrep lookaround fallback, caller-hop taint retry, on-path-only mitigations, and the LangGraph entry-point state key.
- 🖥️ **`-lm` on an unreachable backend**: model listing now fails fast with a clear error instead of printing the misleading default model list.
- 🧪 **Documentation files polluting scan findings**: the fixture README moved out of the scanned tree (markdown is analyzed as source) and the pickle import is localized to remove the 'Global Import' false positive.
- 🧠 **Embedding context auto-detection & retry (issue #58)**: chunk sizing prefers the **runtime context from Ollama `ps()`** over declarative `num_ctx` / GGUF metadata, with a shared retry halving the chunk limit on context-length errors — embeddings no longer silently drop a file on `input length exceeds the context length`.
- 🤖 **Model selection list**: interactive selection (and the preloaded list) shows the **full model name including the version tag** (e.g. `qwen2.5-coder:7b`) instead of truncating after `:` (issue #61).
- 🏝️ **ASCII logo alignment**: the startup banner now renders through a raw string, so the palm-tree backslashes display verbatim instead of being halved by Python escape processing — the letters of OASIS keep their column alignment.
- 🧹 **Dashboard filter persistence**: the **model filter now survives a page reload** (localStorage save/restore/clear like the other facets, checkboxes pre-checked on render), and the first load no longer prunes the filter option lists — every facet (model, vulnerability, severity, format, language, project) keeps all its checkboxes visible even when a restored filter is active (the initial stats fetch omits each facet's own filter; counts stay cross-filtered after interactions).
- 📡 **Live progress for JSON-only scans**: output formats without `md` now still write the executive summary canonical JSON and its progress sidecar (the canonical path derives from the json artifact when MD is absent), so `-of json` runs get the same live progress tabs as any other output format.

### ⚡ Changed

- 🖥️ **Provider-neutral CLI/dashboard messages**: banners and errors no longer hardcode Ollama wording; Ollama stays the **default** provider with unchanged behavior.
- 📚 **README**: new "Model providers (backends)" section (vLLM workflow + new flags/env vars).
- 🏝️ **Branding**: OASIS now stands for **Open** Automated Security Intelligence Scanner (README tagline, CLI banner, dashboard footer, packaging metadata) — reflecting multi-backend support (native Ollama by default, plus any OpenAI-compatible local server).

## 🚀 [0.6.1] - 2026-04-29

### 🐛 Fixed
- 🛡️ **Finding validation reliability**: `POST /api/assistant/investigate` now resolves `finding_scope_report_path` (executive aggregate) before mapping `(file_index, chunk_index, finding_index)` to a sink, so executive-summary requests anchor on the targeted vulnerability JSON instead of returning `Sink (no sink file resolved)`. `sink_line` accepts integral floats from JSON clients (e.g. `113.0`) without silent loss.
- 🛡️ **Assistant narration anchoring**: validation results now expose a `scope_focus` block (sink file, sink line, family, verdict status) at the head of the LLM synthesis payload, and the system prompt forbids fabricating chains the JSON does not support — Flask routes from `vulnerable.py` no longer pollute narration of findings located in `vulnerable.sh`, `Vulnerable.cs`, etc.
- 🛡️ **`entry_points` post-verdict filter**: for `flow` family, `entry_points` are pruned to those linked by an `execution_paths.entry_point` or, failing that, citing `scope.sink_file`. For `access` family, only EPs in `scope.sink_file` are kept (controls / authz_hits remain the primary evidence). The deterministic verdict (`status`, `confidence`, `summary`) is unchanged — filtering is presentation-only and `config` family is untouched.
- 🤖 **Ollama model preflight**: `ensure_model_available` now runs for both **scan** and **deep** models (with deduplication when both names match), so missing model pulls fail fast at analyzer initialization instead of breaking later in the run.
- 🖼️ **Dashboard header accessibility/mobile**: the dashboard header layout and controls are improved for smaller screens and keyboard/navigation accessibility, reducing clipping and interaction friction in responsive mode.

### ⚡ Changed
- 🧱 New helpers `oasis.helpers.assistant.web.sink_resolution.resolve_sink_from_finding_indices` (primary + scope payload + numeric line coercion) and `oasis.helpers.assistant.web.result_presentation.apply_presentation_filter_to_result` (post-verdict EP/citation filter) consolidate logic that previously lived inline in `web.py` (no duplicated paths between handler and helpers).

## 🚀 [0.6.0] - 2026-04-28

### Breaking changes

- **Report storage layout**: New scans default to **project-scoped** folders (`security_reports/<project_slug>/…`) with optional **`--project-name` / `-pn`** for the slug; this supersedes the older **flat** `security_reports/<input_basename>_…` layout for new output. The dashboard still reads legacy trees where documented.
- **Canonical JSON `analysis_root`**: New reports store the scanned project root **relative to the `security_reports/` directory**; integrations that assumed **absolute** paths must adapt (legacy absolute values remain supported via resolution heuristics in **`oasis.helpers.analysis_root_path`**).

### ✨ Added

- 📋 **Executive summary canonical JSON (`schema_version` 2)**: **`overview`** (vulnerability-type count, distinct files touched, total embedding comparisons), embedded **`guidance_markdown`** (how to interpret tiers vs severity), **`tier_definitions`**, and capped **`similarity_highlights`** rows for prioritized review; dashboard/HTML preview surfaces **at-a-glance KPIs**, tier legend, **priority match table** with links to per-type reports, and optional **scan progress** summary so the executive report acts as the central security overview for the run.
- 📊 **Audit canonical JSON**: `audit_report.json` (`report_type: "audit"`) when `json` is in output formats; Pydantic `AuditReportDocument`; Markdown/HTML generated from the same document so the **Audit Metrics Summary** stays compatible with `audit_metrics_from_markdown_content` / dashboard parsing.
- 🖥️ **Dashboard**: `/api/reports` reads audit metrics from sibling JSON when available (fallback Markdown); report modal uses `/api/report-html` for `json/audit_report.json` when opening `md/audit_report.md` (canonical JSON preview UX).
- 📁 **Project-aware reports**: optional **project alias** for organization and improved **project-based** report storage and metadata alongside existing project workflow.
- 📁 **Dashboard**: filter reports by **project** (`/api/reports?project=…`, stats include `projects` counts).
- 📊 **Dashboard**: **severity** filter (tier bands) alongside model / project / date; aligned **`/api/reports`**, **`/api/stats`**, and card stats with optional **severity** cues on vulnerability rows.
- 🔒 **Filtered previews**: When filters are active, report **JSON / HTML / content** preview routes only serve paths **within** the filtered index; out-of-scope paths return a **guard error** instead of cross-leaking other runs.
- ⚠️ **Dashboard / previews**: reports expose **`codebase_accessible`** and **`assistant_context_warning`** when the scanned tree cannot be resolved or read next to **`security_reports`**; warning banners in list chips, HTML preview (vulnerability / executive / audit), and assistant panel.
- 🌗 **WebUI theming**: global light/dark toggle in the header (dashboard, report modal, login), first-load system preference, persisted override; **Chart.js** severity rollups **follow** theme changes via a shared **`oasis:theme-change`** hook.
- 🛡️ **Report HTML**: Jinja **autoescaping** enabled and user-controlled strings in vulnerability / executive templates passed through explicit escaping for modal and exported HTML.

### 🐛 Fixed

- 🖼️ **Dashboard HTML preview**: Executive Summary **canonical JSON** (`json/_executive_summary.json`) uses the same compact report-modal spine as other previews: **`executive-preview`** wrapper, **table of contents**, section anchors, and **return-to-TOC** links so **Chart.js** severity rollup and styling match the markdown-augmented path.

### ⚡ Changed

- 📊 **`/api/stats`**: The per-tier sidebar counts are exposed as **`severity_finding_totals`** (finding counts per tier), replacing the former **`severities`** key — same semantics as before the label fix, clearer name. Executive JSON **`similarity_highlights`** rows include optional **`tier_description`** (embedding tier range text) for UI/tooling without another schema bump.
- 🧭 **Audit wiring**: single **artifact stem** (`audit_report`) and **`md` → `json` sibling** rules shared by indexing (`json_sibling_for_format_artifact`) and the dashboard (`audit-report-paths.js`); audit HTML preview uses **Jinja `audit_decimal`** for scores/thresholds instead of inline format strings.
- 📎 **Canonical JSON `analysis_root`**: new reports store the scanned project root **relative to the `security_reports/` directory**; legacy **absolute** paths remain supported via resolution heuristics. Helpers live in **`oasis.helpers.analysis_root_path`** (shared by assistant RAG cache root and **`scan_root`** candidate resolution).

## 🚀 [0.5.1] - 2026-04-22

### ✨ Added
- 💬 **Assistant streaming**: **`POST /api/assistant/chat-stream`** (NDJSON) emits `start`, `delta`, `done` / `error` events; dashboard renders the reply progressively under the chat with auto-scroll and falls back to the non-streaming endpoint when the stream is unavailable. Chat composition (chips, input, send) moved below the conversation log.
- 🛡️ **Validate findings**: deterministic investigation (flow / access / config families) with verdict, confidence, and citations — entry points, paths to the sink, taint, mitigations, access and protocol controls, plus config/secret/crypto/log-style checks. **LangGraph** when available, otherwise a sequential fallback. Dashboard: **Validate this finding** and a verdict panel.
- 📝 **Validation narrative**: optional follow-up call to the same **Ollama** chat model to produce readable Markdown; it does not override the deterministic verdict. Request flag to disable; model from the request or the report.
- 💬 **Chat sessions per model**: session JSON **schema_version 3** stores separate threads per chat model plus a **`finding_validations`** map (keyed by file/chunk/finding indices and executive scope path) so multiple validated findings coexist; switching chat model saves the previous thread and reloads the verdict for the currently selected finding. **`POST /api/assistant/chat`** selects the validation entry matching the request finding indices for **`FINDING_VALIDATION_JSON`** in the system prompt. **`POST /api/assistant/investigate`** merges with the same key (includes **`finding_scope_report_path`** in executive mode). Dashboard: pills above **Validate this finding** show the active finding scope.
- 🧩 **Validation support**: shared pattern catalog and taxonomy for all OASIS vulnerability types, with ripgrep-backed scanning and a code fallback.
- 📐 Structured types for validation evidence and investigation results in the analysis schema.
- ✅ Automated tests for validation helpers, APIs, and schema round-trips.

### 🐛 Fixed
- 💬 Assistant: **`POST /api/assistant/session-branch`** accepts **`messages: []`** (e.g. changing chat model before any message) instead of 400 *messages required*.
- 🖼️ Dashboard HTML preview: **Executive Summary** reports in canonical JSON no longer error in the preview path.
- 💬 Assistant streaming: harmony-style reasoning tags emitted by some models (e.g. **gpt-oss** variants like `<|channel>>thought <channel|>`, `<|channel> most_thought <channel|>`, `<|channel|>analysis<|message|>`) are now recognized and extracted into `thought_segments` instead of leaking as raw tokens into `visible_markdown`.
- 💬 Assistant streaming: ollama-python's native `message.thinking` field is forwarded as its own delta channel (`{type: "delta", channel: "thinking"}`), rendered live in a collapsible reasoning block, and appended to `thought_segments` at completion so the visible answer stays clean when `think=True` is negotiated.

## 🚀 [0.5.0] - 2026-04-20

### Breaking

- **CLI**: Removed **adaptive** mode; analysis runs only through **LangGraph** (discover → scan → expand → deep → verify → report, optional PoC).
- **CLI**: Removed **analyze-type** (`standard` / `deep`); embedding similarity cache uses **file** vs **function** only.

### ✨ Added
- 🤖 **Dashboard assistant**: triage chat from the report modal; **executive** mode uses scan-wide aggregate context, severity rollup, Ollama chat model list, system-budget hints, and optional **RAG** over the embedding cache; per-request flags to disable RAG. Single-report mode can target a finding by indices; Markdown replies, sanitized HTML, and optional collapsible **thinking** blocks.
- 💾 **Chat persistence**: conversations saved beside reports; list, open, start new, and delete via REST.
- 🧩 **Assistant plumbing**: validation, safe paths, sessions, retrieval, and parsing helpers with contract tests.
- 📎 **CLI custom instructions** for analysis and for **PoC assist** prompts.
- 🧠 **LangGraph** as the only vulnerability analysis pipeline (with matching dependencies).
- 🎛️ **LangGraph max-expand**: cap on context-expand retries after verify (default **2**).
- 📎 **PoC hints** and **PoC assist**: hints from structured findings only; assist produces suggested PoC text (**no** execution).
- 📄 Canonical **JSON** reports via **output-format** (`all` or comma-separated formats).
- 🛡️ **SARIF 2.1** export and dashboard download support.
- ⚡ **Incremental reporting**: vulnerability JSON written as each type finishes.
- 📈 **Progressive Executive Summary** with scan metadata and a **progress** API.
- 🧠 **Multi-embed audit** in one run with per-model reports.
- 📊 **Audit metrics** in markdown (counts, similarity tiers) and a dashboard **comparison** table across runs.
- 🏷️ **Multi-model** state on vulnerability cards (badges, emojis).
- 📋 **Structured analysis** (Pydantic) with normalization and repair for bad model JSON.
- 📍 Richer **source / snippet line** metadata and SARIF regions; analysis schema bump.
- 🤔 Ollama **thinking** toggles for scan vs deep models.
- 🌍 Report **language** in JSON; dashboard language filter and flags.
- 🧭 Workspace **rules and agent skills** for implementation, releases, and git conventions.
- 📦 **GitHub-based CLI updates**: check and self-update against stable releases (pipx / git), optional update notice with cache, env flag to disable; **packaging** dependency for version ordering.

### 🐛 Fixed
- 🔧 **Embeddings analyze-type** default aligned with the new model (**file**).
- 📝 Vulnerability cards: title and summary before the snippet.
- 🔗 Report modal download links.
- 🖥️ Minor dashboard issues (types, refresh, logging).
- 🧭 Filters no longer hide **Executive Summary** inappropriately.
- 🧹 Safer atomic file writes on failure.
- 🧮 Progress UI: high-level LangGraph phases only, less noisy sub-phases.
- 🔎 Report date filtering and model query handling.
- 🧷 Date-chip model filter prefers local index, API as fallback.

### ⚡ Changed
- 📄 Canonical JSON and exports include **assistant-oriented** metadata (embed model, analysis root) for RAG alignment.
- 🎨 Report preview and login styling for assistant UX.
- 🎛️ More **OASIS_*** env tunables (Ollama timeouts, generation caps, LangGraph budgets, structured-output heuristics); defaults described in the shipped documentation.
- 🔑 Embedding result cache keys use **file** / **function** only.
- 💾 Cache layout: per-project folders with schema-aware cleanup.
- 🗂️ Export logic moved into a dedicated subpackage to slim core reporting code.
- 📚 Documentation refreshed for input/output, thinking flags, pipx workflow, tags, report layout, LangGraph, and removed adaptive-mode docs.
- 📈 Executive-summary progress payload version and **phases** aligned with LangGraph.
- 🎨 Logo update.
- ♻️ Embedding manager refactor into smaller steps.
- 📚 Centralized dashboard sorting/filtering and model encoding.
- 🧪 Broader tests for audit CLI, metrics, dashboard filters, and progress payloads.

## 🚀 [0.4.0] - 2025-03-21

### ✨ Added
- 🔐 Added web interface authentication with password protection
- 🌐 Added option to expose web interface on different network interfaces
- ⚙️ Added command line arguments for web interface configuration:
  - `--web-expose`: Control web interface exposure (local/all, default: local)
  - `--web-password`: Set a password for web interface access
  - `--web-port`: Configure the web server port (default: 5000)
- 🖥️ Added login page with consistent design to match the application's style
- 🔍 Added two-phase scanning architecture for optimized analysis workflow
- 🤖 Added support for separate scan and analysis models with `--scan-model` parameter
- 🧠 Added adaptive multi-level analysis mode that adjusts depth based on risk assessment
- 🔄 Added interactive model selection with separate prompts for scan and deep analysis models
- 💡 Added intelligent model filtering to recommend smaller parameter-count models (4-7B) for initial scanning phase
- 📊 Added enhanced progress tracking with nested progress bars for each analysis phase
- 📏 Added model parameter detection for intelligent model recommendations
- 🎮 Added new command-line options:
  - `--scan-model` / `-sm`: Specify lightweight model for initial scanning
  - `--adaptive` / `-ad`: Use adaptive multi-level analysis instead of standard
  - `--clear-cache-scan` / `-ccs`: Clear scan cache before starting

### 🐛 Fixed
- 🔄 Fixed model selection and switching to use the correct model for each phase
- 📈 Fixed progress bar rendering for nested analysis operations
- 💾 Fixed cache handling for different analysis modes
- 🔄 Fixed inconsistencies between displayed and actual models used
- 🧮 Fixed memory usage issues with large models during scanning

### ⚡ Changed
- 🚀 Improved analysis workflow to reduce model switching and optimize GPU memory usage
- 🎯 Enhanced model selection interface with clearer prompts and recommendations
- 📝 Improved logging with better status updates for each analysis phase
- 🔍 Enhanced vulnerability scanning with optimized two-phase scanning
- 🏗️ Reorganized analysis architecture for better code organization and modularity
- 📊 Updated progress bars to show more detailed progress information
- 💾 Improved caching system to handle both deep and quick scan results
- 📚 Enhanced documentation with new examples and usage patterns

## 🚀 [0.3.0] - 2025-03-17

Complete codebase refactoring and improvements.

### ✨ Added
- 🛡️ Added support for new vulnerability types (RCE, SSRF, XXE, Path Traversal, IDOR, CSRF)
- 📋 Added detailed vulnerability descriptions and examples
- 🎨 Added HTML template and CSS styling for better report readability
- 😊 Added better emoji support in logging for better readability
- 🧪 Added more comprehensive test files with vulnerability examples
- 🔗 Added support for custom Ollama URL

### ⚡ Changed
- 📁 Improved codebase organization and readability
- 🧩 Improved embedding and analysis process
- 💾 Improved cache management with dedicated .oasis_cache/ directory
- 📝 Enhanced logging system with custom EmojiFormatter
- 📊 Improved report generation with better styling and formatting
- 🏗️ Refactored package structure for better organization
- 📦 Updated dependency management in pyproject.toml

### 🐛 Fixed
- 💾 Fixed embeddings cache storage and validation
- 📄 Fixed report rendering with proper page breaks
- 📥 Fixed issue with model installation progress tracking
- 💾 Fixed issue with cache saving during interruption
- 🔍 Fixed issue with model availability check
- 📊 Fixed issue with progress bar updates
- 📝 Fixed issue with log message formatting

### 🔬 Technical
- ⚙️ Added configuration constants for better maintainability
- 🧩 Added Jinja2 templating for report generation
- 📝 Implemented normalized heading levels in reports
- 🛠️ Improved error handling and logging

### 📚 Documentation
- 📝 Enhanced code documentation with proper docstrings
- 📖 Added more comprehensive README with examples and usage instructions
- 💻 Improved command line interface documentation
- 📋 Added more detailed changelog
- 🗂️ Updated project structure documentation
- 💬 Added more comprehensive code comments
- 📖 Improved code readability and maintainability

## 🚀 [0.2.0] - 2025-01-29

### ✨ Added
- 📝 Enhanced logging system with contextual emojis
- 😊 Automatic emoji detection in log messages
- 🔍 Debug logging for file operations
- 📚 Proper docstrings and documentation
- 📊 Progress bar for model installation
- 🔍 Model availability check before analysis
- 🤖 Interactive model installation

### ⚡ Changed
- 📋 Moved keyword lists to global constants
- ⌨️ Improved KeyboardInterrupt handling
- 💾 Enhanced cache saving during interruption
- 📝 Improved error messages clarity
- 📄 Better handling of newlines in logs
- 🔄 Refactored logging formatter
- 📊 Enhanced progress bar updates
- 🏗️ Improved code organization

### 🐛 Fixed
- 🧪 Cache structure validation
- 📥 Model installation progress tracking
- 😊 Emoji spacing consistency
- 📝 Newline handling in log messages
- 💾 Cache saving during interruption
- 🛠️ Error handling robustness
- 📊 Progress bar updates

### 🔬 Technical
- 😊 Added emoji detection system
- 🛠️ Enhanced error handling architecture
- 🔍 Improved cache validation system
- 🧹 Added cleanup utilities
- 🚪 Better exit code handling
- 📊 More robust progress tracking
- 📁 Clearer code organization
- 🔬 Enhanced debugging capabilities

### 📚 Documentation
- 📝 Added detailed docstrings
- 💬 Improved code comments
- 📋 Enhanced error messages
- 📝 Better logging feedback
- 📊 Clearer progress indicators

## 🚀 [0.1.0] - 2024-01-15

### ✨ Added
- 🎉 Initial release
- 🔒 Basic code security analysis with Ollama models
- 📄 Support for multiple file types and extensions
- 💾 Embedding cache system for performance
- 📑 PDF and HTML report generation
- 💻 Command line interface with basic options
- 🎨 Logo and ASCII art display
- 📝 Basic logging system

### 🌟 Features
- 🤖 Multi-model analysis support
- 🔍 File extension filtering
- 🛡️ Vulnerability type selection
- 📊 Progress bars for analysis tracking
- 📋 Executive summary generation
- 🛠️ Basic error handling

### 🔬 Technical
- 🔗 Integration with Ollama API
- 📄 WeasyPrint for PDF generation
- 📝 Markdown report formatting
- 💾 Basic cache management
- 🏗️ Initial project structure