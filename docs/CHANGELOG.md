# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]

### Fixed
- fixed `suggest-manifest-components-and-ranges` filtering out pypi and cargo components for a name published to both registries (CVE-2026-149508 `uv`): rows are now keyed by name plus search key so one row per registry survives, and a bare registry component seed beside a repository-path seed (`uv` + `github.com/astral-sh/uv`) is no longer suppressed as shorthand; usage-policy restoration, caller-module promotion, and search-key alignment preserve per-registry rows, path-form ecosystem hits (golang, maven) of a bare registry name stay shorthand instead of becoming parallel rows, and the eval scorer requires every golden registry row [\[AEGIS-574\]](https://redhat.atlassian.net/browse/AEGIS-574)


## [0.12.2] - 2026-12-10

### Changed
- KPI endpoint now uses bounded incremental refresh — each request refreshes up to `limit` stale flaws (default 400), returning partial results with a `progress` block until the full selection is scored [\[AEGIS-549\]](https://redhat.atlassian.net/browse/AEGIS-549)
- lowered `skip_thr` from 0.6 to 0.4 for `data_quality` and `confidence`, accepting more useful suggestions that were previously discarded [\[AEGIS-564\]](https://redhat.atlassian.net/browse/AEGIS-564)

### Added
- added the `review_downstream_suggestions.py` script to review downstream suggestions [\[AEGIS-531\]](https://redhat.atlassian.net/browse/AEGIS-531)

### Fixed
- do not require `pytest` for `pip install aegis-ai`
- skip `review-needed` label when impact suggestion is discarded due to low data quality or confidence [\[AEGIS-564\]](https://redhat.atlassian.net/browse/AEGIS-564)
- improved `suggest-impact` CVSS accuracy for kernel storage transport subsystem CVEs with a rule for `PR:N` when the attack path is through remote fabric/transport events [\[AEGIS-567\]](https://redhat.atlassian.net/browse/AEGIS-567)


## [0.12.1] - 2026-12-03

### Fixed
- improved `suggest-impact` CVSS accuracy for KVM CVEs with a rule requiring `C:H`/`I:H` when SPTE/page-table corruption can break memory isolation [\[AEGIS-567\]](https://redhat.atlassian.net/browse/AEGIS-567)
- improved `suggest-affected-components` accuracy: corrected `glib2` → `glib` mapping, fixed Go module ecosystem inference, and prevented duplicate component aliases in output [\[AEGIS-567\]](https://redhat.atlassian.net/browse/AEGIS-567)


## [0.12.0] - 2026-11-30

### Changed
- `osidb-bot` no longer automatically downgrades `CRITICAL` impact flaws — suggestions to lower a `CRITICAL` impact are recorded as `AI-Bot-Pending` for human review [\[AEGIS-558\]](https://redhat.atlassian.net/browse/AEGIS-558)
- `osidb-bot` now processes flaws in the `REVIEW` workflow [\[AEGIS-561\]](https://redhat.atlassian.net/browse/AEGIS-561)
- reduced `aegis-ai` container image size by ~50% [\[AEGIS-560\]](https://redhat.atlassian.net/browse/AEGIS-560)
- parallelized `make test` with `pytest-xdist` [\[AEGIS-538\]](https://redhat.atlassian.net/browse/AEGIS-538)
- renamed `suggest-manifest-component-and-state` to `suggest-manifest-components-and-ranges` in CLI and Web API, reworked to store advisory-extracted ranges for seeds without usable OSV ranges beside the downstream rows [\[AEGIS-559\]](https://redhat.atlassian.net/browse/AEGIS-559)

### Added
- `osidb-bot` creates a `review-needed` label for uncertain `IMPORTANT` impact suggestions to flag potential `CRITICAL` candidates for human review [\[AEGIS-561\]](https://redhat.atlassian.net/browse/AEGIS-561)
- `osidb-bot` now records failure reasons in `manual-triage` labels and includes failed/discarded suggestion details [\[AEGIS-476\]](https://redhat.atlassian.net/browse/AEGIS-476)

### Fixed
- `osidb-bot` returns non-zero exit status on `RuntimeError` so CronJob failures are properly detected [\[AEGIS-476\]](https://redhat.atlassian.net/browse/AEGIS-476)
- stopped writing internal `kernel_flags` to OSIDB `aegis_meta` [\[AEGIS-561\]](https://redhat.atlassian.net/browse/AEGIS-561)
- fixed overlapping OSIDB writes by tracking in-flight writes with a counter to prevent checkpoint advancement while writes are still running [\[AEGIS-561\]](https://redhat.atlassian.net/browse/AEGIS-561)
- added missing `http://` scheme to default `AEGIS_LLM_HOST` and `AEGIS_SAFETY_LLM_HOST` [\[AEGIS-560\]](https://redhat.atlassian.net/browse/AEGIS-560)


## [0.11.0] - 2026-11-12

### Added
- added `suggest-manifest-component-and-state` to CLI, Web API, and `osidb-bot` — maps flaw components to same-project downstream packaging names and affectedness hints via bomq and Anitya catalogs [\[AEGIS-540\]](https://redhat.atlassian.net/browse/AEGIS-540)
- `suggest-affected-components` now supports additional non-distribution package ecosystems (`composer`, `conan`, `cran`, `hex`, `luarocks`, `nuget`, `opam`, `otp`, `pub`, `swift`) [\[AEGIS-537\]](https://redhat.atlassian.net/browse/AEGIS-537)

### Fixed
- `osidb-bot` skips mitigation suggestions for kernel CVEs to avoid misleading module-disable advice [\[AEGIS-555\]](https://redhat.atlassian.net/browse/AEGIS-555)
- improved Go component suggestions to use OSIDB naming as ground truth for versioned module paths and distribution names [\[AEGIS-496\]](https://redhat.atlassian.net/browse/AEGIS-496)
- `suggest-affected-components` hex ecosystem guidance no longer overrides an ecosystem reported by a GitHub advisory or the CNA package URL [\[AEGIS-537\]](https://redhat.atlassian.net/browse/AEGIS-537)
- hardened SARIF reporting: warn on expiring GitHub upload tokens, avoid partial uploads, keep rule IDs stable across scanner runs, and resolve result severity per SARIF 2.1.0 [\[AEGIS-538\]](https://redhat.atlassian.net/browse/AEGIS-538)


## [0.10.3] - 2026-11-05

### Changed
- `osidb-bot` now automatically suggests the `statement` and `mitigation` fields, too [\[AEGIS-548\]](https://redhat.atlassian.net/browse/AEGIS-548)
- removed `AEGIS_LLM_TEMPERATURE` and `AEGIS_LLM_TOP_P` environment variables to comply with upcoming Gemini API changes [\[AEGIS-526\]](https://redhat.atlassian.net/browse/AEGIS-526)

### Added
- added support for API gateways (EnMaaS) via `AEGIS_LLM_PROVIDER` and `AEGIS_LLM_API_KEY` environment variables [\[#994\]](https://github.com/RedHatProductSecurity/aegis-ai/pull/994)
- added the `--use-fixtures` option for `suggest-*` commands in Aegis CLI to use cached eval fixtures when available [\[AEGIS-545\]](https://redhat.atlassian.net/browse/AEGIS-545)
- `suggest-affected-packages` now reports per-binary affectedness with `BinaryAffectednessEntry` and `build_nvr` in output [\[AEGIS-492\]](https://redhat.atlassian.net/browse/AEGIS-492)
- `osv_dev_*` tools can now be disabled via `AEGIS_USE_OSV_DEV_TOOL_CONTEXT` [\[AEGIS-545\]](https://redhat.atlassian.net/browse/AEGIS-545)
- added analyst steering notes to CVE prompt context for internal analysis guidance [\[AEGIS-253\]](https://redhat.atlassian.net/browse/AEGIS-253)
- evaluation suite now supports per-case OSIDB field masking and tool disabling [\[AEGIS-545\]](https://redhat.atlassian.net/browse/AEGIS-545)

### Fixed
- fixed `suggest-impact` underestimation on kernel CVEs involving `kfree()`-without-RCU UAF and network-triggered races, which caused a CRITICAL -> MODERATE underestimation on CVE-2026-98432 [\[AEGIS-545\]](https://redhat.atlassian.net/browse/AEGIS-545)


## [0.10.2] - 2026-10-26

### Changed
- `osidb-bot` now initializes empty `impact` fields from the LLM even when confidence or data quality is below the threshold [\[AEGIS-523\]](https://redhat.atlassian.net/browse/AEGIS-523)
- `osidb-bot` now overwrites placeholder `From CVEorg collector` titles with LLM-generated descriptions [\[AEGIS-528\]](https://redhat.atlassian.net/browse/AEGIS-528)

### Added
- offloaded blocking OSIDB calls to threads, which significantly increased the Aegis throughput in case OSIDB takes long time to respond [\[AEGIS-534\]](https://redhat.atlassian.net/browse/AEGIS-534)
- evaluation suite now supports evaluator-specific score thresholds, with `EcosystemEvaluator` threshold set to 0.8 [\[AEGIS-517\]](https://redhat.atlassian.net/browse/AEGIS-517)

### Fixed
- improved `suggest-impact` CVSS accuracy for kernel CVEs with rules for USB driver physical attack vectors, KVM guest availability assessment, and process resource theft via file descriptor capabilities [\[AEGIS-529\]](https://redhat.atlassian.net/browse/AEGIS-529)
- restricted `osidb_flaw_tool` to the CVE being analyzed, preventing unnecessary network requests and significant slowdowns with `gemini-3.8-flash` [\[AEGIS-529\]](https://redhat.atlassian.net/browse/AEGIS-529)
- bundled CWE definitions as fallback for offline use, with proper cache invalidation and deferred cache directory creation to prevent startup crashes [\[AEGIS-536\]](https://redhat.atlassian.net/browse/AEGIS-536)
- fixed `osidb-bot` `_ecosystems` change tracking in `suggest_components()` [\[AEGIS-523\]](https://redhat.atlassian.net/browse/AEGIS-523)
- improved `suggest-affected-components` ecosystem suggestions for standalone server software like Apache Tomcat [\[AEGIS-517\]](https://redhat.atlassian.net/browse/AEGIS-517)
- improved kernel CVSS evaluation rubric to accept cross-namespace boundary crossings and guest VM privilege mappings [\[AEGIS-529\]](https://redhat.atlassian.net/browse/AEGIS-529)


## [0.10.1] - 2026-10-16

### Changed
- migrated build system toolset from Deptopia to bomq [\[AEGIS-525\]](https://redhat.atlassian.net/browse/AEGIS-525)
- retrained kernel classifier model with updated dataset [\[AEGIS-512\]](https://redhat.atlassian.net/browse/AEGIS-512)

### Added
- infer `kpanic` flag from CVSS vector when the kernel classifier is unavailable [\[AEGIS-532\]](https://redhat.atlassian.net/browse/AEGIS-532)
- added `--markdown` / `-m` flag to CLI for human-readable output with backtick-wrapped CVSS metric tokens [\[AEGIS-532\]](https://redhat.atlassian.net/browse/AEGIS-532)
- added `--local` mode to `analyze_kernel_accuracy.py` for offline evaluation [\[AEGIS-532\]](https://redhat.atlassian.net/browse/AEGIS-532)
- exposed bot history and common dashboard filters in KPI endpoints [\[AEGIS-513\]](https://redhat.atlassian.net/browse/AEGIS-513)

### Fixed
- fixed CLI JSON output corruption caused by `rich` text wrapping [\[AEGIS-532\]](https://redhat.atlassian.net/browse/AEGIS-532)
- fixed delegated Kerberos authentication: isolated per-request credentials, handled ccache ownership, and paginated bearer-authenticated requests [\[AEGIS-513\]](https://redhat.atlassian.net/browse/AEGIS-513)
- fixed KPI endpoints to forward user credentials to OSIDB queries [\[AEGIS-513\]](https://redhat.atlassian.net/browse/AEGIS-513)
- retry on `ModelAPIError` (server disconnect), HTTP 429 (quota exhaustion), and LLM timeouts; lowered default `AEGIS_LLM_TIMEOUT_SECS` from 300s to 200s [\[AEGIS-530\]](https://redhat.atlassian.net/browse/AEGIS-530)


## [0.10.0] - 2026-10-08

### Changed
- `suggest-impact` for kernel CVEs now provides more accurate suggestions with the `XGBoost` classifier disabled [\[AEGIS-507\]](https://redhat.atlassian.net/browse/AEGIS-507)

### Added
- established a shared, reproducible evaluation baseline for kernel-related Aegis changes [\[AEGIS-510\]](https://redhat.atlassian.net/browse/AEGIS-510)
- added scripts to identify embargoed CVEs via OSIDB and filter them from feedback CSVs [\[AEGIS-514\]](https://redhat.atlassian.net/browse/AEGIS-514)
- extended kernel CVE evaluation dataset from 44 to 111 CVEs with ground-truth data from security analysts [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)

### Fixed
- `suggest-impact` for kernel CVEs now applies kernel-specific CVSS rules (`RULES_KERNEL_ADDENDUM`) unconditionally, without requiring the kernel classifier to be enabled [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)
- improved `suggest-impact` CVSS accuracy for kernel CVEs with rules for user-namespace capabilities, KVM scope changes, availability severity, cross-namespace network control, Bluetooth socket privileges, BPF token assessment, attacker-controlled races, device-driver integrity, and UAF confidentiality/integrity [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)
- improved `quality-review` evaluator to use phrase-based matching for mitigation rewrite rules, eliminating false positives
- improved kernel CVSS evaluation rubric to accept UAF code execution, authoritative issuer citations, data-carrying kernel structures, and KVM boundary crossings as valid justification [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)


## [0.9.4] - 2026-10-01

### Changed
- gated OSIDB component tools (`component_count_tool`, `component_flaw_tool`) behind `AEGIS_USE_OSIDB_COMPONENT_TOOL_CONTEXT`, disabled by default, to reduce Aegis latency [\[AEGIS-522\]](https://redhat.atlassian.net/browse/AEGIS-522)
- excluded `statement` and `mitigation` fields from `suggest-impact` input context, as these are typically empty when impact is being suggested in practice [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)

### Added
- added build system toolset for binary RPM enumeration via Deptopia/Koji, with pre-aggregated lookups to avoid LLM timeouts, gated behind `AEGIS_USE_BUILD_SYSTEM_TOOL_CONTEXT` [\[AEGIS-491\]](https://redhat.atlassian.net/browse/AEGIS-491)
- added script to update kernel evals CSV from live OSIDB [\[AEGIS-511\]](https://redhat.atlassian.net/browse/AEGIS-511)

### Fixed
- `suggest-affected-components` now distinguishes vulnerable components from merely mentioned ones, reducing false affects [\[AEGIS-500\]](https://redhat.atlassian.net/browse/AEGIS-500)
- excluded OSIDB fields are now also filtered from the prompt context, not just from tool responses, preventing the LLM from seeing ground-truth data it should predict [\[AEGIS-516\]](https://redhat.atlassian.net/browse/AEGIS-516)
- fixed `osidb-bot` state tracking: use search-time `updated_dt` to avoid a TOCTOU race that silently skipped CVEs updated meanwhile [\[AEGIS-518\]](https://redhat.atlassian.net/browse/AEGIS-518)


## [0.9.3] - 2026-09-24

### Fixed
- `component_count_tool` and `component_flaw_tool` now handle `OSIDBUnauthorizedError` gracefully instead of letting it propagate to the agent [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)


## [0.9.2] - 2026-09-23

### Changed
- `suggest-impact` for kernel CVEs now uses LLM self-consistency instead of a reconciliation pipeline, with improved prompt guidance for kernel-specific attack vectors [\[AEGIS-499\]](https://redhat.atlassian.net/browse/AEGIS-499)
- `suggest-affected-components` defaults to `generic` ecosystem instead of `upstream` [\[AEGIS-505\]](https://redhat.atlassian.net/browse/AEGIS-505)
- `osidb-bot` no longer restricts processing to specific flaw sources [\[AEGIS-477\]](https://redhat.atlassian.net/browse/AEGIS-477)
- `osv_dev_cve_tool` and `external_references_tool` now restrict responses to the queried CVE data [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- OSV.dev and GHSA responses are filtered before sending to LLM to reduce context size [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- doubled the default value for `AEGIS_LLM_INPUT_TOKENS_WARN_THR` [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- evaluation suite migrated to `gemini-3.8-flash` [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)

### Added
- added `component` filter to `GET /api/v1/analysis/kpi/osidb-bot` endpoint [\[AEGIS-494\]](https://redhat.atlassian.net/browse/AEGIS-494)
- added KPI endpoint filters for component feedback: `cve_id`, `source_component`, and `multiple_source_components` query parameters on `GET /api/v1/analysis/kpi/cve` [\[AEGIS-445\]](https://redhat.atlassian.net/browse/AEGIS-445)
- KPI endpoint now reports feedback under canonical public feature names, so manual and programmatic (osidb-bot) log entries unify under `feature=all`; component matching is case-sensitive, and raw query aliases `source_component` and `cve_description` remain accepted, mapping to `suggest-affected-components` and `suggest-description`, respectively [\[AEGIS-445\]](https://redhat.atlassian.net/browse/AEGIS-445)
- added `scripts/populate_evals_cache.py` to pre-populate evals caches [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- added script to analyze `suggest-impact` accuracy on kernel CVEs [\[AEGIS-499\]](https://redhat.atlassian.net/browse/AEGIS-499)

### Fixed
- fixed OSIDB component flaw querying: corrected field names, added server-side embargo filtering, and fixed serialization errors [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- improved LLM prompt guidance for `suggest-affected-packages` (null-PURL handling) and `suggest-affected-components` (Qt umbrella components) [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- improved handling of `OSIDBFlawNotFoundError` in the OSIDB tool [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)
- kernel classifier now discards results below confidence threshold and caches low-confidence outcomes [\[AEGIS-499\]](https://redhat.atlassian.net/browse/AEGIS-499)
- hardened kernel vulns repo git operations: centralized sync, switched mirror [\[AEGIS-484\]](https://redhat.atlassian.net/browse/AEGIS-484)
- implemented retry on HTTP 503, and limited concurrent connections while fetching context for the kernel classifier  [\[AEGIS-499\]](https://redhat.atlassian.net/browse/AEGIS-499)
- improved handling OSIDB cache misses in evals when OSIDB is unavailable [\[AEGIS-506\]](https://redhat.atlassian.net/browse/AEGIS-506)


## [0.9.1] - 2026-09-15

### Changed
- migrated pydantic-ai provider HTTP client to `httpx2`

### Added
- added `suggest-affected-packages` feature to CLI and REST API — suggests SRPM-level affectedness per update stream [\[AEGIS-490\]](https://redhat.atlassian.net/browse/AEGIS-490)
- added `query-affected-components` deterministic feature to CLI and REST API — returns known affected components from OSIDB [\[AEGIS-489\]](https://redhat.atlassian.net/browse/AEGIS-489)
- added `GET /api/v1/analysis/kpi/osidb-bot` endpoint with CVSS tracking, distance metrics, and incremental caching
- included `purl` and `ps_update_stream` in OSIDB tool affect data [\[AEGIS-489\]](https://redhat.atlassian.net/browse/AEGIS-489)
- added bound mode to `DataQualityEvaluator` and `ConfidenceEvaluator` [\[AEGIS-490\]](https://redhat.atlassian.net/browse/AEGIS-490)

### Fixed
- `osidb-bot` now reliably records `aegis_meta` entries even when suggestion matches the current value or is empty [\[AEGIS-488\]](https://redhat.atlassian.net/browse/AEGIS-488)
- prevented product edition abbreviations from being extracted as components in `suggest-affected-components` [\[AEGIS-498\]](https://redhat.atlassian.net/browse/AEGIS-498)
- allowed fetching GHSA advisories from `open-telemetry/opentelemetry-go` [\[AEGIS-495\]](https://redhat.atlassian.net/browse/AEGIS-495)
- retry LLM prompts on `httpx2.ReadError`

## [0.9.0] - 2026-08-12

### Changed
- `osidb-bot` now tracks flaws by `updated_dt` instead of `created_dt`, enabling re-processing when flaw data is updated in OSIDB [\[AEGIS-479\]](https://redhat.atlassian.net/browse/AEGIS-479)
- `osidb-bot` now requires workflow classification before processing, ensuring flaws are handled only after the OSIDB backend has created the Jira task [\[AEGIS-479\]](https://redhat.atlassian.net/browse/AEGIS-479)
- `osidb-bot` now skips the OSIDB save when no fields are updated, preventing unnecessary reprocessing [\[AEGIS-479\]](https://redhat.atlassian.net/browse/AEGIS-479)

### Added
- added SAST/SARIF reporting to Konflux CI pipelines with human-readable summaries and GitHub Code Scanning uploads [\[AEGIS-86\]](https://redhat.atlassian.net/browse/AEGIS-86)


## [0.8.3] - 2026-08-10

### Changed
- `osidb-bot` now logs the OSIDB response body when label creation fails [\[AEGIS-486\]](https://redhat.atlassian.net/browse/AEGIS-486)

### Fixed
- fixed `osidb-bot` label creation broken by OSIDB's `label` → `name` field rename in the v2 labels API [\[AEGIS-486\]](https://redhat.atlassian.net/browse/AEGIS-486)


## [0.8.2] - 2026-08-06

### Changed
- migrated to `ruff 0.16.x` with all new lint rules resolved [\[AEGIS-482\]](https://redhat.atlassian.net/browse/AEGIS-482)
- `osidb-bot` uses `workflow` label type for `manual-triage` instead of `alias` [\[AEGIS-480\]](https://redhat.atlassian.net/browse/AEGIS-480)
- `osidb-bot` filters flaws by `workflow_name` server-side via `osidb-bindings 5.13.0`, replacing client-side classification filtering [\[AEGIS-483\]](https://redhat.atlassian.net/browse/AEGIS-483)

### Fixed
- moved blocking git operations off the event loop in `kernel_cve_lookup()` [\[AEGIS-482\]](https://redhat.atlassian.net/browse/AEGIS-482)
- narrowed global cache lock in GHSA and OSIDB eval cache retrievers to avoid serializing unrelated lookups [\[AEGIS-482\]](https://redhat.atlassian.net/browse/AEGIS-482)
- fixed timezone-naive `datetime` usage in osidb-bot and `feature_deps` [\[AEGIS-482\]](https://redhat.atlassian.net/browse/AEGIS-482)
- bumped `torch` lower bound to `2.13.0` to address `CVE-2025-3000`


## [0.8.1] - 2026-07-28

### Fixed
- accept both lists and strings for `comments` in web API CVE input to fix `ValidationError` from OSIM requests [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)


## [0.8.0] - 2026-07-28

### Changed
- `osidb-bot` tool call logging is now less verbose [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)
- relaxed the validation regex for CVE IDs [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)

### Added
- `osidb-bot` now retries failed CVEs with configurable `--max-retries` and labels last-retry failures as `manual-triage` [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)
- `osidb-bot` now records `tools_used` in `aegis_meta` entries [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)
- added multi-feature CVE analysis endpoint to the REST API [\[AEGIS-456\]](https://redhat.atlassian.net/browse/AEGIS-456)
- REST API now accepts user-provided CVE data for analysis of external (non-OSIDB) CVEs with per-request agent selection [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)
- added `make generate-openapi` and `make check-openapi` targets for OpenAPI doc generation and CI validation [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)
- added `KpanicOverestimationEvaluator` for kernel CVE impact evaluations [\[AEGIS-441\]](https://redhat.atlassian.net/browse/AEGIS-441)
- evaluation suite now reports per-evaluator assertion rates and fails when average score is below threshold [\[AEGIS-441\]](https://redhat.atlassian.net/browse/AEGIS-441)
- evaluation suite now exports cache-miss fixtures for offline import from CI logs [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)
- added evaluation cases for `SuggestImpact` [\[AEGIS-461\]](https://redhat.atlassian.net/browse/AEGIS-461)
- `external_references_tool` now allows Grafana security advisories and GitHub repos [\[AEGIS-461\]](https://redhat.atlassian.net/browse/AEGIS-461)
- added `revert_manual_workflow.py` script with `--jobs` option for concurrent CVE processing [\[AEGIS-475\]](https://redhat.atlassian.net/browse/AEGIS-475)

### Fixed
- `osidb-bot` now catches all unhandled exceptions per CVE and skips label creation in read-only mode [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)
- `osidb-bot` now deduplicates `workflow_state_in` in `FlawFinder.search()`
- `osidb-bot` now logs the number of actually processed CVEs [\[AEGIS-462\]](https://redhat.atlassian.net/browse/AEGIS-462)
- `suggest-cwe` prompt now distinguishes similar-sounding CWE weaknesses [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)
- `suggest-impact` now provides more accurate CVSS suggestions for SSRF and path-traversal flaws [\[AEGIS-461\]](https://redhat.atlassian.net/browse/AEGIS-461)
- `suggest-impact` now falls back to OSIDB when web API static context is insufficient [\[AEGIS-456\]](https://redhat.atlassian.net/browse/AEGIS-456)
- `tools_used` is now correctly populated from pydantic-ai message history [\[AEGIS-431\]](https://redhat.atlassian.net/browse/AEGIS-431)


## [0.7.6] - 2026-07-13

### Changed
- overhauled kernel CVE impact classifier training pipeline with improved feature extraction, data preparation, and model evaluation
- `external_references_tool` now uses URL prefix matching with per-repo granularity and path-level filtering for GitHub URLs

### Added
- `osidb-bot` now creates `kpanic` labels from kernel classifier flags
- `osidb-bot` now creates a `manual-triage` label on failure or when suggestions are discarded
- added `--max-age` option to `osidb-bot` to limit flaw search window (defaults to 1 year)
- added `suggest-description` evaluation cases for 8 CVEs

### Fixed
- `suggest-description` now suppresses CWE mentions in suggested descriptions
- `osidb-bot` now filters flaws by `classification` client-side in `FlawFinder.search()`
- `osidb-bot` now processes flaws with empty workflow state again
- `osidb-bot` now implements failure recovery in `apply_suggestions()` and always writes `aegis_meta`
- added 30s aggregate timeout for external reference fetches
- fixed missing `metadata` argument in `LINUXCVEToolResponse` error paths
- improved eval judges to prevent hallucinated CWE names and correctly distinguish attack vector from exploit availability


## [0.7.5] - 2026-06-26

### Changed
- `osidb-bot` now records `data_quality` and `confidence` in `aegis_meta`, including when suggestions are discarded
- migrated MCP servers from deprecated `MCPServerStdio` to `MCPToolset` + `StdioTransport` (pydantic-ai v2)
- treat empty env vars as unset in `get_env_*()` settings helpers

### Added
- added `quality-review` feature with weighted FQI (Flaw Quality Index) rubric and Customer Lens
- added `external_references_tool` for fetching CVE reference URLs
- added `--read-only` option to `osidb-bot` to skip OSIDB data updates
- added `--force` option to `osidb-bot` to skip flaw eligibility validation
- added Maven ecosystem eval cases for `suggest-affected-components` using `groupId/artifactId` format

### Fixed
- handle Mozilla CVEs with sparse `comment_zero`
- bound memory for kernel patch and HTML fetches in the classifier
- resolve specific artifacts instead of umbrella project names in `suggest-affected-components`
- improved tool call logging readability


## [0.7.4] - 2026-06-05

### Fixed
- `osidb-bot` no longer processes flaws with empty state
- `osidb-bot` now excludes flaws without a CVE ID from processing
- replaced deprecated `UV_NATIVE_TLS` with `UV_SYSTEM_CERTS` in container image


## [0.7.3] - 2026-06-05

### Changed
- `suggest-cwe` now filters out Prohibited and Discouraged CWEs from suggestions

### Added
- `suggest-affected-components` now suggests upstream `ecosystems` for affected components
- `osidb-bot` now records suggested ecosystems in `aegis_meta`
- added `osv_dev_ghsa` tool for GHSA lookups via OSV.dev
- added evaluation cases with ecosystem ground-truth for `suggest-affected-components`
- added GHSA cache for OSV.dev responses in the evaluation suite
- show actual/expected output when `DataQualityEvaluator` fails

### Fixed
- use full Go module paths in `suggest-affected-components`
- use bare package names without ecosystem prefixes in `suggest-affected-components`
- corrected `glib` component mapping in `suggest-affected-components`
- `osidb-bot` now covers all currently used CVE source types
- retry LLM prompt on `ModelHTTPError: status_code: 502`


## [0.7.2] - 2026-05-25

### Changed
- `osidb-bot` now discards low-quality suggestions
- `suggest-impact` revision now uses a self-contained prompt for better performance
- reworked the definition of `data_quality` and `confidence` to provide more meaningful values
- retrained kernel CVE impact classifier with refreshed patch data

### Added
- added semantic scoring for `suggest-affected-components` feedback
- added `DataQualityEvaluator` for `suggest-impact` 
- included `data_quality` and `confidence` in evaluation results of `suggest-affected-components`
- added evaluation cases based on feedback from security analysts
- retry LLM prompt on `ModelHTTPError: status_code: 504` and `UnexpectedModelBehavior` exceptions
- deduplicate stable-backport patches before sending to the LLM in the kernel classifier

### Fixed
- do not suggest `kernel` component for `macOS` CVEs
- `osidb-bot` now checks for existing RH CVSS early to avoid unnecessary resource consumption
- `osidb-bot` now skips incomplete impact suggestions without logging a traceback
- prevent kernel tool leakage into non-impact features and ensure kernel classifier runs before agent for kernel CVEs
- strengthened prompt guidance to discourage CRITICAL impact suggestions
- generate `override_note` when CVSS score changes without vector change
- apply `llm_prompt_timeout` to `suggest-impact` revision calls and fix failure handling
- drop misleading CVSS ignore clause from `suggest-impact` prompt
- improved tool call logging readability
- suppressed `MCPServerStdio` deprecation warnings
- increased `pydantic-ai` output retries and added logging for validation failures


## [0.7.1] - 2026-05-12

### Added
- added a CI test to check that no git-tracked files are excluded by `.dockerignore`

### Fixed
- replaced deprecated `retries` with `tool_retries` in pydantic-ai agent configuration
- fixed stable release versioning


## [0.7.0] - 2026-05-11

### Changed
- `suggest-impact` now incorporates kernel patch context and integrates the kernel impact classifier for severity reconciliation on kernel CVEs
- the `suggest-impact` explanation is revised when the kernel classifier adjusts the score or impact

### Added
- added `--refresh-cache` flag to regenerate OSIDB cache entries in evals
- added verbose pipeline diagnostics to `suggest-impact`
- added evaluation cases and annotations based on feedback from security analysts
- documented eval framework, environment variables, and guardrail docstrings

### Fixed
- improved `suggest-affected-components` accuracy and Chromium sub-component mapping
- do not suggest sub-services as separate affected components
- addressed security scanner findings in OpenAPI and container image
- deferred safety agent import until after the enabled check


## [0.6.3] - 2026-04-27

### Changed
- improved kernel CVE classifier training pipeline with better feature extraction
- retrained kernel classifier with 83 additional IMPORTANT CVEs and expanded test set
- penalize long lists in the output of `suggest-affected-components` evals
- exclude `affects` from the input of `suggest-affected-components`

### Added
- added kernel impact classifier runtime module
- added evaluation cases and annotations based on feedback from security analysts
- CI can skip evals when the PR description contains `CI: skip-pr-evals`

### Fixed
- improved LLM prompt templates based on feedback
- do not suggest fields unrelated to a specific feature
- do not suggest `title` and `components` in `suggest-cwe`
- do not mention exploit availability in suggestions
- added a hint for CWE-617 to CWE tool
- improved error handling in `component-intelligence` API endpoint
- improved handling of OSIDB auth and lookup failures
- improved handling of validation errors in feedback API endpoints
- made certain fields required in feedback API endpoints
- avoid logging of GSSAPI tracebacks in non-debug mode


## [0.6.2] - 2026-03-23

### Added
- added a few more annotations for occasionally failing evaluation cases

### Fixed
- adjusted prompt so drafted statements do not show the impact in all caps
- improved handling of `osidb-bot` authentication failures while connecting to OSIDB


## [0.6.1] - 2026-03-18

### Changed
- `osidb-bot` does not refuse to connect to production OSIDB anymore
- `osidb-bot` now processes flaws with empty state, too

### Added
- added a few more annotations for occasionally failing evaluation cases

### Fixed
- OSIDB bot response text on failure is now truncated in `osidb-bot` log messages


## [0.6.0] - 2026-03-13

### Changed
- Aegis CLI is now much faster in case no time-consuming task is actually triggered
- evaluation suite log is now less verbose to avoid log truncation by CI providers

### Added
- introduced the `suggest-affected-components` feature in Aegis CLI and REST API, covered by evals
- added support for delegation of Kerberos credentials from REST API to AI-initiated OSIDB tool calls
- introduced the `osidb-bot` command to save suggestions directly to OSIDB without any user interaction
- added logging of e-mails that do not match the authenticated Kerberos user on the feedback endpoints
- asynchronous scoring of semantic proximity based on `LLMJudge` on the `programmatic-feedback` endpoint
- implemented LLM prompt retry on `ModelHTTPError: status_code: 500` to eliminate intermittent failures

### Fixed
- aligned `impact` with `cvss3_score` in case LLM suggested a contradicting `impact` value
- Aegis does not transitively depend on `python-diskcache-5.6.3`, which was vulnerable, any more
- the `component-intelligence` Aegis feature now works again
- improved handling of timeouts on Gemini API to make it work with lower `AEGIS_LLM_TIMEOUT_SECS`
- improved evaluation suite log to ease debugging of CI failures
- improved initialization of `LLMJudge` to support additional evaluation configurations
- adapted evaluation suite to work reliably with the latest version of Gemini API


## [0.5.3] - 2026-01-27

### Changed
- lowered verbosity of the CWE toolset, which does not need to be debugged any more

### Added
- added `/api/v1/programmatic-feedback` REST API endpoint for automatic feedback collection
- added evaluation cases based on the feedback from security analysts

### Fixed
- fixed data validation errors with `deepseek-ai/DeepSeek-R1-Distill-Qwen-32B` used as LLM
- fixed compatibility with `pydantic-ai-slim-1.46.0` when Gemini API is used as LLM
- tweaked the `suggest-statement` LLM prompt based on feedback to improve suggestions
- added handling for JSON decoding errors


## [0.5.2] - 2026-01-19

## Fixed
- an interim fix for OSIM-submitted feedback (read `cveId` if `cve_id` is not available)


## [0.5.1] - 2026-01-14

### Changed
- enabled GPU acceleration in `SecBERT` fine-tuning (bringing approx. 300x speedup)
- the `wikipedia` tool (introduced in Aegis 0.2.6) is no longer enabled by default
- dropped the constraint on the highest Python version

### Added
- introduced `HIGH_CONFIDENCE_PENALTY_DIVISOR` parameter in evals to provide more useful score
- the `SecBERT` classifier is now included in the container image for ML experiments
- added evaluation cases based on the feedback from security analysts
- updated/extended Aegis documentation and improved its structure


## [0.5.0] - 2025-12-18

### Changed
- improved `suggest-description` based on a CVE Description Gem used by security analysts at Red Hat
- the `search_cwes` tool was reimplemented using `TF-IDF` (Term Frequency-Inverse Document Frequency)
- the size of the `aegis-ai` container image was reduced from 2.89 GB to 1.14 GB

### Added
- added evaluation cases based on the feedback from security analysts
- the feedback API endpoint now supports querying for all features
- the result of the `search_cwes` tool is now logged
- a warning is now logged when a disallowed CWE is filtered out from the output of `suggest-cwe`
- long running LLM prompts are now periodically logged every 60 seconds

### Fixed
- fixed handling of the `disallowed` flag in CWE cache
- the LLM prompt is now retried on `ModelHTTPError` to recover from occasional failures of the LLM engine


## [0.4.4] - 2025-12-08

### Changed
- the feedback API endpoint now writes the data to a shared CSV file protected by a file lock
- suggested impact and CVSS score are now evaluated separately in the evaluation suite
- the evaluation suite now provides more user-friendly error messages on failure

### Added
- the feedback log now includes additional fields (rejection reason and Aegis version)
- initiation of HTTP connections is now logged (previously only their completion was logged)
- added evaluation cases based on the feedback from security analysts
- the evaluation suite now covers also the suggested CVSS vector
- added an API endpoint to query redacted data from the feedback log
- fine-grained tagging of known-to-fail cases in the evaluation suite

### Fixed
- OSIDB fields exclusion now works properly with `osidb_cache` used by the evaluation suite
- tweaked `suggest-impact` and `suggest-statement` LLM prompts to provide better suggestions


## [0.4.3] - 2025-11-25

### Changed
- bump to pydantic-evals,pydantic-ai 1.22.0
- dynamic filtering of CVE data - using data dependencies injection with `osidb_tool`
- dynamic filtering of CVE data when supplied direct with static content
- enhanced `suggest-statement` analysis feature to also suggest `mitigation`
- increased `AEGIS_LLM_INPUT_TOKENS_WARN_THR` to 65536

### Added
- added `AEGIS_LLM_TEMPERATURE`, `AEGIS_LLM_TOP_P`, and `AEGIS_LLM_MAX_TOKENS` env vars
- retry the prompt with a gradually increasing delay on an internal failure of the LLM provider
- added evaluation cases based on the feedback from security analysts
- `suggest-description` now expands all acronyms used in the description

### Fixed
- `title` and `description` are now more consistent with each other in `suggest-description`


## [0.4.2] - 2025-11-14

### Added
- extend the `suggest-cwe`, `suggest-description`, and `suggest-impact` evals based on feedback
- show expected output and the reason for assertion success/failure in the evaluation report

### Fixed
- improve quality of `suggest-description` and `suggest-impact` based on feedback


## [0.4.1] - 2025-11-11

### Changed
- bump to osidb-bindings 5.1.0
- bump to pydantic-ai 1.14.0
- decrease verbosity of `search_cwes` when not debugging

### Added
- write log messages also to a log file when the `AEGIS_LOG_FILE` environment variable is set
- log the outcome of `suggest-impact` feature

### Fixed
- make `make eval-debug` work again
- handle evaluator failures accordingly
- do not mix types in `agent_default_max_retries`
- retry prompt with high temperature when RECITATION filter triggers
- make aegis work again with `ollama`
- ensure consistency of `cvss3_{vector,score}` in `suggest-impact`


## [0.4.0] - 2025-11-04

### Changed
- web console disabled by default
- bump to pydantic-ai 1.4.0
- simplified `AegisFeatureModel` to reduce LLM overhead
- refactored agents and toolsets internals
- renamed `rewrite-{description,statement}` to `suggest-{description,statement}`, respectively
- `AEGIS_CORS_TARGET_URL` was replaced by `AEGIS_CORS_TARGET_REGEX` to support multiple CORS origins

### Added
- added `/healthz` endpoint of the web server without authentication and logging
- added `AEGIS_AGENT_MAX_RETRIES` env var defining number of times agent will retry.
- added new data_quality assessment via data critic subagent to all analysis.


## [0.3.1] - 2025-10-17

### Changed
- bump to pydantic-ai 1.1.0
- unify the logging format for tests/evals, cli and web
- trigger build of the FAISS index before starting the web service
- eliminate unneeded dependencies in the container image
- drop `Containerfile.eval` no longer maintained

### Added
- add `api/v1/feedback` REST api endpoint (and environment variable `AEGIS_WEB_FEEDBACK_LOG`)
- log start/finish of all tool calls
- extend the `suggest-cwe` evaluation suite based on the UAT feedback

### Fixed
- use stable version string in stable container images
- tweak google gemini safety settings
- set POST request timeout in `osvdev` tool


## [0.3.0] - 2025-10-10

### Added
- add `AEGIS_CWE_TOOL_ALLOWED_CWE_IDS` env var defining allowed CWE-IDs
- make the REST API support Kerberos auth (when `AEGIS_WEB_SPN` is set)
- add manpages context tool
- enable CORS on the REST API endpoint
- add `Containerfile` to build `aegis-ai` container image
- timeout (300s by default) for LLM response can be controlled by `AEGIS_LLM_TIMEOUT_SECS`
- the number of concurrently running LLM prompts (4 by default) can be controlled by `AEGIS_LLM_MAX_JOBS`
- increase coverage of `suggest-cwe` in the evaluation suite
- warning for too many LLM input tokens can be controlled by `AEGIS_LLM_INPUT_TOKENS_WARN_THR`
- add `eval-debug` target of `make`
- development snapshots of aegis now report their version based on `git describe`

### Changed
- remove dbpedia tool
- update tools User Agent (aegis - https://github.com/RedHatProductSecurity/aegis-ai)
- added some error handling for tools
- add gemini safety settings
- bump to osidb-bindings 4.16.0
- bump to pydantic-ai 1.0.14
- enhance mitre cwe tool to support similarity search (via `faiss-cpu`)
- restrict the output of `suggest-cwe` to CWEs that are included in the `CWE-699` view
- the list of CWEs returned by `suggest-cwe` is now ordered by correctness
- remove `aegis_ai_chat` example code
- the release process for aegis is now more automated

### Fixed
- the default `make` target now works on a freshly cloned git repository

## [0.2.9] - 2025-09-07

### Added
- added dbpedia tool (https://www.dbpedia.org/)
- added cisa-kev tool (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)


## [0.2.8] - 2025-09-07

### Changed
- update openapi 
- enhanced osidb tool to enumerate a given component's CVEs

## [0.2.7] - 2025-09-06

### Fixed
- fix pyproject.toml to include all assets, fixes pypi dist 


## [0.2.6] - 2025-09-06

### Added
- added cwe_tool (https://cwe.mitre.org/data/downloads.html)
- added /openapi.yml 
- added `make check-type`
- added safety agent
- added secbert classifier example to `aegis_ai_ml`
- added kernel_cve tool (https://git.kernel.org/pub/scm/linux/security/vulns.git)
- added tool env switches (AEGIS_USE_TAVILY_TOOL_CONTEXT, AEGIS_USE_CWE_TOOL_CONTEXT,AEGIS_USE_LINUX_CVE_TOOL_CONTEXT)
- added debug console to aegis_ai_web
- update to pydantic-ai 1.0.1
- added github mcp tool (https://github.com/github/github-mcp-server)
- added wikipedia mcp tool (https://github.com/rudra-ravi/wikipedia-mcp)
- added pypi mcp tool (https://github.com/kimasplund/mcp-pypi)
- added osv-dev tool (https://osv.dev)

### Changed
- use pydantic-ai toolsets and register MCP in aegis_ai.toolsets 
- ensure suggest-impact uses CVSS3 validation
- update to pydantic-ai 0.4.11
- update to osidb-bindings 4.14.0
- cleaned up settings aegis_ai app settings (~/.config/aegis_ai)
- osv.dev tool is not the main default public agent cve tool


## [0.2.5] - 2025-07-29

### Added
- added AI disclaimer to all responses
- added minimal OTEL support
- enable nvd-mcp tool (requires NVD_API_KEY to be set)

### Changed
- removed a lot of stale code
- refactored aegis_ai_web REST API endpoints
- updated to pydantic-ai 0.4.8
- refactored chat app

### Fixed
- made suggest-cwe more accurate


## [0.2.4] - 2025-07-26

### Added
- Test aegis-ai publishing to pypi


## [0.2.3] - 2025-07-26

### Added
- Initial aegis-ai development release
