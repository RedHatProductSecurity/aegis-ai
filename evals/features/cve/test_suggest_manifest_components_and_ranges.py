"""
Suggest manifest component and state evaluation suite.

Goldens are static: one-time bomq catalog plus ``bomq search -k build``
keep/drop results in ``manifest_component_goldens.json``. The scorer does
not call bomq. Each required row carries ``source_component`` (flaw seed);
top-level ``ranges`` soft-scores advisory bound tokens or explicit
``bands`` (or ``[]`` when the text states none).

The feature task reads bomq/Anitya responses from the checked-in
``evals/catalog_cache/`` (see ``evals/utils/catalog_cache.py``). Populate
bomq with ``make populate-catalog-cache`` (real ``AEGIS_BOMQ_*`` hosts).
CI fetches public Anitya misses and dumps them for import; uncached bomq
tool URLs are blocked instead of failing the case.

Input is a CVE id. The task passes the cached flaw JSON (components and
aegis_meta) as static context, the same seed the bot has after
suggest_components.

Runnable: pytest evals/features/cve/test_suggest_manifest_components_and_ranges.py
Subset: --cve-ids CVE-1,CVE-2 (or AEGIS_EVALS_SUGGEST_MANIFEST_COMPONENT_CVE_IDS).
Random subset: --sample N or AEGIS_EVALS_SUGGEST_MANIFEST_COMPONENT_SAMPLE.
AEGIS_EVALS_SUGGEST_AFFECTED_COMPONENTS_CVE_IDS does not apply here.

Schema tests, the scorer, and the feature eval all execute.
"""

import json
import os
import random
from pathlib import Path
from typing import Any

import pytest
from pydantic_evals import Case
from pydantic_evals.evaluators import EvaluationReason, Evaluator, EvaluatorContext

from aegis_ai.features.cve.lib.downstream import (
    _ecosystem_event_intervals,
    _is_clear_rebuild,
    _is_compat,
    _is_openshift_fork_rebuild,
    _is_subpackage,
    _is_version_package,
    _related_to_seed,
)
from evals.features.common import (
    FeatureMetricsEvaluator,
    ToolsUsedEvaluator,
    reflect_confidence,
    run_evaluation,
)
from evals.utils.osidb_cache import OSIDB_CACHE_DIR, read_cache_json

SAMPLE_SEED = int(os.getenv("AEGIS_EVALS_SAMPLE_SEED", "42"))
_EVAL_DIR = Path(__file__).resolve().parent
GOLDENS_PATH = _EVAL_DIR / "manifest_component_goldens.json"

# Locked sample. Order matches the eval plan table.
DEFAULT_CVE_IDS = [
    "CVE-2026-96275",
    "CVE-2026-14668",
    "CVE-2026-65183",
    "CVE-2026-18090",
    "CVE-2026-90439",
    "CVE-2026-76014",
    "CVE-2026-90801",
    "CVE-2026-63266",
    "CVE-2026-55193",
    "CVE-2026-57224",
    "CVE-2026-68515",
    "CVE-2026-73073",
    "CVE-2026-19024",
    "CVE-2026-61723",
    "CVE-2026-84975",
    "CVE-2026-50149",
    "CVE-2026-79776",
    "CVE-2026-71556",
    "CVE-2026-96404",
    "CVE-2026-76802",
    "CVE-2026-100658",
    "CVE-2026-12816",
    "CVE-2026-61373",
    "CVE-2026-83606",
    "CVE-2026-85124",
    "CVE-2026-66069",
    "CVE-2026-47683",
    "CVE-2026-72887",
    "CVE-2026-47489",
    "CVE-2026-102577",
    "CVE-2026-1199",
    "CVE-2026-50291",
    "CVE-2026-119566",
]

KNOWN_FAILURES: dict[str, dict] = {
    "CVE-2026-119566": {
        "known_to_fail_evaluators": ["ManifestComponentEvaluator"],
        "reason": "wrong-project github.com/prometheus/prometheus parent module returned alongside patches child",
    },
}

BUILD_TYPES = {"rpm", "container", "maven", "generic"}
ECOSYSTEMS = {"cargo", "gem", "golang", "maven", "npm", "pypi", "generic"}
# Registries whose package name is the bare name: same-name rows for
# several of these are parallel components, not conflicts (uv on pypi and
# cargo). Mirrors _BARE_REGISTRY_ECOSYSTEMS in aegis_ai.features.cve.lib.downstream.
BARE_REGISTRY_ECOSYSTEMS = {"pypi", "cargo", "gem", "npm"}


def load_goldens() -> dict[str, dict[str, Any]]:
    """Load the static golden file."""
    with GOLDENS_PATH.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise TypeError(f"{GOLDENS_PATH.name} must be a JSON object")
    return data


def _norm(value: Any) -> str:
    """Casefold and strip a value for golden-row comparisons."""
    return str(value or "").strip().casefold()


def _primary_key(row: dict[str, Any]) -> tuple[str, str] | None:
    """Return the single legal search key, or None.

    ``ecosystem: rpm`` is never legal. A row with both keys set is not legal.
    """
    build_type = _norm(row.get("build_type"))
    ecosystem = _norm(row.get("ecosystem"))
    if ecosystem == "rpm" or (build_type and ecosystem):
        return None
    if build_type:
        if build_type not in BUILD_TYPES:
            return None
        return ("build_type", build_type)
    if ecosystem:
        if ecosystem not in ECOSYSTEMS:
            return None
        return ("ecosystem", ecosystem)
    return None


def _rows_from_output(output: Any) -> list[dict[str, Any]]:
    """Read suggestion rows without requiring the feature model."""
    raw = output
    if not isinstance(output, (list, dict)):
        for attr in ("components", "manifest_components", "rows"):
            candidate = getattr(output, attr, None)
            if candidate is not None:
                raw = candidate
                break
    if isinstance(raw, dict):
        for key in ("components", "manifest_components", "rows"):
            if key in raw:
                raw = raw[key]
                break
        else:
            raw = []
    rows: list[dict[str, Any]] = []
    for item in raw or []:
        if isinstance(item, str):
            rows.append({"name": item})
        elif isinstance(item, dict):
            rows.append(item)
        else:
            rows.append(
                {
                    "name": getattr(item, "name", ""),
                    "build_type": getattr(item, "build_type", None),
                    "ecosystem": getattr(item, "ecosystem", None),
                    "rhcos": getattr(item, "rhcos", None),
                    "source_component": getattr(item, "source_component", None),
                }
            )
    return rows


def _same_project(extra: str, anchors: list[str]) -> bool:
    """True when ``extra`` is same-project packaging of an anchor.

    Uses the feature keep-identity rules (version packages, clear rebuilds,
    compat, openshift forks, module parent/child). Substring overlap alone is
    not enough: subpackages (``nginx-devel``) and lookalikes (``python-nginx``)
    are rejected.
    """
    folded = _norm(extra)
    if not folded or _is_subpackage(folded):
        return False
    for anchor in anchors:
        if not anchor:
            continue
        if folded == anchor:
            return True
        if "/" in folded or "/" in anchor:
            if _related_to_seed(folded, [anchor]) or _is_openshift_fork_rebuild(
                extra, anchor
            ):
                return True
            continue
        if (
            _is_compat(extra, anchor)
            or _is_version_package(extra, anchor)
            or _is_clear_rebuild(extra, anchor)
        ):
            return True
    return False


def _rows_for_names(
    produced: list[tuple[str, dict[str, Any]]], names: list[str] | set[str]
) -> list[dict[str, Any]]:
    """Produced row dicts whose casefolded name is in ``names``."""
    wanted = {_norm(name) for name in names}
    return [row for name, row in produced if name in wanted]


def _missing_detail(
    req: dict[str, Any], produced: list[tuple[str, dict[str, Any]]]
) -> str:
    """Expected golden row plus same-name produced rows (or none)."""
    req_name = _norm(req.get("name"))
    same = [row for name, row in produced if name == req_name]
    got = same if same else "none"
    return f"expected {req!r}, got {got!r}"


def _row_matches_required(
    row: dict[str, Any],
    expected_key: tuple[str, str] | None,
    expected_rhcos: str,
    expected_source: str | None = None,
) -> bool:
    """True when produced row matches the required search key and checked fields."""
    if expected_key is None or _primary_key(row) != expected_key:
        return False
    if expected_rhcos and _norm(row.get("rhcos")) != expected_rhcos:
        return False
    return expected_source is None or row.get("source_component") == expected_source


def _is_parallel_registry_row(
    row_key: tuple[str, str] | None,
    expected_key: tuple[str, str] | None,
) -> bool:
    """True when a same-name row is a parallel bare-registry component.

    A golden may require the same bare name once per registry (uv on pypi
    and cargo, AEGIS-574). Only a DIFFERENT bare-registry ecosystem key
    beside a bare-registry requirement is parallel: a same-key row (say a
    mismatching ``source_component``) and a bare-registry row beside a
    build-type requirement are conflicting duplicates.
    """
    if row_key is None or expected_key is None:
        return False
    return (
        expected_key[0] == "ecosystem"
        and expected_key[1] in BARE_REGISTRY_ECOSYSTEMS
        and row_key[0] == "ecosystem"
        and row_key[1] in BARE_REGISTRY_ECOSYSTEMS
        and row_key[1] != expected_key[1]
    )


def _flaw_seeds(golden: dict[str, Any]) -> set[str]:
    """Flaw seed strings from the golden (seed, required rows, ranges)."""
    seeds: set[str] = set()
    top = golden.get("seed")
    if isinstance(top, str) and top.strip():
        seeds.add(top.strip())
    for row in golden.get("required") or []:
        if isinstance(row, dict):
            sc = row.get("source_component")
            if isinstance(sc, str) and sc.strip():
                seeds.add(sc.strip())
    for entry in golden.get("ranges") or []:
        if isinstance(entry, dict):
            sc = entry.get("source_component")
            if isinstance(sc, str) and sc.strip():
                seeds.add(sc.strip())
    return seeds


def _strip_v(version: Any) -> str:
    """Strip a leading ``v`` from a version token."""
    text = str(version or "").strip()
    if len(text) > 1 and text[0] in "vV" and text[1].isdigit():
        return text[1:]
    return text


def _ranges_from_output(output: Any) -> list[dict[str, Any]]:
    """Read the sibling ``ranges`` list from a feature output."""
    raw = getattr(output, "ranges", None)
    if raw is None and isinstance(output, dict):
        raw = output.get("ranges")
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, dict)]


def _event_field_tokens(entry: dict[str, Any], field: str) -> set[str]:
    """Version tokens for one event field from a produced ranges entry."""
    tokens: set[str] = set()
    for block in entry.get("ranges") or []:
        if not isinstance(block, dict):
            continue
        for event in block.get("events") or []:
            if not isinstance(event, dict):
                continue
            value = event.get(field)
            if value is not None and str(value).strip():
                tokens.add(_strip_v(value))
    return tokens


def _versions_tokens(entry: dict[str, Any]) -> set[str]:
    """Top-level ``versions`` tokens from a produced ranges entry."""
    tokens: set[str] = set()
    for value in entry.get("versions") or []:
        if value is not None and str(value).strip():
            tokens.add(_strip_v(value))
    return tokens


def _produced_intervals(entry: dict[str, Any]) -> list[dict[str, str]]:
    """Introduced/upper-bound pairs from a produced sibling-ranges entry.

    Uses the same interval splitting as description-extract persistence so
    one interleaved events list or several range objects both yield bands.
    """
    intervals: list[dict[str, str]] = []
    for block in entry.get("ranges") or []:
        if not isinstance(block, dict):
            continue
        for events in _ecosystem_event_intervals(block):
            bound: dict[str, str] = {}
            for event in events:
                for field in ("introduced", "fixed", "last_affected"):
                    value = event.get(field)
                    if value is not None and str(value).strip():
                        bound[field] = _strip_v(value)
            if bound:
                intervals.append(bound)
    return intervals


def _band_matches(wanted: dict[str, Any], have: dict[str, str]) -> bool:
    """True when produced interval covers every non-blank golden band field.

    ``any_of`` alternatives add an endpoint choice: every direct band field
    must match and at least one alternative must match the same interval.
    """
    for field in ("introduced", "fixed", "last_affected"):
        token = wanted.get(field)
        if token and have.get(field) != token:
            return False
    alternatives = wanted.get("any_of") or ()
    if alternatives:
        return any(_band_matches(alt, have) for alt in alternatives)
    return any(wanted.get(field) for field in ("introduced", "fixed", "last_affected"))


def _normalize_band(raw: Any) -> dict[str, Any] | None:
    """Strip and normalize one golden band object, or None if empty/invalid.

    A band may carry ``any_of``: a list of alternative endpoint dicts, each
    normalized recursively. A present but non-list or empty-after-filtering
    ``any_of`` makes the band invalid so golden typos fail loudly instead
    of silently weakening the band.
    """
    if not isinstance(raw, dict):
        return None
    band: dict[str, Any] = {}
    for field in ("introduced", "fixed", "last_affected"):
        value = raw.get(field)
        if value is not None and str(value).strip():
            band[field] = _strip_v(value)
    if "any_of" in raw:
        raw_any_of = raw.get("any_of")
        if not isinstance(raw_any_of, list):
            return None
        alternatives = [
            alt
            for alt in (_normalize_band(item) for item in raw_any_of)
            if alt is not None
        ]
        if not alternatives:
            return None
        band["any_of"] = alternatives
    return band or None


def score_ranges(
    golden: dict[str, Any], produced_ranges: list[dict[str, Any]]
) -> tuple[float, str | None]:
    """Soft-score sibling ranges against a golden ``ranges`` list.

    Empty golden ``ranges`` requires no produced entries. Otherwise each
    expected seed must appear. Token-bag fields (``fixed`` / ``last_affected`` /
    ``introduced``) must show up on that field in some event. Explicit
    ``bands`` require each introduced→upper-bound pair to appear as some
    produced interval (order and ECOSYSTEM vs SEMVER ignored); a band may
    set ``any_of`` alternative endpoints — for advisories that state both
    the inclusive bound and the fix release — and the produced interval
    must match every direct band field plus at least one alternative.
    Listed ``versions`` tokens must appear on the produced entry's top-level
    ``versions`` list. Extra events, versions, or seeds are ignored. Callers
    attach ``ManifestRangesEvaluator`` only when the golden sets ``ranges``.
    """
    expected = golden.get("ranges")
    if not isinstance(expected, list):
        return 0.0, "golden ranges is not a list"
    if not expected:
        if produced_ranges:
            return (
                0.0,
                f"expected no ranges, got {produced_ranges!r}",
            )
        return 1.0, None

    by_seed: dict[str, dict[str, Any]] = {}
    for entry in produced_ranges:
        seed = entry.get("source_component")
        if isinstance(seed, str) and seed.strip() and seed not in by_seed:
            by_seed[seed] = entry

    for req in expected:
        if not isinstance(req, dict):
            return 0.0, f"golden ranges entry is not an object: {req!r}"
        seed = req.get("source_component")
        if not isinstance(seed, str) or not seed.strip():
            return 0.0, f"golden ranges entry missing source_component: {req!r}"
        produced = by_seed.get(seed)
        if produced is None:
            return (
                0.0,
                f"missing ranges for source_component {seed!r}, got {produced_ranges!r}",
            )
        for field in ("fixed", "last_affected", "introduced"):
            wanted = [
                _strip_v(token) for token in req.get(field) or [] if str(token).strip()
            ]
            if not wanted:
                continue
            have = _event_field_tokens(produced, field)
            missing = [token for token in wanted if token not in have]
            if missing:
                return (
                    0.0,
                    (
                        f"source_component {seed!r} missing {field} {missing}, "
                        f"got {produced!r}"
                    ),
                )
        bands = req.get("bands")
        if bands is not None:
            if not isinstance(bands, list):
                return 0.0, f"source_component {seed!r} bands is not a list"
            have_intervals = _produced_intervals(produced)
            for raw_band in bands:
                wanted_band = _normalize_band(raw_band)
                if wanted_band is None:
                    return (
                        0.0,
                        f"source_component {seed!r} invalid band: {raw_band!r}",
                    )
                if not any(
                    _band_matches(wanted_band, interval) for interval in have_intervals
                ):
                    return (
                        0.0,
                        (
                            f"source_component {seed!r} missing band {wanted_band}, "
                            f"got {produced!r}"
                        ),
                    )
        wanted_versions = [
            _strip_v(token) for token in req.get("versions") or [] if str(token).strip()
        ]
        if wanted_versions:
            have_versions = _versions_tokens(produced)
            missing_versions = [
                token for token in wanted_versions if token not in have_versions
            ]
            if missing_versions:
                return (
                    0.0,
                    (
                        f"source_component {seed!r} missing versions "
                        f"{missing_versions}, got {produced!r}"
                    ),
                )
    return 1.0, None


def score_manifest(
    golden: dict[str, Any],
    rows: list[dict[str, Any]],
) -> tuple[float, str | None]:
    """Score produced rows against one golden.

    Row overlap is Jaccard of matched required rows over required rows —
    a golden may require the same name once per registry (uv on pypi and
    cargo, AEGIS-574), and output missing one registry row must not score
    as complete — plus a 0.5 bonus when the first required row matches
    (same shape as ComponentsOverlapEvaluator). When
    ``allow_extra_same_project`` is set, extras that match feature
    keep-identity rules against a required or seed name are ignored.
    Names listed in ``allow_extra_names`` are also ignored (Anitya
    same-upstream packages that are not clear rebuilds). Allowed extras
    must still carry a ``source_component`` in the golden flaw seeds.
    Agreeing same-name duplicates still match. A same-name row with
    another bare-registry key is a parallel row, not a conflict, only
    beside a bare-registry requirement: a same-key row (mismatching
    ``source_component``) and a registry row beside a build-type
    requirement are conflicting duplicates. Any other same-name duplicate
    — no legal key, ecosystem rpm, conflicting build_type mix — makes the
    required row score 0, as do subpackage and lookalike substring hits.
    Other extras score 0. A required row counts only when its build_type
    or ecosystem matches exactly, and when ``source_component`` is set on
    the golden row it must match exactly. Sibling ``ranges`` are scored
    separately by ``ManifestRangesEvaluator``. ``require_full_path``
    rejects a produced name that is only the final path segment of a
    required Go, Maven, or scoped-npm name.
    """
    required = list(golden.get("required") or [])
    allow_extra = bool(golden.get("allow_extra_same_project"))
    require_full = bool(
        golden.get("require_full_path") or golden.get("forbid_short_go")
    )
    forbid = {_norm(name) for name in golden.get("forbid") or []}
    allow_names = {_norm(name) for name in golden.get("allow_extra_names") or []}

    produced: list[tuple[str, dict[str, Any]]] = []
    for row in rows:
        name = _norm(row.get("name"))
        if name:
            produced.append((name, row))
    got_names = [name for name, _row in produced]
    got_set = set(got_names)

    forbidden_hits = sorted(forbid & got_set)
    if forbidden_hits:
        return (
            0.0,
            (
                f"got {got_names}, forbidden {forbidden_hits}, "
                f"rows {_rows_for_names(produced, forbidden_hits)!r}"
            ),
        )

    req_names = [_norm(row["name"]) for row in required]
    req_set = set(req_names)
    if require_full:
        shorts = {
            name.rsplit("/", 1)[-1]
            for name in req_names
            if "/" in name and name.rsplit("/", 1)[-1] not in req_set
        }
        short_hits = [name for name in got_names if name in shorts]
        if short_hits:
            return (
                0.0,
                (
                    f"got {got_names}, shortened path {short_hits}, "
                    f"rows {_rows_for_names(produced, short_hits)!r}"
                ),
            )

    matched_rows: list[bool] = []
    missing: list[dict[str, Any]] = []
    for req in required:
        req_name = _norm(req["name"])
        expected_key = _primary_key(req)
        expected_rhcos = _norm(req.get("rhcos"))
        expected_source = req.get("source_component")
        if not isinstance(expected_source, str) or not expected_source.strip():
            expected_source = None
        same_name = [row for name, row in produced if name == req_name]
        hits = [
            row
            for row in same_name
            if _row_matches_required(row, expected_key, expected_rhcos, expected_source)
        ]
        conflicts = [
            row
            for row in same_name
            if row not in hits
            # RHCOS companions share the name but are not conflicting
            # duplicates, and neither is a parallel registry row: a golden
            # may require the same bare name once per registry (uv on pypi
            # and cargo, AEGIS-574). Only a DIFFERENT bare-registry key
            # beside a bare-registry requirement is parallel; a same-key
            # row (mismatching source_component) and a registry row beside
            # a build-type requirement still conflict.
            and not (
                _norm(row.get("rhcos"))
                and not _norm(row.get("build_type"))
                and not _norm(row.get("ecosystem"))
            )
            and not _is_parallel_registry_row(_primary_key(row), expected_key)
        ]
        if hits and conflicts:
            return (
                0.0,
                (
                    f"got {got_names}, conflicting duplicate for {req_name}, "
                    f"expected {req!r}, rows {same_name!r}"
                ),
            )
        matched_rows.append(bool(hits))
        if not hits:
            missing.append(req)

    extra_names = [name for name in got_names if name not in req_set]
    if extra_names and not allow_extra:
        return (
            0.0,
            (
                f"got {got_names}, expected {req_names}, unexpected {extra_names}, "
                f"rows {_rows_for_names(produced, extra_names)!r}"
            ),
        )
    if extra_names:
        anchors = list(req_set)
        seed = _norm(golden.get("seed"))
        if seed:
            anchors.append(seed)
        wrong = [
            name
            for name in extra_names
            if name not in allow_names and not _same_project(name, anchors)
        ]
        if wrong:
            return (
                0.0,
                (
                    f"got {got_names}, expected {req_names}, wrong-project {wrong}, "
                    f"rows {_rows_for_names(produced, wrong)!r}"
                ),
            )
        flaw_seeds = _flaw_seeds(golden)
        if flaw_seeds:
            bad_source: list[str] = []
            for name in extra_names:
                for row in _rows_for_names(produced, [name]):
                    sc = row.get("source_component")
                    if not isinstance(sc, str) or sc not in flaw_seeds:
                        bad_source.append(name)
                        break
            if bad_source:
                return (
                    0.0,
                    (
                        f"got {got_names}, expected {req_names}, "
                        f"extra bad source_component {sorted(set(bad_source))}, "
                        f"rows {_rows_for_names(produced, bad_source)!r}"
                    ),
                )

    if not req_set:
        return 1.0, None

    # Score required rows, not distinct names: a golden may require the
    # same name once per registry (uv on pypi and cargo, AEGIS-574), and
    # output missing one registry row must not score as complete.
    matched_count = sum(matched_rows)
    jaccard = matched_count / len(required)
    primary_bonus = 0.5 if matched_rows[0] else 0.0
    score = (jaccard * 0.5) + primary_bonus
    if score >= 1.0:
        return 1.0, None
    details = [_missing_detail(req, produced) for req in missing]
    return (
        score,
        f"got {got_names}, expected {req_names}, missing {details}",
    )


class ManifestComponentEvaluator(Evaluator[str, Any]):
    """Required-name overlap, primary search key, and source_component."""

    def evaluate(self, ctx: EvaluatorContext[str, Any]) -> EvaluationReason:
        """Score predicted manifest rows against the CVE golden."""
        golden = ctx.expected_output
        if not isinstance(golden, dict):
            return EvaluationReason(value=0.0, reason="golden is not an object")
        score, reason = score_manifest(golden, _rows_from_output(ctx.output))
        confidence = getattr(ctx.output, "confidence", None)
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
            score = reflect_confidence(ctx, score)
        return EvaluationReason(value=score, reason=reason)


class ManifestRangesEvaluator(Evaluator[str, Any]):
    """Soft-score sibling ranges when the golden sets a ``ranges`` list."""

    def evaluate(self, ctx: EvaluatorContext[str, Any]) -> EvaluationReason:
        """Score predicted sibling ranges against the CVE golden."""
        golden = ctx.expected_output
        if not isinstance(golden, dict):
            return EvaluationReason(value=0.0, reason="golden is not an object")
        score, reason = score_ranges(golden, _ranges_from_output(ctx.output))
        confidence = getattr(ctx.output, "confidence", None)
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
            score = reflect_confidence(ctx, score)
        return EvaluationReason(value=score, reason=reason)


# attach only when the golden provides the corresponding expected data
field_evaluators = {
    "ranges": ManifestRangesEvaluator(),
}


def _static_context(cve_id: str) -> dict[str, Any]:
    """Cached flaw JSON, including components and aegis_meta when present."""
    cached = read_cache_json(cve_id)
    if not cached:
        raise FileNotFoundError(
            f"No OSIDB cache entry for {cve_id} under {OSIDB_CACHE_DIR}"
        )
    return cached


async def suggest_manifest_components_and_ranges(cve_id: str) -> Any:
    """Run SuggestManifestComponentAndState on the cached flaw."""
    from aegis_ai.agents import rh_feature_agent
    from aegis_ai.features.cve import SuggestManifestComponentAndState

    feature = SuggestManifestComponentAndState(rh_feature_agent)
    result = await feature.exec(cve_id, static_context=_static_context(cve_id))
    return result.output


def _parse_cve_ids(raw: str | None) -> set[str] | None:
    """Split a comma- or whitespace-separated CVE list. Empty means no filter."""
    if raw is None or not str(raw).strip():
        return None
    parts: list[str] = []
    for chunk in str(raw).replace("\n", ",").split(","):
        parts.extend(chunk.split())
    cve_ids = {part.strip() for part in parts if part.strip()}
    return cve_ids or None


def _build_cases(
    goldens: dict[str, dict[str, Any]],
    *,
    sample_size: int | None,
    seed: int,
    cve_id_filter: set[str] | None,
) -> list[Case]:
    """Build pydantic-evals Case objects for the configured CVE sample."""
    cve_ids = list(DEFAULT_CVE_IDS)
    if cve_id_filter is not None:
        cve_ids = [cve_id for cve_id in cve_ids if cve_id in cve_id_filter]
    if sample_size is not None and sample_size < len(cve_ids):
        rng = random.Random(seed)
        cve_ids = rng.sample(cve_ids, sample_size)
    cases: list[Case] = []
    for cve_id in cve_ids:
        golden = goldens[cve_id]
        metadata: dict[str, Any] = {"seed": golden.get("seed"), "cve_id": cve_id}
        known = KNOWN_FAILURES.get(cve_id)
        if known:
            metadata.update(known)
        evaluators = tuple(field_evaluators[f] for f in field_evaluators if f in golden)
        cases.append(
            Case(
                name=cve_id,
                inputs=cve_id,
                expected_output=golden,
                metadata=metadata,
                evaluators=evaluators,
            )
        )
    return cases


@pytest.fixture(scope="session")
def manifest_component_cases(request):
    """Build cases from the static golden file."""
    sample_size = request.config.getoption("sample", default=None)
    if sample_size is None:
        env_val = os.getenv("AEGIS_EVALS_SUGGEST_MANIFEST_COMPONENT_SAMPLE")
        if env_val:
            try:
                sample_size = int(env_val)
            except ValueError:
                sample_size = None
    cli_ids = request.config.getoption("cve_ids")
    raw = (
        cli_ids
        if cli_ids
        else os.getenv("AEGIS_EVALS_SUGGEST_MANIFEST_COMPONENT_CVE_IDS", "")
    )
    cve_id_filter = _parse_cve_ids(raw)
    cases = _build_cases(
        load_goldens(),
        sample_size=sample_size,
        seed=SAMPLE_SEED,
        cve_id_filter=cve_id_filter,
    )
    selected = [case.name for case in cases if case.name is not None]
    unknown = sorted((cve_id_filter or set()) - set(DEFAULT_CVE_IDS))
    message = (
        f"suggest-manifest-component eval: {len(cases)}/{len(DEFAULT_CVE_IDS)} CVEs"
    )
    if selected:
        message += ": " + ", ".join(selected)
    if unknown:
        message += f" (not in locked sample: {', '.join(unknown)})"
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        reporter.write_line(message)
    if cve_id_filter is not None and not cases:
        pytest.fail(message)
    return cases


def _seeded_rows(
    golden: dict[str, Any], rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Attach the golden seed as source_component when a row omits it."""
    seed = golden.get("seed")
    out: list[dict[str, Any]] = []
    for row in rows:
        if "source_component" in row or not isinstance(seed, str):
            out.append(row)
            continue
        out.append({**row, "source_component": seed})
    return out


def _score_golden(
    golden: dict[str, Any], rows: list[dict[str, Any]]
) -> tuple[float, str | None]:
    """Score rows against a locked golden with seed filled."""
    return score_manifest(golden, _seeded_rows(golden, rows))


def test_goldens_match_locked_sample():
    """The golden file matches DEFAULT_CVE_IDS, with one legal search key each."""
    goldens = load_goldens()
    assert list(goldens) == DEFAULT_CVE_IDS
    for cve_id, golden in goldens.items():
        required = golden["required"]
        assert isinstance(required, list), cve_id
        assert isinstance(golden["allow_extra_same_project"], bool), cve_id
        assert isinstance(golden["require_full_path"], bool), cve_id
        assert isinstance(golden["ranges"], list), cve_id
        seed = golden["seed"]
        assert isinstance(seed, str) and seed.strip(), cve_id
        names = []
        for row in required:
            assert _primary_key(row) is not None, (cve_id, row)
            assert "build_type" in row or "ecosystem" in row
            assert not ("build_type" in row and "ecosystem" in row)
            assert row.get("source_component") == seed, (cve_id, row)
            # Same name may appear once per distinct search key (uv on pypi
            # and cargo, AEGIS-574).
            names.append((_norm(row["name"]), _primary_key(row)))
        assert len(names) == len(set(names)), cve_id
        if golden["require_full_path"] and required:
            assert any("/" in row["name"] for row in required), cve_id
        for name in golden.get("allow_extra_names") or []:
            assert isinstance(name, str) and name.strip(), cve_id
        for entry in golden["ranges"]:
            assert isinstance(entry, dict), cve_id
            assert (
                isinstance(entry.get("source_component"), str)
                and entry["source_component"].strip()
            ), cve_id
            bands = entry.get("bands")
            if bands is not None:
                assert isinstance(bands, list) and bands, (cve_id, entry)
                for band in bands:
                    assert _normalize_band(band) is not None, (cve_id, band)
            assert any(
                entry.get(field)
                for field in (
                    "fixed",
                    "last_affected",
                    "introduced",
                    "versions",
                    "bands",
                )
            ), (cve_id, entry)


def test_cve_id_filter_limits_cases():
    """--cve-ids / the manifest CVE env var keep only the requested locked CVEs."""
    assert _parse_cve_ids(None) is None
    assert _parse_cve_ids("  ") is None
    assert _parse_cve_ids("CVE-2026-96275, CVE-2026-65183") == {
        "CVE-2026-96275",
        "CVE-2026-65183",
    }
    cases = _build_cases(
        load_goldens(),
        sample_size=None,
        seed=SAMPLE_SEED,
        cve_id_filter={"CVE-2026-96275", "CVE-2026-65183", "CVE-1999-0001"},
    )
    assert [case.name for case in cases] == ["CVE-2026-96275", "CVE-2026-65183"]


def test_score_exact_match():
    """Score exact match."""
    golden = load_goldens()["CVE-2026-65183"]
    score, reason = _score_golden(
        golden,
        [{"name": "tomcat", "build_type": "rpm"}],
    )
    assert score == 1.0
    assert reason is None


def test_score_tomcat_forbids_digit_prefixed_jws():
    """Digit-prefixed JWS tomcat rebuilds are forbidden by the golden."""
    golden = load_goldens()["CVE-2026-65183"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "tomcat", "build_type": "rpm"},
            {"name": "jws5-tomcat", "build_type": "rpm"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "jws5-tomcat" in reason


def test_score_primary_key_rejects_ecosystem_rpm():
    """Score primary key rejects ecosystem rpm."""
    golden = load_goldens()["CVE-2026-96275"]
    produced = {"name": "flatpak", "ecosystem": "rpm", "source_component": "flatpak"}
    score, reason = score_manifest(golden, [produced])
    assert score == 0.0
    assert reason is not None
    assert "flatpak" in reason
    assert repr(produced) in reason


def test_score_full_path_rejects_final_segment():
    """Score full path rejects final segment."""
    golden = load_goldens()["CVE-2026-79776"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "github.com/rclone/rclone", "ecosystem": "golang"},
            {"name": "rclone", "ecosystem": "golang"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "rclone" in reason


def test_score_hard_empty():
    """CVE-2026-75935 ion-java is absent from both catalogs and from Anitya."""
    golden = {
        "seed": "software.amazon.ion/ion-java",
        "required": [],
        "allow_extra_same_project": False,
        "require_full_path": True,
    }
    score, reason = score_manifest(golden, [])
    assert score == 1.0
    assert reason is None
    score, reason = score_manifest(golden, [{"name": "ion-java", "build_type": "rpm"}])
    assert score == 0.0
    assert reason is not None


def test_score_same_project_extra_is_ignored():
    """Packaging-prefix clear rebuilds beyond required names are ignored extras."""
    golden = load_goldens()["CVE-2026-90801"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "binutils", "build_type": "rpm"},
            {"name": "mingw-binutils", "build_type": "rpm"},
            {"name": "cross-binutils", "build_type": "rpm"},
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_digit_prefixed_extra_is_wrong_project():
    """Digit-prefixed product rebuilds are not same-project extras."""
    golden = load_goldens()["CVE-2026-90801"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "binutils", "build_type": "rpm"},
            {"name": "mingw-binutils", "build_type": "rpm"},
            {"name": "gcc-toolset-13-binutils", "build_type": "rpm"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "wrong-project" in reason


def test_score_anitya_allow_extra_names_are_ignored():
    """Anitya same-upstream packages that fail clear_rebuild stay allowed extras."""
    golden = load_goldens()["CVE-2026-90801"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "binutils", "build_type": "rpm"},
            {"name": "mingw-binutils", "build_type": "rpm"},
            {"name": "avr-binutils", "build_type": "rpm"},
            {"name": "arm-none-eabi-binutils-cs", "build_type": "rpm"},
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_wrong_project_extra_fails():
    """Score wrong project extra fails."""
    golden = load_goldens()["CVE-2026-90439"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "nginx", "build_type": "rpm"},
            {"name": "python-nginx", "build_type": "rpm"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "python-nginx" in reason


def test_score_subpackage_extra_is_wrong_project():
    """Subpackages must not pass as same-project extras via substring overlap."""
    golden = load_goldens()["CVE-2026-90439"]
    score, reason = _score_golden(
        golden,
        [
            {"name": "nginx", "build_type": "rpm"},
            {"name": "nginx-devel", "build_type": "rpm"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "nginx-devel" in reason
    assert "wrong-project" in reason


def test_score_ignores_affectedness_fields():
    """Scorer grades names, search keys, and source_component; affectedness is ignored."""
    golden = load_goldens()["CVE-2026-90439"]
    score, reason = _score_golden(
        golden,
        [{"name": "nginx", "build_type": "rpm", "affectedness": "NOTAFFECTED"}],
    )
    assert score == 1.0
    assert reason is None


def test_score_conflicting_duplicate_fails():
    """A matching row must not be rescued by ignoring a conflicting same-name duplicate."""
    golden = load_goldens()["CVE-2026-1199"]
    good = {"name": "zabbix", "build_type": "rpm"}
    bad = {"name": "zabbix", "ecosystem": "generic"}
    rest = [
        {"name": "zabbix6.0", "build_type": "rpm"},
        {"name": "zabbix7.0", "build_type": "rpm"},
    ]
    score, reason = _score_golden(golden, [good, bad, *rest])
    assert score == 0.0
    assert reason is not None
    assert "conflicting duplicate" in reason
    assert "zabbix" in reason
    score, reason = _score_golden(golden, [bad, good, *rest])
    assert score == 0.0
    assert reason is not None
    assert "conflicting duplicate" in reason
    score, reason = _score_golden(golden, [good, good, *rest])
    assert score == 1.0
    assert reason is None


def test_score_rhcos_companion_is_not_a_conflict():
    """An rhcos companion sharing a required name must not zero the score."""
    golden = {
        "seed": "nginx",
        "required": [{"name": "nginx", "build_type": "rpm"}],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        golden,
        [
            {"name": "nginx", "build_type": "rpm"},
            {"name": "nginx", "rhcos": "rpm"},
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_parallel_registry_rows_are_not_conflicts():
    """Same-name rows on other registries are parallel components, not dupes.

    A golden may require one row per registry (uv on pypi and cargo,
    AEGIS-574); a produced row for the sibling registry must neither zero
    the required row nor count against the name Jaccard.
    """
    golden = {
        "seed": "uv",
        "required": [
            {"name": "uv", "ecosystem": "pypi"},
            {"name": "uv", "ecosystem": "cargo"},
        ],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        golden,
        [
            {"name": "uv", "ecosystem": "pypi", "source_component": "uv"},
            {"name": "uv", "ecosystem": "cargo", "source_component": "uv"},
        ],
    )
    assert score == 1.0
    assert reason is None

    # Golden asks for pypi only; a produced cargo row is a parallel row.
    single = {
        "seed": "uv",
        "required": [{"name": "uv", "ecosystem": "pypi"}],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        single,
        [
            {"name": "uv", "ecosystem": "pypi", "source_component": "uv"},
            {"name": "uv", "ecosystem": "cargo", "source_component": "uv"},
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_missing_registry_row_is_not_perfect():
    """Output missing a required registry row must not score as complete."""
    golden = {
        "seed": "uv",
        "required": [
            {"name": "uv", "ecosystem": "pypi", "source_component": "uv"},
            {"name": "uv", "ecosystem": "cargo", "source_component": "uv"},
        ],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    # Only the pypi row produced: cargo is missing, so not a perfect score.
    score, reason = score_manifest(
        golden,
        [{"name": "uv", "ecosystem": "pypi", "source_component": "uv"}],
    )
    assert score < 1.0
    assert reason is not None
    assert "cargo" in reason
    # Only the cargo row produced: pypi is missing, so not a perfect score.
    score, reason = score_manifest(
        golden,
        [{"name": "uv", "ecosystem": "cargo", "source_component": "uv"}],
    )
    assert score < 1.0
    assert reason is not None
    assert "pypi" in reason


def test_score_parallel_registry_exception_is_narrow():
    """Only a different bare-registry key is parallel; anything else conflicts.

    A same-key row with a mismatching source_component and a bare-registry
    row beside a build-type requirement are conflicting duplicates.
    """
    pypi_golden = {
        "seed": "uv",
        "required": [{"name": "uv", "ecosystem": "pypi", "source_component": "uv"}],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        pypi_golden,
        [
            {"name": "uv", "ecosystem": "pypi", "source_component": "uv"},
            {"name": "uv", "ecosystem": "pypi", "source_component": "other"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "conflicting duplicate" in reason

    build_golden = {
        "seed": "prometheus",
        "required": [
            {
                "name": "prometheus",
                "build_type": "rpm",
                "source_component": "prometheus",
            }
        ],
        "allow_extra_same_project": False,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        build_golden,
        [
            {
                "name": "prometheus",
                "build_type": "rpm",
                "source_component": "prometheus",
            },
            {
                "name": "prometheus",
                "ecosystem": "pypi",
                "source_component": "prometheus",
            },
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "conflicting duplicate" in reason


def test_score_prometheus_usage_forbids_parent_module():
    """Score prometheus usage forbids parent module."""
    golden = load_goldens()["CVE-2026-119566"]
    score, reason = _score_golden(
        golden,
        [
            {
                "name": "github.com/openshift-priv/prometheus",
                "ecosystem": "golang",
            },
            {"name": "prometheus", "build_type": "rpm"},
            {"name": "prometheus3.13", "build_type": "rpm"},
            {"name": "prometheus3.5", "build_type": "rpm"},
            {"name": "github.com/prometheus/common", "ecosystem": "golang"},
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "github.com/prometheus/common" in reason
    score, reason = _score_golden(
        golden,
        [
            {
                "name": "github.com/openshift-priv/prometheus",
                "ecosystem": "golang",
            },
            {"name": "prometheus", "build_type": "rpm"},
            {"name": "prometheus3.13", "build_type": "rpm"},
            {"name": "prometheus3.5", "build_type": "rpm"},
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_same_project_extra_compat_is_allowed():
    """Same-project compat extras are allowed when allow_extra_same_project is set."""
    golden = {
        "seed": "openssl",
        "required": [
            {"name": "openssl", "build_type": "rpm", "source_component": "openssl"}
        ],
        "allow_extra_same_project": True,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        golden,
        [
            {
                "name": "openssl",
                "build_type": "rpm",
                "source_component": "openssl",
            },
            {
                "name": "compat-openssl11",
                "build_type": "rpm",
                "source_component": "openssl",
            },
        ],
    )
    assert score == 1.0
    assert reason is None


def test_score_extra_bad_source_component_fails():
    """Allowed same-project extras must still carry a golden flaw seed."""
    golden = {
        "seed": "binutils",
        "required": [
            {"name": "binutils", "build_type": "rpm", "source_component": "binutils"}
        ],
        "allow_extra_same_project": True,
        "require_full_path": False,
    }
    score, reason = score_manifest(
        golden,
        [
            {
                "name": "binutils",
                "build_type": "rpm",
                "source_component": "binutils",
            },
            {
                "name": "mingw-binutils",
                "build_type": "rpm",
                "source_component": "wrong",
            },
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "bad source_component" in reason
    assert "mingw-binutils" in reason


def test_score_source_component_mismatch_fails():
    """Required rows must carry the exact golden source_component seed."""
    golden = load_goldens()["CVE-2026-90439"]
    score, reason = score_manifest(
        golden,
        [{"name": "nginx", "build_type": "rpm", "source_component": "wrong"}],
    )
    assert score < 1.0
    assert reason is not None
    assert "nginx" in reason


def test_build_cases_attaches_ranges_evaluator_conditionally():
    """ManifestRangesEvaluator attaches only when the golden sets ``ranges``."""
    cve_id = "CVE-2026-96275"
    with_ranges = dict(load_goldens()[cve_id])
    without_ranges = {
        key: value for key, value in with_ranges.items() if key != "ranges"
    }
    attached = _build_cases(
        {cve_id: with_ranges},
        sample_size=None,
        seed=SAMPLE_SEED,
        cve_id_filter={cve_id},
    )
    assert len(attached) == 1
    assert any(
        isinstance(evaluator, ManifestRangesEvaluator)
        for evaluator in (attached[0].evaluators or ())
    )
    skipped = _build_cases(
        {cve_id: without_ranges},
        sample_size=None,
        seed=SAMPLE_SEED,
        cve_id_filter={cve_id},
    )
    assert len(skipped) == 1
    assert not any(
        isinstance(evaluator, ManifestRangesEvaluator)
        for evaluator in (skipped[0].evaluators or ())
    )


def test_score_soft_ranges_accepts_reordered_events():
    """Soft bands match regardless of range-object order or SEMVER vs ECOSYSTEM."""
    golden = load_goldens()["CVE-2026-50291"]
    ranges = [
        {
            "source_component": "OpenImageIO",
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "3.1.0.0"},
                        {"fixed": "3.1.11.0"},
                    ],
                },
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "3.0.16.0"},
                    ],
                },
            ],
        }
    ]
    score, reason = score_ranges(golden, ranges)
    assert score == 1.0
    assert reason is None


def test_score_soft_ranges_missing_fixed_fails():
    """Soft bands fail when an expected introduced→fixed interval is absent."""
    golden = load_goldens()["CVE-2026-50291"]
    ranges = [
        {
            "source_component": "OpenImageIO",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.0.16.0"}],
                }
            ],
        }
    ]
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "3.1.11.0" in reason


def test_score_soft_ranges_cross_wired_bands_fails():
    """Soft bands fail when introduced/fixed pairs are cross-wired."""
    golden = load_goldens()["CVE-2026-50291"]
    ranges = [
        {
            "source_component": "OpenImageIO",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "3.1.11.0"},
                        {"introduced": "3.1.0.0"},
                        {"fixed": "3.0.16.0"},
                    ],
                }
            ],
        }
    ]
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "missing band" in reason


def _openexr_ranges(*branches: tuple[str, dict[str, str]]) -> list[dict[str, Any]]:
    """Produced OpenEXR sibling ranges from (introduced, endpoint) pairs."""
    return [
        {
            "source_component": "OpenEXR",
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": introduced}, dict(endpoint)],
                }
                for introduced, endpoint in branches
            ],
        }
    ]


def test_score_openexr_bands_accept_either_endpoint():
    """Each branch band passes with the advisory's inclusive or fixed bound.

    The CVE-2026-68515 advisory states both forms per branch ("3.3.0
    through 3.3.12", "fixed in ... 3.3.13"), so the golden bands carry
    ``any_of`` and the reconcile LLM may emit either endpoint, including
    a mix across branches. The unrebound introduced-0 last_affected form
    also passes: parallel-line rebind only raises fixed bands.
    """
    golden = load_goldens()["CVE-2026-68515"]
    for upper_33, upper_34 in (
        (
            ("3.3.0", {"fixed": "3.3.13"}),
            ("3.4.0", {"fixed": "3.4.14"}),
        ),
        (
            ("3.3.0", {"last_affected": "3.3.12"}),
            ("3.4.0", {"last_affected": "3.4.13"}),
        ),
        (
            ("3.3.0", {"fixed": "3.3.13"}),
            ("3.4.0", {"last_affected": "3.4.13"}),
        ),
        (
            ("0", {"last_affected": "3.3.12"}),
            ("0", {"last_affected": "3.4.13"}),
        ),
        (
            ("0", {"last_affected": "3.3.12"}),
            ("3.4.0", {"fixed": "3.4.14"}),
        ),
    ):
        ranges = _openexr_ranges(
            ("0", {"fixed": "3.2.11"}),
            upper_33,
            upper_34,
        )
        score, reason = score_ranges(golden, ranges)
        assert score == 1.0, reason
        assert reason is None


def test_score_openexr_bands_reject_wrong_endpoint():
    """A fixed token that is the inclusive bound, not the fix, fails."""
    golden = load_goldens()["CVE-2026-68515"]
    ranges = _openexr_ranges(
        ("0", {"fixed": "3.2.11"}),
        ("3.3.0", {"fixed": "3.3.12"}),
        ("3.4.0", {"fixed": "3.4.14"}),
    )
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "missing band" in reason
    assert "3.3.0" in reason


def test_score_openexr_bands_reject_missing_branch():
    """Dropping the 3.4.x branch interval fails the band check."""
    golden = load_goldens()["CVE-2026-68515"]
    ranges = _openexr_ranges(
        ("0", {"fixed": "3.2.11"}),
        ("3.3.0", {"fixed": "3.3.13"}),
    )
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "missing band" in reason
    assert "3.4.0" in reason


def test_score_openexr_bands_reject_cross_wired_introduced():
    """Swapping the two branch start versions fails the band check."""
    golden = load_goldens()["CVE-2026-68515"]
    ranges = _openexr_ranges(
        ("0", {"fixed": "3.2.11"}),
        ("3.4.0", {"fixed": "3.3.13"}),
        ("3.3.0", {"fixed": "3.4.14"}),
    )
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "missing band" in reason


def test_score_openexr_bands_reject_unrebound_fixed_form():
    """An introduced-0 fixed interval stays wrong: rebind owns raising it."""
    golden = load_goldens()["CVE-2026-68515"]
    ranges = _openexr_ranges(
        ("0", {"fixed": "3.2.11"}),
        ("0", {"fixed": "3.3.13"}),
        ("0", {"fixed": "3.4.14"}),
    )
    score, reason = score_ranges(golden, ranges)
    assert score == 0.0
    assert reason is not None
    assert "missing band" in reason


def test_score_band_any_of_requires_valid_alternatives():
    """A present but malformed or empty any_of fails the golden loudly."""
    for bad_any_of in ("3.3.13", ["oops"], []):
        golden = {
            "seed": "pkg",
            "ranges": [
                {
                    "source_component": "pkg",
                    "bands": [{"introduced": "1.0", "any_of": bad_any_of}],
                }
            ],
        }
        score, reason = score_ranges(
            golden, [{"source_component": "pkg", "ranges": []}]
        )
        assert score == 0.0
        assert reason is not None
        assert "invalid band" in reason


def test_score_empty_ranges_rejects_invented_entry():
    """An empty golden ranges list rejects any produced range entry."""
    golden = load_goldens()["CVE-2026-18090"]
    score, reason = score_ranges(
        golden,
        [
            {
                "source_component": "gdk-pixbuf",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
                    }
                ],
            }
        ],
    )
    assert score == 0.0
    assert reason is not None
    assert "expected no ranges" in reason


def test_score_osv_tokens_differ_from_advisory_wording():
    """OSV SEMVER soft tokens pass even when they differ from advisory shorthand."""
    golden = {
        "seed": "postgresql",
        "required": [
            {
                "name": "postgresql",
                "build_type": "rpm",
                "source_component": "postgresql",
            }
        ],
        "allow_extra_same_project": True,
        "require_full_path": False,
        # Advisory text may say "18.5"; OSV SEMVER uses "18.5.0".
        "ranges": [
            {
                "source_component": "postgresql",
                "fixed": ["18.5.0", "17.11.0"],
            }
        ],
    }
    score, reason = score_ranges(
        golden,
        [
            {
                "source_component": "postgresql",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "18.5.0"},
                            {"introduced": "17.0.0"},
                            {"fixed": "17.11.0"},
                        ],
                    }
                ],
            }
        ],
    )
    assert score == 1.0
    assert reason is None


def test_cached_flaws_have_seed_fields():
    """Each locked CVE cache entry can seed the feature."""
    missing = []
    thin = []
    no_upstream = []
    for cve_id in DEFAULT_CVE_IDS:
        cached = read_cache_json(cve_id)
        if not cached:
            missing.append(cve_id)
            continue
        has_text = bool(cached.get("title")) and bool(
            cached.get("description") or cached.get("comment_zero")
        )
        if not has_text or "components" not in cached:
            thin.append(cve_id)
        if "upstream_data" not in cached:
            no_upstream.append(cve_id)
    assert not missing, f"missing OSIDB cache entries: {missing}"
    assert not thin, f"cache entries missing title, description, or components: {thin}"
    assert not no_upstream, f"cache entries missing upstream_data key: {no_upstream}"


@pytest.mark.asyncio(loop_scope="session")
async def test_eval_suggest_manifest_components_and_ranges(manifest_component_cases):
    """Live SuggestManifestComponentAndState eval against the configured catalogs."""
    cve_features = pytest.importorskip("aegis_ai.features.cve")
    feature_cls = getattr(cve_features, "SuggestManifestComponentAndState", None)
    if feature_cls is None:
        pytest.skip("SuggestManifestComponentAndState is not importable")
    if not manifest_component_cases:
        pytest.skip("No manifest-component cases selected")
    from aegis_ai.agents import rh_feature_agent

    await run_evaluation(
        manifest_component_cases,
        [
            FeatureMetricsEvaluator(),
            ToolsUsedEvaluator(),
            ManifestComponentEvaluator(),
        ],
        suggest_manifest_components_and_ranges,
        agent=rh_feature_agent,
    )
