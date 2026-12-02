"""KPI metrics computation and endpoint handler for osidb-bot auto-processed flaws.

Compares bot suggestions (stored in aegis_meta) against current flaw field
values to measure how often analysts keep, modify, or skip bot suggestions.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import osidb_bindings
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict

from aegis_ai import get_settings
from aegis_ai.features.cve.impact_mappings import (
    score_components_diff,
    score_cvss3_diff,
    score_impact_diff,
)
from aegis_ai.state_file import StateFileHandler
from aegis_ai.toolsets.tools.osidb.osidb_bearer import BearerOSIDBSession
from aegis_ai_web.src.data_models import (
    BotFeatureKPI,
    BotKPIEntry,
    BotKPIProgress,
    BotKPIResponse,
)
from aegis_ai_web.src.endpoints.kpi_filters import (
    NO_RECORD_FILTERS,
    KPIRecordFilters,
)
from aegis_ai_web.src.endpoints.kpi_filters import (
    timestamp_in_range as _timestamp_in_range,
)

logger = logging.getLogger(__name__)

# Flaw fields that the bot writes suggestions for and that we can compare
# against current values.  Underscore-prefixed keys (_ecosystems, _cvss3_vector)
# are metadata-only and have no direct flaw-field counterpart.
BOT_KPI_FIELDS = (
    "components",
    "title",
    "cve_description",
    "cwe_id",
    "impact",
    "statement",
    "mitigation",
)

_META_ONLY_FIELDS = ("_cvss3_vector",)
_ALL_KPI_FIELDS = BOT_KPI_FIELDS + _META_ONLY_FIELDS

_INCLUDE_FIELDS = ",".join(
    ["cve_id", "updated_dt", "aegis_meta", "cvss_scores", *BOT_KPI_FIELDS]
)

_DISPLAY_NAMES: dict[str, str] = {"_cvss3_vector": "cvss3_vector"}

# osidb-bot's "birthday": the date the bot feature was introduced (first commit
# 2026-02-10).  Applied unconditionally as a ``created_dt_gte`` lower bound on
# the flaw-index search so the query can never scrape unrelated OSIDB history --
# either by mistake or as a DoS attempt.  The request's ``changed_after`` /
# ``changed_before`` filters are pushed down as ``updated_dt`` bounds on top of
# this floor, so the index is the set of flaws the request actually selects.
OSIDB_BOT_BIRTHDAY = datetime(2026, 2, 10, tzinfo=UTC)


def _display_name(field_name: str) -> str:
    return _DISPLAY_NAMES.get(field_name, field_name)


def _get_current_value(field_name: str, flaw_data: dict[str, Any]) -> Any:
    if field_name == "_cvss3_vector":
        # `or []` also covers cvss_scores explicitly serialized as null, not just absent.
        for cvss_entry in flaw_data.get("cvss_scores") or []:
            if cvss_entry.get("issuer") == "RH":
                return cvss_entry.get("vector")
        return None
    return flaw_data.get(field_name)


def _compute_deviation(field_name: str, suggested: Any, current: Any) -> float:
    """Compute how far the current value deviates from the bot's suggestion.

    Returns 0.0 for an exact match.  For fields with a graded metric (impact,
    CVSS, components) returns a normalized 0-1 score.  For the remaining fields
    (title, cve_description, cwe_id) returns 1.0 (binary mismatch) since no
    finer-grained comparison is available.
    """
    if field_name == "impact":
        try:
            return round(1.0 - score_impact_diff(str(suggested), str(current)), 4)
        except KeyError:
            return 1.0
    if field_name == "_cvss3_vector":
        score, _reason = score_cvss3_diff(str(suggested), str(current))
        return round(1.0 - score, 4)
    if field_name == "components":
        # Graded set distance via a normalized Jaccard index, so a single
        # component added/removed from a list of N scores 1/(N+1) rather than a
        # flat 1.0 for any difference.  The 0.9 factor keeps a case-only change
        # (which normalizes to an exact Jaccard match) from scoring 0.0: since
        # this branch is only reached for values that are not already equal, it
        # registers a small 0.1 deviation instead of reading as "kept".
        suggested_list = suggested if isinstance(suggested, list) else [suggested]
        current_list = current if isinstance(current, list) else [current]
        return round(1.0 - 0.9 * score_components_diff(suggested_list, current_list), 4)
    return 1.0


@dataclass
class FeatureStats:
    suggested: int = 0
    skipped: int = 0
    data_quality_sum: float = 0.0
    data_quality_count: int = 0
    confidence_sum: float = 0.0
    confidence_count: int = 0
    total_entries: int = 0
    suggestion_deviation_sum: float = 0.0
    # Number of the bot's *latest* per-field suggestions that were compared
    # against the flaw's current value -- i.e. the accept/modify decisions
    # (kept + modified), one per field. Skipped suggestions are not compared,
    # and a re-suggested field is compared once (only the latest), so this is
    # <= `suggested` (itself per-field, at most 1 here). It is the denominator
    # for both `avg_suggestion_deviation` and the acceptance rate.
    suggestions_compared: int = 0

    @property
    def avg_data_quality(self) -> float | None:
        if self.data_quality_count == 0:
            return None
        return round(self.data_quality_sum / self.data_quality_count, 2)

    @property
    def avg_confidence(self) -> float | None:
        if self.confidence_count == 0:
            return None
        return round(self.confidence_sum / self.confidence_count, 2)

    @property
    def avg_suggestion_deviation(self) -> float | None:
        if self.suggestions_compared == 0:
            return None
        return round(self.suggestion_deviation_sum / self.suggestions_compared, 2)


@dataclass
class BotKPIResult:
    total_flaws_processed: int = 0
    features: dict[str, FeatureStats] = field(default_factory=dict)
    modified_counts: dict[str, int] = field(default_factory=dict)
    entries: list[BotKPIEntry] | None = None
    available_components: list[str] | None = None
    progress: BotKPIProgress | None = None


def _values_equal(suggested: Any, current: Any) -> bool:
    """Compare a bot-suggested value with the current flaw field value."""
    if suggested is None or current is None:
        return suggested is current
    if isinstance(suggested, list) and isinstance(current, list):
        return sorted(str(x) for x in suggested) == sorted(str(x) for x in current)
    if type(suggested) is type(current):
        return suggested == current
    return str(suggested) == str(current)


def _opt_float(value: Any) -> float | None:
    """Coerce an optional metric to float, preserving None.

    A missing metric (None) must not count toward an average, whereas a present
    but non-numeric one degrades to 0.0 rather than raising.
    """
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _suggestion_record(
    field_name: str, entry: dict[str, Any], current_value: Any
) -> SuggestionRecord:
    """Distill one raw aegis_meta entry into the compact record KPI scoring needs.

    The deviation of an AI-Bot suggestion from the flaw's current value is
    computed here, once, at fetch time -- it stays valid until the flaw's
    ``updated_dt`` advances, which itself forces a re-fetch and recompute.
    Skipped entries have no value to compare, so their deviation is None.
    """
    entry_type = entry.get("type", "")
    deviation: float | None = None
    if entry_type in ("AI-Bot", "AI-Bot-Pending") and "value" in entry:
        if _values_equal(entry["value"], current_value):
            deviation = 0.0
        else:
            deviation = _compute_deviation(field_name, entry["value"], current_value)
    return SuggestionRecord(
        timestamp=entry.get("timestamp"),
        aegis_version=entry.get("aegis_version") or "",
        type=entry_type,
        data_quality=_opt_float(entry.get("data_quality")),
        confidence=_opt_float(entry.get("confidence")),
        deviation=deviation,
    )


def _compact_fields(
    aegis_meta: dict[str, Any], flaw_data: dict[str, Any]
) -> dict[str, list[SuggestionRecord]]:
    """Reduce a raw flaw's suggestion history to the compact records KPI reads.

    Only the KPI-relevant fields are kept, and each suggestion is reduced to its
    timestamp, type, data_quality/confidence and (for AI-Bot entries) its
    pre-computed deviation. The bulky raw fields never read by KPI -- explanation,
    tools_used, skip_description, the full ``cvss_scores`` array, the raw
    suggested value -- are dropped.
    """
    fields: dict[str, list[SuggestionRecord]] = {}
    for field_name in _ALL_KPI_FIELDS:
        entries = aegis_meta.get(field_name)
        if not entries or not isinstance(entries, list):
            continue
        current_value = _get_current_value(field_name, flaw_data)
        fields[field_name] = [
            _suggestion_record(field_name, entry, current_value) for entry in entries
        ]
    return fields


def _score_records(
    records: list[SuggestionRecord],
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
) -> FeatureStats | None:
    """Aggregate one field's suggestion records into a ``FeatureStats``.

    The OSIDB selection query (see :func:`_fetch_flaw_index`) selects flaws by
    their ``updated_dt``. The request bounds are also applied here so a
    selected flaw contributes only suggestions recorded in the KPI interval.
    A field with no records drops out entirely (returns None). Only the latest
    AI-Bot suggestion is compared against the current value (via its
    pre-computed deviation), matching the single accept/modify decision an
    analyst made.
    """
    records = [
        record
        for record in records
        if _timestamp_in_range(record.timestamp, changed_after, changed_before)
    ]
    if not records:
        return None

    stats = FeatureStats()
    latest_bot: SuggestionRecord | None = None
    for record in records:
        # Entries recorded before data_quality/confidence tracking existed have
        # None for those metrics; they must not drag the average toward 0.
        if record.data_quality is not None:
            stats.data_quality_sum += record.data_quality
            stats.data_quality_count += 1
        if record.confidence is not None:
            stats.confidence_sum += record.confidence
            stats.confidence_count += 1
        stats.total_entries += 1

        if record.type in ("AI-Bot", "AI-Bot-Pending"):
            # A field re-suggested multiple times (only possible via
            # `osidb-bot --force`) counts as one suggestion, so `suggested` is
            # per-field, not per-entry. This keeps it a checkable invariant --
            # suggestions_compared <= suggested <= 1 per field -- so a corrupted
            # server-side cache can be detected. Keep overwriting `latest_bot`
            # so we compare against the latest suggestion; records are stored
            # chronologically by record_aegis_meta().
            stats.suggested = 1
            latest_bot = record
        elif record.type == "AI-Bot-Skipped":
            # Skips are per-field too (at most 1), for the same integrity reason.
            stats.skipped = 1

    if latest_bot is not None and latest_bot.deviation is not None:
        stats.suggestion_deviation_sum += latest_bot.deviation
        stats.suggestions_compared += 1

    return stats


def _score_fields(
    fields: dict[str, list[SuggestionRecord]],
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
) -> dict[str, FeatureStats]:
    """Score every field's records, keyed by display name; skip empty fields."""
    result: dict[str, FeatureStats] = {}
    for field_name, records in fields.items():
        stats = _score_records(
            records, changed_after=changed_after, changed_before=changed_before
        )
        if stats is not None:
            result[_display_name(field_name)] = stats
    return result


def extract_flaw_kpi(
    aegis_meta: dict[str, Any],
    flaw_data: dict[str, Any],
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
) -> dict[str, FeatureStats]:
    """Extract per-feature stats from a single flaw's raw aegis_meta.

    Compacts the raw suggestion history (see :func:`_compact_fields`) and scores
    it (see :func:`_score_records`). Flaw selection is applied server-side on
    the flaw's ``updated_dt``; suggestion timestamps are scoped here to the
    request interval. A field with no in-range suggestion contributes nothing.
    """
    fields = _compact_fields(aegis_meta, flaw_data)
    return _score_fields(
        fields, changed_after=changed_after, changed_before=changed_before
    )


def _merge_feature_stats(target: FeatureStats, source: FeatureStats) -> None:
    """Add source stats into target (mutating target)."""
    target.suggested += source.suggested
    target.skipped += source.skipped
    target.data_quality_sum += source.data_quality_sum
    target.data_quality_count += source.data_quality_count
    target.confidence_sum += source.confidence_sum
    target.confidence_count += source.confidence_count
    target.total_entries += source.total_entries
    target.suggestion_deviation_sum += source.suggestion_deviation_sum
    target.suggestions_compared += source.suggestions_compared


def _is_bot_processed(flaw_data: dict[str, Any]) -> bool:
    """Shared bot-processed filter used by aggregate_kpi and _extract_flaw_ids."""
    aegis_meta = flaw_data.get("aegis_meta")
    return isinstance(aegis_meta, dict) and bool(aegis_meta.get("processed"))


def _extract_per_flaw_stats(
    flaws: Sequence[dict[str, Any]],
) -> dict[str, dict[str, FeatureStats]]:
    """Compute per-field KPI stats for each bot-processed flaw, keyed by CVE ID.

    A flaw with no CVE ID has no stable identity to key a per-flaw cache
    entry on (and can never be re-scored later if it's edited again), so
    it's excluded -- this doesn't occur for real OSIDB flaws in practice.
    """
    result: dict[str, dict[str, FeatureStats]] = {}
    for flaw_data in flaws:
        if not _is_bot_processed(flaw_data):
            continue
        cve_id = flaw_data.get("cve_id")
        if not cve_id:
            continue
        result[cve_id] = extract_flaw_kpi(flaw_data["aegis_meta"], flaw_data)
    return result


def _resum(per_flaw: dict[str, dict[str, FeatureStats]]) -> BotKPIResult:
    """Recompute the aggregate from scratch by summing every flaw's per-field stats.

    Always a complete, from-scratch sum -- never an incremental add/subtract
    -- so there's no floating-point drift no matter how many times a flaw
    gets re-scored over time.
    """
    merged: dict[str, FeatureStats] = {}
    modified_counts: dict[str, int] = {}
    for stats_by_field in per_flaw.values():
        for field_name, stats in stats_by_field.items():
            if field_name not in merged:
                merged[field_name] = FeatureStats()
                modified_counts[field_name] = 0
            _merge_feature_stats(merged[field_name], stats)
            if stats.suggestion_deviation_sum > 0.0:
                modified_counts[field_name] += 1
    return BotKPIResult(
        total_flaws_processed=len(per_flaw),
        features=merged,
        modified_counts=modified_counts,
    )


def _aggregate_kpi_and_ids(
    flaws: Sequence[dict[str, Any]],
) -> tuple[BotKPIResult, list[str]]:
    """Aggregate KPI stats and collect processed CVE IDs in a single pass."""
    per_flaw = _extract_per_flaw_stats(flaws)
    return _resum(per_flaw), list(per_flaw.keys())


def aggregate_kpi(flaws: Sequence[dict[str, Any]]) -> BotKPIResult:
    """Aggregate KPI stats across multiple flaws."""
    result, _ = _aggregate_kpi_and_ids(flaws)
    return result


def _extract_flaw_ids(flaws: Sequence[dict[str, Any]]) -> list[str]:
    """Extract CVE IDs from processed flaws (same filter as aggregate_kpi)."""
    _, flaw_ids = _aggregate_kpi_and_ids(flaws)
    return flaw_ids


def _selection_filters(
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
    component: str | None = None,
    updated_since: datetime | None = None,
) -> dict[str, Any]:
    """OSIDB filter kwargs selecting exactly the flaws a request covers.

    Shared by the index iterator (see :func:`_fetch_flaw_index`) and the
    count query that detects deletions (see :func:`resolve_selection`), so
    the two can never drift apart.
    """
    kwargs: dict[str, Any] = {
        "workflow_state": "DONE",
        "created_dt_gte": OSIDB_BOT_BIRTHDAY,
        "cve_id__isempty": False,
    }
    lower_bounds = [
        as_utc(bound) for bound in (changed_after, updated_since) if bound is not None
    ]
    if lower_bounds:
        kwargs["updated_dt_gte"] = max(lower_bounds)
    if changed_before is not None:
        kwargs["updated_dt_lte"] = changed_before
    if component is not None:
        kwargs["components"] = component
    return kwargs


def _fetch_flaw_index(
    osidb: Any,
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
    component: str | None = None,
    updated_since: datetime | None = None,
) -> dict[str, str]:
    """Fetch a cheap ``{cve_id: updated_dt}`` index of the selected DONE flaws.

    This is the selection query: it applies the request's filters server-side
    and returns exactly the flaws the response covers. It pulls only the two
    fields needed to decide whether each flaw's cached full data is still
    current (bot-processed status can't be filtered server-side, so every
    matching DONE flaw is indexed). Full per-flaw data is fetched separately,
    and only for flaws whose watermark has advanced -- see
    :func:`_fetch_flaws_batch`.

    The search is always bounded by ``created_dt_gte=OSIDB_BOT_BIRTHDAY`` so it
    can never scrape unrelated OSIDB history. ``cve_id__isempty=False`` drops
    flaws without a CVE ID server-side instead of fetching them only to discard
    them here.

    ``changed_after`` / ``changed_before`` are pushed down as ``updated_dt``
    bounds and ``component`` as the flaw-level ``components`` filter (the field
    the KPI scores against). These drive *selection* only: they never invalidate
    a cache entry, which is refreshed solely when its own ``updated_dt`` advances
    (see :func:`_fetch_with_cache``).

    ``updated_since`` bounds the query to flaws updated since a watermark,
    turning it into a delta query for stamp validation (see
    :func:`resolve_selection`); when both bounds apply, the later one wins.
    """
    kwargs = _selection_filters(
        changed_after=changed_after,
        changed_before=changed_before,
        component=component,
        updated_since=updated_since,
    )
    kwargs["include_fields"] = "cve_id,updated_dt"
    kwargs["limit"] = 1000
    logger.info("querying OSIDB flaw index: %s", kwargs)

    index: dict[str, str] = {}
    for flaw in osidb.flaws.retrieve_list_iterator(**kwargs):
        flaw_dict = flaw.to_dict()
        cve_id = flaw_dict.get("cve_id")
        if not cve_id:
            continue
        index[cve_id] = str(flaw_dict.get("updated_dt") or "")

    logger.info("flaw index: %d DONE flaws", len(index))
    return index


_BATCH_SIZE = 100

# Default maximum number of stale flaws refreshed from OSIDB per request:
# four _BATCH_SIZE batch queries -- small enough to stay far inside the
# gateway timeout, large enough to warm a ~72k-flaw selection in ~180
# requests.
_DEFAULT_REFRESH_LIMIT = 400


def _fetch_flaws_batch(osidb: Any, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Fetch full KPI-relevant fields for multiple flaws in batched queries.

    CVE IDs are chunked to avoid exceeding the HTTP URL length limit.
    """
    if not cve_ids:
        return {}
    logger.info("fetching %d flaws from OSIDB in batch", len(cve_ids))
    result: dict[str, dict[str, Any]] = {}
    for offset in range(0, len(cve_ids), _BATCH_SIZE):
        chunk = cve_ids[offset : offset + _BATCH_SIZE]
        for flaw in osidb.flaws.retrieve_list_iterator(
            cve_id=chunk, include_fields=_INCLUDE_FIELDS, limit=200
        ):
            flaw_dict = flaw.to_dict()
            cve_id = flaw_dict.get("cve_id")
            if cve_id:
                result[cve_id] = flaw_dict
    logger.info("fetched %d/%d flaws", len(result), len(cve_ids))
    return result


def _flaw_cache_data(flaw_data: dict[str, Any], updated_dt: str) -> FlawCacheData:
    """Build a cache entry from a fully-fetched flaw.

    A bot-processed flaw stores its compact per-field suggestion records (see
    :func:`_compact_fields`) -- the pre-computed deviations and per-field
    suggestion history -- so it can be re-scored from the cache without the bulky
    raw fields KPI never reads. A non-bot-processed flaw is stored as a skip
    marker (no fields) so its full data isn't re-fetched until its watermark
    advances.
    """
    if not _is_bot_processed(flaw_data):
        return FlawCacheData(updated_dt=updated_dt, bot_processed=False, components=[])
    aegis_meta = flaw_data.get("aegis_meta") or {}
    return FlawCacheData(
        updated_dt=updated_dt,
        bot_processed=True,
        components=flaw_data.get("components") or [],
        fields=_compact_fields(aegis_meta, flaw_data),
    )


def stale_reason(
    cached: FlawCacheData | None, updated_dt: str
) -> Literal["uncached", "outdated"] | None:
    """Why a flaw's cached data is stale; None when it is still current.

    ``uncached`` -- the flaw has no cache entry at all. ``outdated`` -- an
    entry exists but cannot be trusted to be current: OSIDB's watermark
    advanced past it, it predates component provenance (``components is
    None``), or its own watermark is malformed. The latter two share the
    bucket because the remedy is identical: a full re-fetch.

    A flaw whose *OSIDB* watermark is unusable (the index stores ``""`` when
    OSIDB reports none) is treated as fresh once cached: OSIDB provides no
    ordering to compare against, so re-fetching it could never converge and
    a refresh would never terminate. It is fetched once, as
    fresh as OSIDB allows.
    """
    if cached is None:
        return "uncached"
    if cached.components is None:
        return "outdated"
    try:
        osidb_dt = datetime.fromisoformat(updated_dt)
    except ValueError:
        return None
    try:
        cached_dt = datetime.fromisoformat(cached.updated_dt)
    except ValueError:
        # A malformed cached watermark cannot establish freshness safely.
        return "outdated"
    if cached_dt.tzinfo is None:
        cached_dt = cached_dt.replace(tzinfo=UTC)
    if osidb_dt.tzinfo is None:
        osidb_dt = osidb_dt.replace(tzinfo=UTC)
    if cached_dt < osidb_dt:
        return "outdated"
    return None


def _needs_fetch(cached: FlawCacheData | None, updated_dt: str) -> bool:
    """A flaw needs a full fetch when its cached data is stale."""
    return stale_reason(cached, updated_dt) is not None


class SuggestionRecord(BaseModel):
    """One bot suggestion's KPI-relevant facts, distilled from an aegis_meta entry.

    Only what scoring reads is kept: the ``timestamp`` (for per-suggestion date
    filtering), the entry ``type``, ``data_quality``/``confidence``, and -- for
    AI-Bot entries -- the ``deviation`` of the suggested value from the flaw's
    current value, pre-computed at fetch time. The bulky raw fields never read by
    KPI (explanation, tools_used, skip_description, the full ``cvss_scores``
    array, the raw suggested value) are not stored.
    """

    timestamp: str | None = None
    aegis_version: str = ""
    type: str = ""
    data_quality: float | None = None
    confidence: float | None = None
    deviation: float | None = None


class FlawCacheData(BaseModel):
    """Per-flaw cache entry keyed by the flaw's own ``updated_dt`` watermark.

    ``updated_dt`` is the per-CVE watermark: there is no globally valid cutoff
    across requests, so each flaw is re-fetched only when *its own* timestamp
    advances past the cached one.

    ``bot_processed`` records whether the flaw carried bot suggestions when it
    was last fetched. Non-bot-processed DONE flaws are cached too -- as a skip
    marker with empty ``fields`` -- so their full data isn't re-fetched on every
    request; only a change to their ``updated_dt`` triggers a re-fetch.

    ``fields`` maps each KPI-relevant field to its compact suggestion records.
    Records are stored -- rather than a pre-aggregated per-flaw stat -- so each
    request can re-score with its own date filter against the per-suggestion
    timestamps, which a pre-aggregated stat would have discarded.

    ``extra="forbid"`` makes a cache file written in an earlier schema (e.g. the
    prior ``flaw``-keyed raw-flaw format) fail validation rather than parse as an
    empty entry, so the whole cache is treated as absent and cleanly re-fetched
    instead of silently undercounting.
    """

    model_config = ConfigDict(extra="forbid")

    updated_dt: str
    bot_processed: bool = True
    # None identifies old caches missing component AND version provenance.
    # Keep the marker across cache rewrites until this flaw has been fetched.
    components: list[str] | None = None
    fields: dict[str, list[SuggestionRecord]] = {}


class SelectionStamp(BaseModel):
    """The OSIDB flaw index for one selection, watermark-stamped.

    ``index`` maps cve_id to the flaw's OSIDB ``updated_dt`` watermark at the
    time the selection was last validated. ``fetched_at`` is recorded *before*
    the validating query is issued, so anything updated during a long query is
    re-seen by the next delta (monotone-safe).
    """

    index: dict[str, str]
    fetched_at: datetime


class BotKPICacheEntry(BaseModel):
    """On-disk cache of each DONE flaw's compact KPI-relevant records.

    Only per-flaw data is cached, never an aggregate: the aggregate depends on
    which CVE IDs a request selects, and re-scoring the cached records is far
    cheaper than the OSIDB round-trip the cache exists to avoid. The cache exists
    solely to avoid re-fetching unchanged flaws from OSIDB.

    Storing each flaw's records individually (rather than a running total) is
    what lets a flaw be correctly re-scored if it's edited again after the bot's
    initial pass: its entry is simply overwritten and the aggregate is recomputed
    from scratch over the selected CVE IDs.

    ``selections`` holds the watermark-stamped selection index (see
    :class:`SelectionStamp`) per filter signature: a request whose stamped
    selection is still being refreshed reuses the stamp without OSIDB index
    contact, while a complete one is validated with a cheap delta query
    instead of a full scan (see :func:`resolve_selection`).
    ``_SELECTION_STAMP_LIMIT`` bounds how many signatures are kept.
    """

    flaws: dict[str, FlawCacheData]
    selections: dict[str, SelectionStamp] = {}

    @property
    def total_flaws_processed(self) -> int:
        return sum(1 for flaw in self.flaws.values() if flaw.bot_processed)

    def selection_components(self, only_cve_ids: set[str] | None) -> list[str]:
        """Sorted unique components across the selected bot-processed flaws.

        ``None`` (used only in tests) spans every cached flaw; otherwise the
        selection is iterated rather than the whole cache, so a
        selection-scoped call costs O(selection) dict lookups instead of an
        O(cache) scan.
        Non-bot-processed skip markers contribute nothing.
        """
        cve_ids = self.flaws if only_cve_ids is None else only_cve_ids
        components: set[str] = set()
        for cve_id in cve_ids:
            flaw = self.flaws.get(cve_id)
            if flaw is not None and flaw.bot_processed:
                components.update(flaw.components or [])
        return sorted(components)

    def to_kpi_result(
        self,
        *,
        only_cve_ids: set[str] | None = None,
        changed_after: datetime | None = None,
        changed_before: datetime | None = None,
        record_filters: KPIRecordFilters = NO_RECORD_FILTERS,
        detail: bool = False,
    ) -> BotKPIResult:
        """Re-score the bot-processed flaws restricted to the selected CVE IDs.

        Non-bot-processed skip markers never contribute. Flaw-level date and
        component scoping are applied server-side by the selection query (see
        :func:`_fetch_flaw_index`), while suggestion-level date scoping is
        applied during scoring. The cache may hold flaws from other windows or
        components, which are simply not scored. ``None`` (used only in tests)
        scores every cached flaw.
        """
        per_flaw: dict[str, dict[str, FeatureStats]] = {}
        entries: list[BotKPIEntry] = []
        # Iterate the selection, not the whole cache: the cache holds every
        # flaw ever fetched, so per-ID lookups keep a selection-scoped call
        # O(selection), not O(cache). Sorted so entries arrive in a stable
        # CVE order, independent of the cache's insertion order.
        if only_cve_ids is None:
            selected = self.flaws.items()
        else:
            selected = (
                (cve_id, flaw)
                for cve_id in sorted(only_cve_ids)
                if (flaw := self.flaws.get(cve_id)) is not None
            )
        for cve_id, flaw in selected:
            if not flaw.bot_processed:
                continue
            fields = {
                name: [
                    record
                    for record in records
                    if record_filters.matches(record.timestamp, record.aegis_version)
                    and _timestamp_in_range(
                        record.timestamp, changed_after, changed_before
                    )
                ]
                for name, records in flaw.fields.items()
            }
            stats_by_field = _score_fields(
                fields,
            )
            if stats_by_field:
                per_flaw[cve_id] = stats_by_field
            if detail:
                entries.extend(_detail_entries(cve_id, fields))
        result = _resum(per_flaw)
        if detail:
            result.entries = entries
            result.available_components = self.selection_components(only_cve_ids)
        return result


def _detail_entries(
    cve_id: str, fields: dict[str, list[SuggestionRecord]]
) -> list[BotKPIEntry]:
    return [
        BotKPIEntry(
            cve_id=cve_id,
            feature=_display_name(name),
            datetime=record.timestamp,
            aegis_version=record.aegis_version,
            type=record.type,
            deviation=record.deviation,
            data_quality=record.data_quality,
            confidence=record.confidence,
        )
        for name, records in fields.items()
        for record in records
    ]


# -- Response helpers ----------------------------------------------------------


def _stats_to_response(stats: FeatureStats, modified_count: int) -> BotFeatureKPI:
    # Acceptance is a per-flaw-field decision (kept vs. modified), so the rate
    # is measured against suggestions_compared, not `suggested` (a per-entry
    # count that a re-suggested flaw inflates past the number of accept/modify
    # decisions).
    kept = stats.suggestions_compared - modified_count
    compared = stats.suggestions_compared
    acceptance_rate = round((kept / compared) * 100, 1) if compared > 0 else 0.0
    return BotFeatureKPI(
        suggested=stats.suggested,
        skipped=stats.skipped,
        kept=kept,
        modified=modified_count,
        acceptance_rate=acceptance_rate,
        avg_data_quality=stats.avg_data_quality,
        avg_confidence=stats.avg_confidence,
        avg_suggestion_deviation=stats.avg_suggestion_deviation,
    )


def _result_to_response(result: BotKPIResult) -> BotKPIResponse:
    """Map an internal result to the API response."""
    features = {
        name: _stats_to_response(stats, result.modified_counts.get(name, 0))
        for name, stats in result.features.items()
    }
    response = BotKPIResponse(
        total_flaws_processed=result.total_flaws_processed,
        features=features,
    )
    if result.entries is not None:
        response.entries = result.entries
    if result.available_components is not None:
        response.available_components = result.available_components
    if result.progress is not None:
        response.progress = result.progress
    return response


# -- Cache helpers -------------------------------------------------------------


# In-process memo of the parsed cache, keyed by cache path and holding
# ``(st_mtime_ns, st_size) -> entry``. A warm request then costs one stat()
# instead of a full read+parse of the (tens-of-MB) file under its exclusive
# lock. Any completed write changes the file's mtime and size, so it always
# invalidates; a write in flight when we stat either leaves the old mtime
# (we serve the previous consistent snapshot) or already shows the new one
# (we take the lock and re-read). Torn content is never served because
# reads that miss the memo still happen under the file lock. Bounded to the
# most recently parsed paths so the dict cannot grow without bound.
_PARSE_CACHE_LIMIT = 4
_parse_cache: dict[Path, tuple[tuple[int, int], BotKPICacheEntry | None]] = {}


def _get_cache_path() -> Path:
    settings = get_settings()
    if settings.bot_kpi_cache_dir:
        return Path(settings.bot_kpi_cache_dir) / "kpi_cache.json"
    return Path(settings.config_dir) / "osidb_bot_kpi" / "kpi_cache.json"


def _cache_handler(*, create: bool = True) -> StateFileHandler[BotKPICacheEntry]:
    """A blocking, file-locked handler over the KPI cache file itself.

    Locking the cache file directly (no separate ``.lock`` sidecar) means
    there is only ever one file to reason about. The blocking lock serializes
    the read-modify-write cycles of concurrent requests so they can't clobber
    each other's results. ``create=False`` is the read-only discipline: the
    cache file (and its directory) is never materialized by a read.
    """
    cache_path = _get_cache_path()
    if create:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
    return StateFileHandler(
        str(cache_path), BotKPICacheEntry, blocking=True, create=create
    )


def _remember_parsed(
    path: Path, key: tuple[int, int], entry: BotKPICacheEntry | None
) -> None:
    """Memoize a parsed entry; keep only the most recently parsed paths."""
    _parse_cache.pop(path, None)
    _parse_cache[path] = (key, entry)
    while len(_parse_cache) > _PARSE_CACHE_LIMIT:
        oldest = next(iter(_parse_cache), None)
        if oldest is None or _parse_cache.pop(oldest, None) is None:
            # A concurrent memoization already trimmed; re-check next time.
            break


def _read_cache() -> BotKPICacheEntry | None:
    """Read the cache; None if absent, empty, or corrupt.

    Read-only: an absent or corrupt cache must not be created or repaired by
    a reader -- the write path materializes it on first refresh. When the
    file's ``(mtime_ns, size)`` is unchanged since the last parse, the
    memoized entry is returned and the file is neither locked nor parsed.
    An absent file (or a handler whose storage is not this path) falls
    through to the handler, whose read-only discipline reads it as None.
    """
    cache_path = _get_cache_path()
    stat = None
    try:
        stat = cache_path.stat()
    except FileNotFoundError:
        pass
    if stat is not None:
        key = (stat.st_mtime_ns, stat.st_size)
        memo = _parse_cache.get(cache_path)
        if memo is not None and memo[0] == key:
            return memo[1]
    with _cache_handler(create=False) as handler:
        entry = handler.read()
    if stat is not None:
        _remember_parsed(cache_path, key, entry)
    return entry


def as_utc(value: datetime) -> datetime:
    """Read a possibly naive datetime as UTC (query params may be naive)."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def selection_signature(
    changed_after: datetime | None,
    changed_before: datetime | None,
    component: str | None,
) -> str:
    """Identify the selection a stamp belongs to, from its filter triple."""
    return "|".join(
        (
            changed_after.isoformat() if changed_after is not None else "",
            changed_before.isoformat() if changed_before is not None else "",
            component or "",
        )
    )


# A stamp is re-validated by a delta query bounded to flaws updated since its
# watermark; one minute of slack absorbs clock skew between OSIDB and this
# host (re-seeing a flaw is harmless -- the merge is idempotent).
_SELECTION_DELTA_SLACK = timedelta(minutes=1)

# Filter signatures whose stamped indexes are kept in the cache file;
# interleaved filter scopes beyond this evict the least recently stamped.
_SELECTION_STAMP_LIMIT = 4


def evict_old_stamps(stamps: dict[str, SelectionStamp]) -> None:
    """Keep the most recently stamped ``_SELECTION_STAMP_LIMIT`` signatures."""
    if len(stamps) <= _SELECTION_STAMP_LIMIT:
        return
    by_recency = sorted(stamps, key=lambda sig: as_utc(stamps[sig].fetched_at))
    for signature in by_recency[: len(stamps) - _SELECTION_STAMP_LIMIT]:
        del stamps[signature]


class OSIDBTruncatedSelection(OSError):
    """The OSIDB flaw index scan returned fewer flaws than OSIDB counts.

    The generated OSIDB list iterators treat a non-200 page as the end of
    results (the bearer session raises, but the stock bindings' paginator
    simply stops), so a mid-scan server error would otherwise silently
    truncate the selection -- and, once stamped, persist the loss.
    Subclasses OSError so ``guarded_osidb_call`` maps it to a retryable 503.
    """


def _scan_selection(
    osidb: Any,
    *,
    changed_after: datetime | None,
    changed_before: datetime | None,
    component: str | None,
) -> dict[str, str]:
    """Full selection index scan, guarded against silent truncation.

    The OSIDB count is taken *before* the scan and compared against the
    scan's length: an index shorter than the count means either truncation
    or a deletion that raced the scan, so both the count and the scan are
    repeated once (a racing deletion then shows in the fresh count) before
    giving up. Two attempts bound the cost; a persistent mismatch raises
    rather than stamping a partial selection.
    """
    filters = _selection_filters(
        changed_after=changed_after,
        changed_before=changed_before,
        component=component,
    )
    for _attempt in range(2):
        count = osidb.flaws.count(**filters)
        index = _fetch_flaw_index(
            osidb,
            changed_after=changed_after,
            changed_before=changed_before,
            component=component,
        )
        if len(index) >= count:
            return index
        logger.warning(
            "flaw index scan returned %d flaws; OSIDB counts %d; retrying",
            len(index),
            count,
        )
    raise OSIDBTruncatedSelection(
        f"OSIDB flaw index scan returned {len(index)} flaws; OSIDB counts {count}"
    )


def resolve_selection(
    osidb: Any,
    cached: BotKPICacheEntry | None,
    *,
    changed_after: datetime | None,
    changed_before: datetime | None,
    component: str | None,
) -> tuple[dict[str, str], str, SelectionStamp | None]:
    """Resolve the selection index, reusing the signature's stamped index.

    Returns the index to serve, its filter signature, and the stamp to
    persist when resolution changed it (None means unchanged, so the common
    warm path stays write-free).

    An *incomplete* stamped selection (any selected flaw still stale in the
    cache) is served as-is with no OSIDB index contact: the client's retry
    loop converges against a fixed target, so ``progress.complete`` is
    reachable by construction even while OSIDB receives updates. A complete
    stamp is validated with a delta query over flaws updated since its
    watermark -- measured at ~0.25s for an hour of updates versus the
    ~150s full scan for 72k flaws. Deletions, which delta queries cannot
    see, are detected by an OSIDB count: when OSIDB holds fewer flaws than
    the stamp's index, the selection is rebuilt in full. A missing stamp
    always falls back to a full scan (self-healing, never an error).
    """
    signature = selection_signature(changed_after, changed_before, component)
    stamp = cached.selections.get(signature) if cached is not None else None
    flaws = cached.flaws if cached is not None else {}

    if stamp is not None and any(
        _needs_fetch(flaws.get(cve_id), updated_dt)
        for cve_id, updated_dt in stamp.index.items()
    ):
        # Mid-convergence against this stamp: serve it unchanged so the
        # retry loop's target cannot move under the client.
        return stamp.index, signature, None

    fetched_at = datetime.now(UTC)
    if stamp is not None:
        # Count *before* the delta query: a flaw entering the selection
        # between the two queries is then caught by the delta (and merged
        # into the index), so a fresh addition can never offset a departed
        # flaw and sneak a stale stamp past the comparison below.
        count = osidb.flaws.count(
            **_selection_filters(
                changed_after=changed_after,
                changed_before=changed_before,
                component=component,
            )
        )
        delta = _fetch_flaw_index(
            osidb,
            changed_after=changed_after,
            changed_before=changed_before,
            component=component,
            updated_since=as_utc(stamp.fetched_at) - _SELECTION_DELTA_SLACK,
        )
        index = stamp.index
        if any(
            stamp.index.get(cve_id) != updated_dt
            for cve_id, updated_dt in delta.items()
        ):
            index = {**stamp.index, **delta}
        if count >= len(index):
            if index is stamp.index:
                # Nothing changed; the persisted stamp (and its watermark)
                # stands.
                return stamp.index, signature, None
            return index, signature, SelectionStamp(index=index, fetched_at=fetched_at)
        # OSIDB holds fewer flaws than the stamp: flaws left the selection
        # (deletions are invisible to delta queries), so rebuild in full.

    index = _scan_selection(
        osidb,
        changed_after=changed_after,
        changed_before=changed_before,
        component=component,
    )
    return index, signature, SelectionStamp(index=index, fetched_at=fetched_at)


# -- Endpoint handler ----------------------------------------------------------


def _merge_fetched(
    existing: dict[str, FlawCacheData],
    fetched: dict[str, FlawCacheData],
    snapshot: dict[str, FlawCacheData],
) -> dict[str, FlawCacheData]:
    """Apply freshly fetched entries onto the live cache, per CVE.

    ``fetched`` is captured from OSIDB *before* the cache lock, so ``existing``
    (re-read under the lock) may already carry work from a concurrent request. A
    fetched entry is skipped when the live ``existing`` watermark differs from
    ``snapshot`` and is at least as new as the fetched watermark; if the fetched
    entry is newer, it is applied.

    Entries outside ``fetched`` are left untouched: selection never evicts, so a
    narrow request never drops another window's or component's cached flaws.
    """
    merged = dict(existing)
    for cve_id, flaw in fetched.items():
        prior = snapshot.get(cve_id)
        live = merged.get(cve_id)
        prior_dt = prior.updated_dt if prior is not None else None
        live_dt = live.updated_dt if live is not None else None
        if live_dt != prior_dt and not _needs_fetch(live, flaw.updated_dt):
            # Keep a concurrent entry when it is at least as new as our fetch.
            continue
        merged[cve_id] = flaw
    return merged


def _fetch_with_cache(
    osidb: Any,
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
    component: str | None = None,
    record_filters: KPIRecordFilters = NO_RECORD_FILTERS,
    detail: bool = False,
    limit: int = _DEFAULT_REFRESH_LIMIT,
) -> BotKPIResult:
    """Refresh up to ``limit`` stale flaws, then score the entire selection.

    Every request resolves the selection (see :func:`resolve_selection`),
    refreshes up to ``limit`` stale flaws from OSIDB, and scores the whole
    selection from whatever is cached -- returning real, best-effort
    aggregates every time plus a progress indicator. The client retries the
    same request until ``progress.complete`` is true; no cross-request run
    state is needed.

    A flaw that vanished between the index query and the fetch (e.g.
    deleted) is tombstoned as a non-bot-processed skip marker at its indexed
    watermark so it is not re-fetched on every request.
    """
    cached = _read_cache()
    index, signature, new_stamp = resolve_selection(
        osidb,
        cached,
        changed_after=changed_after,
        changed_before=changed_before,
        component=component,
    )

    cached_flaws = cached.flaws if cached is not None else {}
    stale_ids = [
        cve_id
        for cve_id, updated_dt in index.items()
        if _needs_fetch(cached_flaws.get(cve_id), updated_dt)
    ]
    fetch_ids = stale_ids[:limit]

    fetched: dict[str, FlawCacheData] = {}
    for cve_id, flaw_data in _fetch_flaws_batch(osidb, fetch_ids).items():
        fetched[cve_id] = _flaw_cache_data(flaw_data, index.get(cve_id, ""))
    for cve_id in fetch_ids:
        if cve_id not in fetched:
            # Vanished between the index query and the fetch (e.g. deleted):
            # tombstone it at its indexed watermark so it is not re-fetched
            # on every request -- OSIDB provides no way to see it again.
            fetched[cve_id] = FlawCacheData(
                updated_dt=index.get(cve_id, ""),
                bot_processed=False,
                components=[],
            )

    if fetched or new_stamp is not None:
        with _cache_handler() as handler:
            latest = handler.read()
            existing = latest.flaws if latest is not None else cached_flaws
            if latest is not None:
                selections = dict(latest.selections)
            elif cached is not None:
                selections = dict(cached.selections)
            else:
                selections = {}
            if new_stamp is not None:
                # The resolution changed the index; persist the stamp so
                # retries and later requests reuse it.
                selections[signature] = new_stamp
                evict_old_stamps(selections)
            entry = BotKPICacheEntry(
                flaws=_merge_fetched(existing, fetched, cached_flaws),
                selections=selections,
            )
            handler.write(entry)
    else:
        # A complete selection over an unchanged cache writes nothing.
        entry = cached if cached is not None else BotKPICacheEntry(flaws={})

    result = entry.to_kpi_result(
        only_cve_ids=set(index),
        changed_after=changed_after,
        changed_before=changed_before,
        record_filters=record_filters,
        detail=detail,
    )
    refreshed = sum(
        1
        for cve_id, updated_dt in index.items()
        if not _needs_fetch(entry.flaws.get(cve_id), updated_dt)
    )
    result.progress = BotKPIProgress(
        selected_flaws=len(index),
        refreshed_flaws=refreshed,
        complete=refreshed == len(index),
    )
    return result


def new_osidb_session(osidb_token: str | None) -> Any:
    """An OSIDB session for the configured server, authenticated per token."""
    osidb_server = get_settings().osidb_server_url
    if osidb_token:
        return BearerOSIDBSession(osidb_server, osidb_token)
    return osidb_bindings.new_session(osidb_server_uri=osidb_server)


def guarded_osidb_call[T](operation: str, call: Callable[[], T]) -> T:
    """Run an OSIDB-backed handler body, mapping failures to HTTP errors.

    OSError also covers requests.exceptions.RequestException (it subclasses
    OSError), so this catches real connectivity failures without masking
    programming bugs (AttributeError, TypeError, etc.) as a 503 outage.
    """
    try:
        return call()
    except OSError:
        logger.error("Failed to connect to OSIDB")
        logger.debug("OSIDB connection error details", exc_info=True)
        raise HTTPException(
            status_code=503,
            detail="Unable to connect to OSIDB.",
        ) from None
    except HTTPException:
        raise
    except Exception:
        logger.error("Error computing %s", operation)
        logger.debug("%s error details", operation, exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"An internal error occurred while computing {operation}.",
        ) from None


def get_osidb_bot_kpi(
    *,
    changed_after: datetime | None = None,
    changed_before: datetime | None = None,
    component: str | None = None,
    record_filters: KPIRecordFilters = NO_RECORD_FILTERS,
    detail: bool = False,
    osidb_token: str | None = None,
    limit: int = _DEFAULT_REFRESH_LIMIT,
) -> BotKPIResponse:
    """Fetch bot-processed flaws from OSIDB and compute KPI metrics.

    Each request refreshes up to ``limit`` stale flaws and returns the
    best-effort aggregate over the entire selection. When
    ``progress.complete`` is false, the client should retry the same
    request; each retry advances the cache until all selected flaws are
    fresh, at which point the aggregates are final.
    """

    def fetch() -> BotKPIResponse:
        result = _fetch_with_cache(
            new_osidb_session(osidb_token),
            changed_after=changed_after,
            changed_before=changed_before,
            component=component,
            record_filters=record_filters,
            detail=detail,
            limit=limit,
        )
        return _result_to_response(result)

    return guarded_osidb_call("osidb-bot KPI metrics", fetch)
