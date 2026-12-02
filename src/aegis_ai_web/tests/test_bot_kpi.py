"""Unit tests for osidb-bot KPI computation logic."""

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from aegis_ai.features.cve.impact_mappings import (
    score_components_diff,
    score_cvss3_diff,
    score_impact_diff,
)
from aegis_ai_web.src.endpoints.bot_kpi import (
    OSIDB_BOT_BIRTHDAY,
    BotKPICacheEntry,
    FeatureStats,
    FlawCacheData,
    _compact_fields,
    _compute_deviation,
    _extract_flaw_ids,
    _fetch_flaw_index,
    _flaw_cache_data,
    _merge_feature_stats,
    _merge_fetched,
    _needs_fetch,
    _result_to_response,
    _values_equal,
    aggregate_kpi,
    extract_flaw_kpi,
    stale_reason,
)
from tests.utils.osidb_mock import (
    cached_flaw,
    make_bot_entry,
    make_flaw_dict,
    make_skipped_entry,
)

# Shared factories (see tests/utils/osidb_mock.py), aliased to the names the
# tests below use.
_make_bot_entry = make_bot_entry
_make_skipped_entry = make_skipped_entry
_make_flaw = make_flaw_dict


def _cache_flaw(updated_dt, aegis_meta, **field_overrides) -> FlawCacheData:
    """A bot-processed cache entry holding compact suggestion records.

    The cache stores per-field suggestion records (with timestamps and
    pre-computed deviations) and re-scores them per request, so seed the actual
    suggestion history reduced to the same compact records production stores via
    ``_compact_fields``.
    """
    flaw = _make_flaw(aegis_meta, **field_overrides)
    return FlawCacheData(
        updated_dt=updated_dt,
        bot_processed=True,
        fields=_compact_fields(aegis_meta, flaw),
    )


class TestValuesEqual:
    def test_same_type_equal(self):
        assert _values_equal("LOW", "LOW") is True

    def test_same_type_not_equal(self):
        assert _values_equal("LOW", "MODERATE") is False

    def test_list_equal(self):
        assert _values_equal(["kernel"], ["kernel"]) is True

    def test_list_not_equal(self):
        assert _values_equal(["kernel"], ["curl"]) is False

    def test_list_order_insensitive(self):
        assert _values_equal(["kernel", "curl"], ["curl", "kernel"]) is True

    def test_none_suggested(self):
        assert _values_equal(None, "LOW") is False

    def test_none_current(self):
        assert _values_equal("LOW", None) is False

    def test_both_none(self):
        assert _values_equal(None, None) is True

    def test_type_mismatch_fallback(self):
        assert _values_equal("", None) is False


class TestImpactDistance:
    def test_same_severity_zero(self):
        assert score_impact_diff("LOW", "LOW") == 1.0

    def test_adjacent_low_moderate(self):
        assert score_impact_diff("LOW", "MODERATE") == 0.65

    def test_important_vs_critical_closer_than_important_vs_none(self):
        imp_crit = score_impact_diff("IMPORTANT", "CRITICAL")
        imp_none = score_impact_diff("IMPORTANT", "NONE")
        assert imp_crit > imp_none

    def test_case_insensitive(self):
        assert score_impact_diff("low", "LOW") == 1.0

    def test_unknown_severity_raises(self):
        with pytest.raises(KeyError):
            score_impact_diff("CRITICAL", "BOGUS")


class TestCvssDistance:
    def test_identical_vectors(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        score, reason = score_cvss3_diff(v, v)
        assert score == 1.0
        assert reason is None

    def test_different_vectors(self):
        high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        low = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
        score, reason = score_cvss3_diff(high, low)
        assert score < 1.0
        assert reason is not None

    def test_invalid_vectors_max_distance(self):
        score, _reason = score_cvss3_diff("invalid", "also-invalid")
        assert score == 0.0


class TestComputeDeviation:
    def test_impact_field(self):
        dev = _compute_deviation("impact", "LOW", "IMPORTANT")
        assert dev == round(1.0 - score_impact_diff("LOW", "IMPORTANT"), 4)

    def test_cvss_field(self):
        v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        assert _compute_deviation("_cvss3_vector", v, v) == 0.0

    def test_other_field_returns_binary_mismatch(self):
        assert _compute_deviation("cwe_id", "CWE-79", "CWE-89") == 1.0

    def test_impact_unknown_severity_returns_max(self):
        assert _compute_deviation("impact", "CRITICAL", "BOGUS") == 1.0

    def test_components_case_only_change_is_small_deviation(self):
        # Case-only change normalizes to a Jaccard match; the 0.9 factor keeps it
        # from reading as "kept", giving a small 0.1 deviation.
        assert _compute_deviation("components", ["Kernel"], ["kernel"]) == 0.1

    def test_components_single_addition_is_graded(self):
        # One component added to a list of one: Jaccard 1/2 * 0.9 -> deviation 0.55.
        assert _compute_deviation("components", ["kernel"], ["kernel", "curl"]) == 0.55

    def test_components_disjoint_sets_is_max_deviation(self):
        assert _compute_deviation("components", ["kernel"], ["curl"]) == 1.0


class TestScoreComponentsDiff:
    def test_exact_match(self):
        assert score_components_diff(["kernel", "curl"], ["curl", "kernel"]) == 1.0

    def test_case_and_whitespace_insensitive(self):
        assert score_components_diff([" Kernel "], ["kernel"]) == 1.0

    def test_partial_overlap_uses_jaccard(self):
        assert score_components_diff(["a", "b"], ["a", "b", "c"]) == 2 / 3

    def test_two_empty_lists_match(self):
        assert score_components_diff([], []) == 1.0

    def test_empty_against_nonempty_is_zero(self):
        assert score_components_diff([], ["kernel"]) == 0.0


class TestExtractFlawKpi:
    def test_all_applied_and_kept(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq=0.9, conf=0.8)],
            "cwe_id": [_make_bot_entry("CWE-79", dq=0.85, conf=0.9)],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW", cwe_id="CWE-79")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert "impact" in result
        assert result["impact"].suggested == 1
        assert result["impact"].suggestions_compared == 1
        assert result["impact"].suggestion_deviation_sum == 0.0

        assert "cwe_id" in result
        assert result["cwe_id"].suggested == 1
        assert result["cwe_id"].suggestions_compared == 1
        assert result["cwe_id"].suggestion_deviation_sum == 0.0

    def test_applied_but_modified(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW")],
        }
        flaw = _make_flaw(aegis_meta, impact="MODERATE")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["impact"].suggested == 1
        assert result["impact"].suggestions_compared == 1
        assert result["impact"].suggestion_deviation_sum > 0.0

    def test_modified_impact_records_suggestion_deviation(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("CRITICAL")],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["impact"].suggestion_deviation_sum > 0.0
        assert result["impact"].suggestions_compared == 1
        assert result["impact"].avg_suggestion_deviation == 0.75

    def test_kept_impact_zero_deviation(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW")],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["impact"].suggestions_compared == 1
        assert result["impact"].suggestion_deviation_sum == 0.0
        assert result["impact"].avg_suggestion_deviation == 0.0

    def test_skipped_entry(self):
        aegis_meta = {
            "processed": True,
            "cwe_id": [_make_skipped_entry(dq=0.4, conf=0.3)],
        }
        flaw = _make_flaw(aegis_meta)
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["cwe_id"].suggested == 0
        assert result["cwe_id"].skipped == 1
        assert result["cwe_id"].suggestions_compared == 0

    def test_pending_entry_counts_like_applied(self):
        """An ``AI-Bot-Pending`` entry (the suggestion is recorded but its
        overwrite is delayed) counts like ``AI-Bot``: it marks the field as
        suggested and is compared against the current value, so pending
        volume stays visible in the KPIs."""
        pending = _make_bot_entry("LOW")
        pending["type"] = "AI-Bot-Pending"
        aegis_meta = {"processed": True, "impact": [pending]}
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.suggested == 1
        assert stats.skipped == 0
        assert stats.suggestions_compared == 1
        assert stats.suggestion_deviation_sum == 0.0  # pending value kept

    def test_pending_entry_deviation_computed_when_modified(self):
        pending = _make_bot_entry("LOW")
        pending["type"] = "AI-Bot-Pending"
        aegis_meta = {"processed": True, "impact": [pending]}
        flaw = _make_flaw(aegis_meta, impact="IMPORTANT")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.suggested == 1
        assert stats.suggestions_compared == 1
        assert stats.suggestion_deviation_sum > 0.0

    def test_multiple_skipped_entries_count_once(self):
        # A field re-skipped multiple times counts as one skip, though both
        # entries still feed the data_quality/confidence averages.
        aegis_meta = {
            "processed": True,
            "cwe_id": [
                _make_skipped_entry(dq=0.4, conf=0.3),
                _make_skipped_entry(dq=0.2, conf=0.1),
            ],
        }
        flaw = _make_flaw(aegis_meta)
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["cwe_id"]
        assert stats.suggested == 0
        assert stats.skipped == 1
        assert stats.total_entries == 2

    def test_mixed_applied_and_skipped(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq=0.9, conf=0.85)],
            "cwe_id": [_make_skipped_entry(dq=0.4, conf=0.3)],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["impact"].suggested == 1
        assert result["impact"].suggestion_deviation_sum == 0.0
        assert result["cwe_id"].skipped == 1
        assert result["cwe_id"].suggested == 0

    def test_no_entries_for_field(self):
        aegis_meta = {"processed": True}
        flaw = _make_flaw(aegis_meta)
        result = extract_flaw_kpi(aegis_meta, flaw)
        assert result == {}

    def test_ecosystems_excluded(self):
        aegis_meta = {
            "processed": True,
            "_ecosystems": [_make_bot_entry(["generic"])],
        }
        flaw = _make_flaw(aegis_meta)
        result = extract_flaw_kpi(aegis_meta, flaw)
        assert "_ecosystems" not in result
        assert "ecosystems" not in result

    def test_cvss3_vector_tracked(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        aegis_meta = {
            "processed": True,
            "_cvss3_vector": [_make_bot_entry(vector)],
        }
        flaw = _make_flaw(
            aegis_meta,
            cvss_scores=[{"issuer": "RH", "vector": vector, "score": 7.5}],
        )
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert "cvss3_vector" in result
        assert "_cvss3_vector" not in result
        assert result["cvss3_vector"].suggested == 1
        assert result["cvss3_vector"].suggestion_deviation_sum == 0.0

    def test_cvss3_vector_modified(self):
        suggested = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        current = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
        aegis_meta = {
            "processed": True,
            "_cvss3_vector": [_make_bot_entry(suggested)],
        }
        flaw = _make_flaw(
            aegis_meta,
            cvss_scores=[{"issuer": "RH", "vector": current, "score": 2.0}],
        )
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["cvss3_vector"].suggestions_compared == 1
        assert result["cvss3_vector"].suggestion_deviation_sum > 0.0
        assert result["cvss3_vector"].avg_suggestion_deviation is not None
        assert result["cvss3_vector"].avg_suggestion_deviation > 0.0

    def test_cvss3_vector_no_rh_issuer(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        aegis_meta = {
            "processed": True,
            "_cvss3_vector": [_make_bot_entry(vector)],
        }
        flaw = _make_flaw(
            aegis_meta,
            cvss_scores=[{"issuer": "NVD", "vector": vector, "score": 7.5}],
        )
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["cvss3_vector"].suggested == 1
        assert result["cvss3_vector"].suggestion_deviation_sum > 0.0

    def test_cvss3_vector_null_cvss_scores_does_not_raise(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        aegis_meta = {
            "processed": True,
            "_cvss3_vector": [_make_bot_entry(vector)],
        }
        flaw = _make_flaw(aegis_meta, cvss_scores=None)
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["cvss3_vector"].suggested == 1
        assert result["cvss3_vector"].suggestion_deviation_sum > 0.0

    def test_statement_tracked(self):
        aegis_meta = {
            "processed": True,
            "statement": [_make_bot_entry("A vulnerability exists in...")],
        }
        flaw = _make_flaw(aegis_meta, statement="A vulnerability exists in...")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert "statement" in result
        assert result["statement"].suggested == 1
        assert result["statement"].suggestion_deviation_sum == 0.0

    def test_mitigation_tracked(self):
        aegis_meta = {
            "processed": True,
            "mitigation": [_make_bot_entry("Disable the affected module.")],
        }
        flaw = _make_flaw(aegis_meta, mitigation="Disable the affected module.")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert "mitigation" in result
        assert result["mitigation"].suggested == 1
        assert result["mitigation"].suggestion_deviation_sum == 0.0

    def test_statement_modified(self):
        aegis_meta = {
            "processed": True,
            "statement": [_make_bot_entry("Bot statement.")],
        }
        flaw = _make_flaw(aegis_meta, statement="Analyst-rewritten statement.")
        result = extract_flaw_kpi(aegis_meta, flaw)

        assert result["statement"].suggested == 1
        assert result["statement"].suggestions_compared == 1
        assert result["statement"].suggestion_deviation_sum == 1.0

    def test_list_comparison_components(self):
        aegis_meta = {
            "processed": True,
            "components": [_make_bot_entry(["kernel", "curl"])],
        }
        flaw = _make_flaw(aegis_meta, components=["kernel", "curl"])
        result = extract_flaw_kpi(aegis_meta, flaw)
        assert result["components"].suggestion_deviation_sum == 0.0

    def test_multiple_bot_entries_compares_latest(self):
        aegis_meta = {
            "processed": True,
            "impact": [
                _make_bot_entry("LOW", dq=0.8, conf=0.9),
                _make_bot_entry("MODERATE", dq=0.6, conf=0.7),
            ],
        }
        flaw = _make_flaw(aegis_meta, impact="MODERATE")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        # A field re-suggested twice counts as one suggestion, though both
        # entries still feed the data_quality/confidence averages.
        assert stats.suggested == 1
        assert stats.suggestions_compared == 1
        assert stats.suggestion_deviation_sum == 0.0
        assert stats.total_entries == 2
        assert stats.avg_data_quality == round((0.8 + 0.6) / 2, 2)
        assert stats.avg_confidence == round((0.9 + 0.7) / 2, 2)

    def test_avg_metrics(self):
        aegis_meta = {
            "processed": True,
            "impact": [
                _make_bot_entry("LOW", dq=0.8, conf=0.7),
                _make_skipped_entry(dq=0.4, conf=0.3),
            ],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.total_entries == 2
        assert stats.avg_data_quality == round((0.8 + 0.4) / 2, 2)
        assert stats.avg_confidence == round((0.7 + 0.3) / 2, 2)

    def test_non_numeric_data_quality_does_not_raise(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq="n/a", conf=0.7)],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.total_entries == 1
        assert stats.avg_data_quality == 0.0
        assert stats.avg_confidence == 0.7

    def test_none_confidence_does_not_raise(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq=0.8, conf=None)],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.total_entries == 1
        assert stats.avg_data_quality == 0.8
        assert stats.avg_confidence is None

    def test_non_numeric_confidence_does_not_raise(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq=0.8, conf="n/a")],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.total_entries == 1
        assert stats.avg_data_quality == 0.8
        assert stats.avg_confidence == 0.0

    def test_latest_bot_entry_without_value_is_not_compared(self):
        """The latest AI-Bot entry carrying no ``value`` (nothing to compare
        against the current field) still marks the field as suggested but does
        not count toward the accept/modify comparison."""
        earlier = _make_bot_entry("LOW")
        latest = _make_bot_entry("MODERATE")
        del latest["value"]
        aegis_meta = {"processed": True, "impact": [earlier, latest]}
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.suggested == 1
        assert stats.suggestions_compared == 0

    def test_entries_predating_metrics_tracking_excluded_from_average(self):
        """Entries recorded before data_quality/confidence tracking existed
        have neither key at all; they must not drag the average toward 0."""
        old_entry = _make_bot_entry("LOW", dq=0.8, conf=0.9)
        del old_entry["data_quality"]
        del old_entry["confidence"]
        aegis_meta = {
            "processed": True,
            "impact": [old_entry, _make_bot_entry("MODERATE", dq=0.6, conf=0.7)],
        }
        flaw = _make_flaw(aegis_meta, impact="MODERATE")
        result = extract_flaw_kpi(aegis_meta, flaw)

        stats = result["impact"]
        assert stats.total_entries == 2
        assert stats.avg_data_quality == 0.6
        assert stats.avg_confidence == 0.7


class TestAggregateKpi:
    def test_empty_list(self):
        result = aggregate_kpi([])
        assert result.total_flaws_processed == 0
        assert result.features == {}

    def test_single_flaw(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW", dq=0.9, conf=0.8)],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW")
        result = aggregate_kpi([flaw])

        assert result.total_flaws_processed == 1
        assert result.features["impact"].suggested == 1
        assert result.modified_counts["impact"] == 0

    def test_multiple_flaws(self):
        flaw1 = _make_flaw(
            {"processed": True, "impact": [_make_bot_entry("LOW")]},
            impact="LOW",
        )
        flaw2 = _make_flaw(
            {"processed": True, "impact": [_make_bot_entry("MODERATE")]},
            impact="IMPORTANT",
            cve_id="CVE-2025-0002",
        )
        flaw3 = _make_flaw(
            {"processed": True, "impact": [_make_skipped_entry()]},
            cve_id="CVE-2025-0003",
        )
        result = aggregate_kpi([flaw1, flaw2, flaw3])

        assert result.total_flaws_processed == 3
        stats = result.features["impact"]
        assert stats.suggested == 2
        assert stats.skipped == 1
        assert result.modified_counts["impact"] == 1

    def test_multiple_flaws_aggregate_suggestion_deviation(self):
        flaw1 = _make_flaw(
            {"processed": True, "impact": [_make_bot_entry("CRITICAL")]},
            impact="LOW",
        )
        flaw2 = _make_flaw(
            {"processed": True, "impact": [_make_bot_entry("IMPORTANT")]},
            impact="MODERATE",
            cve_id="CVE-2025-0002",
        )
        result = aggregate_kpi([flaw1, flaw2])

        stats = result.features["impact"]
        assert result.modified_counts["impact"] == 2
        assert stats.suggestions_compared == 2
        assert stats.avg_suggestion_deviation == 0.5

    def test_skips_flaw_without_processed_flag(self):
        flaw = _make_flaw(
            {"impact": [_make_bot_entry("LOW")]},
            impact="LOW",
        )
        result = aggregate_kpi([flaw])
        assert result.total_flaws_processed == 0

    def test_skips_flaw_with_invalid_aegis_meta(self):
        flaw = _make_flaw({}, impact="LOW")
        flaw["aegis_meta"] = "not a dict"
        result = aggregate_kpi([flaw])
        assert result.total_flaws_processed == 0

    def test_multiple_features(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW")],
            "cwe_id": [_make_bot_entry("CWE-79")],
            "title": [_make_skipped_entry()],
        }
        flaw = _make_flaw(aegis_meta, impact="LOW", cwe_id="CWE-89")
        result = aggregate_kpi([flaw])

        assert result.total_flaws_processed == 1
        assert result.modified_counts["impact"] == 0
        assert result.modified_counts["cwe_id"] == 1
        assert result.features["title"].skipped == 1


class TestResultToResponse:
    def test_acceptance_rate_uses_evaluated_not_applied(self):
        # Two AI-Bot impact entries (a re-suggestion), the latest of which
        # matches the current value. The re-suggested field counts as a single
        # suggestion, and acceptance_rate is measured against the single
        # accept/reject decision (suggestions_compared == 1), so a kept
        # suggestion reads 100%.
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW"), _make_bot_entry("MODERATE")],
        }
        flaw = _make_flaw(aegis_meta, impact="MODERATE")
        response = _result_to_response(aggregate_kpi([flaw]))

        impact = response.features["impact"]
        assert impact.suggested == 1
        assert impact.kept == 1
        assert impact.modified == 0
        assert impact.acceptance_rate == 100.0

    def test_acceptance_rate_zero_when_latest_modified(self):
        aegis_meta = {
            "processed": True,
            "impact": [_make_bot_entry("LOW"), _make_bot_entry("MODERATE")],
        }
        flaw = _make_flaw(aegis_meta, impact="CRITICAL")
        response = _result_to_response(aggregate_kpi([flaw]))

        impact = response.features["impact"]
        assert impact.kept == 0
        assert impact.modified == 1
        assert impact.acceptance_rate == 0.0


class TestFeatureStats:
    def test_avg_metrics_none_when_no_data(self):
        stats = FeatureStats()
        assert stats.avg_data_quality is None
        assert stats.avg_confidence is None

    def test_avg_suggestion_deviation_none_when_no_data(self):
        stats = FeatureStats()
        assert stats.avg_suggestion_deviation is None

    def test_avg_suggestion_deviation_calculation(self):
        stats = FeatureStats(suggestion_deviation_sum=6.0, suggestions_compared=3)
        assert stats.avg_suggestion_deviation == 2.0


class TestMergeFeatureStats:
    def test_sums_all_fields(self):
        target = FeatureStats(
            suggested=3,
            skipped=1,
            data_quality_sum=2.7,
            data_quality_count=4,
            confidence_sum=2.4,
            confidence_count=4,
            total_entries=4,
            suggestion_deviation_sum=3.0,
            suggestions_compared=2,
        )
        source = FeatureStats(
            suggested=2,
            skipped=3,
            data_quality_sum=1.8,
            data_quality_count=5,
            confidence_sum=1.5,
            confidence_count=5,
            total_entries=5,
            suggestion_deviation_sum=2.0,
            suggestions_compared=3,
        )
        _merge_feature_stats(target, source)
        assert target.suggested == 5
        assert target.skipped == 4
        assert round(target.data_quality_sum, 1) == 4.5
        assert target.data_quality_count == 9
        assert round(target.confidence_sum, 1) == 3.9
        assert target.confidence_count == 9
        assert target.total_entries == 9
        assert round(target.suggestion_deviation_sum, 1) == 5.0
        assert target.suggestions_compared == 5


class TestBotKPICacheEntry:
    def test_round_trip(self):
        flaws = {
            "CVE-2025-0001": _cache_flaw(
                "2025-07-01T12:00:00+00:00",
                {
                    # one applied + one skipped; only the applied entry carries
                    # data_quality/confidence, so the averages are its values.
                    "impact": [
                        _make_bot_entry("LOW", dq=0.9, conf=0.85),
                        _make_skipped_entry(dq=None, conf=None),
                    ],
                    "cwe_id": [_make_bot_entry("CWE-79")],
                },
                impact="LOW",  # suggested LOW kept
                cwe_id="CWE-89",  # suggested CWE-79 modified -> deviation 1.0
            ),
        }
        entry = BotKPICacheEntry(flaws=flaws)
        json_str = entry.model_dump_json()
        restored = BotKPICacheEntry.model_validate_json(json_str)
        restored_result = restored.to_kpi_result()

        assert restored_result.total_flaws_processed == 1
        impact = restored_result.features["impact"]
        assert impact.suggested == 1
        assert impact.skipped == 1
        assert impact.total_entries == 2
        assert impact.avg_data_quality == 0.9
        assert impact.avg_confidence == 0.85
        assert impact.suggestions_compared == 1
        assert impact.suggestion_deviation_sum == 0.0  # kept
        assert restored_result.modified_counts["impact"] == 0

        cwe = restored_result.features["cwe_id"]
        assert cwe.suggested == 1
        assert cwe.suggestion_deviation_sum == 1.0
        assert cwe.avg_suggestion_deviation == 1.0
        assert restored_result.modified_counts["cwe_id"] == 1

    def test_resums_multiple_flaws_from_scratch(self):
        flaws = {
            "CVE-2025-0001": _cache_flaw(
                "2025-07-01T00:00:00+00:00",
                {"impact": [_make_bot_entry("LOW")]},
                impact="LOW",  # kept
            ),
            "CVE-2025-0002": _cache_flaw(
                "2025-07-01T00:00:00+00:00",
                {"impact": [_make_bot_entry("LOW")]},
                impact="IMPORTANT",  # modified
            ),
        }
        entry = BotKPICacheEntry(flaws=flaws)
        result = entry.to_kpi_result()

        assert result.total_flaws_processed == 2
        assert result.features["impact"].suggested == 2
        assert result.modified_counts["impact"] == 1

    def test_skip_markers_do_not_contribute(self):
        """Non-bot-processed flaws are cached as skip markers and must be
        excluded from both the aggregate and total_flaws_processed."""
        flaws = {
            "CVE-2025-0001": _cache_flaw(
                "2025-07-01T00:00:00+00:00",
                {"impact": [_make_bot_entry("LOW")]},
                impact="LOW",
            ),
            "CVE-2025-0002": FlawCacheData(
                updated_dt="2025-07-01T00:00:00+00:00",
                bot_processed=False,
            ),
        }
        entry = BotKPICacheEntry(flaws=flaws)

        assert entry.total_flaws_processed == 1
        result = entry.to_kpi_result()
        assert result.total_flaws_processed == 1
        assert result.features["impact"].suggested == 1

    def test_scoring_scopes_selected_flaw_by_suggestion_dates(self):
        """A selected flaw contributes only suggestions in the request window."""
        flaw = _cache_flaw(
            "2025-07-15T00:00:00+00:00",
            {
                "components": [
                    _make_bot_entry(["old"], timestamp="2025-04-01T00:00:00")
                ],
                "impact": [
                    _make_bot_entry("MODERATE", timestamp="2025-04-01T00:00:00"),
                    _make_bot_entry("LOW", timestamp="2025-07-10T00:00:00"),
                ],
            },
            components=["old"],
            impact="LOW",
        )
        entry = BotKPICacheEntry(flaws={"CVE-2025-0001": flaw})

        result = entry.to_kpi_result(
            changed_after=datetime(2025, 7, 1, tzinfo=UTC),
            changed_before=datetime(2025, 7, 31, tzinfo=UTC),
        )
        assert "impact" in result.features
        assert result.features["impact"].total_entries == 1
        assert "components" not in result.features

    def test_overwriting_a_flaw_reflects_its_latest_scoring_not_the_sum(self):
        """Regression test for the staleness bug: re-scoring a flaw (e.g.
        after an analyst edits it again) must replace its prior
        contribution, not add another one alongside it."""
        original = BotKPICacheEntry(
            flaws={
                "CVE-2025-0001": _cache_flaw(
                    "2025-07-01T00:00:00+00:00",
                    {"impact": [_make_bot_entry("LOW")]},
                    impact="LOW",  # kept
                )
            },
        )
        rescored_flaws = {
            **original.flaws,
            "CVE-2025-0001": _cache_flaw(
                "2025-08-01T00:00:00+00:00",
                {"impact": [_make_bot_entry("LOW")]},
                impact="IMPORTANT",  # now modified
            ),
        }
        rescored = BotKPICacheEntry(flaws=rescored_flaws)
        result = rescored.to_kpi_result()

        assert result.total_flaws_processed == 1
        assert result.features["impact"].suggested == 1
        assert result.modified_counts["impact"] == 1

    def test_old_schema_cache_fails_validation(self):
        """Cache files from before this schema (flat aggregate sums + a
        seen-IDs list, no `flaws` key) must fail validation so a stale file
        is treated as absent rather than silently starting from empty."""
        import json

        from pydantic import ValidationError

        old_format_json = json.dumps(
            {
                "cutoff": "2025-07-01T12:00:00Z",
                "total_flaws_processed": 10,
                "features": {
                    "impact": {
                        "applied": 5,
                        "skipped": 1,
                        "kept": 3,
                        "modified": 2,
                        "data_quality_sum": 4.5,
                        "confidence_sum": 3.8,
                        "total_entries": 6,
                    }
                },
                "flaw_ids": ["CVE-2025-0001"],
            }
        )
        with pytest.raises(ValidationError):
            BotKPICacheEntry.model_validate_json(old_format_json)

    def test_to_kpi_result_tolerates_empty_fields(self):
        """A truncated or corrupt per-flaw entry (bot_processed but with no
        fields) must not raise -- otherwise one bad cache file would 500 every
        request until someone deletes it. It simply contributes nothing.
        """
        entry = BotKPICacheEntry(
            flaws={
                "CVE-2025-0001": FlawCacheData(
                    updated_dt="2025-07-01T00:00:00+00:00",
                    bot_processed=True,
                )
            },
        )
        result = entry.to_kpi_result()
        assert result.total_flaws_processed == 0
        assert result.features == {}


class TestExtractFlawIds:
    def test_returns_processed_flaw_ids(self):
        flaws = [
            _make_flaw({"processed": True}, cve_id="CVE-2025-0001"),
            _make_flaw({"processed": True}, cve_id="CVE-2025-0002"),
        ]
        assert _extract_flaw_ids(flaws) == ["CVE-2025-0001", "CVE-2025-0002"]

    def test_skips_unprocessed_flaws(self):
        flaws = [
            _make_flaw({"processed": True}, cve_id="CVE-2025-0001"),
            _make_flaw({"impact": [_make_bot_entry("LOW")]}, cve_id="CVE-2025-0002"),
        ]
        assert _extract_flaw_ids(flaws) == ["CVE-2025-0001"]

    def test_skips_non_dict_aegis_meta(self):
        flaw = _make_flaw({}, cve_id="CVE-2025-0001")
        flaw["aegis_meta"] = "not a dict"
        assert _extract_flaw_ids([flaw]) == []

    def test_skips_missing_cve_id(self):
        flaw = _make_flaw({"processed": True})
        flaw.pop("cve_id")
        assert _extract_flaw_ids([flaw]) == []

    def test_empty_list(self):
        assert _extract_flaw_ids([]) == []


class TestStaleReason:
    """Classification of a cached flaw against OSIDB's updated_dt watermark,
    with ``_needs_fetch`` as its boolean projection."""

    _OSIDB_DT = "2026-10-01T00:00:00Z"

    @staticmethod
    def _entry(updated_dt: str) -> FlawCacheData:
        """A cache entry with component provenance at the given watermark."""
        return FlawCacheData(updated_dt=updated_dt, components=[])

    @staticmethod
    def _legacy_entry(updated_dt: str) -> FlawCacheData:
        """A cache entry from before component provenance existed."""
        return FlawCacheData(updated_dt=updated_dt)

    @pytest.mark.parametrize(
        ("cached", "osidb_dt", "expected"),
        [
            (None, _OSIDB_DT, "uncached"),
            # Only an *advanced* OSIDB watermark invalidates an entry: an
            # equal watermark is fresh, and so is a cached watermark ahead
            # of the index (the index row predates the cached fetch).
            (_entry(_OSIDB_DT), _OSIDB_DT, None),
            (_entry("2026-09-01T00:00:00Z"), _OSIDB_DT, "outdated"),
            (_entry("2026-10-02T00:00:00Z"), _OSIDB_DT, None),
            # components=None predates component provenance, and a malformed
            # cached watermark cannot prove freshness: both outdated even at
            # an equal watermark.
            (_legacy_entry(_OSIDB_DT), _OSIDB_DT, "outdated"),
            (_entry("not-a-timestamp"), _OSIDB_DT, "outdated"),
            # An empty OSIDB watermark (the index stores "" when OSIDB
            # reports none) offers no ordering to compare against: a cached
            # entry is as fresh as OSIDB allows -- re-fetching could never
            # converge -- while an uncached one is still fetched once.
            (_entry(_OSIDB_DT), "", None),
            (None, "", "uncached"),
            # Naive watermarks are read as UTC; offset-aware ones compare
            # on absolute time (01:00+02:00 is 23:00 UTC the previous day,
            # earlier than the OSIDB watermark despite the later reading).
            (_entry("2026-10-01T00:00:00"), "2026-10-01T00:00:00+00:00", None),
            (_entry("2026-10-01T02:00:00+00:00"), "2026-10-01T00:00:00", None),
            (_entry("2026-10-01T01:00:00+02:00"), _OSIDB_DT, "outdated"),
        ],
    )
    def test_stale_reason_and_needs_fetch(self, cached, osidb_dt, expected):
        assert stale_reason(cached, osidb_dt) == expected
        assert _needs_fetch(cached, osidb_dt) == (expected is not None)


class TestFlawIndexQuery:
    """The index search must be bounded so it never scrapes all OSIDB
    history, and it pushes the request's selection filters down to the
    server."""

    @staticmethod
    def _captured_kwargs(**call_kwargs) -> dict:
        session = MagicMock()
        session.flaws.retrieve_list_iterator.return_value = iter([])
        _fetch_flaw_index(session, **call_kwargs)
        return session.flaws.retrieve_list_iterator.call_args.kwargs

    def test_always_bounds_creation_to_bot_birthday(self):
        kwargs = self._captured_kwargs()
        assert kwargs["created_dt_gte"] == OSIDB_BOT_BIRTHDAY
        assert kwargs["cve_id__isempty"] is False

    def test_pushes_date_bounds_when_given(self):
        # The request's date range drives selection: it is pushed to the
        # index as updated_dt bounds so the query returns exactly the
        # selected flaws.
        after = datetime(2025, 6, 1, tzinfo=UTC)
        before = datetime(2025, 7, 1, tzinfo=UTC)
        kwargs = self._captured_kwargs(changed_after=after, changed_before=before)
        assert kwargs["updated_dt_gte"] == after
        assert kwargs["updated_dt_lte"] == before

    def test_updated_since_wins_over_earlier_changed_after(self):
        # ``updated_since`` turns the query into a stamp-validation delta;
        # when both lower bounds apply, the later one wins.
        kwargs = self._captured_kwargs(
            changed_after=datetime(2025, 6, 1, tzinfo=UTC),
            updated_since=datetime(2025, 7, 1, tzinfo=UTC),
        )
        assert kwargs["updated_dt_gte"] == datetime(2025, 7, 1, tzinfo=UTC)

    def test_pushes_component_as_components_filter(self):
        kwargs = self._captured_kwargs(component="kernel")
        assert kwargs["created_dt_gte"] == OSIDB_BOT_BIRTHDAY
        # Filter on the flaw-level ``components`` field the KPI scores
        # against, not the affects-level ps_component.
        assert kwargs["components"] == "kernel"
        assert "affects__ps_component" not in kwargs

    def test_no_selection_bounds_when_absent(self):
        kwargs = self._captured_kwargs()
        assert "updated_dt_gte" not in kwargs
        assert "updated_dt_lte" not in kwargs
        assert "components" not in kwargs


class TestMergeFetched:
    """``_merge_fetched`` applies fetched entries onto the live cache per
    CVE, without discarding concurrent writes it never observed and without
    evicting unselected entries."""

    def test_applies_fetched_and_keeps_concurrent_insert(self):
        # This request indexed an empty cache (snapshot == {}) and fetched
        # flaw A; a concurrent request has since written flaw B into the
        # live cache. Both must survive -- selection never evicts.
        snapshot: dict[str, FlawCacheData] = {}
        existing = {"CVE-B": cached_flaw(cve_id="CVE-B")}  # concurrent insert
        fetched = {"CVE-A": cached_flaw(cve_id="CVE-A")}

        merged = _merge_fetched(existing, fetched, snapshot)

        assert set(merged) == {"CVE-A", "CVE-B"}

    def test_does_not_evict_unselected_cached_flaw(self):
        # Flaw A is cached but not in this request's fetched set; it is
        # retained, not pruned -- a narrow request never drops another
        # selection's flaws.
        snapshot = {"CVE-A": cached_flaw()}
        existing = {"CVE-A": cached_flaw()}
        fetched: dict[str, FlawCacheData] = {}

        merged = _merge_fetched(existing, fetched, snapshot)

        assert set(merged) == {"CVE-A"}

    def test_stale_fetch_does_not_clobber_newer_concurrent_write(self):
        # We fetched flaw A at an old watermark; a concurrent request has
        # since written a newer watermark. Our stale fetch must not win.
        old = "2025-05-01T00:00:00+00:00"
        new = "2025-07-01T00:00:00+00:00"
        snapshot = {"CVE-A": cached_flaw(updated_dt=old)}
        existing = {"CVE-A": cached_flaw(updated_dt=new)}
        fetched = {"CVE-A": cached_flaw(updated_dt=old)}

        merged = _merge_fetched(existing, fetched, snapshot)

        assert merged["CVE-A"].updated_dt == new

    def test_newer_fetch_replaces_older_concurrent_write(self):
        old = "2025-05-01T00:00:00+00:00"
        new = "2025-07-01T00:00:00+00:00"
        snapshot = {"CVE-A": cached_flaw(updated_dt=old)}
        existing = {"CVE-A": cached_flaw(updated_dt="2025-06-01T00:00:00+00:00")}
        fetched = {"CVE-A": cached_flaw(updated_dt=new)}

        merged = _merge_fetched(existing, fetched, snapshot)

        assert merged["CVE-A"].updated_dt == new


class TestSelectionScopedScoring:
    """Selection-scoped scoring and component listing over the flaw cache.

    A request scores exactly the selection's CVE IDs -- never the rest of
    the shared cache -- with uncached selection IDs skipped and skip markers
    contributing nothing.
    """

    _UNSELECTED_FLAW_COUNT = 150

    @classmethod
    def _entry_with_unselected_flaws(
        cls, selection_flaws: dict[str, FlawCacheData], *, components=("openssl",)
    ) -> BotKPICacheEntry:
        """A cache entry holding the selection's flaws plus unselected ones.

        The 150 unselected flaws (far more than any selection here, yet
        cheap to build) make leakage of an unselected flaw's records or
        components observable.
        """
        flaws = dict(selection_flaws)
        for i in range(cls._UNSELECTED_FLAW_COUNT):
            cve_id = f"CVE-2024-{i:04d}"
            flaws[cve_id] = cached_flaw(cve_id=cve_id, components=components)
        return BotKPICacheEntry(flaws=flaws)

    def test_scoring_reads_only_the_selection(self):
        """to_kpi_result and selection_components reflect exactly the
        selection's CVE IDs: the unselected flaws' records and components
        stay out of the entries, aggregate, and components."""
        selection = {"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"}
        entry = self._entry_with_unselected_flaws(
            {
                cve_id: cached_flaw(cve_id=cve_id, components=components)
                for cve_id, components in zip(
                    sorted(selection),
                    (("kernel",), ("grub2",), ("kernel",)),
                    strict=True,
                )
            }
        )

        result = entry.to_kpi_result(only_cve_ids=selection, detail=True)

        assert result.total_flaws_processed == 3
        assert result.entries is not None
        assert {e.cve_id for e in result.entries} == selection
        assert result.available_components == ["grub2", "kernel"]
        assert entry.selection_components(selection) == ["grub2", "kernel"]

    def test_entries_arrive_in_sorted_cve_order(self):
        """Entries arrive in CVE-sorted order regardless of the cache's
        insertion order, so responses are deterministic."""
        # Insertion order deliberately differs from CVE order, so serving
        # the entries in cache order would produce a different sequence.
        # Two suggestion fields per flaw make each flaw contribute
        # multiple, distinguishable entries.
        flaws: dict[str, FlawCacheData] = {}
        for cve_id in ("CVE-2025-0002", "CVE-2025-0003", "CVE-2025-0001"):
            flaw = make_flaw_dict(
                {
                    "processed": True,
                    "title": [_make_bot_entry("suggested title")],
                    "impact": [_make_bot_entry("LOW")],
                },
                impact="LOW",
                cve_id=cve_id,
            )
            flaws[cve_id] = _flaw_cache_data(flaw, flaw["updated_dt"])
        entry = BotKPICacheEntry(flaws=flaws)

        # A set, as requests pass it: unordered input, sorted output.
        result = entry.to_kpi_result(
            only_cve_ids={"CVE-2025-0003", "CVE-2025-0001", "CVE-2025-0002"},
            detail=True,
        )

        assert result.entries is not None
        assert [(e.cve_id, e.feature) for e in result.entries] == [
            ("CVE-2025-0001", "title"),
            ("CVE-2025-0001", "impact"),
            ("CVE-2025-0002", "title"),
            ("CVE-2025-0002", "impact"),
            ("CVE-2025-0003", "title"),
            ("CVE-2025-0003", "impact"),
        ]

    def test_absent_ids_and_skip_markers_in_selection_contribute_nothing(self):
        """A selected flaw with no cache entry is a lookup miss that is
        simply skipped -- reachable while a selection is still converging
        (the response aggregates the whole selection while only the first
        ``limit`` flaws were fetched) -- and a skip marker inside the
        selection contributes nothing either way."""
        entry = BotKPICacheEntry(
            flaws={
                "CVE-2025-0001": cached_flaw(
                    cve_id="CVE-2025-0001", components=("kernel",)
                ),
                "CVE-2025-0002": FlawCacheData(
                    updated_dt="2025-06-01T00:00:00+00:00",
                    bot_processed=False,
                    components=["firefox"],
                ),
            }
        )
        # CVE-9999-9999 is selected but was never cached.
        selection = {"CVE-2025-0001", "CVE-2025-0002", "CVE-9999-9999"}

        result = entry.to_kpi_result(only_cve_ids=selection, detail=True)

        assert result.total_flaws_processed == 1
        assert result.entries is not None
        assert [e.cve_id for e in result.entries] == ["CVE-2025-0001"]
        assert entry.selection_components(selection) == ["kernel"]
