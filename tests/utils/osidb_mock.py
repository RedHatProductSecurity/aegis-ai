"""Shared OSIDB test-mock infrastructure for the KPI test suites.

Importable from both ``tests/`` and ``src/aegis_ai_web/tests/`` via pytest's
``pythonpath = ["."]`` (the established cross-suite import pattern, see
``test_feedback.py``).
"""

import time
from datetime import UTC, datetime
from unittest.mock import MagicMock

DEFAULT_DT = "2025-06-01T00:00:00+00:00"


def make_bot_entry(value, *, dq=0.9, conf=0.85, timestamp="2025-03-13T12:00:00"):
    return {
        "type": "AI-Bot",
        "value": value,
        "explanation": "test",
        "timestamp": timestamp,
        "data_quality": dq,
        "confidence": conf,
    }


def make_skipped_entry(*, dq=0.4, conf=0.3, timestamp="2025-03-13T12:00:00"):
    return {
        "type": "AI-Bot-Skipped",
        "skip_reason": "data_quality",
        "skip_description": "too low",
        "timestamp": timestamp,
        "data_quality": dq,
        "confidence": conf,
    }


def make_flaw_dict(
    aegis_meta, *, cve_id="CVE-2025-0001", updated_dt=DEFAULT_DT, **overrides
):
    flaw = {
        "cve_id": cve_id,
        "updated_dt": updated_dt,
        "components": [],
        "title": "",
        "cve_description": "",
        "cwe_id": "",
        "impact": "",
        "statement": "",
        "mitigation": "",
        "cvss_scores": [],
        "aegis_meta": aegis_meta,
    }
    flaw.update(overrides)
    return flaw


def impact_flaw(
    cve_id,
    *,
    suggested="LOW",
    current="LOW",
    components=(),
    updated_dt=DEFAULT_DT,
    suggestion_dt=None,
    **overrides,
):
    """A bot-processed flaw carrying one impact suggestion.

    ``suggested``/``current`` control whether the suggestion reads as kept
    (equal) or modified; extra kwargs (e.g. a test-only ``_components`` key)
    land on the flaw dict.
    """
    entry = (
        make_bot_entry(suggested, timestamp=suggestion_dt)
        if suggestion_dt is not None
        else make_bot_entry(suggested)
    )
    return make_flaw_dict(
        {"processed": True, "impact": [entry]},
        impact=current,
        cve_id=cve_id,
        updated_dt=updated_dt,
        components=list(components),
        **overrides,
    )


def numbered_flaws(count, *, start=1):
    """Build ``count`` uniformly bot-processed flaws with sortable CVE IDs."""
    return [impact_flaw(f"CVE-2025-{i:04d}") for i in range(start, start + count)]


def cached_flaw(
    applied=1,
    *,
    cve_id="CVE-2025-0001",
    updated_dt=DEFAULT_DT,
    suggestion_dt=None,
    current_impact="LOW",
    components=(),
):
    """Build a compact ``FlawCacheData`` entry with ``applied`` kept impact
    suggestions, seeded via the same ``_flaw_cache_data`` production uses so
    the compact records match what a real fetch stores.

    The suggestion timestamp defaults to the flaw's ``updated_dt`` so
    date-filter tests that place a flaw at a given instant also place its
    suggestion there.
    """
    # Imported here so the mock factory stays importable without the web
    # package (the engine helpers are only needed by KPI tests).
    from aegis_ai_web.src.endpoints.bot_kpi import _flaw_cache_data

    ts = suggestion_dt or updated_dt
    entries = [make_bot_entry("LOW", timestamp=ts) for _ in range(applied)]
    flaw = make_flaw_dict(
        {"processed": True, "impact": entries},
        impact=current_impact,
        cve_id=cve_id,
        updated_dt=updated_dt,
        components=list(components),
    )
    return _flaw_cache_data(flaw, updated_dt)


def _aware(value: datetime) -> datetime:
    """Read a possibly naive datetime as UTC (query params may be naive)."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def make_osidb_session(*flaws, filters="none", index_delay=0.0):
    """MagicMock OSIDB session with index, batch, and count phases.

    flaws: full flaw dicts (cve_id, updated_dt, and a test-only "_components"
    list declaring component membership).
    filters: "none" -- the index phase ignores components/dt bounds (some
    tests rely on delta queries re-seeing every flaw); "component" -- honor
    the components filter only; "full" -- honor components AND
    updated_dt_gte/updated_dt_lte like the real server.
    index_delay: sleeps before each list query so concurrent requests'
    read-modify-write cycles can be forced to overlap.
    """
    by_cve = {flaw["cve_id"]: flaw for flaw in flaws}

    def _matches(flaw, kwargs):
        if filters == "none":
            return True
        component = kwargs.get("components")
        if component is not None and component not in flaw.get("_components", []):
            return False
        if filters != "full":
            return True
        gte, lte = kwargs.get("updated_dt_gte"), kwargs.get("updated_dt_lte")
        updated = _aware(datetime.fromisoformat(flaw["updated_dt"]))
        return not (
            (gte is not None and updated < _aware(gte))
            or (lte is not None and updated > _aware(lte))
        )

    def _stub(flaw_data):
        stub = MagicMock()
        stub.to_dict.return_value = flaw_data
        return stub

    def _list_iterator(**kwargs):
        if index_delay:
            time.sleep(index_delay)
        requested = kwargs.get("cve_id")
        if requested is not None:
            # Batch phase: full flaw data for requested IDs in the fixture.
            return iter(
                [_stub(by_cve[cve_id]) for cve_id in requested if cve_id in by_cve]
            )
        # Index phase: lightweight {cve_id, updated_dt} stubs.
        return iter(
            [
                _stub(
                    {
                        "cve_id": flaw["cve_id"],
                        "updated_dt": flaw.get("updated_dt", ""),
                    }
                )
                for flaw in flaws
                if _matches(flaw, kwargs)
            ]
        )

    def _count(**kwargs):
        return sum(1 for flaw in flaws if _matches(flaw, kwargs))

    session = MagicMock()
    session.flaws.retrieve_list_iterator.side_effect = _list_iterator
    session.flaws.count.side_effect = _count
    return session
