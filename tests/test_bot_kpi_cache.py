"""Tests for the osidb-bot KPI cache engine (retry-until-complete contract).

Each request resolves the selection, refreshes up to ``limit`` stale flaws from
OSIDB, then scores the whole selection from the cache -- returning best-effort
aggregates plus a ``progress`` block the client polls until ``complete``.
"""

import threading
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from aegis_ai_web.src.data_models import BotKPIEntry, BotKPIProgress
from aegis_ai_web.src.endpoints.bot_kpi import (
    OSIDB_BOT_BIRTHDAY,
    BotKPICacheEntry,
    FlawCacheData,
    OSIDBTruncatedSelection,
    SelectionStamp,
    _get_cache_path,
    _parse_cache,
    _read_cache,
    get_osidb_bot_kpi,
    selection_signature,
)
from tests.utils.osidb_mock import (
    cached_flaw as _cached_flaw,
)
from tests.utils.osidb_mock import (
    impact_flaw,
    make_flaw_dict,
    make_osidb_session,
    numbered_flaws,
)

_BOT_KPI_MODULE = "aegis_ai_web.src.endpoints.bot_kpi"

# The generated flaws-list operation the bearer session wraps. Patching its
# sync_detailed entry point drives a real BearerOSIDBSession (no bindings
# mock) without network, preserving the HTTP-status checking the fix added.
_BEARER_SYNC_DETAILED = (
    "aegis_ai.toolsets.tools.osidb.osidb_bearer.osidb_api"
    ".osidb_api_v2_flaws_list.sync_detailed"
)

_DEFAULT_DT = "2025-06-01T00:00:00+00:00"

# Bounds-ignoring session: the index phase re-returns every flaw no matter
# the query's delta bounds -- several stamp-lifecycle tests rely on delta
# queries re-seeing the whole world.
_make_session = make_osidb_session
# Server-faithful session: the index phase honors the components filter and
# the updated_dt bounds like the real server.
_make_filtering_session = partial(make_osidb_session, filters="full")


def _seed_cache(
    cache_path: Path,
    flaws: dict[str, FlawCacheData],
    selections: dict[str, SelectionStamp] | None = None,
) -> None:
    """Write a per-flaw cache, optionally pre-stamping selections.

    Stamp-age behavior (LRU eviction) is tested by constructing stamps at
    chosen ``fetched_at`` instants rather than by sleeping.
    """
    entry = BotKPICacheEntry(flaws=flaws, selections=selections or {})
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(entry.model_dump_json())


def _mock_kpi_settings(mock_settings, cache_dir) -> None:
    """Pin the settings the KPI engine reads to real values."""
    mock_settings.return_value.osidb_server_url = "https://osidb.example.com"
    mock_settings.return_value.config_dir = str(cache_dir.parent.parent)


def _make_ghost_session(real_flaws, ghost_ids):
    """Mock OSIDB session whose index lists CVEs missing from the batch fetch.

    A ghost is a flaw deleted in OSIDB between the index query and the batch
    fetch: the index phase still returns its cve_id/updated_dt stub, but the
    batch phase returns nothing for it.
    """
    by_cve = {flaw["cve_id"]: flaw for flaw in real_flaws}
    index = [
        {"cve_id": flaw["cve_id"], "updated_dt": flaw["updated_dt"]}
        for flaw in real_flaws
    ] + [{"cve_id": cve_id, "updated_dt": _DEFAULT_DT} for cve_id in ghost_ids]

    def _list_iterator(**kwargs):
        requested = kwargs.get("cve_id")
        if requested is not None:
            results = []
            for cve_id in requested:
                if cve_id in by_cve:
                    m = MagicMock()
                    m.to_dict.return_value = by_cve[cve_id]
                    results.append(m)
            return iter(results)
        stubs = []
        for item in index:
            stub = MagicMock()
            stub.to_dict.return_value = dict(item)
            stubs.append(stub)
        return iter(stubs)

    session = MagicMock()
    session.flaws.retrieve_list_iterator.side_effect = _list_iterator
    session.flaws.count.side_effect = lambda **kwargs: len(index)
    return session


def _make_racing_session(pre_flaws, post_flaws):
    """Mock OSIDB session that races the engine's validating queries.

    The first query the engine issues sees the ``pre_flaws`` world; every
    query after it sees ``post_flaws``, modeling a flaw entering the
    selection (and another leaving it) between the engine's two queries.
    The index phase honors the delta's ``updated_dt_gte`` bound like the
    real server; the contact sequence is recorded on ``session.contacts``.
    """
    contacts: list[str] = []
    issued = {"queries": 0}
    by_cve = {flaw["cve_id"]: flaw for flaw in [*pre_flaws, *post_flaws]}

    def _world():
        issued["queries"] += 1
        return post_flaws if issued["queries"] > 1 else pre_flaws

    def _list_iterator(**kwargs):
        requested = kwargs.get("cve_id")
        if requested is not None:
            contacts.append("batch")
            results = []
            for cve_id in requested:
                if cve_id in by_cve:
                    m = MagicMock()
                    m.to_dict.return_value = by_cve[cve_id]
                    results.append(m)
            return iter(results)
        gte = kwargs.get("updated_dt_gte")
        contacts.append("delta" if gte is not None else "index")
        stubs = []
        for flaw in _world():
            if gte is not None and datetime.fromisoformat(flaw["updated_dt"]) < gte:
                continue
            stub = MagicMock()
            stub.to_dict.return_value = {
                "cve_id": flaw["cve_id"],
                "updated_dt": flaw["updated_dt"],
            }
            stubs.append(stub)
        return iter(stubs)

    def _count(**kwargs):
        contacts.append("count")
        return len(_world())

    session = MagicMock()
    session.flaws.retrieve_list_iterator.side_effect = _list_iterator
    session.flaws.count.side_effect = _count
    session.contacts = contacts
    return session


def _run_concurrently(target, count=2):
    """Run ``target`` in ``count`` threads and wait for all of them."""
    threads = [threading.Thread(target=target) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def _batch_fetches(session):
    """The cve_id sets requested by full-data batch fetches, in call order."""
    return [
        set(call.kwargs["cve_id"])
        for call in session.flaws.retrieve_list_iterator.call_args_list
        if call.kwargs.get("cve_id") is not None
    ]


def _index_calls(session):
    """The flaw-index queries (everything but cve_id batch fetches), in call
    order -- the sequence a test asserts on when distinguishing delta
    validation, full rebuilds, and count queries."""
    return [
        call
        for call in session.flaws.retrieve_list_iterator.call_args_list
        if "cve_id" not in call.kwargs
    ]


def _retry_until_complete(**kwargs):
    """Drive get_osidb_bot_kpi as a polling client would: reissue the same
    request until ``progress.complete`` is true, returning every response."""
    responses = []
    for _ in range(100):
        response = get_osidb_bot_kpi(**kwargs)
        responses.append(response)
        assert response.progress is not None
        if response.progress.complete:
            return responses
    raise AssertionError("refresh did not converge")


def _progress(response) -> BotKPIProgress:
    """A response's progress block, asserted present (ty cannot narrow the
    optional attribute across the assertions below)."""
    assert response.progress is not None
    return response.progress


def _detail_entries(response) -> list[BotKPIEntry]:
    """A detail response's entries, asserted present."""
    assert response.entries is not None
    return response.entries


@pytest.fixture()
def cache_dir(tmp_path, monkeypatch):
    cache_path = tmp_path / "osidb_bot_kpi" / "kpi_cache.json"
    monkeypatch.setattr(
        "aegis_ai_web.src.endpoints.bot_kpi._get_cache_path",
        lambda: cache_path,
    )
    # The parse memo is module-global; empty it so the memo behavior a test
    # asserts is that test's alone. Paths are unique per test anyway, so
    # this is determinism hygiene rather than leak repair.
    _parse_cache.clear()
    return cache_path


class TestGetCachePath:
    @patch("aegis_ai_web.src.endpoints.bot_kpi.get_settings")
    def test_defaults_to_config_dir(self, mock_settings, tmp_path):
        mock_settings.return_value.bot_kpi_cache_dir = ""
        mock_settings.return_value.config_dir = str(tmp_path)
        path = _get_cache_path()
        assert path.name == "kpi_cache.json"
        assert "osidb_bot_kpi" in path.parts

    @patch("aegis_ai_web.src.endpoints.bot_kpi.get_settings")
    def test_uses_setting_when_set(self, mock_settings, tmp_path):
        mock_settings.return_value.bot_kpi_cache_dir = str(tmp_path / "custom")
        path = _get_cache_path()
        assert path == tmp_path / "custom" / "kpi_cache.json"


class TestCacheIO:
    def test_load_nonexistent_returns_none(self, cache_dir):
        assert _read_cache() is None

    def test_corrupt_cache_returns_none(self, cache_dir):
        cache_dir.parent.mkdir(parents=True, exist_ok=True)
        cache_dir.write_text("not valid json {{{")
        assert _read_cache() is None

    def test_previous_raw_flaw_schema_cache_returns_none(self, cache_dir):
        """A cache from the prior schema that stored the whole raw flaw under a
        ``flaw`` key must fail validation (not parse as an empty entry), so it is
        treated as absent and cleanly re-fetched rather than silently
        undercounting until every flaw's watermark advances."""
        import json

        raw_flaw_json = json.dumps(
            {
                "flaws": {
                    "CVE-2025-0001": {
                        "updated_dt": "2025-06-01T00:00:00+00:00",
                        "bot_processed": True,
                        "flaw": {
                            "cve_id": "CVE-2025-0001",
                            "impact": "LOW",
                            "aegis_meta": {
                                "processed": True,
                                "impact": [{"type": "AI-Bot", "value": "LOW"}],
                            },
                        },
                    }
                }
            }
        )
        cache_dir.parent.mkdir(parents=True, exist_ok=True)
        cache_dir.write_text(raw_flaw_json)
        assert _read_cache() is None

    def test_repeat_read_of_unchanged_file_skips_the_handler(
        self, cache_dir, monkeypatch
    ):
        """A memo hit neither locks nor re-parses the file: _cache_handler is
        not entered at all, so a warm request costs one stat()."""

        def _forbidden(*args, **kwargs):
            raise AssertionError("a memo hit must not enter _cache_handler")

        _seed_cache(cache_dir, {"CVE-2025-0001": _cached_flaw()})
        first = _read_cache()
        assert first is not None

        monkeypatch.setattr(f"{_BOT_KPI_MODULE}._cache_handler", _forbidden)
        assert _read_cache() == first


class TestScanSelectionTruncationGuard:
    """A cold stamp is built from a count taken before the index scan; a
    scan shorter than the count means truncation (the bindings' paginator
    stops silently on a mid-scan server error), so the pair is retried once
    and a persistent mismatch raises rather than stamping a partial
    selection."""

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_persistent_mismatch_is_503_and_persists_nothing(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A scan persistently shorter than the count raises
        OSIDBTruncatedSelection (an OSError, so the guarded call maps it to
        the retryable 503) after exactly one count+scan retry, and no cache
        file is ever materialized (no stamp, no tombstones)."""
        _mock_kpi_settings(mock_settings, cache_dir)
        assert issubclass(OSIDBTruncatedSelection, OSError)
        session = _make_session(*numbered_flaws(5))
        # Every index scan yields only 3 of the 5 flaws the count reports.
        original = session.flaws.retrieve_list_iterator.side_effect

        def _truncated(**kwargs):
            if kwargs.get("cve_id") is not None:
                return original(**kwargs)
            return iter(list(original(**kwargs))[:3])

        session.flaws.retrieve_list_iterator.side_effect = _truncated
        mock_bindings.new_session.return_value = session

        with pytest.raises(HTTPException) as excinfo:
            get_osidb_bot_kpi()
        assert excinfo.value.status_code == 503
        assert excinfo.value.detail == "Unable to connect to OSIDB."

        # Two attempts: count+scan, then the retry pair.
        assert session.flaws.count.call_count == 2
        assert len(_index_calls(session)) == 2
        assert not cache_dir.exists()

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_transient_mismatch_recovers_on_retry(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A scan truncated once (a racing deletion, say) recovers when the
        fresh count agrees with the second scan: the selection is served and
        stamped normally."""
        _mock_kpi_settings(mock_settings, cache_dir)
        flaws = numbered_flaws(3)
        session = _make_session(*flaws)
        scans = {"done": 0}
        original = session.flaws.retrieve_list_iterator.side_effect

        def _first_scan_truncated(**kwargs):
            if kwargs.get("cve_id") is not None:
                return original(**kwargs)
            scans["done"] += 1
            results = list(original(**kwargs))
            return iter(results[:2] if scans["done"] == 1 else results)

        session.flaws.retrieve_list_iterator.side_effect = _first_scan_truncated
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi()

        assert response.total_flaws_processed == 3
        assert _progress(response).complete is True
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert set(cached.flaws) == {f["cve_id"] for f in flaws}


class TestSelectionStampLifecycle:
    """The watermark-stamped selection index kept per filter signature.

    A request whose signature has no stamp pays the full count+scan and
    persists the stamp; a complete stamp is validated with a cheap delta
    query (bounded near its watermark) plus a count that detects deletions;
    an incomplete stamp is served as-is with zero OSIDB index contact so the
    client's retry loop converges against a fixed target. At most four
    signatures are stamped; the least recently stamped is evicted.
    """

    def _sole_stamp(self, cache_path: Path) -> SelectionStamp:
        """The default signature's single persisted stamp, asserted to be
        alone, so a second signature appearing (or the stamp vanishing)
        fails loudly."""
        cached = BotKPICacheEntry.model_validate_json(cache_path.read_text())
        assert set(cached.selections) == {selection_signature(None, None, None)}
        return cached.selections[selection_signature(None, None, None)]

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_first_request_scans_and_stamps(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A request for a filter signature with no stamp runs the guarding
        count plus the full index query (birthday-bounded, never
        watermark-bounded), fetches the stale flaws, and persists the
        resulting stamp."""
        _mock_kpi_settings(mock_settings, cache_dir)
        session = _make_session(*numbered_flaws(2))
        mock_bindings.new_session.return_value = session

        started = datetime.now(UTC)
        response = get_osidb_bot_kpi(detail=True)

        assert session.flaws.count.call_count == 1
        index_calls = _index_calls(session)
        assert len(index_calls) == 1
        assert index_calls[0].kwargs["created_dt_gte"] == OSIDB_BOT_BIRTHDAY
        assert "updated_dt_gte" not in index_calls[0].kwargs
        assert _batch_fetches(session) == [{"CVE-2025-0001", "CVE-2025-0002"}]
        assert _progress(response).complete is True
        assert len(_detail_entries(response)) == 2

        stamp = self._sole_stamp(cache_dir)
        assert stamp.fetched_at >= started
        assert stamp.index == {
            "CVE-2025-0001": _DEFAULT_DT,
            "CVE-2025-0002": _DEFAULT_DT,
        }
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert set(cached.flaws) == {"CVE-2025-0001", "CVE-2025-0002"}

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_complete_stamp_delta_validates_near_watermark_without_writing(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A request whose complete stamp is unchanged validates it with a
        delta query bounded near the stamp's watermark (minus clock-skew
        slack), not the full unbounded scan; an empty delta and a matching
        count write nothing at all."""
        _mock_kpi_settings(mock_settings, cache_dir)
        # The filtering session honors updated_dt bounds like the real
        # server, so the delta query genuinely returns nothing: every flaw's
        # watermark predates the stamp.
        session = _make_filtering_session(*numbered_flaws(2))
        mock_bindings.new_session.return_value = session

        get_osidb_bot_kpi()
        stamp = self._sole_stamp(cache_dir)
        cached_json_stamped = cache_dir.read_text()
        session.flaws.retrieve_list_iterator.reset_mock()
        session.flaws.count.reset_mock()

        get_osidb_bot_kpi()

        assert session.flaws.retrieve_list_iterator.call_count == 1
        delta_kwargs = session.flaws.retrieve_list_iterator.call_args.kwargs
        bound = delta_kwargs.get("updated_dt_gte")
        assert bound is not None
        # Bounded near the stamp's watermark, i.e. a delta query rather
        # than the full unbounded scan.
        assert bound <= stamp.fetched_at
        assert stamp.fetched_at - bound <= timedelta(minutes=5)
        assert session.flaws.count.call_count == 1
        assert _batch_fetches(session) == []
        assert cache_dir.read_text() == cached_json_stamped

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_delta_reseeing_identical_watermarks_keeps_the_stamp(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A delta re-seeing flaws at watermarks identical to the stamp's
        (e.g. through the clock-skew slack window) is not a change: the
        stamp stands and no write happens."""
        _mock_kpi_settings(mock_settings, cache_dir)
        # The bounds-ignoring session re-returns every flaw -- at the very
        # watermarks the stamp already holds.
        session = _make_session(*numbered_flaws(2))
        mock_bindings.new_session.return_value = session

        get_osidb_bot_kpi()
        stamp_before = self._sole_stamp(cache_dir)
        cached_json_stamped = cache_dir.read_text()
        session.flaws.retrieve_list_iterator.reset_mock()

        get_osidb_bot_kpi()

        assert session.flaws.retrieve_list_iterator.call_count == 1
        assert _batch_fetches(session) == []
        assert self._sole_stamp(cache_dir) == stamp_before
        assert cache_dir.read_text() == cached_json_stamped

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_delta_with_advanced_watermark_merges_and_restamps(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A delta re-seeing a flaw whose watermark advanced merges it into
        the index and re-stamps at the request time; the changed flaw is
        stale again, refreshed within the limit, and re-scored."""
        _mock_kpi_settings(mock_settings, cache_dir)
        _seed_cache(cache_dir, {"CVE-2025-0001": _cached_flaw()})

        edited = impact_flaw("CVE-2025-0001")
        session = _make_session(edited)
        mock_bindings.new_session.return_value = session

        get_osidb_bot_kpi()
        stamp_before = self._sole_stamp(cache_dir)

        # The flaw is edited in OSIDB: watermark advances, impact changes.
        edited["updated_dt"] = "2025-08-01T00:00:00+00:00"
        edited["impact"] = "MODERATE"

        mid = get_osidb_bot_kpi(detail=True)
        stamp_after = self._sole_stamp(cache_dir)
        assert stamp_after.index["CVE-2025-0001"] == "2025-08-01T00:00:00+00:00"
        assert stamp_after.fetched_at > stamp_before.fetched_at
        # The changed flaw became stale and was refreshed within the limit,
        # so the response is complete and reflects the edit.
        assert _progress(mid).refreshed_flaws == 1
        assert _progress(mid).complete is True
        assert mid.features["impact"].modified == 1
        assert _batch_fetches(session) == [{"CVE-2025-0001"}]

        final = get_osidb_bot_kpi()
        assert _progress(final).complete is True
        assert final.features["impact"].modified == 1

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_retries_converge_against_the_stamped_target(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Retries against an incomplete stamp (any selected flaw still
        stale) serve the stamp as-is -- no count, no index or delta query,
        only the ≤limit batch fetches -- and keep serving the same target
        even as OSIDB gains flaws: the stamp is never re-validated until the
        refresh completes, so selected_flaws cannot move under the client."""
        _mock_kpi_settings(mock_settings, cache_dir)
        flaws = numbered_flaws(5)
        # The stamp covers all five flaws but nothing is cached yet:
        # mid-convergence.
        _seed_cache(
            cache_dir,
            {},
            {
                selection_signature(None, None, None): SelectionStamp(
                    index={f["cve_id"]: f["updated_dt"] for f in flaws},
                    fetched_at=datetime.now(UTC),
                )
            },
        )
        # A fresh session per request; the later ones would list a sixth
        # flaw that appeared after the stamp was written.
        sessions = [
            _make_session(*flaws),
            _make_session(*flaws, impact_flaw("CVE-2025-0006")),
            _make_session(*flaws, impact_flaw("CVE-2025-0006")),
        ]
        mock_bindings.new_session.side_effect = sessions

        responses = _retry_until_complete(limit=2)

        # The target stayed the stamped five flaws throughout, never the
        # six OSIDB now lists; the refresh advanced 2 -> 4 -> 5.
        assert [_progress(r).selected_flaws for r in responses] == [5, 5, 5]
        assert [_progress(r).refreshed_flaws for r in responses] == [2, 4, 5]
        assert [_progress(r).complete for r in responses] == [False, False, True]
        assert responses[-1].total_flaws_processed == 5
        # No request of the run was ever consulted for the index or count:
        # each served the stamp and fetched only its own slice.
        for session in sessions:
            assert _index_calls(session) == []
            assert session.flaws.count.call_count == 0
        assert _batch_fetches(sessions[0]) == [{"CVE-2025-0001", "CVE-2025-0002"}]
        assert _batch_fetches(sessions[1]) == [{"CVE-2025-0003", "CVE-2025-0004"}]
        assert _batch_fetches(sessions[2]) == [{"CVE-2025-0005"}]

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_each_filter_signature_gets_its_own_stamp(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Two filter scopes stamp independently: the component-scoped
        selection and the unfiltered selection each keep their own index,
        and each scope's next request validates against its own stamp."""
        _mock_kpi_settings(mock_settings, cache_dir)
        kernel = impact_flaw("CVE-2025-0001", _components=["kernel"])
        openssl = impact_flaw("CVE-2025-0002", _components=["openssl"])
        session = make_osidb_session(kernel, openssl, filters="component")
        mock_bindings.new_session.return_value = session

        _seed_cache(
            cache_dir,
            {
                "CVE-2025-0001": _cached_flaw(cve_id="CVE-2025-0001"),
                "CVE-2025-0002": _cached_flaw(cve_id="CVE-2025-0002"),
            },
        )

        get_osidb_bot_kpi(component="kernel")
        get_osidb_bot_kpi()

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert len(cached.selections) == 2
        # One signature holds exactly the kernel selection, the other the
        # whole two-flaw selection.
        assert {frozenset(stamp.index) for stamp in cached.selections.values()} == {
            frozenset({"CVE-2025-0001"}),
            frozenset({"CVE-2025-0001", "CVE-2025-0002"}),
        }

        # Each scope's next request delta-validates its own stamp (one
        # bounded query), never a full re-scan.
        session.flaws.retrieve_list_iterator.reset_mock()
        get_osidb_bot_kpi(component="kernel")
        get_osidb_bot_kpi()
        index_calls = _index_calls(session)
        assert len(index_calls) == 2
        assert all(call.kwargs.get("updated_dt_gte") for call in index_calls)

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_fifth_distinct_signature_evicts_the_least_recently_stamped(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """At most four filter signatures keep stamps; a fifth distinct
        signature evicts the least recently stamped one, not the newest."""
        _mock_kpi_settings(mock_settings, cache_dir)
        flaws = numbered_flaws(2)
        now = datetime.now(UTC)
        dates = [datetime(2025, 1, day, tzinfo=UTC) for day in (1, 2, 3, 4)]
        ages = (
            timedelta(hours=4),
            timedelta(hours=3),
            timedelta(hours=2),
            timedelta(hours=1),
        )

        def _sig(changed_after):
            return selection_signature(changed_after, None, None)

        _seed_cache(
            cache_dir,
            {f["cve_id"]: _cached_flaw(cve_id=f["cve_id"]) for f in flaws},
            {
                _sig(date): SelectionStamp(
                    index={f["cve_id"]: f["updated_dt"] for f in flaws},
                    fetched_at=now - age,
                )
                for date, age in zip(dates, ages, strict=True)
            },
        )
        session = _make_session(*flaws)
        mock_bindings.new_session.return_value = session

        fifth = datetime(2025, 2, 1, tzinfo=UTC)
        response = get_osidb_bot_kpi(changed_after=fifth)
        assert response.total_flaws_processed == 2

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        # The oldest stamp (Jan 1) was evicted; the newer three and the
        # fifth remain.
        assert set(cached.selections) == {_sig(date) for date in dates[1:]} | {
            _sig(fifth)
        }

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_nothing_stale_request_persists_new_stamp(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Regression test: a request that finds nothing stale must still
        persist a newly resolved stamp, or an already-fresh selection with
        no stamp for its signature re-ran the full index scan on every
        request."""
        _mock_kpi_settings(mock_settings, cache_dir)
        seeded = {"CVE-2025-0001": _cached_flaw()}
        _seed_cache(cache_dir, seeded)
        session = _make_session(*numbered_flaws(1))
        mock_bindings.new_session.return_value = session

        first = get_osidb_bot_kpi()
        assert first.total_flaws_processed == 1
        # The first request paid the guarding count and the full, unbounded
        # index query, and wrote only the stamp (nothing was fetched).
        assert session.flaws.count.call_count == 1
        index_calls = _index_calls(session)
        assert len(index_calls) == 1
        assert "updated_dt_gte" not in index_calls[0].kwargs
        assert _batch_fetches(session) == []
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert cached.flaws == seeded
        cache_json_after_first = cache_dir.read_text()

        session.flaws.retrieve_list_iterator.reset_mock()
        session.flaws.count.reset_mock()
        second = get_osidb_bot_kpi()
        assert second.total_flaws_processed == 1

        # The second request is only a count and a delta query bounded near
        # the stamp's watermark...
        assert session.flaws.count.call_count == 1
        assert session.flaws.retrieve_list_iterator.call_count == 1
        bound = session.flaws.retrieve_list_iterator.call_args.kwargs.get(
            "updated_dt_gte"
        )
        assert bound is not None
        assert bound <= self._sole_stamp(cache_dir).fetched_at
        # ...that fetches and writes nothing.
        assert _batch_fetches(session) == []
        assert cache_dir.read_text() == cache_json_after_first


class TestDeletionDetection:
    """Deletions, which delta queries cannot see, are caught by a cheap
    OSIDB count over the same selection filters as the index (never the
    delta's watermark bound). A count below the stamp's index size rebuilds
    the selection with the full query; a count at or above it means delta
    extension only."""

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_lower_count_rebuilds_selection_in_full_and_restamps(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A flaw that left the selection stays in the stamped index (the
        delta only adds and updates), but the count catches it: the request
        re-runs the full unbounded index query and re-stamps the shrunken
        selection, while the deleted flaw's cache entry is retained
        (selection never evicts)."""
        _mock_kpi_settings(mock_settings, cache_dir)
        flaws = numbered_flaws(3)
        seeded_flaws = {f["cve_id"]: _cached_flaw(cve_id=f["cve_id"]) for f in flaws}
        _seed_cache(
            cache_dir,
            seeded_flaws,
            {
                selection_signature(None, None, None): SelectionStamp(
                    index={f["cve_id"]: f["updated_dt"] for f in flaws},
                    fetched_at=datetime.now(UTC),
                )
            },
        )
        # OSIDB now lists only the first two flaws; the third was deleted.
        session = _make_session(*flaws[:2])
        # The count agrees with the listing: two of the stamp's three.
        session.flaws.count.side_effect = lambda **kwargs: 2
        mock_bindings.new_session.return_value = session

        started = datetime.now(UTC)
        response = get_osidb_bot_kpi(detail=True)

        # The count query carries the selection filters -- never the
        # delta's watermark bound -- so it counts the same set the index
        # selects.
        count_kwargs = session.flaws.count.call_args.kwargs
        assert count_kwargs["workflow_state"] == "DONE"
        assert count_kwargs["created_dt_gte"] == OSIDB_BOT_BIRTHDAY
        assert count_kwargs["cve_id__isempty"] is False
        assert "updated_dt_gte" not in count_kwargs

        # Delta validation first, then the deficit-triggered full rebuild
        # -- unbounded by any watermark, still birthday-bounded.
        index_calls = _index_calls(session)
        assert len(index_calls) == 2
        assert index_calls[0].kwargs["updated_dt_gte"] is not None
        assert "updated_dt_gte" not in index_calls[1].kwargs
        assert index_calls[1].kwargs["created_dt_gte"] == OSIDB_BOT_BIRTHDAY

        assert _progress(response).selected_flaws == 2
        assert _progress(response).complete is True
        assert response.total_flaws_processed == 2
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        # The shrunken selection replaced the stamp...
        stamp = cached.selections[selection_signature(None, None, None)]
        assert stamp.index == {
            "CVE-2025-0001": _DEFAULT_DT,
            "CVE-2025-0002": _DEFAULT_DT,
        }
        assert stamp.fetched_at >= started
        # The rebuild is index-only (the survivors were already fresh)...
        assert _batch_fetches(session) == []
        # ...and the deleted flaw's cache entry is retained, not pruned.
        assert set(cached.flaws) == set(seeded_flaws)

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_count_at_or_above_index_size_never_rebuilds_in_full(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Only a deficit rebuilds: a validating count above the stamp's
        index size (a surplus is not a deletion signal) stays
        delta-extension only, and the cold scan's own guard counts too."""
        _mock_kpi_settings(mock_settings, cache_dir)
        session = _make_filtering_session(*numbered_flaws(2))
        # Two counts in request order: the cold scan's guard (== index
        # size), then a validating request with a surplus count.
        session.flaws.count.side_effect = [2, 5]
        mock_bindings.new_session.return_value = session

        # Cold request: the stamp is built by the guarding count plus the
        # full query alone.
        first = get_osidb_bot_kpi()
        assert first.total_flaws_processed == 2
        assert len(_index_calls(session)) == 1
        assert "updated_dt_gte" not in _index_calls(session)[0].kwargs
        cache_json_stamped = cache_dir.read_text()

        # Validating request with a surplus count: delta only, no write.
        assert get_osidb_bot_kpi().total_flaws_processed == 2

        # One full query (the cold start) plus one bounded delta; the only
        # flaw fetch was the cold start's.
        index_calls = _index_calls(session)
        assert len(index_calls) == 2
        assert index_calls[1].kwargs["updated_dt_gte"] is not None
        assert _batch_fetches(session) == [{"CVE-2025-0001", "CVE-2025-0002"}]
        assert cache_dir.read_text() == cache_json_stamped

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_flaw_entering_between_count_and_delta_rebuilds_selection(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Regression test for the count/delta ordering race: a flaw
        entering the selection between the two queries is caught by the
        delta and merged, so the merged index outgrows the count and the
        selection is rebuilt with the full query -- the stale stamp is
        never served. With the count read after the delta, the newcomer
        offset the departed flaw and ``count >= len(index)`` let a stale
        stamp through."""
        _mock_kpi_settings(mock_settings, cache_dir)

        stamped = numbered_flaws(2)
        # The newcomer entered the selection half an hour ago -- after the
        # stamp's hour-old watermark (minus the delta's clock-skew slack),
        # so the delta query sees it while the stamped flaws' year-old
        # watermarks stay outside the delta window.
        newcomer = impact_flaw(
            "CVE-2025-0003",
            updated_dt=(datetime.now(UTC) - timedelta(minutes=30)).isoformat(),
        )
        _seed_cache(
            cache_dir,
            {f["cve_id"]: _cached_flaw(cve_id=f["cve_id"]) for f in stamped},
            {
                selection_signature(None, None, None): SelectionStamp(
                    index={f["cve_id"]: f["updated_dt"] for f in stamped},
                    fetched_at=datetime.now(UTC) - timedelta(hours=1),
                )
            },
        )
        # The race lands between the engine's first and second validating
        # query: the first sees flaw 0002 still present, every later one
        # sees it gone and the newcomer in.
        session = _make_racing_session(
            pre_flaws=stamped, post_flaws=[stamped[0], newcomer]
        )
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi(detail=True)

        # The rebuilt selection is served, never the stale stamp.
        assert response.total_flaws_processed == 2
        assert _progress(response).complete is True
        # The race was caught as designed: the count ran first (over the
        # pre-race world), the delta saw the newcomer, the merged index
        # outgrew the count, and the guarding count + full rebuild resolved
        # the true selection.
        assert session.contacts == ["count", "delta", "count", "index", "batch"]
        # The rebuilt index replaced the stale stamp.
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        stamp = cached.selections[selection_signature(None, None, None)]
        assert set(stamp.index) == {"CVE-2025-0001", "CVE-2025-0003"}


class TestIncrementalRefresh:
    """The retry-until-complete refresh contract: each request refreshes up
    to ``limit`` stale flaws, scores the full selection from the cache, and
    reports progress; incomplete responses carry real (growing) aggregates."""

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_retries_converge_and_aggregates_grow(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A cold request refreshes only up to ``limit`` stale flaws but
        still carries real aggregates -- an undercount over the refreshed
        fraction of the selection, not placeholders -- and repeated
        identical requests converge, the aggregates growing monotonically
        with each retry."""
        _mock_kpi_settings(mock_settings, cache_dir)
        session = _make_session(*numbered_flaws(5))
        mock_bindings.new_session.return_value = session

        responses = _retry_until_complete(detail=True, limit=2)

        assert len(responses) == 3
        assert [_progress(r).refreshed_flaws for r in responses] == [2, 4, 5]
        assert [_progress(r).complete for r in responses] == [False, False, True]
        totals = [r.total_flaws_processed for r in responses]
        assert totals == sorted(totals)
        # The first response's best-effort aggregate covers exactly the
        # fetched fraction, entries included.
        assert responses[0].total_flaws_processed == 2
        assert responses[0].features["impact"].suggested == 2
        assert {e.cve_id for e in _detail_entries(responses[0])} == {
            "CVE-2025-0001",
            "CVE-2025-0002",
        }
        assert _batch_fetches(session) == [
            {"CVE-2025-0001", "CVE-2025-0002"},
            {"CVE-2025-0003", "CVE-2025-0004"},
            {"CVE-2025-0005"},
        ]
        # The complete response carries the full aggregate and every
        # selected flaw's entries exactly once.
        assert responses[-1].total_flaws_processed == 5
        assert responses[-1].features["impact"].suggested == 5
        assert {e.cve_id for e in _detail_entries(responses[-1])} == {
            f"CVE-2025-{i:04d}" for i in range(1, 6)
        }

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_default_limit_refreshes_400_flaws(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Omitting limit uses the documented default of 400 refreshed
        flaws per request: a 401-flaw selection takes two requests."""
        _mock_kpi_settings(mock_settings, cache_dir)
        session = _make_session(*numbered_flaws(401))
        mock_bindings.new_session.return_value = session

        first = get_osidb_bot_kpi()
        assert _progress(first).selected_flaws == 401
        assert _progress(first).refreshed_flaws == 400
        assert _progress(first).complete is False
        assert first.total_flaws_processed == 400

        second = get_osidb_bot_kpi()
        assert _progress(second).complete is True
        assert _progress(second).refreshed_flaws == 401
        assert second.total_flaws_processed == 401
        assert second.features["impact"].suggested == 401

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_batch_fetch_is_chunked_at_100(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Full-data fetches are chunked to stay inside the HTTP URL length
        limit: 250 stale flaws are fetched as three cve_id batches of
        100/100/50, all within one request."""
        _mock_kpi_settings(mock_settings, cache_dir)
        session = _make_session(*numbered_flaws(250))
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi()

        assert _progress(response).complete is True
        batch_sizes = [len(ids) for ids in _batch_fetches(session)]
        assert batch_sizes == [100, 100, 50]

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_flaw_vanishing_after_index_is_tombstoned_not_blocking(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A flaw present in the index but absent from the batch fetch
        (deleted in OSIDB in between) is cached as a non-bot-processed skip
        marker at its indexed watermark: it counts as refreshed (never
        blocks completion), contributes no entries, and is not re-fetched
        by later requests."""
        _mock_kpi_settings(mock_settings, cache_dir)

        real = impact_flaw("CVE-2025-0001")
        session = _make_ghost_session([real], ghost_ids=["CVE-2025-0002"])
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi(detail=True)
        assert response.total_flaws_processed == 1
        assert _progress(response).selected_flaws == 2
        assert _progress(response).refreshed_flaws == 2
        assert _progress(response).complete is True
        assert [e.cve_id for e in _detail_entries(response)] == ["CVE-2025-0001"]

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        ghost = cached.flaws["CVE-2025-0002"]
        assert ghost.bot_processed is False
        assert ghost.updated_dt == _DEFAULT_DT

        # The tombstone is fresh: a repeat request fetches nothing further.
        session.flaws.retrieve_list_iterator.reset_mock()
        warm = get_osidb_bot_kpi(detail=True)
        assert _progress(warm).complete is True
        assert warm.total_flaws_processed == 1
        assert _batch_fetches(session) == []

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_unparseable_watermark_fetched_once_then_fresh(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Regression test for a refresh livelock: a flaw whose indexed
        updated_dt is missing can never satisfy a watermark comparison, so
        it is fetched once and then treated as fresh -- as fresh as OSIDB
        allows -- so the refresh converges and never re-fetches it."""
        _mock_kpi_settings(mock_settings, cache_dir)

        # 100 flaws with valid watermarks, then the unparseable-watermark
        # flaw (sorting last).
        unparseable = impact_flaw("CVE-2025-0101", updated_dt=None)
        session = _make_session(*numbered_flaws(100), unparseable)
        mock_bindings.new_session.return_value = session

        first = get_osidb_bot_kpi(detail=True, limit=200)
        assert _progress(first).selected_flaws == 101
        assert _progress(first).complete is True
        assert first.total_flaws_processed == 101

        # A second request fetches nothing: no re-fetch livelock.
        session.flaws.retrieve_list_iterator.reset_mock()
        second = get_osidb_bot_kpi(detail=True, limit=200)
        assert _progress(second).complete is True
        assert _batch_fetches(session) == []


class TestGetOsidbBotKpiCaching:
    @patch("aegis_ai_web.src.endpoints.bot_kpi.osidb_bindings")
    @patch("aegis_ai_web.src.endpoints.bot_kpi.get_settings")
    def test_incremental_only_fetches_changed_flaws(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """An unchanged cached flaw is served from the index alone; only the
        new flaw's full data is fetched."""
        _mock_kpi_settings(mock_settings, cache_dir)
        _seed_cache(cache_dir, {"CVE-2025-0001": _cached_flaw(applied=1)})

        cached_flaw = impact_flaw("CVE-2025-0001")
        new_flaw = impact_flaw(
            "CVE-2025-0002",
            suggested="MODERATE",
            current="MODERATE",
            updated_dt="2025-07-01T00:00:00+00:00",
        )
        session = _make_session(cached_flaw, new_flaw)
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi()
        assert response.total_flaws_processed == 2
        assert response.features["impact"].suggested == 2

        # Only the new flaw is fetched in full.
        assert _batch_fetches(session) == [{"CVE-2025-0002"}]

    @patch("aegis_ai_web.src.endpoints.bot_kpi.osidb_bindings")
    @patch("aegis_ai_web.src.endpoints.bot_kpi.get_settings")
    def test_corrupt_cache_falls_back_to_full_query(
        self, mock_settings, mock_bindings, cache_dir
    ):
        _mock_kpi_settings(mock_settings, cache_dir)

        cache_dir.parent.mkdir(parents=True, exist_ok=True)
        cache_dir.write_text("corrupted data!!!")

        flaw_data = impact_flaw("CVE-2025-0001")
        mock_bindings.new_session.return_value = _make_session(flaw_data)

        response = get_osidb_bot_kpi()
        assert response.total_flaws_processed == 1
        assert response.features["impact"].kept == 1

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_non_bot_processed_flaw_cached_as_skip_marker(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A DONE flaw with no bot suggestions is cached as a skip marker so
        its full data isn't re-fetched next time, and it doesn't inflate the
        KPI."""
        _mock_kpi_settings(mock_settings, cache_dir)

        processed = impact_flaw("CVE-2025-0001")
        not_processed = make_flaw_dict({"processed": False}, cve_id="CVE-2025-0002")
        session = _make_session(processed, not_processed)
        mock_bindings.new_session.return_value = session

        response = get_osidb_bot_kpi()
        assert response.total_flaws_processed == 1
        assert response.features["impact"].suggested == 1

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert set(cached.flaws) == {"CVE-2025-0001", "CVE-2025-0002"}
        assert cached.flaws["CVE-2025-0002"].bot_processed is False
        assert cached.total_flaws_processed == 1

        # A second request must not re-fetch the skip-marked flaw.
        session.flaws.retrieve_list_iterator.reset_mock()
        get_osidb_bot_kpi()
        assert _batch_fetches(session) == []

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_refetch_bot_to_non_bot_transition_stops_counting(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A previously bot-processed flaw whose watermark advanced and is now
        un-processed must overwrite its old records with a skip marker and stop
        contributing, rather than staying frozen at its bot-processed state."""
        _mock_kpi_settings(mock_settings, cache_dir)

        _seed_cache(
            cache_dir,
            {"CVE-2025-0001": _cached_flaw(updated_dt="2025-06-01T00:00:00+00:00")},
        )

        # Same flaw, watermark advanced, no longer bot-processed.
        unprocessed = make_flaw_dict(
            {"processed": False},
            cve_id="CVE-2025-0001",
            updated_dt="2025-08-01T00:00:00+00:00",
        )
        mock_bindings.new_session.return_value = _make_session(unprocessed)

        response = get_osidb_bot_kpi()
        assert response.total_flaws_processed == 0
        assert response.features == {}

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert cached.flaws["CVE-2025-0001"].bot_processed is False

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_component_query_scopes_result_and_retains_cache(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A component-scoped request counts only that component's flaws and, like
        a date filter, never prunes the shared cache of other components' flaws."""
        _mock_kpi_settings(mock_settings, cache_dir)
        _seed_cache(
            cache_dir,
            {
                "CVE-2025-0001": _cached_flaw(),  # kernel
                "CVE-2025-0002": _cached_flaw(),  # a different component
            },
        )

        # The selection query carries the ``components`` filter, so OSIDB
        # returns only the kernel flaw; it is cached at the same watermark,
        # so no re-fetch occurs.
        kernel_flaw = impact_flaw("CVE-2025-0001", _components=["kernel"])
        other_flaw = impact_flaw("CVE-2025-0002", _components=["other"])
        session = make_osidb_session(kernel_flaw, other_flaw, filters="component")
        mock_bindings.new_session.return_value = session

        # The first request persists the kernel-scope stamp; snapshot
        # after it.
        get_osidb_bot_kpi(component="kernel")
        cached_json = cache_dir.read_text()

        response = get_osidb_bot_kpi(component="kernel")

        # Only the kernel flaw is counted, even though both are cached...
        assert response.total_flaws_processed == 1
        # ...and the other component's flaw is retained (component filtering only
        # selects which flaws to score, it never prunes the shared cache).
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert set(cached.flaws) == {"CVE-2025-0001", "CVE-2025-0002"}
        assert cache_dir.read_text() == cached_json

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_concurrent_requests_do_not_corrupt_cache(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """Regression test: concurrent requests must not race on the cache's
        read-modify-write cycle and clobber each other's results."""
        _mock_kpi_settings(mock_settings, cache_dir)

        flaws = [
            impact_flaw("CVE-2025-0001"),
            impact_flaw("CVE-2025-0002"),
        ]
        # The index delay forces the two requests' read-modify-write
        # cycles to overlap.
        mock_bindings.new_session.side_effect = lambda **kwargs: _make_session(
            *flaws, index_delay=0.05
        )

        responses = []
        _run_concurrently(lambda: responses.append(get_osidb_bot_kpi()))

        # The lock serializes the writes; both threads observe a fully
        # refreshed selection no matter how they interleaved.
        assert len(responses) == 2
        assert [r.total_flaws_processed for r in responses] == [2, 2]
        assert [r.features["impact"].suggested for r in responses] == [2, 2]
        assert [_progress(r).complete for r in responses] == [True, True]

        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert cached.total_flaws_processed == 2
        assert set(cached.flaws.keys()) == {"CVE-2025-0001", "CVE-2025-0002"}


class TestErrorMapping:
    """OSIDB-backed failures (OSError, including the truncation guard and a
    bearer session's non-200 answers) map to retryable 503s before anything
    is written; the 500 mapping for other exceptions is covered over HTTP in
    the endpoint tests."""

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_count_oserror_is_503_and_writes_nothing(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """An OSError during the validation count surfaces as a retryable
        503 and writes nothing -- not even a re-stamp. Were a count failure
        ever swallowed and defaulted to 0, every selected flaw would read
        as deleted and an empty selection would be served as a 200."""
        _mock_kpi_settings(mock_settings, cache_dir)

        flaws = numbered_flaws(2)
        _seed_cache(
            cache_dir,
            {flaw["cve_id"]: _cached_flaw(cve_id=flaw["cve_id"]) for flaw in flaws},
            {
                selection_signature(None, None, None): SelectionStamp(
                    index={flaw["cve_id"]: flaw["updated_dt"] for flaw in flaws},
                    fetched_at=datetime.now(UTC),
                )
            },
        )
        seeded_json = cache_dir.read_text()

        session = MagicMock()
        session.flaws.count.side_effect = OSError("count failed")
        mock_bindings.new_session.return_value = session

        with pytest.raises(HTTPException) as excinfo:
            get_osidb_bot_kpi()
        assert excinfo.value.status_code == 503
        assert cache_dir.read_text() == seeded_json


class TestBearerSessionNon200Isolation:
    """A bearer session's non-200 flaws-list answer must never persist as a
    cache loss.

    The generated ``sync()`` returns None for every non-200 status, so a 5xx
    from OSIDB used to read as "no results": a failed batch fetch tombstoned
    every selected flaw. The bearer session now raises
    OSIDBUnexpectedStatus (an OSError), which ``guarded_osidb_call`` maps to
    a retryable HTTP 503 before anything is written.
    """

    @patch(f"{_BOT_KPI_MODULE}.osidb_bindings")
    @patch(f"{_BOT_KPI_MODULE}.get_settings")
    def test_non_200_during_batch_fetch_is_503_and_persists_no_loss(
        self, mock_settings, mock_bindings, cache_dir
    ):
        """A 503 answered while fetching the flaw batch surfaces as
        HTTP 503, writes no cache file at all (so no tombstones), and a
        retry against a healthy OSIDB serves the full selection."""
        _mock_kpi_settings(mock_settings, cache_dir)

        flaws = numbered_flaws(2)
        by_cve = {flaw["cve_id"]: flaw for flaw in flaws}
        # OSIDB answers 503 to flaw-data batch fetches until the flag
        # flips, modeling the outage ending before the client's retry.
        batch_outage = {"down": True}

        def _stub(flaw_data):
            stub = MagicMock()
            stub.to_dict.return_value = flaw_data
            return stub

        def _sync_detailed(client, **kwargs):
            requested = kwargs.get("cve_id")
            if requested is not None:  # the full-data batch fetch
                if batch_outage["down"]:
                    return SimpleNamespace(status_code=503, parsed=None)
                results = [
                    _stub(by_cve[cve_id]) for cve_id in requested if cve_id in by_cve
                ]
            else:  # the flaw-index query (and a count, were one issued)
                results = [
                    _stub({"cve_id": f["cve_id"], "updated_dt": f["updated_dt"]})
                    for f in flaws
                ]
            # next_=None ends the iterator after one page; count matches the
            # whole selection so a count query would also answer correctly.
            return SimpleNamespace(
                status_code=200,
                parsed=SimpleNamespace(results=results, next_=None, count=len(flaws)),
            )

        with patch(_BEARER_SYNC_DETAILED, side_effect=_sync_detailed):
            # The bearer session is the real one, so its iterator raises on
            # the 503 and guarded_osidb_call maps the OSError to HTTP 503.
            with pytest.raises(HTTPException) as excinfo:
                get_osidb_bot_kpi(osidb_token="user-access-token")
            assert excinfo.value.status_code == 503

            # The failure aborted before the cache's write block: no file
            # (so no tombstones) was ever materialized.
            assert not cache_dir.exists()

            # The outage ends: the retry serves the full selection, so the
            # failed request persisted no loss.
            batch_outage["down"] = False
            response = get_osidb_bot_kpi(osidb_token="user-access-token", detail=True)

        assert response.total_flaws_processed == 2
        assert _progress(response).complete is True
        cached = BotKPICacheEntry.model_validate_json(cache_dir.read_text())
        assert set(cached.flaws) == {"CVE-2025-0001", "CVE-2025-0002"}
        assert all(flaw.bot_processed for flaw in cached.flaws.values())
        # The token meant the bindings session was never consulted.
        mock_bindings.new_session.assert_not_called()
