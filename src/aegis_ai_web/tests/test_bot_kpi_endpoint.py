"""Wire-contract tests for GET /api/v1/analysis/kpi/osidb-bot.

The endpoint serves best-effort aggregates over the whole selection on
every request; ``progress.complete=false`` tells the client to retry the
same request, each retry refreshing up to ``limit`` more stale flaws.
"""

from functools import partial
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from aegis_ai_web.src.endpoints import bot_kpi
from aegis_ai_web.src.endpoints.bot_kpi import BotKPIResult, get_osidb_bot_kpi
from aegis_ai_web.src.main import app
from tests.utils.osidb_mock import (
    impact_flaw,
    make_bot_entry,
    make_flaw_dict,
    make_osidb_session,
    make_skipped_entry,
    numbered_flaws,
)

client = TestClient(app)

# Bounds-ignoring mock session (index phase returns every flaw); the
# server-faithful variant honors the components filter and updated_dt
# bounds like the real server. See tests/utils/osidb_mock.py.
_make_session = make_osidb_session
_make_filtering_session = partial(make_osidb_session, filters="full")

_PROGRESS_KEYS = {"selected_flaws", "refreshed_flaws", "complete"}


@pytest.fixture(autouse=True)
def _isolated_kpi_cache(tmp_path, monkeypatch):
    """Point the KPI engine's cache at a fresh per-test file so cached state
    from one test cannot leak into another.

    get_settings() is process-cached and reads AEGIS_BOT_KPI_CACHE_DIR at
    import time, so the env var alone cannot isolate tests; patching the
    path resolver keeps every request of a test on its own file.
    """
    cache_path = tmp_path / "kpi_cache.json"
    monkeypatch.setattr(bot_kpi, "_get_cache_path", lambda: cache_path)
    bot_kpi._parse_cache.clear()
    return cache_path


def _serve(monkeypatch, session):
    """Answer every request of the test from the given mock OSIDB session."""
    monkeypatch.setattr(bot_kpi.osidb_bindings, "new_session", lambda **_: session)
    return session


class TestOsidbBotKpiEndpoint:
    def test_empty_selection_returns_zeroed_kpi(self, monkeypatch):
        _serve(monkeypatch, _make_session())

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 200
        # The wire contract: aggregate fields plus the ever-present progress
        # block, and nothing else.
        assert response.json() == {
            "total_flaws_processed": 0,
            "features": {},
            "progress": {"selected_flaws": 0, "refreshed_flaws": 0, "complete": True},
        }

    def test_returns_kpi_for_processed_flaws(self, monkeypatch):
        flaw_data = make_flaw_dict(
            {
                "processed": True,
                "impact": [make_bot_entry("LOW")],
                "cwe_id": [make_bot_entry("CWE-79")],
            },
            impact="LOW",
            cwe_id="CWE-89",
        )
        _serve(monkeypatch, _make_session(flaw_data))

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 200
        data = response.json()
        assert data["total_flaws_processed"] == 1
        assert data["features"]["impact"]["suggested"] == 1
        assert data["features"]["impact"]["kept"] == 1
        assert data["features"]["impact"]["acceptance_rate"] == 100.0
        assert data["features"]["cwe_id"]["modified"] == 1
        assert data["features"]["cwe_id"]["acceptance_rate"] == 0.0
        assert data["progress"]["complete"] is True

    def test_includes_skipped_metrics(self, monkeypatch):
        flaw_data = make_flaw_dict(
            {
                "processed": True,
                "impact": [make_skipped_entry(dq=0.4, conf=0.3)],
            },
        )
        _serve(monkeypatch, _make_session(flaw_data))

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 200
        data = response.json()
        assert data["features"]["impact"]["skipped"] == 1
        assert data["features"]["impact"]["suggested"] == 0
        assert data["features"]["impact"]["avg_data_quality"] == 0.4
        assert data["features"]["impact"]["avg_confidence"] == 0.3

    def test_multiple_flaws_aggregation(self, monkeypatch):
        flaw1 = impact_flaw("CVE-2025-0001")
        flaw2 = impact_flaw("CVE-2025-0002", suggested="MODERATE", current="IMPORTANT")
        _serve(monkeypatch, _make_session(flaw1, flaw2))

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 200
        data = response.json()
        assert data["total_flaws_processed"] == 2
        assert data["features"]["impact"]["suggested"] == 2
        assert data["features"]["impact"]["kept"] == 1
        assert data["features"]["impact"]["modified"] == 1
        assert data["features"]["impact"]["acceptance_rate"] == 50.0

    def test_changed_after_filters_via_query(self, monkeypatch):
        """changed_after is pushed to the selection query as an updated_dt
        lower bound: the flaw whose updated_dt predates the window is not
        selected."""
        old_flaw = impact_flaw(
            "CVE-2025-0001",
            suggestion_dt="2025-05-01T00:00:00",
            updated_dt="2025-05-01T00:00:00+00:00",
        )
        new_flaw = impact_flaw(
            "CVE-2025-0002",
            suggested="MODERATE",
            current="MODERATE",
            suggestion_dt="2025-07-01T00:00:00",
            updated_dt="2025-07-01T00:00:00+00:00",
        )
        _serve(monkeypatch, _make_filtering_session(old_flaw, new_flaw))

        response = client.get(
            "/api/v1/analysis/kpi/osidb-bot?changed_after=2025-06-01T00:00:00"
        )

        assert response.status_code == 200
        data = response.json()
        assert data["total_flaws_processed"] == 1
        assert data["features"]["impact"]["suggested"] == 1
        assert data["progress"]["selected_flaws"] == 1

    def test_changed_before_filters_via_query(self, monkeypatch):
        """Same updated_dt selection, upper bound: the flaw whose updated_dt
        postdates the window is not selected."""
        old_flaw = impact_flaw(
            "CVE-2025-0001",
            suggestion_dt="2025-05-01T00:00:00",
            updated_dt="2025-05-01T00:00:00+00:00",
        )
        new_flaw = impact_flaw(
            "CVE-2025-0002",
            suggested="MODERATE",
            current="MODERATE",
            suggestion_dt="2025-07-01T00:00:00",
            updated_dt="2025-07-01T00:00:00+00:00",
        )
        _serve(monkeypatch, _make_filtering_session(old_flaw, new_flaw))

        response = client.get(
            "/api/v1/analysis/kpi/osidb-bot?changed_before=2025-06-01T00:00:00"
        )

        assert response.status_code == 200
        data = response.json()
        assert data["total_flaws_processed"] == 1
        assert data["features"]["impact"]["suggested"] == 1

    def test_component_param_scopes_osidb_query(self, monkeypatch):
        """The component query param is pushed to OSIDB as a ``components``
        filter on the selection index."""
        session = _serve(monkeypatch, _make_session())

        response = client.get("/api/v1/analysis/kpi/osidb-bot?component=kernel")

        assert response.status_code == 200
        calls = session.flaws.retrieve_list_iterator.call_args_list
        component_calls = [c for c in calls if c.kwargs.get("components") == "kernel"]
        assert component_calls

    def test_osidb_connection_failure_returns_503(self, monkeypatch):
        def unreachable(**_):
            raise ConnectionError("unreachable")

        monkeypatch.setattr(bot_kpi.osidb_bindings, "new_session", unreachable)

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 503
        assert response.json() == {"detail": "Unable to connect to OSIDB."}

    def test_internal_error_returns_500(self, monkeypatch):
        """A non-OSIDB failure maps to a generic 500 with no internal
        detail leaked to the client."""
        session = MagicMock()
        session.flaws.count.side_effect = lambda **kwargs: 1
        session.flaws.retrieve_list_iterator.side_effect = RuntimeError("boom")
        _serve(monkeypatch, session)

        response = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert response.status_code == 500
        assert "internal error" in response.json()["detail"].lower()
        assert "boom" not in response.json()["detail"]

    def test_uses_forwarded_osidb_token(self, monkeypatch):
        monkeypatch.setattr(
            bot_kpi,
            "get_settings",
            lambda: MagicMock(osidb_server_url="https://osidb.example.com"),
        )
        bearer_session = MagicMock()
        monkeypatch.setattr(bot_kpi, "BearerOSIDBSession", bearer_session)
        monkeypatch.setattr(
            bot_kpi, "_fetch_with_cache", lambda *a, **k: BotKPIResult()
        )

        get_osidb_bot_kpi(osidb_token="user-access-token")

        bearer_session.assert_called_once_with(
            "https://osidb.example.com", "user-access-token"
        )

    @pytest.mark.parametrize("param", ["changed_after", "changed_before"])
    def test_invalid_date_returns_422(self, param):
        response = client.get(f"/api/v1/analysis/kpi/osidb-bot?{param}=not-a-date")
        assert response.status_code == 422

    def test_inverted_date_range_returns_422(self):
        """changed_after later than changed_before would silently return zero
        metrics instead of surfacing the caller's mistake."""
        response = client.get(
            "/api/v1/analysis/kpi/osidb-bot"
            "?changed_after=2025-06-01T00:00:00&changed_before=2025-01-01T00:00:00"
        )
        assert response.status_code == 422

    @pytest.mark.parametrize("limit", ["0", "-1", "1001", "99999", "abc"])
    def test_limit_out_of_range_returns_422(self, limit):
        """limit is constrained to 1..1000 at the API layer: out-of-range or
        non-integer values are rejected before the handler runs."""
        response = client.get(f"/api/v1/analysis/kpi/osidb-bot?limit={limit}")
        assert response.status_code == 422

    @pytest.mark.parametrize("limit", ["1", "1000"])
    def test_limit_boundaries_accepted(self, limit, monkeypatch):
        _serve(monkeypatch, _make_session())

        response = client.get(f"/api/v1/analysis/kpi/osidb-bot?limit={limit}")

        assert response.status_code == 200


class TestOsidbBotKpiRetryContract:
    """The retry-until-complete wire contract: identical requests grow the
    refreshed fraction and the best-effort aggregates until complete."""

    def test_retry_responses_grow_until_complete(self, monkeypatch):
        """With more stale flaws than ``limit``, each retry of the same
        request refreshes ``limit`` more flaws; the aggregates grow with
        each response, and no response ever carries the removed
        ``last_cve``/``selection_id`` pagination fields."""
        flaws = [
            impact_flaw("CVE-2025-0001", components=["kernel"]),
            impact_flaw(
                "CVE-2025-0002",
                suggested="MODERATE",
                current="IMPORTANT",
                components=["openssl"],
            ),
            impact_flaw("CVE-2025-0003", components=["kernel"]),
        ]
        _serve(monkeypatch, _make_session(*flaws))

        responses = []
        for _ in range(3):
            response = client.get("/api/v1/analysis/kpi/osidb-bot?detail=true&limit=1")
            assert response.status_code == 200
            responses.append(response.json())

        # The refresh advanced 1 -> 2 -> 3 against the fixed 3-flaw target.
        assert [r["progress"]["refreshed_flaws"] for r in responses] == [1, 2, 3]
        assert [r["progress"]["selected_flaws"] for r in responses] == [3, 3, 3]
        assert [r["progress"]["complete"] for r in responses] == [False, False, True]
        assert set(responses[0]["progress"]) == _PROGRESS_KEYS
        assert "delivered_flaws" not in responses[0]["progress"]

        # Best-effort aggregates grow with each retry...
        assert [r["total_flaws_processed"] for r in responses] == [1, 2, 3]
        # ...with entries for exactly the refreshed flaws...
        assert [e["cve_id"] for e in responses[0]["entries"]] == ["CVE-2025-0001"]
        # ...and the complete response carries the full aggregate plus the
        # selection-wide components.
        final = responses[-1]
        assert final["features"]["impact"]["suggested"] == 3
        assert final["features"]["impact"]["kept"] == 2
        assert final["features"]["impact"]["modified"] == 1
        assert final["available_components"] == ["kernel", "openssl"]

        # The removed pagination contract is fully gone from the wire.
        for body in responses:
            assert "last_cve" not in body
            assert "selection_id" not in body

    def test_response_keys_with_and_without_detail(self, monkeypatch):
        """entries and available_components appear only with detail=true;
        total_flaws_processed, features, and progress always do."""
        _serve(monkeypatch, _make_session(*numbered_flaws(2)))

        with_detail = client.get("/api/v1/analysis/kpi/osidb-bot?detail=true")
        without_detail = client.get("/api/v1/analysis/kpi/osidb-bot")

        assert with_detail.status_code == 200
        assert set(with_detail.json()) == {
            "total_flaws_processed",
            "features",
            "progress",
            "entries",
            "available_components",
        }
        assert without_detail.status_code == 200
        assert set(without_detail.json()) == {
            "total_flaws_processed",
            "features",
            "progress",
        }
        # Both carry a complete progress block over the same selection.
        assert with_detail.json()["progress"] == without_detail.json()["progress"]
        assert without_detail.json()["progress"]["complete"] is True
