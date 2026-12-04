"""Tests for scripts/review_downstream_suggestions.py."""

import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

import scripts.review_downstream_suggestions as rds

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
CUTOFF = NOW - timedelta(hours=12)  # the default --hours window
EVIL_TITLE = "Esc\x1b]0;pwned\x07 title"


class FakeFlaw:
    """Stand-in for an osidb_bindings flaw object."""

    def __init__(self, data):
        self._data = data

    def to_dict(self):
        return self._data


class FakeSession:
    """Minimal read-only OSIDB session serving canned flaw data."""

    def __init__(self, flaws):
        self._flaws = flaws

    def status(self):
        return SimpleNamespace(dt=NOW)

    @property
    def flaws(self):
        return self

    def retrieve_list_iterator(self, **kwargs):
        wanted = set(kwargs.get("cve_id") or ())
        for flaw in self._flaws:
            if not wanted or flaw.get("cve_id") in wanted:
                yield FakeFlaw(flaw)


def make_record(rtype, timestamp, **extra):
    """Build an ``aegis_meta._downstream`` record with typical metrics."""
    return {
        "type": rtype,
        "timestamp": timestamp,
        "aegis_version": "0.12.0",
        "confidence": 0.9,
        "data_quality": 0.8,
        **extra,
    }


def make_flaws():
    """Flaw fixtures covering the reporting paths under test."""
    return [
        {
            "cve_id": "CVE-2026-1001",
            "updated_dt": NOW,
            "title": EVIL_TITLE,
            "impact": "IMPORTANT",
            "components": ["openssl"],
            "embargoed": False,
            "aegis_meta": {
                "_downstream": [
                    # applied: one complete row, one missing key and seed
                    make_record(
                        "AI-Bot",
                        "2026-12-01T06:00:00+00:00",
                        value=[
                            {
                                "name": "openssl",
                                "ecosystem": "fedora",
                                "source_component": "openssl",
                            },
                            {"name": "openssl"},
                        ],
                        ranges=[],  # present but empty
                    ),
                    # delayed: its row must not count as applied
                    make_record(
                        "AI-Bot-Pending",
                        "2026-12-01T07:00:00+00:00",
                        value=[
                            {
                                "name": "curl",
                                "ecosystem": "fedora",
                                "source_component": "curl",
                            }
                        ],
                        ranges=[{"vulnerable": "0.1-0.2"}],
                    ),
                    # discarded: carries neither value nor ranges
                    make_record(
                        "AI-Bot-Skipped",
                        "2026-12-01T08:00:00+00:00",
                        skip_reason="confidence",
                    ),
                    # pre-window record: not part of this review
                    make_record(
                        "AI-Bot",
                        "2026-11-01T06:00:00+00:00",
                        value=[{"name": "old", "ecosystem": "fedora"}],
                    ),
                ]
            },
        },
        {  # impact changed away from IMPORTANT after the flaw was indexed
            "cve_id": "CVE-2026-1002",
            "updated_dt": NOW,
            "title": "flaw no longer important",
            "impact": "LOW",
            "components": ["curl"],
            "embargoed": False,
            "aegis_meta": {
                "_downstream": [
                    make_record(
                        "AI-Bot",
                        "2026-12-01T06:30:00+00:00",
                        value=[
                            {
                                "name": "curl",
                                "ecosystem": "fedora",
                                "source_component": "curl",
                            }
                        ],
                    )
                ]
            },
        },
        {  # kernel flaw: follows a separate review flow
            "cve_id": "CVE-2026-1003",
            "updated_dt": NOW,
            "title": "kernel flaw",
            "impact": "IMPORTANT",
            "components": ["kernel"],
            "embargoed": False,
            "aegis_meta": {
                "_downstream": [
                    make_record(
                        "AI-Bot",
                        "2026-12-01T06:45:00+00:00",
                        value=[{"name": "kernel", "ecosystem": "fedora"}],
                    )
                ]
            },
        },
    ]


def test_main_reports_only_applied_suggestions(monkeypatch, tmp_path, capsys):
    output = tmp_path / "review.json"
    monkeypatch.setattr(
        sys,
        "argv",
        ["review", "--osidb-url", "https://osidb.test", "--output", str(output)],
    )
    session = FakeSession(make_flaws())
    monkeypatch.setattr(
        rds, "osidb_bindings", SimpleNamespace(new_session=lambda **kwargs: session)
    )

    assert rds.main() == 0
    report = json.loads(output.read_text(encoding="utf-8"))

    # flaw discovery: the impact filter matches the fetched (current) impact
    assert report["cutoff"] == CUTOFF.isoformat()
    assert report["flaws_updated_since_cutoff"] == 3
    assert report["flaws_excluded_by_impact"] == ["CVE-2026-1002"]
    assert report["kernel_flaws_excluded"] == ["CVE-2026-1003"]
    assert report["flaws_with_downstream_records"] == 1

    # all in-window record types stay visible...
    assert report["records_in_window"] == 3
    assert report["record_type_counts"] == {
        "AI-Bot": 1,
        "AI-Bot-Pending": 1,
        "AI-Bot-Skipped": 1,
    }
    # ...but only rows of applied (AI-Bot) records count as applied
    assert report["row_stats"]["applied_rows_total"] == 2
    assert report["row_stats"]["rows_missing_source_component"] == 1
    assert report["row_stats"]["rows_with_invalid_search_keys"] == 1
    assert report["row_stats"]["search_key_counts"] == {
        "ecosystem:fedora": 1,
        "<invalid>": 1,
    }

    # the ranges sibling counts as present even when it is an empty list
    assert report["records_with_ranges"] == 2

    flaw = report["flaws"][0]
    assert flaw["cve_id"] == "CVE-2026-1001"
    assert flaw["applied_row_count"] == 2
    assert flaw["pre_window_record_count"] == 1
    assert len(flaw["records"]) == 3
    assert flaw["title"] == EVIL_TITLE  # the report keeps the original title

    # the terminal summary escapes control characters in flaw titles
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "applied_rows=2" in out
    # the report file is owner-only
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.parametrize("bad", ["-1", "-0.5", "nan", "inf", "not-a-number"])
def test_hours_rejects_invalid_windows(bad, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["review", "--hours", bad])
    with pytest.raises(SystemExit) as excinfo:
        rds.parse_args()
    assert excinfo.value.code == 2


def test_write_report_rewrites_existing_file_as_owner_only(tmp_path):
    output = tmp_path / "review.json"
    output.write_text("stale report", encoding="utf-8")
    output.chmod(0o644)
    old_umask = os.umask(0o022)
    try:
        rds.write_report({"new": True}, output)
    finally:
        os.umask(old_umask)
    assert json.loads(output.read_text(encoding="utf-8")) == {"new": True}
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    # no temporary files are left behind
    assert [p.name for p in tmp_path.iterdir()] == ["review.json"]


def test_write_report_failure_preserves_previous_report(tmp_path, monkeypatch):
    output = tmp_path / "review.json"
    rds.write_report({"old": True}, output)

    def failing_dump(*args, **kwargs):
        raise RuntimeError("serialization failed")

    monkeypatch.setattr(rds, "json", SimpleNamespace(dump=failing_dump))
    with pytest.raises(RuntimeError, match="serialization failed"):
        rds.write_report({"new": True}, output)
    assert json.loads(output.read_text(encoding="utf-8")) == {"old": True}
    # the failed attempt leaves no temporary file behind
    assert [p.name for p in tmp_path.iterdir()] == ["review.json"]
