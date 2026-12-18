#!/usr/bin/env python3
"""Review aegis ``_downstream`` suggestion records written to OSIDB.

Gathers all flaws updated since a cutoff (default: the last 12 hours, i.e.
the window since the latest aegis-ai production deploy), selects the
``aegis_meta._downstream`` suggestion records recorded after the cutoff, and
writes the gathered dataset to a JSON file plus a summary to stdout.

The downstream rows live inside ``aegis_meta._downstream[]`` records: each
record carries quality metrics, the writing ``aegis_version``, and a ``type``
(``AI-Bot`` applied, ``AI-Bot-Pending`` delayed, or ``AI-Bot-Skipped``
discarded).  ``AI-Bot`` and ``AI-Bot-Pending`` records additionally carry the
suggested rows in ``value`` (name, one of ``build_type``/``ecosystem``/
``rhcos``, ``source_component``); ``AI-Bot-Skipped`` records carry
``skip_reason``/``skip_description`` instead.  The advisory-extracted
``ranges`` sibling (aegis-ai >= 0.12.0, AEGIS-559) is optional: it is
present, possibly as an empty list, only on ``AI-Bot``/``AI-Bot-Pending``
records written by aegis-ai >= 0.12.0.

Only flaws with a given impact are reviewed (default: IMPORTANT, matched
against the flaw's impact at fetch time); pass ``--impact all`` to review
flaws of any impact. Flaws whose ``components`` indicate the Linux kernel
are excluded from the review.

Usage:
    uv run python scripts/review_downstream_suggestions.py
    uv run python scripts/review_downstream_suggestions.py --hours 12
    uv run python scripts/review_downstream_suggestions.py --since 2026-11-30T14:30:00+00:00
    uv run python scripts/review_downstream_suggestions.py --impact CRITICAL
    uv run python scripts/review_downstream_suggestions.py --impact all
    uv run python scripts/review_downstream_suggestions.py --output review.json

Requires: VPN + Kerberos ticket (kinit) and AEGIS_OSIDB_SERVER_URL env var.
Read-only: only flaw list queries are performed, nothing is written to OSIDB.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import osidb_bindings
from osidb_bindings.bindings.python_client.types import Unset

from aegis_ai.features.cve.lib.kernel import is_kernel_component

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s"
)
log = logging.getLogger(__name__)

INDEX_FIELDS = "cve_id,updated_dt"
FETCH_FIELDS = "cve_id,updated_dt,title,impact,components,embargoed,aegis_meta"
BATCH_SIZE = 100
SEARCH_KEYS = ("build_type", "ecosystem", "rhcos")
IMPACT_CHOICES = ("CRITICAL", "IMPORTANT", "MODERATE", "LOW")


def hours_type(value: str) -> float:
    """Parse a ``--hours`` value, rejecting negative and non-finite windows.

    A negative window would move the cutoff into the future and silently
    report an empty dataset as "no recent activity"; non-finite values
    cannot produce a usable cutoff at all.
    """
    try:
        hours = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}")
    if not math.isfinite(hours):
        raise argparse.ArgumentTypeError(f"value must be finite: {value!r}")
    if hours < 0:
        raise argparse.ArgumentTypeError(f"value must not be negative: {value!r}")
    return hours


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Review aegis _downstream suggestion records from OSIDB"
    )
    parser.add_argument(
        "--hours",
        type=hours_type,
        default=12.0,
        help="review window length in hours before OSIDB server time "
        "(default: 12, the usual post-deploy review window)",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="explicit cutoff as an ISO 8601 datetime "
        "(overrides --hours, e.g. 2026-11-30T14:30:00+00:00)",
    )
    parser.add_argument(
        "--impact",
        default="IMPORTANT",
        type=str.upper,
        choices=[*IMPACT_CHOICES, "ALL"],
        metavar="{CRITICAL,IMPORTANT,MODERATE,LOW,all}",
        help="only review flaws with this OSIDB impact (default: IMPORTANT); "
        "pass 'all' to review flaws of any impact",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="output JSON path (default: downstream_review_<date>.json in cwd)",
    )
    parser.add_argument(
        "--osidb-url",
        default=os.environ.get("AEGIS_OSIDB_SERVER_URL", ""),
        help="OSIDB server URI (default: AEGIS_OSIDB_SERVER_URL env var)",
    )
    return parser.parse_args()


def parse_ts(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp string, assuming UTC when naive."""
    if not isinstance(value, str) or not value:
        return None
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts


def json_safe(obj: Any) -> Any:
    """Recursively convert bindings Unset and datetime values for JSON."""
    if obj is None or isinstance(obj, Unset):
        return None
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [json_safe(v) for v in obj]
    return obj


def terminal_safe(value: Any) -> str:
    """Render a value as terminal-safe text with control characters escaped.

    Flaw titles and suggested component names come from OSIDB contributors
    and LLM output; escape anything non-printable so that control characters
    stored in those fields cannot manipulate the terminal showing the review
    summary.  The JSON report keeps the original values.
    """
    text = value if isinstance(value, str) else str(value)
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )


def server_now(session: Any) -> datetime:
    """Return the current OSIDB server time (falls back to local UTC)."""
    try:
        dt = getattr(session.status(), "dt", None)
        if isinstance(dt, datetime) and not isinstance(dt, Unset):
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        log.warning("OSIDB status did not provide server time, using local UTC")
    except Exception as e:
        log.warning("failed to get OSIDB server time (%s), using local UTC", e)
    return datetime.now(tz=UTC)


def index_updated_flaws(session: Any, cutoff: datetime) -> dict[str, str]:
    """Return a ``{cve_id: updated_dt}`` index of flaws updated since cutoff.

    The index covers flaws of any impact; the requested impact is matched
    against the fetched flaw records so that flaws whose impact changed
    between the index query and the fetch are classified correctly.
    """
    kwargs: dict[str, Any] = {
        "include_fields": INDEX_FIELDS,
        "updated_dt_gte": cutoff,
        "cve_id__isempty": False,
        "limit": 1000,
    }
    log.info("querying OSIDB flaw index: %s", kwargs)
    index: dict[str, str] = {}
    for flaw in session.flaws.retrieve_list_iterator(**kwargs):
        flaw_dict = flaw.to_dict()
        cve_id = flaw_dict.get("cve_id")
        if not cve_id:
            continue
        updated_dt = flaw_dict.get("updated_dt")
        index[cve_id] = (
            updated_dt.isoformat()
            if isinstance(updated_dt, datetime)
            else str(updated_dt)
        )
    log.info("flaw index: %d flaws updated since cutoff", len(index))
    return index


def fetch_flaws(session: Any, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Fetch review-relevant fields for the given CVE IDs in batched queries."""
    result: dict[str, dict[str, Any]] = {}
    total = len(cve_ids)
    for offset in range(0, total, BATCH_SIZE):
        chunk = cve_ids[offset : offset + BATCH_SIZE]
        log.info(
            "fetching flaws %d..%d of %d",
            offset + 1,
            min(offset + BATCH_SIZE, total),
            total,
        )
        for flaw in session.flaws.retrieve_list_iterator(
            cve_id=chunk, include_fields=FETCH_FIELDS, limit=BATCH_SIZE + 100
        ):
            flaw_dict = flaw.to_dict()
            cve_id = flaw_dict.get("cve_id")
            if cve_id:
                result[cve_id] = flaw_dict
    return result


def downstream_records(
    aegis_meta: Any, since: datetime
) -> tuple[list[dict[str, Any]], int, int]:
    """Return (in-window records, pre-window count, malformed count)."""
    if not isinstance(aegis_meta, dict):
        return [], 0, 0
    records = aegis_meta.get("_downstream")
    if not isinstance(records, list):
        return [], 0, 0
    in_window: list[dict[str, Any]] = []
    pre_window = 0
    malformed = 0
    for record in records:
        if not isinstance(record, dict):
            malformed += 1
            continue
        ts = parse_ts(record.get("timestamp"))
        if ts is None:
            malformed += 1
            continue
        if ts >= since:
            in_window.append(record)
        else:
            pre_window += 1
    return in_window, pre_window, malformed


def record_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the manifest rows stored in an applied record's ``value``.

    Only ``AI-Bot`` records were applied to the flaw.  ``AI-Bot-Pending``
    (delayed) and ``AI-Bot-Skipped`` (discarded) records stay visible in the
    exported data, but their rows are not counted as applied.
    """
    if record.get("type") != "AI-Bot":
        return []
    value = record.get("value")
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def row_search_key(row: dict[str, Any]) -> str:
    """Return the row's search key as ``key:value`` or ``<invalid>``."""
    present = [k for k in SEARCH_KEYS if row.get(k) is not None]
    if len(present) != 1:
        return "<invalid>"
    return f"{present[0]}:{row[present[0]]}"


def fmt_counter(counter: Counter, sep: str = ", ") -> str:
    if not counter:
        return "-"
    return sep.join(f"{terminal_safe(k)}={v}" for k, v in sorted(counter.items()))


def write_report(report: dict[str, Any], output_path: Path) -> None:
    """Write the report to ``output_path`` atomically with owner-only access.

    The JSON payload is serialized into a unique temporary file created with
    owner-only permissions in the destination directory and moved into place
    only once serialization succeeds.  An interrupted or concurrent run thus
    never leaves a partial report behind, and the (possibly embargoed) flaw
    data is not exposed to other local users through a permissive umask.
    """
    fd, tmp_name = tempfile.mkstemp(
        dir=output_path.parent, prefix=f".{output_path.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        os.replace(tmp_path, output_path)
    finally:
        # after a successful move the temporary path no longer exists, so
        # this only cleans up when the write or the move failed
        tmp_path.unlink(missing_ok=True)


def main() -> int:
    args = parse_args()

    if not args.osidb_url:
        print("Error: AEGIS_OSIDB_SERVER_URL is not set", file=sys.stderr)
        return 1

    log.info("establishing OSIDB session: %s", args.osidb_url)
    session = osidb_bindings.new_session(osidb_server_uri=args.osidb_url)

    now = server_now(session)
    if args.since:
        cutoff = parse_ts(args.since)
        if cutoff is None:
            print(f"Error: invalid --since value: {args.since!r}", file=sys.stderr)
            return 1
        basis = "--since"
    else:
        cutoff = now - timedelta(hours=args.hours)
        basis = f"OSIDB server time minus {args.hours:g}h"

    output_path = Path(args.output or f"downstream_review_{now:%Y-%m-%d}.json")

    log.info("review cutoff: %s (%s)", cutoff.isoformat(), basis)

    impact = None if args.impact == "ALL" else args.impact
    if impact is None:
        log.info("impact filter: disabled, reviewing flaws of any impact")
    else:
        log.info("impact filter: %s", impact)

    # index candidate flaws of any impact and match the requested impact
    # against the fetched records, so that flaws whose impact changed between
    # the index query and the fetch are classified by their current impact
    index = index_updated_flaws(session, cutoff)
    fetched = fetch_flaws(session, sorted(index)) if index else {}
    invisible = sorted(set(index) - set(fetched))
    if invisible:
        log.warning(
            "%d indexed flaws not returned (not visible to this principal, "
            "possibly embargoed): %s",
            len(invisible),
            ", ".join(invisible[:20]),
        )

    flaws = fetched
    impact_filtered: list[str] = []
    if impact:
        flaws = {}
        for cve_id, flaw_dict in fetched.items():
            if flaw_dict.get("impact") == impact:
                flaws[cve_id] = flaw_dict
            else:
                impact_filtered.append(cve_id)
        if impact_filtered:
            log.info(
                "excluded %d flaw(s) not matching impact=%s: %s",
                len(impact_filtered),
                impact,
                ", ".join(impact_filtered[:20]),
            )

    # select flaws with _downstream records recorded since the cutoff
    matched: list[tuple[datetime, dict[str, Any]]] = []
    kernel_filtered: list[str] = []
    type_counts: Counter = Counter()
    version_counts: Counter = Counter()
    skip_reasons: Counter = Counter()
    key_counts: Counter = Counter()
    ranges_records = 0
    applied_rows: list[dict[str, Any]] = []
    confidences: list[float] = []
    qualities: list[float] = []
    total_records = 0
    malformed_total = 0

    for cve_id, flaw_dict in flaws.items():
        # kernel flaws follow a separate review flow; skip them here
        if is_kernel_component(flaw_dict.get("components")):
            kernel_filtered.append(cve_id)
            continue

        in_window, pre_window, malformed = downstream_records(
            flaw_dict.get("aegis_meta"), cutoff
        )
        malformed_total += malformed
        if not in_window:
            continue

        first_ts = min(
            ts
            for ts in (parse_ts(r.get("timestamp")) for r in in_window)
            if ts is not None
        )
        rows = [row for record in in_window for row in record_rows(record)]
        matched.append(
            (
                first_ts,
                {
                    "cve_id": cve_id,
                    "osidb_url": f"{args.osidb_url.rstrip('/')}/flaws/{cve_id}",
                    "updated_dt": json_safe(flaw_dict.get("updated_dt")),
                    "title": json_safe(flaw_dict.get("title")),
                    "impact": json_safe(flaw_dict.get("impact")),
                    "components": json_safe(flaw_dict.get("components")),
                    "embargoed": json_safe(flaw_dict.get("embargoed")),
                    "first_record_dt": first_ts.isoformat(),
                    "record_count": len(in_window),
                    "pre_window_record_count": pre_window,
                    "applied_row_count": len(rows),
                    "records": json_safe(in_window),
                },
            )
        )

        total_records += len(in_window)
        applied_rows.extend(rows)
        for record in in_window:
            type_counts[record.get("type", "unknown")] += 1
            version_counts[str(record.get("aegis_version", "unknown"))] += 1
            # the ranges sibling counts as present even when it is an empty
            # list (i.e. no ranges were extracted from the advisory)
            if "ranges" in record:
                ranges_records += 1
            if record.get("type") == "AI-Bot-Skipped":
                skip_reasons[record.get("skip_reason", "unspecified")] += 1
            for metric, sink in (
                ("confidence", confidences),
                ("data_quality", qualities),
            ):
                value = record.get(metric)
                if isinstance(value, (int, float)):
                    sink.append(float(value))
        key_counts.update(row_search_key(row) for row in rows)

    if kernel_filtered:
        log.info(
            "excluded %d kernel flaw(s) from review: %s",
            len(kernel_filtered),
            ", ".join(kernel_filtered[:20]),
        )

    matched.sort(key=lambda item: item[0])
    flaw_records = [record for _, record in matched]

    missing_seed = sum(1 for row in applied_rows if not row.get("source_component"))
    invalid_keys = sum(1 for row in applied_rows if row_search_key(row) == "<invalid>")

    report = {
        "generated_at": now.isoformat(),
        "osidb_server": args.osidb_url,
        "cutoff": cutoff.isoformat(),
        "cutoff_basis": basis,
        "impact_filter": impact or "all",
        "flaws_updated_since_cutoff": len(index),
        "flaws_visible": len(fetched),
        "flaws_not_visible": invisible,
        "flaws_excluded_by_impact": impact_filtered,
        "kernel_flaws_excluded": kernel_filtered,
        "flaws_with_downstream_records": len(flaw_records),
        "records_in_window": total_records,
        "record_type_counts": dict(type_counts),
        "aegis_version_counts": dict(version_counts),
        "skip_reason_counts": dict(skip_reasons),
        "records_with_ranges": ranges_records,
        "row_stats": {
            "applied_rows_total": len(applied_rows),
            "rows_missing_source_component": missing_seed,
            "rows_with_invalid_search_keys": invalid_keys,
            "search_key_counts": dict(key_counts),
        },
        "malformed_records": malformed_total,
        "flaws": flaw_records,
    }

    write_report(report, output_path)
    log.info("wrote %s", output_path.resolve())

    # human-readable summary
    print()
    print("=" * 72)
    print("aegis _downstream review")
    print("=" * 72)
    print(f"OSIDB server:  {args.osidb_url}")
    print(f"Cutoff:        {cutoff.isoformat()}  ({basis})")
    print(f"Impact filter: {impact or 'all'}")
    print(f"Generated:     {now.isoformat()}")
    print(f"Dataset:       {output_path.resolve()}")
    print()
    print(f"Flaws updated since cutoff:      {len(index)}  (any impact)")
    print(f"  not visible to principal:      {len(invisible)}")
    print(f"  excluded by impact filter:     {len(impact_filtered)}")
    print(f"  excluded kernel flaws:         {len(kernel_filtered)}")
    print(f"Flaws with _downstream records:  {len(flaw_records)}")
    print(f"Records in window: {total_records}  [{fmt_counter(type_counts)}]")
    print(f"aegis_version: {fmt_counter(version_counts)}")
    if skip_reasons:
        print(f"skip reasons: {fmt_counter(skip_reasons)}")
    print()
    print(f"Applied rows (AI-Bot records):   {len(applied_rows)}")
    print(f"  missing source_component:      {missing_seed}  (ACE drops these)")
    print(f"  invalid search keys:           {invalid_keys}")
    print(f"  search keys: {fmt_counter(key_counts)}")
    print(f"Records with ranges sibling:     {ranges_records}/{total_records}")
    # quality metrics are collected from all in-window record types,
    # including delayed and discarded suggestions
    if confidences:
        print(
            f"confidence (all record types): min {min(confidences):.2f} avg "
            f"{sum(confidences) / len(confidences):.2f}"
        )
    if qualities:
        print(
            f"data_quality (all record types): min {min(qualities):.2f} avg "
            f"{sum(qualities) / len(qualities):.2f}"
        )
    if malformed_total:
        print(f"malformed records skipped: {malformed_total}")
    print()
    print("Per flaw (chronological by first record):")
    for record in flaw_records:
        types = fmt_counter(
            Counter(r.get("type", "unknown") for r in record["records"]), sep=","
        )
        keys = fmt_counter(
            Counter(
                row_search_key(row) for r in record["records"] for row in record_rows(r)
            )
        )
        ranges = sum(1 for r in record["records"] if "ranges" in r)
        seeds = len(
            {
                row.get("source_component")
                for r in record["records"]
                for row in record_rows(r)
                if row.get("source_component")
            }
        )
        print(
            f"  {record['cve_id']}  {record['first_record_dt']}  {types}  "
            f"applied_rows={record['applied_row_count']} seeds={seeds} "
            f"ranges={ranges} pre-window={record['pre_window_record_count']}"
        )
        print(f"      keys: {keys}")
        print(f"      {record['osidb_url']}")
        title = record["title"]
        if title:
            print(f"      {terminal_safe(title)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
