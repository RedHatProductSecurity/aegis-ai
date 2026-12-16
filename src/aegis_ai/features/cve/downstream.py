"""Map flaw component seeds to same-project downstream names.

Catalog gathering is deterministic: bomq components queries with
``exclude_subcomponents`` (seed plus reference-caller module paths and
packaging tokens, narrowed when promiscuous), Anitya Fedora/EPEL names, then
RHCOS presence checks for RPM keepers. Soft labels mark likely keepers and
drop hints. Final keep/drop may be refined by an agent; ``collect_downstream``
applies the soft-label rules deterministically for tests and fallbacks. Row
affectedness is not computed here — ACE applies sibling ranges per
``source_component``.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from aegis_ai import get_settings
from aegis_ai.features.cve.kernel import is_kernel_component

logger = logging.getLogger(__name__)

_USER_AGENT = "aegis-ai"
_TIMEOUT_SECS = 30
# Cap wall-clock time for the whole catalog prefetch so a slow bomq/Anitya
# host cannot stall sequential suggestion processing for one flaw.
_PREFETCH_TIMEOUT_SECS = 60
_PAGE_LIMIT = 100
_MAX_PAGES = 5
_PROMISCUOUS_NAME_THRESHOLD = 50
# Importer-only catalog names at or above this build count are omitted from
# _downstream (OSIM slows down with thousands of affects). Below the limit they
# stay with an explanation.
IMPORTER_AFFECT_LIMIT = 100

_LEGAL_ECOSYSTEMS = ("golang", "maven", "npm", "pypi", "cargo", "gem", "generic")
# Registries whose package name is the bare name, so a bare component seed
# keeps its own rows beside a path-form co-seed (uv + github.com/astral-sh/uv).
_BARE_REGISTRY_ECOSYSTEMS = frozenset({"pypi", "cargo", "gem", "npm"})
_REGISTRY_BACKENDS = ("crates.io", "pypi", "rubygems", "cpan", "npm", "maven")
_PACKAGING_PREFIXES = {"mingw", "mingw64", "cross"}
# Arch-split Fedora RPMs collapse onto the OSIDB SRPM/collection name.
_MINGW_ARCH_PREFIXES = ("mingw32-", "mingw64-")
_LANGUAGE_PREFIXES = {
    "rust",
    "golang",
    "python",
    "python2",
    "python3",
    "nodejs",
    "rubygem",
    "perl",
}
_SUBPACKAGE_SUFFIXES = (
    "modules-extra",
    "debugsource",
    "debuginfo",
    "minimal",
    "static",
    "devel",
    "libs",
    "perl",
    "base",
    "core",
    "doc",
)
_ADVISORY_FIELDS = (
    "comment_zero",
    "description",
    "cve_description",
    "statement",
    "title",
)
# OSV range types ACE can compare as package versions (not commit hashes).
_VERSION_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER"})
_COMMIT_HASH_RE = re.compile(r"[0-9a-fA-F]{7,40}")
# Advisory phrases that list exclusive upper bounds as bare versions
# (before / prior to / fixed in, with or without the word "version(s)").
# Capture stops after the last dotted version in a comma/and list (version
# numbers contain dots, so a naive [^.]+ cut truncates at the first component).
# Optional _N suffix covers Perl trial versions (0.037_1).
_VERSION_TOKEN = r"v?\d+(?:\.\d+)+(?:_\d+)?"
_STATED_FIX_LIST_RE = re.compile(
    r"(?:before|prior\s+to|fixed\s+in)\s+(?:versions?\s+)?"
    rf"({_VERSION_TOKEN}"
    rf"(?:\s*,\s*(?:and\s+)?{_VERSION_TOKEN})*"
    rf"(?:\s+and\s+{_VERSION_TOKEN})?)",
    re.IGNORECASE,
)
_STATED_VERSION_TOKEN_RE = re.compile(_VERSION_TOKEN, re.IGNORECASE)
_KEEP_LABELS = frozenset(
    {
        "seed",
        "compat",
        "version_package",
        "clear_rebuild",
        "fork_rebuild",
        "anitya",
    }
)
_OPENSHIFT_PRIV_PREFIX = "github.com/openshift-priv/"
_OPENSHIFT_PUBLIC_PREFIX = "github.com/openshift/"
# Soft-label packaging drops are hard-enforced after the agent. Usage-policy
# drop_hints with drop_reason=None (patched submodule / server build) stay.
_PACKAGING_DROP_REASONS = frozenset(
    {
        "subpackage",
        "language_binding",
        "neighbor_rebuild",
        "engine_or_plugin",
        "lookalike",
        "unrelated_to_seed",
    }
)
# Soft-label keeps that must survive even when the agent omits them. Seeds and
# rebuilds stay agent/usage-policy controlled so importer parents can drop.
_HARD_KEEP_LABELS = frozenset({"version_package", "compat"})


@dataclass(frozen=True)
class CatalogHit:
    name: str
    type: str
    build_count: int | None = None


@dataclass
class DownstreamRow:
    name: str
    build_type: str | None = None
    ecosystem: str | None = None
    rhcos: str | None = None
    source_component: str | None = None


@dataclass
class DownstreamResult:
    rows: list[DownstreamRow] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    explanation: str = ""


@dataclass
class CandidateHit:
    """One catalog name with a soft keep/drop label for agent context."""

    name: str
    type: str
    soft_label: str
    seed: str | None = None
    drop_reason: str | None = None
    build_count: int | None = None


@dataclass
class DownstreamCandidates:
    """Pre-enriched catalog context for SuggestManifestComponentAndState."""

    seeds: list[str] = field(default_factory=list)
    candidates: list[CandidateHit] = field(default_factory=list)
    anitya_names: dict[str, str] = field(default_factory=dict)
    rhcos_names: set[str] = field(default_factory=set)
    tools_used: list[str] = field(default_factory=list)
    advisory_text: str = ""
    promiscuous_hosts: list[str] = field(default_factory=list)
    explanation: str = ""
    # True when configured bomq hosts were queried but every response failed.
    # Distinguished from a trustworthy empty catalog so callers do not overwrite
    # existing _downstream mappings with a false-empty suggestion.
    catalog_unavailable: bool = False

    def allowed_names(self) -> set[str]:
        """Casefolded catalog candidate names allowed in the final mapping."""
        return {hit.name.casefold() for hit in self.candidates}

    def build_counts(self) -> dict[str, int]:
        """Max bomq build_count per catalog name (casefolded)."""
        counts: dict[str, int] = {}
        for hit in self.candidates:
            if hit.build_count is None:
                continue
            folded = hit.name.casefold()
            current = counts.get(folded)
            if current is None or hit.build_count > current:
                counts[folded] = hit.build_count
        return counts

    def to_prompt_dict(self) -> dict[str, Any]:
        """Serialize prefetch state for the agent prompt context."""
        return {
            "seeds": self.seeds,
            "candidates": [asdict(hit) for hit in self.candidates],
            "anitya_names": self.anitya_names,
            "rhcos_names": sorted(self.rhcos_names),
            "promiscuous_hosts": self.promiscuous_hosts,
            "advisory_text": self.advisory_text,
        }


def filter_bomq_response(url: str, payload: Any) -> Any:
    """Keep only bomq fields used by downstream catalog / RHCOS presence.

    Mirrors OSV tool-level filtering so eval ``catalog_cache`` stores slim
    bodies. Non-dict payloads, unknown paths, and responses without a ``data``
    list are returned unchanged (error JSON and non-bomq hosts).
    """
    if not isinstance(payload, dict):
        return payload
    data = payload.get("data")
    if not isinstance(data, list):
        return payload

    path = urllib.parse.urlsplit(url).path.rstrip("/")

    if path.endswith("/api/v0alpha/components"):
        slim_data: list[dict[str, Any]] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            row: dict[str, Any] = {}
            for key in ("name", "type", "build_count"):
                if key in item:
                    row[key] = item[key]
            slim_data.append(row)
        filtered: dict[str, Any] = {"data": slim_data}
        if "total" in payload:
            filtered["total"] = payload["total"]
        return filtered

    if path.endswith("/api/v0/search/components"):
        slim_data = []
        for item in data:
            if not isinstance(item, dict):
                continue
            row: dict[str, Any] = {"sources": []}
            if "build_name" in item:
                row["build_name"] = item["build_name"]
            for source in item.get("sources") or []:
                if not isinstance(source, dict):
                    continue
                components: list[dict[str, Any]] = []
                for component in source.get("components") or []:
                    if not isinstance(component, dict):
                        continue
                    slim_component: dict[str, Any] = {}
                    for key in ("name", "type"):
                        if key in component:
                            slim_component[key] = component[key]
                    components.append(slim_component)
                row["sources"].append({"components": components})
            slim_data.append(row)
        return {"data": slim_data}

    return payload


def filter_anitya_response(url: str, payload: Any) -> Any:
    """Keep only Anitya fields used by downstream Fedora package mapping.

    Mirrors :func:`filter_bomq_response` so eval ``catalog_cache`` stores slim
    bodies. Non-dict payloads, unknown paths, and responses without an
    ``items`` / ``packages`` list are returned unchanged.
    """
    if not isinstance(payload, dict):
        return payload

    path = urllib.parse.urlsplit(url).path.rstrip("/")

    if path.endswith("/api/v2/projects"):
        items = payload.get("items")
        if not isinstance(items, list):
            return payload
        slim_items: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            row: dict[str, Any] = {}
            for key in ("name", "id", "backend", "homepage", "ecosystem"):
                if key in item:
                    row[key] = item[key]
            slim_items.append(row)
        filtered: dict[str, Any] = {"items": slim_items}
        for key in ("total_items", "total"):
            if key in payload:
                filtered[key] = payload[key]
        return filtered

    if "/api/project/" in path:
        packages = payload.get("packages")
        if not isinstance(packages, list):
            return payload
        slim_packages: list[dict[str, Any]] = []
        for package in packages:
            if not isinstance(package, dict):
                continue
            row = {}
            for key in ("distro", "package_name"):
                if key in package:
                    row[key] = package[key]
            slim_packages.append(row)
        return {"packages": slim_packages}

    return payload


def http_get_json(
    url: str,
    *,
    timeout: float = _TIMEOUT_SECS,
    deadline: float | None = None,
) -> Any:
    """GET a JSON document.

    Connection, HTTP, and decode failures return ``None``. Callers must treat
    ``None`` as a lookup failure, not as an empty JSON document — a real empty
    catalog response is ``{"data": [], ...}``.

    Bomq and Anitya responses are field-filtered via
    :func:`filter_bomq_response` and :func:`filter_anitya_response` so callers
    and eval caches keep only the fields downstream code reads.

    When ``deadline`` (``time.monotonic()``) is set, the body is read with
    ``read1`` so a slow host cannot hold the request past the remaining
    prefetch budget; each ``read1`` is still bounded by ``timeout``.
    """
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if deadline is None:
                payload = response.read()
            else:
                chunks: list[bytes] = []
                while True:
                    if time.monotonic() >= deadline:
                        logger.warning(
                            "downstream lookup deadline exceeded while reading %s",
                            url,
                        )
                        return None
                    chunk = response.read1(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                payload = b"".join(chunks)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        logger.warning("downstream lookup failed for %s: %s", url, exc)
        return None
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("downstream lookup returned non-JSON for %s: %s", url, exc)
        return None
    return filter_anitya_response(url, filter_bomq_response(url, parsed))


def collect_downstream_candidates(
    flaw: dict[str, Any],
    *,
    get_json: Callable[[str], Any] | None = None,
    bomq_url: str | None = None,
    bomq_community_url: str | None = None,
    anitya_url: str | None = None,
    prefetch_timeout_secs: float | None = None,
) -> DownstreamCandidates:
    """Gather wide catalog candidates, Anitya names, and version samples."""
    settings = get_settings()
    primary = settings.bomq_url if bomq_url is None else bomq_url
    community = (
        settings.bomq_community_url
        if bomq_community_url is None
        else bomq_community_url
    )
    anitya = settings.anitya_url if anitya_url is None else anitya_url
    seeds = _seeds(flaw)
    advisory = _advisory_text(flaw)
    if not seeds:
        return DownstreamCandidates(
            advisory_text=advisory,
            explanation=_empty_explanation(),
        )
    if is_kernel_component(seeds):
        return DownstreamCandidates(
            seeds=seeds,
            advisory_text=advisory,
            explanation=_kernel_explanation(),
        )

    hosts = _hosts(primary, community)
    bomq_ok = 0
    bomq_failed = 0
    budget = (
        _PREFETCH_TIMEOUT_SECS
        if prefetch_timeout_secs is None
        else prefetch_timeout_secs
    )
    deadline = time.monotonic() + budget
    deadline_hit = False

    def counted(url: str) -> Any:
        """Fetch with overall deadline; count only attempted bomq responses."""
        nonlocal bomq_ok, bomq_failed, deadline_hit
        if deadline_hit:
            return None
        left = deadline - time.monotonic()
        if left <= 0:
            deadline_hit = True
            logger.warning(
                "downstream prefetch deadline exceeded after %.1fs; "
                "skipping remaining catalog lookups",
                budget,
            )
            return None
        if get_json is None:
            result = http_get_json(
                url, timeout=min(_TIMEOUT_SECS, left), deadline=deadline
            )
        else:
            result = get_json(url)
        if any(url.startswith(host) for host in hosts):
            # Only a dict whose data value is a list counts as a successful
            # catalog response (including an empty data list).
            if isinstance(result, dict) and isinstance(result.get("data"), list):
                bomq_ok += 1
            else:
                bomq_failed += 1
                # Non-list / error JSON bodies are failures; treat like None
                # for callers that only check emptiness.
                if result is not None and not (
                    isinstance(result, dict) and isinstance(result.get("data"), list)
                ):
                    return None
        return result

    getter = _cached(counted)
    tools: list[str] = []
    catalog: dict[str, list[CatalogHit]] = {}
    promiscuous: list[str] = []
    catalog_names = _catalog_query_names(seeds, flaw)

    def remember(hits: list[CatalogHit]) -> None:
        for hit in hits:
            name = _canonical_mingw_name(hit.name)
            stored = (
                hit if name == hit.name else CatalogHit(name, hit.type, hit.build_count)
            )
            bucket = catalog.setdefault(stored.name.casefold(), [])
            for index, existing in enumerate(bucket):
                if existing.type == stored.type:
                    if (stored.build_count or 0) > (existing.build_count or 0):
                        bucket[index] = stored
                    break
            else:
                bucket.append(stored)

    if hosts:
        tools.append("bomq_components")
        for name in catalog_names:
            for host in hosts:
                hits, was_promiscuous = _catalog_for_seed(getter, host, name)
                remember(hits)
                if was_promiscuous and host not in promiscuous:
                    promiscuous.append(host)

    skipped = _short_seed_names(seeds)
    anitya_names = _anitya_package_names(
        getter, anitya, catalog_names, catalog, tools, skipped
    )
    for package_name in anitya_names:
        if package_name.casefold() in catalog:
            continue
        for host in hosts:
            remember(_component_rows(getter, host, package_name, glob=False))

    candidates = _label_candidates(
        catalog_names,
        catalog,
        anitya_names,
        skipped,
        seed_names=seeds,
    )
    # A host failure or deadline with no candidates is untrustworthy. Both
    # hosts returning {"data": []} stays a real empty catalog (bomq_ok > 0).
    catalog_unavailable = (
        bool(hosts) and not candidates and (bomq_failed > 0 or deadline_hit)
    )
    if catalog_unavailable:
        return DownstreamCandidates(
            seeds=seeds,
            tools_used=tools,
            advisory_text=advisory,
            catalog_unavailable=True,
            explanation=_catalog_unavailable_explanation(seeds),
        )

    rpm_names = [
        hit.name
        for hit in candidates
        if hit.soft_label in _KEEP_LABELS and hit.type == "rpm"
    ]
    rhcos_names = _rhcos_names_for_names(getter, hosts, rpm_names, tools)
    return DownstreamCandidates(
        seeds=seeds,
        candidates=candidates,
        anitya_names=anitya_names,
        rhcos_names=rhcos_names,
        tools_used=tools,
        advisory_text=advisory,
        promiscuous_hosts=promiscuous,
        explanation=_candidate_explanation(seeds, candidates, promiscuous),
    )


def collect_downstream(
    flaw: dict[str, Any],
    *,
    get_json: Callable[[str], Any] | None = None,
    bomq_url: str | None = None,
    bomq_community_url: str | None = None,
    anitya_url: str | None = None,
) -> DownstreamResult:
    """Return soft-label keepers for one flaw (deterministic baseline)."""
    gathered = collect_downstream_candidates(
        flaw,
        get_json=get_json,
        bomq_url=bomq_url,
        bomq_community_url=bomq_community_url,
        anitya_url=anitya_url,
    )
    if not gathered.seeds or not gathered.candidates:
        return DownstreamResult(
            tools_used=gathered.tools_used,
            explanation=gathered.explanation or _empty_explanation(),
        )
    rows = resolve_soft_label_rows(
        gathered.candidates,
        gathered.rhcos_names,
        gathered.seeds,
    )
    return DownstreamResult(
        rows=rows,
        tools_used=gathered.tools_used,
        explanation=_explanation(gathered.seeds, rows),
    )


def suppressed_short_path_names(
    seeds: list[str],
    candidate_names: set[str],
    candidate_hits: list[Any] | None = None,
) -> set[str]:
    """Bare final segments to omit when a fuller seed path is a catalog hit.

    Includes short names that only appear as the final segment of another
    seed (scoped npm), plus the rclone case: when a module-path seed itself is in
    ``candidate_names``, suppress that path's final segment. When the path is
    absent from the catalog, Anitya may still supply a short RPM name (nuclei).

    ``candidate_hits`` exempts bare registry package seeds: a Flaw.components
    entry such as ``uv`` beside ``github.com/astral-sh/uv`` keeps its rows —
    pypi/cargo publish under the bare name (AEGIS-574).
    """
    short = _short_seed_names(seeds)
    folded_candidates = {name.casefold() for name in candidate_names}
    for seed in seeds:
        if not _is_module_path(seed) or seed.casefold() not in folded_candidates:
            continue
        segment = seed.rsplit("/", 1)[-1].casefold()
        if segment:
            short.add(segment)
    if candidate_hits is not None:
        hit_types: dict[str, set[str]] = {}
        for hit in candidate_hits:
            name = getattr(hit, "name", None)
            hit_type = getattr(hit, "type", None)
            if isinstance(name, str):
                hit_types.setdefault(name.casefold(), set()).add(
                    hit_type if isinstance(hit_type, str) else ""
                )
        short = {
            name
            for name in short
            if not any(
                _short_seed_registry_exempt(name, kind, seeds)
                for kind in hit_types.get(name, set())
            )
        }
    return short


def resolve_soft_label_rows(
    candidates: list[CandidateHit],
    rhcos_names: set[str],
    seeds: list[str],
) -> list[DownstreamRow]:
    """Keep soft-label keepers and attach RHCOS companions with source_component."""
    planned: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    short_seeds = suppressed_short_path_names(
        seeds, {hit.name for hit in candidates}, candidates
    )

    catalog_types: dict[str, list[CatalogHit]] = {}
    for hit in candidates:
        catalog_types.setdefault(hit.name.casefold(), []).append(
            CatalogHit(hit.name, hit.type, hit.build_count)
        )

    def add(name: str, kind: str, value: str, *, seed: str) -> None:
        identity = (name.casefold(), kind, value)
        if identity in seen or name.casefold() in short_seeds:
            return
        seen.add(identity)
        planned.append(
            {"name": name, "kind": kind, "value": value, "source_component": seed}
        )

    for hit in candidates:
        if hit.soft_label not in _KEEP_LABELS:
            continue
        if not hit.seed:
            continue
        if hit.name.casefold() in short_seeds:
            continue
        module_path = _is_module_path(hit.name)
        classified = _classify(catalog_types.get(hit.name.casefold(), []), module_path)
        # One row per search key: a name published to pypi and cargo is two
        # downstream rows (AEGIS-574).
        for kind, value in classified:
            add(hit.name, kind, value, seed=hit.seed)

    return _build_downstream_rows(planned, rhcos_names)


def post_filter_manifest_entries(
    entries: list[Any],
    allowed_names: set[str],
) -> list[Any]:
    """Drop invented names; allow rhcos companions only for kept RPM names."""
    kept_rpm: set[str] = set()
    for entry in entries:
        name = getattr(entry, "name", None)
        if (
            isinstance(name, str)
            and name.casefold() in allowed_names
            and getattr(entry, "build_type", None) == "rpm"
        ):
            kept_rpm.add(name.casefold())
    filtered: list[Any] = []
    for entry in entries:
        name = getattr(entry, "name", None)
        if not isinstance(name, str):
            continue
        folded = name.casefold()
        rhcos = getattr(entry, "rhcos", None)
        if rhcos is not None:
            if folded in kept_rpm:
                filtered.append(entry)
            continue
        if folded not in allowed_names:
            continue
        filtered.append(entry)
    return filtered


def drop_suppressed_short_path_entries(
    entries: list[Any],
    suppressed: set[str],
) -> list[Any]:
    """Remove bare final-segment names suppressed for a catalog-hit module path."""
    if not suppressed:
        return entries
    kept: list[Any] = []
    for entry in entries:
        name = getattr(entry, "name", None)
        if isinstance(name, str) and name.casefold() in suppressed:
            continue
        kept.append(entry)
    return kept


_GITHUB_REPO_RE = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
# Tag / tree / blob refs that pin a dotted version on a GitHub repo.
_GITHUB_REF_VERSION_RE = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
    r"/(?:blob|tree|releases/tag)/(v?\d+(?:\.\d+)+)",
    re.IGNORECASE,
)
# Product/repo segment naming a bound in advisory prose.
_FOREIGN_PRODUCT_BOUND_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_.-]*)\s+"
    r"(?:through|before|prior\s+to|up\s+to|<=|<)\s+"
    r"(v?\d+(?:\.\d+)+)",
    re.IGNORECASE,
)


def reference_module_paths(flaw: dict[str, Any]) -> list[str]:
    """Go-style ``github.com/org/repo`` paths named in flaw reference URLs."""
    found: list[str] = []
    seen: set[str] = set()
    for ref in flaw.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else ref
        if not isinstance(url, str):
            continue
        match = _GITHUB_REPO_RE.search(url)
        if match is None:
            continue
        path = f"github.com/{match.group(1)}/{match.group(2)}"
        folded = path.casefold()
        if folded in seen:
            continue
        seen.add(folded)
        found.append(path)
    return found


def _related_to_seed(path: str, seeds: list[str]) -> bool:
    """True when ``path`` is a seed, or a parent or submodule of a seed."""
    folded = path.casefold().rstrip("/")
    for seed in seeds:
        seed_folded = str(seed or "").casefold().rstrip("/")
        if not seed_folded:
            continue
        if (
            folded == seed_folded
            or folded.startswith(seed_folded + "/")
            or seed_folded.startswith(folded + "/")
        ):
            return True
    return False


def _entry_name_folded(entry: Any) -> str | None:
    """Casefolded entry name, or None for missing/blank names."""
    name = getattr(entry, "name", None)
    if not isinstance(name, str) or not name.strip():
        return None
    return name.casefold()


def _is_shorthand_row(entry: Any) -> bool:
    """True for a bare ecosystem row that is module-path shorthand.

    Bare-name registry rows (pypi, cargo, gem, npm) are real package
    coordinates, not shorthand. Build-typed packaging and RHCOS
    companions are never shorthand either; a golang / maven / generic
    row for a bare name is the short form of a module path.
    """
    if getattr(entry, "build_type", None):
        return False
    key = _entry_search_key(entry)
    if key is None or key[0] != "ecosystem":
        return False
    return key[1] not in _BARE_REGISTRY_ECOSYSTEMS


def promote_reference_caller_modules(
    entries: list[Any],
    flaw: dict[str, Any],
    seeds: list[str],
    confirm_name: Callable[[str], list[CatalogHit]] | None,
) -> tuple[list[Any], str]:
    """Replace a bare ecosystem shorthand with the caller module in references.

    Seed modules are left alone. Build-typed packaging names (RPM /
    container) stay, and so do bare-name registry rows (pypi, cargo,
    gem, npm) that are real package coordinates; only a short path-form
    ecosystem row is rewritten when the fuller path is a catalog hit.
    The list is rebuilt from the original entries keyed by (casefolded
    name, kind, value), so a successful promotion keeps same-name
    registry rows of every other name (uv pypi + cargo, AEGIS-574).
    """
    if confirm_name is None or not entries:
        return entries, ""
    paths = [
        path
        for path in reference_module_paths(flaw)
        if not _related_to_seed(path, seeds)
    ]
    if not paths:
        return entries, ""

    name_set: set[str] = set()
    for entry in entries:
        folded = _entry_name_folded(entry)
        if folded is not None:
            name_set.add(folded)

    replacements: dict[str, Any] = {}
    notes: list[str] = []
    for path in paths:
        segment = path.rsplit("/", 1)[-1].casefold()
        if not segment or path.casefold() in name_set or segment not in name_set:
            continue
        short = next(
            (
                entry
                for entry in entries
                if _entry_name_folded(entry) == segment and _is_shorthand_row(entry)
            ),
            None,
        )
        if short is None:
            continue
        hits = confirm_name(path)
        if not hits:
            continue
        seed = getattr(short, "source_component", None)
        rows = _manifest_entries_from_hits(
            path, hits, _default_manifest_entry, source_component=seed
        )
        if not rows:
            continue
        replacements[segment] = rows[0]
        notes.append(
            f"Replaced bare {getattr(short, 'name', segment)} with {rows[0].name} "
            "because flaw references name that module and the catalog confirms it."
        )

    if not replacements:
        return entries, ""

    promoted: list[Any] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in entries:
        folded = _entry_name_folded(entry)
        if folded is None:
            continue
        if folded in replacements and _is_shorthand_row(entry):
            replacement = replacements[folded]
            replacement_key = _entry_search_key(replacement)
            if replacement_key is None:
                promoted.append(replacement)
                continue
            identity = (
                replacement.name.casefold(),
                replacement_key[0],
                replacement_key[1],
            )
            if identity in seen:
                continue
            seen.add(identity)
            promoted.append(replacement)
            continue
        key = _entry_search_key(entry)
        if key is None:
            promoted.append(entry)
            continue
        identity = (folded, key[0], key[1])
        if identity in seen:
            continue
        seen.add(identity)
        promoted.append(entry)
    return promoted, " ".join(notes)


def drop_short_segments_of_kept_modules(
    entries: list[Any],
    seeds: list[str] | None = None,
) -> list[Any]:
    """Drop a bare ecosystem shorthand when that module path is also kept.

    Build-typed packaging (RPM / container) with the same final token stays.
    Bare registry rows for a Flaw.components seed also stay: ``uv`` beside a
    kept ``github.com/astral-sh/uv`` path is the real pypi/cargo package
    name, not shorthand (AEGIS-574). Remaining bare shorthand of a kept
    path drops, including golang (rclone) and bare non-seed names.
    """
    module_segments = {
        entry.name.rsplit("/", 1)[-1].casefold()
        for entry in entries
        if isinstance(getattr(entry, "name", None), str) and "/" in entry.name
    }
    if not module_segments:
        return entries
    seed_names = {
        seed.casefold()
        for seed in (seeds or [])
        if isinstance(seed, str) and seed.strip()
    }
    return [
        entry
        for entry in entries
        if not (
            isinstance(getattr(entry, "name", None), str)
            and "/" not in entry.name
            and entry.name.casefold() in module_segments
            and getattr(entry, "build_type", None) is None
            and not (
                seed_names
                and entry.name.casefold() in seed_names
                and _short_seed_registry_exempt(
                    entry.name, getattr(entry, "ecosystem", None), list(seeds or [])
                )
            )
        )
    ]


def rejected_soft_label_names(candidates: list[CandidateHit]) -> set[str]:
    """Casefolded names that soft-label packaging rules hard-reject.

    A name is rejected when it has a drop_hint with a packaging ``drop_reason``
    and no keep-label hit. Usage-policy drop_hints with ``drop_reason=None``
    are not rejected.
    """
    keep: set[str] = set()
    reject: set[str] = set()
    for hit in candidates:
        folded = hit.name.casefold()
        if hit.soft_label in _KEEP_LABELS:
            keep.add(folded)
            continue
        if hit.soft_label == "drop_hint" and hit.drop_reason in _PACKAGING_DROP_REASONS:
            reject.add(folded)
    return reject - keep


def drop_soft_label_rejects(
    entries: list[Any],
    candidates: list[CandidateHit],
) -> list[Any]:
    """Remove entries soft-labeled as packaging rejects (plugins, lookalikes)."""
    rejected = rejected_soft_label_names(candidates)
    if not rejected:
        return entries
    kept: list[Any] = []
    for entry in entries:
        name = getattr(entry, "name", None)
        if isinstance(name, str) and name.casefold() in rejected:
            continue
        kept.append(entry)
    return kept


def ensure_soft_label_keeps(
    entries: list[Any],
    baseline_rows: list[DownstreamRow],
    candidates: list[CandidateHit],
) -> list[Any]:
    """Re-add version_package / compat baseline rows the agent omitted.

    Mirrors ``drop_soft_label_rejects`` for deterministic keeps. Does not
    restore ``seed`` or rebuild labels — usage policy remains authoritative
    for those. Presence is tracked per row identity (casefolded name, kind,
    value), so a hard-keep name cataloged in several registries regains
    every missing registry row (uv pypi + cargo, AEGIS-574).
    """
    hard_keep: set[str] = set()
    display: dict[str, str] = {}
    for hit in candidates:
        if hit.soft_label not in _HARD_KEEP_LABELS:
            continue
        folded = hit.name.casefold()
        hard_keep.add(folded)
        display.setdefault(folded, hit.name)
    if not hard_keep:
        return entries

    present: set[tuple[str, str, str]] = set()
    for entry in entries:
        name = getattr(entry, "name", None)
        if not isinstance(name, str) or not name.strip():
            continue
        key = _entry_search_key(entry)
        if key is not None:
            present.add((name.casefold(), key[0], key[1]))

    restored: list[Any] = []
    seen_restore: set[tuple[str, str, str]] = set()
    for row in baseline_rows:
        if row.rhcos and not row.build_type and not row.ecosystem:
            continue
        folded = row.name.casefold()
        if folded not in hard_keep:
            continue
        if row.build_type:
            key = ("build_type", row.build_type)
        elif row.ecosystem:
            key = ("ecosystem", row.ecosystem)
        else:
            continue
        identity = (folded, key[0], key[1])
        if identity in present or identity in seen_restore:
            continue
        seen_restore.add(identity)
        if not row.source_component:
            continue
        restored.append(
            _default_manifest_entry(
                name=display.get(folded, row.name),
                build_type=row.build_type,
                ecosystem=row.ecosystem,
                rhcos=None,
                source_component=row.source_component,
            )
        )
    if not restored:
        return entries
    return list(entries) + restored


def align_manifest_search_keys(
    entries: list[Any],
    baseline_rows: list[DownstreamRow],
) -> list[Any]:
    """Prefer soft-label build_type/ecosystem when the LLM swapped the key.

    ``maven`` and ``generic`` are legal on both fields. Soft-label marks
    bundled registry coordinates as ``ecosystem`` and exact builds as
    ``build_type``. Rows whose key already matches a baseline key for the
    same name keep their key — a name may legitimately carry several
    registry rows (uv pypi + cargo, AEGIS-574). Rows with a foreign key
    are rewritten to the first baseline key so ACE searches the right bomq
    kind, and the result is deduplicated by (casefolded name, kind, value)
    — realignment can rewrite a foreign key onto a key another row already
    carries. Also copy ``source_component`` when the agent left it blank.
    """
    by_name: dict[str, list[DownstreamRow]] = {}
    for row in baseline_rows:
        if row.rhcos and not row.build_type and not row.ecosystem:
            continue
        by_name.setdefault(row.name.casefold(), []).append(row)

    def baseline_key(row: DownstreamRow) -> tuple[str, str] | None:
        if row.build_type:
            return ("build_type", row.build_type)
        if row.ecosystem:
            return ("ecosystem", row.ecosystem)
        return None

    for entry in entries:
        if (
            getattr(entry, "rhcos", None) is not None
            and not getattr(entry, "build_type", None)
            and not getattr(entry, "ecosystem", None)
        ):
            continue
        name = getattr(entry, "name", None)
        if not isinstance(name, str):
            continue
        rows = by_name.get(name.casefold())
        if not rows:
            continue
        entry_key = _entry_search_key(entry)
        baseline = next(
            (row for row in rows if baseline_key(row) == entry_key),
            None,
        )
        if baseline is None:
            # No baseline row carries this key: realign the first baseline
            # key (build_type/ecosystem swap fix).
            baseline = rows[0]
            if baseline.ecosystem:
                entry.build_type = None
                entry.ecosystem = baseline.ecosystem
            elif baseline.build_type:
                entry.ecosystem = None
                entry.build_type = baseline.build_type
        if baseline.source_component and not getattr(entry, "source_component", None):
            entry.source_component = baseline.source_component

    # Realignment can rewrite a foreign key onto a key another row already
    # carries (uv npm realigned to pypi beside a kept pypi row): collapse
    # duplicates by (casefolded name, kind, value) so the caller receives
    # one row per search key (AEGIS-574).
    aligned: list[Any] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in entries:
        folded = _entry_name_folded(entry)
        key = _entry_search_key(entry)
        if folded is None or key is None:
            aligned.append(entry)
            continue
        identity = (folded, key[0], key[1])
        if identity in seen:
            continue
        seen.add(identity)
        aligned.append(entry)
    return aligned


def attach_source_components(
    entries: list[Any],
    candidates: list[CandidateHit],
    *,
    flaw_seeds: list[str] | None = None,
) -> list[Any]:
    """Fill ``source_component`` from flaw-domain catalog seeds; drop the rest.

    An unambiguous catalog seed wins over a conflicting agent value. With
    no catalog seed, a row whose name is itself a flaw seed uses that seed.
    Otherwise an in-domain agent value is kept and rewritten to the canonical
    flaw-seed spelling. Out-of-domain values are replaced, or the row is
    dropped.
    """
    flaw_list = [
        seed for seed in (flaw_seeds or []) if isinstance(seed, str) and seed.strip()
    ]
    flaw_folded = {seed.casefold() for seed in flaw_list}
    seeds_by_name: dict[str, str] = {}
    ambiguous: set[str] = set()
    for hit in candidates:
        if not hit.seed:
            continue
        if flaw_folded and hit.seed.casefold() not in flaw_folded:
            continue
        folded_name = hit.name.casefold()
        existing = seeds_by_name.get(folded_name)
        if existing is None:
            seeds_by_name[folded_name] = hit.seed
        elif existing.casefold() != hit.seed.casefold():
            ambiguous.add(folded_name)

    def canonical(value: str) -> str:
        folded_value = value.casefold()
        for flaw_seed in flaw_list:
            if flaw_seed.casefold() == folded_value:
                return flaw_seed
        return value

    kept: list[Any] = []
    for entry in entries:
        name = getattr(entry, "name", None)
        if not isinstance(name, str) or not name.strip():
            continue
        folded_name = name.casefold()
        raw_agent = getattr(entry, "source_component", None)
        agent = raw_agent.strip() if isinstance(raw_agent, str) else ""
        catalog = None if folded_name in ambiguous else seeds_by_name.get(folded_name)
        exact = next(
            (
                flaw_seed
                for flaw_seed in flaw_list
                if flaw_seed.casefold() == folded_name
            ),
            None,
        )
        if catalog:
            seed: str | None = catalog
        elif exact:
            seed = exact
        elif flaw_list and agent and agent.casefold() in flaw_folded:
            seed = agent
        elif flaw_list and agent:
            seed = _flaw_source_for_name(
                name,
                flaw_list,
                explaining_anchor=agent,
            )
        elif flaw_list:
            seed = _flaw_source_for_name(name, flaw_list)
        else:
            seed = agent or None
        if not isinstance(seed, str) or not seed.strip():
            continue
        if flaw_folded and seed.casefold() not in flaw_folded:
            continue
        entry.source_component = canonical(seed) if flaw_list else seed
        kept.append(entry)
    return kept


def _catalog_for_seed(
    getter: Callable[[str], Any],
    host: str,
    seed: str,
) -> tuple[list[CatalogHit], bool]:
    """Wide ``*{seed}*`` then narrower globs when the host is promiscuous."""
    exact = _component_rows(getter, host, seed, glob=False)
    wide = _component_rows(getter, host, f"*{seed}*", glob=True)
    distinct = {hit.name.casefold() for hit in wide}
    if len(distinct) <= _PROMISCUOUS_NAME_THRESHOLD:
        return _merge_hits(exact, wide), False

    narrow = _merge_hits(
        exact,
        _component_rows(getter, host, f"*{seed}", glob=True),
        _component_rows(getter, host, f"{seed}*", glob=True),
        _component_rows(getter, host, f"compat-{seed}*", glob=True),
    )
    return narrow, True


def _merge_hits(*groups: list[CatalogHit]) -> list[CatalogHit]:
    """Deduplicate catalog hits by name/type, keeping the highest build_count."""
    found: dict[tuple[str, str], CatalogHit] = {}
    for group in groups:
        for hit in group:
            key = (hit.name.casefold(), hit.type)
            existing = found.get(key)
            if existing is None or (hit.build_count or 0) > (existing.build_count or 0):
                found[key] = hit
    return list(found.values())


def _flaw_source_for_name(
    name: str,
    flaw_seeds: list[str],
    *,
    explaining_anchor: str | None = None,
    skipped: set[str] | None = None,
) -> str | None:
    """Map a catalog name to a Flaw.components seed for ``source_component``.

    Prefer a structural match against flaw seeds. When the explaining
    anchor is a reference query token and there is exactly one flaw
    component, attribute that component (Prometheus openshift-priv /
    version RPMs discovered via a caller reference).
    """
    skipped_names = skipped or set()
    direct = _best_seed_for_name(name, flaw_seeds, skipped_names)
    if direct:
        return direct
    if not explaining_anchor or not flaw_seeds:
        return None
    flaw_folded = {seed.casefold() for seed in flaw_seeds}
    if explaining_anchor.casefold() in flaw_folded:
        return next(
            seed
            for seed in flaw_seeds
            if seed.casefold() == explaining_anchor.casefold()
        )
    if len(flaw_seeds) == 1:
        return flaw_seeds[0]
    return None


def _label_candidates(
    seeds: list[str],
    catalog: dict[str, list[CatalogHit]],
    anitya_names: dict[str, str],
    skipped: set[str],
    *,
    seed_names: list[str] | None = None,
) -> list[CandidateHit]:
    """Label catalog hits.

    ``seeds`` is the query-name list (flaw components plus reference tokens).
    ``seed_names`` is the flaw ``components`` list only; exact hits of those
    names get the ``seed`` keeper label. Exact hits of reference-only query
    names get ``reference`` (visible to the agent, not a soft-label keeper).
    Structural rebuilds against reference tokens still use
    ``version_package`` / ``fork_rebuild`` / ``clear_rebuild``.

    ``CandidateHit.seed`` is always a flaw component (or None). Reference
    tokens may decide the soft label but never become ``source_component``.
    """
    labeled: list[CandidateHit] = []
    seen: set[tuple[str, str]] = set()
    flaw_seeds = seed_names if seed_names is not None else seeds
    flaw_folded = {name.casefold() for name in flaw_seeds}

    def add(hit: CatalogHit, label: str, seed: str | None, reason: str | None) -> None:
        key = (hit.name.casefold(), hit.type)
        if key in seen:
            return
        seen.add(key)
        labeled.append(
            CandidateHit(
                name=hit.name,
                type=hit.type,
                soft_label=label,
                seed=seed,
                drop_reason=reason,
                build_count=hit.build_count,
            )
        )

    for seed in flaw_seeds:
        skipped_seed = seed.casefold() in skipped
        for hit in catalog.get(seed.casefold(), []):
            # Short-seed names stay skipped as structural anchors, but their
            # own exact registry hits stay seedable: ``uv`` beside
            # ``github.com/astral-sh/uv`` seeds the pypi/cargo rows
            # (AEGIS-574).
            if skipped_seed and not _short_seed_registry_exempt(
                hit.name, hit.type, flaw_seeds
            ):
                continue
            add(hit, "seed", seed, None)

    # Exact hits of reference-derived query names: visible, not keepers.
    for query_name in seeds:
        folded = query_name.casefold()
        if folded in flaw_folded or folded in skipped:
            continue
        for hit in catalog.get(folded, []):
            add(
                hit,
                "reference",
                _flaw_source_for_name(
                    hit.name,
                    flaw_seeds,
                    explaining_anchor=query_name,
                    skipped=skipped,
                ),
                None,
            )

    for package_name, seed in anitya_names.items():
        if _is_subpackage(package_name):
            continue
        for hit in catalog.get(package_name.casefold(), []):
            if package_name.casefold() == seed.casefold():
                continue
            add(
                hit,
                "anitya",
                _flaw_source_for_name(
                    hit.name,
                    flaw_seeds,
                    explaining_anchor=seed,
                    skipped=skipped,
                ),
                None,
            )

    # Structural rebuilds may match against flaw seeds or reference tokens.
    label_anchors = list(dict.fromkeys([*flaw_seeds, *seeds]))
    for hits in catalog.values():
        for hit in hits:
            if (hit.name.casefold(), hit.type) in seen:
                continue
            anchor = _best_seed_for_name(hit.name, label_anchors, skipped)
            if anchor is None:
                add(hit, "drop_hint", None, "unrelated_to_seed")
                continue
            label, reason = _soft_label_for(hit, anchor)
            # Exact name match against a reference token is already labeled
            # above; _soft_label_for would call it "seed" — skip that path.
            if label == "seed" and anchor.casefold() not in flaw_folded:
                add(
                    hit,
                    "reference",
                    _flaw_source_for_name(
                        hit.name,
                        flaw_seeds,
                        explaining_anchor=anchor,
                        skipped=skipped,
                    ),
                    None,
                )
                continue
            add(
                hit,
                label,
                _flaw_source_for_name(
                    hit.name,
                    flaw_seeds,
                    explaining_anchor=anchor,
                    skipped=skipped,
                ),
                reason,
            )
    return labeled


def _best_seed_for_name(name: str, seeds: list[str], skipped: set[str]) -> str | None:
    """Return the seed that best explains a catalog name, or None if unrelated.

    Every eligible seed is checked for an exact match before any prefix or
    structural match, so ``libfoobar`` is not claimed by an earlier ``libfoo``.
    """
    folded = name.casefold()
    eligible = [seed for seed in seeds if seed.casefold() not in skipped]
    for seed in eligible:
        if folded == seed.casefold():
            return seed
    for seed in eligible:
        seed_folded = seed.casefold()
        if _is_openshift_fork_rebuild(name, seed):
            return seed
        if _is_module_path(seed):
            continue
        if (
            _is_compat(name, seed)
            or _is_version_package(name, seed)
            or folded.endswith("-" + seed_folded)
            or folded.startswith(seed_folded)
        ):
            return seed
    return None


def _soft_label_for(hit: CatalogHit, seed: str) -> tuple[str, str | None]:
    """Assign a soft keep/drop label for a catalog hit relative to one seed."""
    name = hit.name
    if name.casefold() == seed.casefold():
        return ("seed", None)
    if _is_subpackage(name):
        return ("drop_hint", "subpackage")
    if _is_compat(name, seed):
        return ("compat", None)
    if _is_version_package(name, seed):
        return ("version_package", None)
    if _is_openshift_fork_rebuild(name, seed):
        return ("fork_rebuild", None)
    if hit.type == "rpm" and _is_clear_rebuild(name, seed):
        return ("clear_rebuild", None)
    if hit.type == "rpm" and _is_language_binding(name, seed):
        return ("drop_hint", "language_binding")
    if hit.type == "rpm" and name.casefold().endswith("-" + seed.casefold()):
        return ("drop_hint", "neighbor_rebuild")
    if name.casefold().startswith(seed.casefold() + "-"):
        return ("drop_hint", "engine_or_plugin")
    return ("drop_hint", "lookalike")


def _canonical_openshift_path(name: str) -> str | None:
    """Map ``github.com/openshift-priv/<project>/…`` to the public openshift org."""
    folded = name.casefold().rstrip("/")
    if not folded.startswith(_OPENSHIFT_PRIV_PREFIX):
        return None
    rest = folded[len(_OPENSHIFT_PRIV_PREFIX) :]
    if not rest:
        return None
    return _OPENSHIFT_PUBLIC_PREFIX + rest


def _github_repo_segment(path: str) -> str | None:
    """Repo name for ``github.com/org/repo[/…]``, or a bare non-path name."""
    folded = path.casefold().rstrip("/")
    if folded.startswith("github.com/"):
        parts = folded.split("/")
        if len(parts) >= 3 and parts[2]:
            return parts[2]
        return None
    if "/" in folded or not folded:
        return None
    return folded


def _is_openshift_fork_rebuild(name: str, seed: str) -> bool:
    """True when ``name`` is an openshift-priv path for the seed's GitHub repo."""
    canonical = _canonical_openshift_path(name)
    if canonical is None:
        return False
    parts = canonical.split("/")
    if len(parts) < 3 or not parts[2]:
        return False
    project = parts[2]
    seed_repo = _github_repo_segment(seed)
    return seed_repo is not None and project == seed_repo


def _is_clear_rebuild(name: str, seed: str) -> bool:
    """Final-token rebuild with a packaging prefix (mingw / mingw64 / cross)."""
    if "-" not in name:
        return False
    prefix, final = name.rsplit("-", 1)
    if final.casefold() != seed.casefold():
        return False
    if _is_language_binding(name, seed):
        return False
    first = prefix.split("-", 1)[0].casefold()
    return first in _PACKAGING_PREFIXES


def _is_language_binding(name: str, seed: str) -> bool:
    """True when the RPM name is a language-binding prefix of the seed."""
    if "-" not in name:
        return False
    first = name.split("-", 1)[0].casefold()
    return first in _LANGUAGE_PREFIXES


def _is_version_package(name: str, seed: str) -> bool:
    """True for same-project version packaging (libsoup3, zabbix6.0, OpenImageIO2.5)."""
    folded = name.casefold()
    seed_folded = seed.casefold()
    if folded == seed_folded:
        return False
    # Major may be dotted (Fedora zabbix6.0 / OpenImageIO2.5), not only bare digits.
    version_suffix = r"\d+(?:\.\d+)*"
    if re.fullmatch(rf"{re.escape(seed_folded)}{version_suffix}", folded):
        return True
    return (
        re.fullmatch(rf"{re.escape(seed_folded)}-{version_suffix}", folded) is not None
    )


def _seeds(flaw: dict[str, Any]) -> list[str]:
    """Extract unique non-empty component seed names from a flaw body."""
    raw = flaw.get("components") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    seeds: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip() and item not in seeds:
            seeds.append(item.strip())
    return seeds


def _advisory_text(flaw: dict[str, Any]) -> str:
    """Join advisory text fields used for version-bound parsing."""
    return " ".join(str(flaw.get(key) or "") for key in _ADVISORY_FIELDS)


def _cached(getter: Callable[[str], Any]) -> Callable[[str], Any]:
    """Wrap a URL getter with a per-URL response cache."""
    cache: dict[str, Any] = {}

    def cached(url: str) -> Any:
        if url not in cache:
            cache[url] = getter(url)
        return cache[url]

    return cached


def _hosts(primary: str, community: str) -> list[str]:
    """Return unique non-empty bomq hosts with trailing slashes stripped."""
    hosts: list[str] = []
    for host in (primary, community):
        normalized = (host or "").rstrip("/")
        if normalized and normalized not in hosts:
            hosts.append(normalized)
    return hosts


def _catalog_query_names(seeds: list[str], flaw: dict[str, Any]) -> list[str]:
    """Flaw seeds plus reference caller modules and their packaging tokens.

    A seed such as ``github.com/prometheus/common`` does not catalog the
    Prometheus server module, openshift-priv rebuild, or ``prometheus`` RPMs.
    Reference URLs that name ``github.com/prometheus/prometheus`` add that
    path and the ``prometheus`` token so those candidates are gathered first.
    """
    names: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        folded = name.casefold().strip()
        if not folded or folded in seen:
            return
        seen.add(folded)
        names.append(name.strip())

    for seed in seeds:
        add(seed)
    for path in reference_module_paths(flaw):
        if _related_to_seed(path, seeds):
            continue
        add(path)
        repo = _github_repo_segment(path)
        if repo:
            add(repo)
    return names


def _component_rows(
    getter: Callable[[str], Any],
    host: str,
    name: str,
    *,
    glob: bool,
) -> list[CatalogHit]:
    """Page bomq component search results into CatalogHit rows."""
    hits: list[CatalogHit] = []
    for page in range(1, _MAX_PAGES + 1):
        query = {
            "name": name,
            "strict": "false" if glob else "true",
            "group_by": "name",
            "exclude_dev": "true",
            "exclude_subcomponents": "true",
            "exclude_types": "",
            "limit": str(_PAGE_LIMIT),
            "page": str(page),
        }
        url = f"{host}/api/v0alpha/components?{urllib.parse.urlencode(query)}"
        payload = getter(url)
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, list) or not data:
            break
        for item in data:
            if not isinstance(item, dict):
                continue
            item_name = item.get("name")
            item_type = item.get("type")
            if not isinstance(item_name, str) or not isinstance(item_type, str):
                continue
            raw_count = item.get("build_count")
            build_count = raw_count if isinstance(raw_count, int) else None
            hits.append(CatalogHit(item_name, item_type.casefold(), build_count))
        total = payload.get("total") if isinstance(payload, dict) else None
        if isinstance(total, int) and page * _PAGE_LIMIT >= total:
            break
        if len(data) < _PAGE_LIMIT:
            break
    if glob:
        hits = [hit for hit in hits if _glob_match(name, hit.name)]
    return hits


def _glob_match(pattern: str, name: str) -> bool:
    regex = re.escape(pattern).replace(r"\*", ".*")
    return re.fullmatch(regex, name, flags=re.IGNORECASE) is not None


def _anitya_package_names(
    getter: Callable[[str], Any],
    anitya: str,
    seeds: list[str],
    catalog: dict[str, list[CatalogHit]],
    tools: list[str],
    skipped: set[str],
) -> dict[str, str]:
    """Map a confirmed Fedora package name back to the seed that found it."""
    base = (anitya or "").rstrip("/")
    if not base:
        return {}
    found: dict[str, str] = {}
    queried = False
    for seed in seeds:
        if seed.casefold() in skipped:
            continue
        if _is_module_path(seed) and catalog.get(seed.casefold()):
            continue
        if not queried:
            tools.append("anitya_projects")
            queried = True
        query = seed
        module_path = _is_module_path(seed)
        if module_path:
            segment = _anitya_segment(seed)
            if not segment:
                continue
            query = segment
        projects = _anitya_projects(getter, base, query)
        if module_path:
            projects = [item for item in projects if _homepage_has_seed(item, seed)]
        preferred = _prefer_non_registry(projects)
        if not _remember_packages(getter, base, preferred, seed, found):
            preferred_ids = {project.get("id") for project in preferred}
            others = [
                project
                for project in projects
                if project.get("id") not in preferred_ids
            ]
            _remember_packages(getter, base, others, seed, found)
    return found


def _remember_packages(
    getter: Callable[[str], Any],
    base: str,
    projects: list[dict[str, Any]],
    seed: str,
    found: dict[str, str],
) -> bool:
    """Record Fedora package names from Anitya projects into ``found``."""
    before = len(found)
    for project in projects:
        backend = str(project.get("backend") or "")
        for package_name in _fedora_packages(getter, base, project.get("id")):
            package_name = _canonical_mingw_name(package_name)
            if _is_subpackage(package_name):
                continue
            if not _language_prefix_allowed(package_name, backend):
                continue
            found.setdefault(package_name, seed)
    return len(found) > before


def _anitya_projects(
    getter: Callable[[str], Any], base: str, name: str
) -> list[dict[str, Any]]:
    """Page Anitya projects whose name exactly matches the query."""
    projects: list[dict[str, Any]] = []
    for page in range(1, _MAX_PAGES + 1):
        query = urllib.parse.urlencode(
            {"name": name, "page": page, "items_per_page": _PAGE_LIMIT}
        )
        payload = getter(f"{base}/api/v2/projects/?{query}")
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list) or not items:
            break
        for item in items:
            if not isinstance(item, dict):
                continue
            item_name = item.get("name")
            if isinstance(item_name, str) and item_name.casefold() == name.casefold():
                projects.append(item)
        total = None
        if isinstance(payload, dict):
            total = payload.get("total_items", payload.get("total"))
        if isinstance(total, int) and page * _PAGE_LIMIT >= total:
            break
        if len(items) < _PAGE_LIMIT:
            break
    return projects


def _fedora_packages(
    getter: Callable[[str], Any], base: str, project_id: Any
) -> list[str]:
    """List Fedora/EPEL package names for one Anitya project id."""
    if isinstance(project_id, str) and project_id.isdigit():
        project_id = int(project_id)
    if not isinstance(project_id, int) or isinstance(project_id, bool):
        return []
    payload = getter(f"{base}/api/project/{project_id}")
    packages = payload.get("packages") if isinstance(payload, dict) else None
    if not isinstance(packages, list):
        return []
    names: list[str] = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        distro = str(package.get("distro") or "").casefold()
        package_name = package.get("package_name")
        if (
            distro in {"fedora", "fedora epel"}
            and isinstance(package_name, str)
            and package_name not in names
        ):
            names.append(package_name)
    return names


def _prefer_non_registry(projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Prefer Anitya projects whose backend is not a language registry."""
    non_registry = [
        project
        for project in projects
        if not any(
            token in str(project.get("backend") or "").casefold()
            for token in _REGISTRY_BACKENDS
        )
    ]
    return non_registry or projects


def _homepage_has_seed(project: dict[str, Any], seed: str) -> bool:
    """True when the Anitya homepage/ecosystem blob contains the seed path."""
    blob = f"{project.get('homepage') or ''} {project.get('ecosystem') or ''}"
    blob = blob.casefold()
    needle = seed.casefold()
    if needle in blob:
        return True
    stripped = re.sub(r"/v\d+$", "", needle)
    return stripped != needle and stripped in blob


def _anitya_segment(seed: str) -> str | None:
    """Final path segment used to query Anitya for a module-path seed."""
    parts = [part for part in seed.split("/") if part]
    if not parts:
        return None
    if parts[-1].startswith("@") or re.fullmatch(r"v\d+", parts[-1]):
        if len(parts) < 2:
            return None
        segment = parts[-2]
    else:
        segment = parts[-1]
    if len(segment) < 3:
        return None
    return segment


def _is_module_path(name: str) -> bool:
    """True for Go/npm-style module paths (slash or scoped ``@`` name)."""
    return "/" in name or name.startswith("@")


def _canonical_mingw_name(name: str) -> str:
    """Map ``mingw32-foo`` / ``mingw64-foo`` onto the OSIDB name ``mingw-foo``."""
    folded = name.casefold()
    for prefix in _MINGW_ARCH_PREFIXES:
        if folded.startswith(prefix):
            return "mingw-" + name[len(prefix) :]
    return name


def _is_subpackage(name: str) -> bool:
    """True when the name ends with a known RPM subpackage suffix."""
    folded = name.casefold()
    return any(folded.endswith("-" + suffix) for suffix in _SUBPACKAGE_SUFFIXES)


def _language_prefix_allowed(name: str, backend: str) -> bool:
    """Allow language-prefixed Fedora names only for matching Anitya backends."""
    token = name.split("-", 1)[0].casefold()
    expected = {
        "rust": ("crates.io", "cargo"),
        "golang": ("golang",),
        "python": ("pypi",),
        "python2": ("pypi",),
        "python3": ("pypi",),
        "nodejs": ("npm",),
        "rubygem": ("rubygems", "gem"),
        "perl": ("cpan", "perl"),
    }.get(token)
    if expected is None:
        return True
    folded = backend.casefold()
    return any(item in folded for item in expected)


def _short_seed_names(seeds: list[str]) -> set[str]:
    """Bare names that are only the final segment of another seed."""
    found: set[str] = set()
    for seed in seeds:
        folded = seed.casefold()
        for other in seeds:
            if other == seed:
                continue
            other_folded = other.casefold()
            if other_folded.endswith(("/" + folded, "@" + folded)):
                found.add(folded)
    return found


def _short_seed_registry_exempt(
    name: str,
    hit_type: str | None,
    seeds: list[str] | None,
) -> bool:
    """True when ``name`` is a bare registry package beside a path co-seed.

    Flaw components may list a registry name together with its repository
    path (``uv`` beside ``github.com/astral-sh/uv``). The bare name is
    normally treated as shorthand of the path and suppressed, but on
    language registries (pypi, cargo, gem, npm) the bare name IS the
    package name: those catalog hits keep their own rows keyed by
    ``source_component`` = the bare component seed (AEGIS-574).
    Scoped-npm co-seeds (``xmldom`` beside ``@xmldom/xmldom``) and the
    path-form ecosystems (golang, maven) are never exempt — the short
    form is either a different package or an invalid coordinate.
    """
    if not seeds or not isinstance(hit_type, str):
        return False
    if hit_type.casefold() not in _BARE_REGISTRY_ECOSYSTEMS:
        return False
    seed_list = [seed for seed in seeds if isinstance(seed, str) and seed.strip()]
    folded = name.casefold()
    if folded not in {seed.casefold() for seed in seed_list}:
        return False
    owners = [
        seed
        for seed in seed_list
        if seed.casefold() != folded
        and seed.casefold().endswith(("/" + folded, "@" + folded))
    ]
    if not owners:
        return False
    return not any(owner.casefold().startswith("@") for owner in owners)


def _classify(hits: list[CatalogHit], module_path: bool) -> list[tuple[str, str]]:
    """Pick search keys for a set of catalog hits, in precedence order.

    A name that is also an exact build stays a single ``build_type`` row
    (rpm first, as before). Otherwise a bare name published to several
    bare-name registries yields one ``ecosystem`` row per registry —
    ``uv`` on pypi and cargo produces two downstream rows (AEGIS-574).
    Path-form ecosystems (golang, maven) never add a parallel row for a
    bare name: the bare form is shorthand for the module path, not a
    valid coordinate. A bare name with no bare-registry hit keeps its
    single best-ecosystem row (nuclei), and ``generic`` alone keeps its
    fallback row. Module paths stay one best-ecosystem row: one module,
    one row.
    """
    types = {hit.type for hit in hits}
    if module_path:
        ecosystem = _best_ecosystem(types)
        if ecosystem:
            return [("ecosystem", ecosystem)]
        if "rpm" in types:
            return [("build_type", "rpm")]
        return []
    if "rpm" in types:
        return [("build_type", "rpm")]
    bare_registry = [
        ("ecosystem", ecosystem)
        for ecosystem in _LEGAL_ECOSYSTEMS
        if ecosystem in types and ecosystem in _BARE_REGISTRY_ECOSYSTEMS
    ]
    if bare_registry:
        return bare_registry
    ecosystem = _best_ecosystem(types)
    if ecosystem:
        return [("ecosystem", ecosystem)]
    return []


def _best_ecosystem(types: set[str]) -> str | None:
    """Choose the preferred legal ecosystem from catalog hit types."""
    for ecosystem in _LEGAL_ECOSYSTEMS:
        if ecosystem in types and ecosystem != "generic":
            return ecosystem
    if "generic" in types:
        return "generic"
    return None


def _is_compat(name: str, seed: str) -> bool:
    return (
        re.fullmatch(
            rf"compat-{re.escape(seed)}\d+",
            name,
            flags=re.IGNORECASE,
        )
        is not None
    )


def _rhcos_names_for_names(
    getter: Callable[[str], Any],
    hosts: list[str],
    names: list[str],
    tools: list[str],
) -> set[str]:
    """Casefolded RPM names that appear inside RHCOS builds."""
    if not names or not hosts:
        return set()
    tools.append("bomq_rhcos")
    found: set[str] = set()
    for name in names:
        for host in hosts:
            if _rhcos_name_present(getter, host, name):
                found.add(name.casefold())
                break
    return found


def _rhcos_name_present(getter: Callable[[str], Any], host: str, name: str) -> bool:
    """True when ``name`` appears as an RPM inside an RHCOS build on ``host``."""
    query = urllib.parse.urlencode(
        {
            "name": name,
            "strict": "true",
            "build_name": "rhcos*",
            "include_types": "rpm",
            "limit": "20",
        }
    )
    payload = getter(f"{host}/api/v0/search/components?{query}")
    if not isinstance(payload, dict):
        return False
    data = payload.get("data")
    if not isinstance(data, list):
        return False
    for item in data:
        if not isinstance(item, dict):
            continue
        build_name = str(item.get("build_name") or "")
        folded = build_name.casefold()
        if folded != "rhcos" and not folded.startswith("rhcos-"):
            continue
        if "ironic" in folded:
            continue
        for source in item.get("sources") or []:
            if not isinstance(source, dict):
                continue
            for component in source.get("components") or []:
                if not isinstance(component, dict):
                    continue
                if str(component.get("name") or "").casefold() == name.casefold():
                    return True
    return False


def _build_downstream_rows(
    planned: list[dict[str, Any]],
    rhcos_names: set[str],
) -> list[DownstreamRow]:
    """Build DownstreamRow list with source_component and RHCOS companions."""
    rows: list[DownstreamRow] = []
    companions: set[str] = set()
    for item in planned:
        seed = item.get("source_component")
        if not isinstance(seed, str) or not seed.strip():
            continue
        row = DownstreamRow(name=item["name"], source_component=seed)
        if item["kind"] == "build_type":
            row.build_type = item["value"]
        else:
            row.ecosystem = item["value"]
        rows.append(row)
        folded_name = item["name"].casefold()
        # One companion per name even when the name plans several rows.
        if folded_name in rhcos_names and folded_name not in companions:
            companions.add(folded_name)
            rows.append(
                DownstreamRow(
                    name=item["name"],
                    rhcos="rpm",
                    source_component=seed,
                )
            )
    return rows


def _normalize_upstream_data(upstream: Any) -> dict[str, Any]:
    """Normalize OSIDB/OSV ``upstream_data`` to ``{affected: [...]}``.

    Accepts classic OSV dicts with ``affected``, or OSIDB's list of records
    with ``upstream_purls``. Anything else becomes an empty dict.
    """
    if isinstance(upstream, dict):
        if isinstance(upstream.get("affected"), list):
            return upstream
        return {}
    if not isinstance(upstream, list):
        return {}
    affected: list[dict[str, Any]] = []
    for record in upstream:
        if not isinstance(record, dict):
            continue
        purls = record.get("upstream_purls")
        if not isinstance(purls, list):
            continue
        for entry in purls:
            if not isinstance(entry, dict):
                continue
            package: dict[str, Any] = {}
            for key in ("name", "purl", "ecosystem"):
                value = entry.get(key)
                if isinstance(value, str) and value.strip():
                    package[key] = value.strip()
            item: dict[str, Any] = {}
            if package:
                item["package"] = package
            ranges = entry.get("ranges")
            if isinstance(ranges, list):
                item["ranges"] = ranges
            versions = entry.get("versions")
            if isinstance(versions, list):
                item["versions"] = versions
            if item:
                affected.append(item)
    return {"affected": affected} if affected else {}


def _short_seed_covered_by_osv_owner(
    seed: str,
    seeds: list[str],
    upstream: dict[str, Any],
) -> bool:
    """True when ``seed`` is a bare alias of a co-listed owner with OSV ranges.

    Catalog and soft-label code already suppress short final segments via
    ``_short_seed_names``. When that owner also has usable ECOSYSTEM/SEMVER
    UpstreamData, ACE ranges the scoped/module seed; skip advisory extract
    for the bare alias (e.g. ``xmldom`` beside ``@xmldom/xmldom``).
    """
    folded = seed.casefold()
    if folded not in _short_seed_names(seeds):
        return False
    for other in seeds:
        if other == seed:
            continue
        other_folded = other.casefold()
        if not other_folded.endswith(("/" + folded, "@" + folded)):
            continue
        if _osv_version_ranges(_matched_affected(upstream, other)):
            return True
    return False


def seeds_missing_version_ranges(flaw: dict[str, Any]) -> list[str]:
    """Flaw components whose OSV data has no ECOSYSTEM or SEMVER range.

    These seeds need an advisory-text extract. GIT ranges do not count.
    Bare aliases of a co-listed owner that already has usable OSV ranges are
    treated as covered (no extract).
    """
    seeds = _seeds(flaw)
    upstream = _normalize_upstream_data(flaw.get("upstream_data"))
    return [
        seed
        for seed in seeds
        if not _osv_version_ranges(_matched_affected(upstream, seed))
        and not _short_seed_covered_by_osv_owner(seed, seeds, upstream)
    ]


def build_downstream_ranges(
    flaw: dict[str, Any],
    extracts: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Reconcile sibling ranges for ``aegis_meta._downstream``.

    One object per ``Flaw.components`` seed that has no usable OSV
    ECOSYSTEM/SEMVER range. ACE ranges those seeds from UpstreamData (OSV,
    then CVE.org) first; this list is the advisory reconcile fallback.
    Seeds with usable OSV ranges are omitted, as are bare aliases of an
    OSV-backed co-listed owner. Never copies OSV events or
    ``affected.versions``, and never emits raw GIT events. Bounds pinned to a
    different GitHub module than a module-path seed are dropped. Live
    reconcile extracts are not regex-merged; missing extracts on single-seed
    flaws may synthesize from stated-fix phrases.
    """
    seeds = _seeds(flaw)
    if not seeds:
        return []
    upstream = _normalize_upstream_data(flaw.get("upstream_data"))
    provided = extracts or {}
    # Only a single-seed flaw can safely synthesize fix versions from advisory
    # text when the reconcile LLM did not run; multi-seed advisories may name
    # fixes for different products.
    advisory_text = _advisory_text(flaw) if len(seeds) == 1 else None
    entries: list[dict[str, Any]] = []
    for seed in seeds:
        if _osv_version_ranges(_matched_affected(upstream, seed)):
            continue
        if _short_seed_covered_by_osv_owner(seed, seeds, upstream):
            continue
        # Pass advisory_text only when there is no extract for this seed so
        # omit stays omit and live ranges are not regex-merged.
        seed_extract = provided.get(seed)
        extracted = normalize_advisory_extract(
            seed_extract,
            advisory_text=advisory_text if seed_extract is None else None,
        )
        extracted = _drop_foreign_module_bounds(seed, extracted, flaw)
        if extracted:
            entries.append({"source_component": seed, **extracted})
    return entries


def normalize_advisory_extract(
    extract: Any,
    advisory_text: str | None = None,
) -> dict[str, Any] | None:
    """Turn one agent extract into ``{ranges: ...}`` or ``{versions: ...}``.

    ``omit`` and commit hashes / digit-less tokens become ``None`` (no sibling).
    A fixed or last-affected bound with no introduced version is stored as
    ``introduced: "0"``. When ``decision=ranges`` also carries a ``versions``
    list (isolated versions outside stated intervals), each version becomes a
    singleton ECOSYSTEM range. Live extracts are not merged with regex stated
    fixes — the reconcile LLM owns the final bounds. When the extract is
    missing (``None`` / empty) and ``advisory_text`` is set, synthesize from
    ``before`` / ``prior to`` / ``fixed in`` as a last-resort single-seed
    fallback.
    """
    payload = _extract_payload(extract)
    decision = (
        str(payload.get("decision") or "").casefold() if payload is not None else ""
    )
    if payload is not None and decision == "omit":
        return None
    if payload is not None and decision == "ranges":
        ranges = _ecosystem_ranges_from_extract(payload.get("ranges"))
        for version in _version_list(payload.get("versions")):
            ranges.append(
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": version},
                        {"last_affected": version},
                    ],
                }
            )
        if ranges:
            return {"ranges": ranges}
        return None
    if payload is not None and decision == "versions":
        versions = _version_list(payload.get("versions"))
        if versions:
            return {"versions": versions}
        return None
    if advisory_text:
        ranges = _rebind_parallel_release_lines(
            _backfill_stated_fix_versions([], advisory_text)
        )
        if ranges:
            return {"ranges": ranges}
    return None


def _github_ref_versions(flaw: dict[str, Any]) -> list[tuple[str, str]]:
    """``(github.com/org/repo, version)`` pairs from blob/tree/tag reference URLs."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ref in flaw.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else ref
        if not isinstance(url, str):
            continue
        match = _GITHUB_REF_VERSION_RE.search(url)
        if match is None:
            continue
        path = f"github.com/{match.group(1)}/{match.group(2)}"
        version = _clean_version(match.group(3))
        if not version:
            continue
        key = (path.casefold(), version)
        if key in seen:
            continue
        seen.add(key)
        found.append((path, version))
    return found


def _foreign_bound_versions(seed: str, flaw: dict[str, Any]) -> set[str]:
    """Versions the flaw attributes to a GitHub repo unrelated to ``seed``.

    Only applies to module-path seeds. A bare packaging seed (``nginx``) is
    never gated by a ``github.com/nginx/nginx`` tag URL.
    """
    if not _is_module_path(seed):
        return set()
    foreign_repos = {
        path.casefold()
        for path in reference_module_paths(flaw)
        if not _related_to_seed(path, [seed])
    }
    if not foreign_repos:
        return set()
    foreign_segments = {
        path.rsplit("/", 1)[-1] for path in foreign_repos if "/" in path
    }
    versions: set[str] = set()
    for path, version in _github_ref_versions(flaw):
        if path.casefold() in foreign_repos:
            versions.add(version)
    advisory = _advisory_text(flaw)
    for match in _FOREIGN_PRODUCT_BOUND_RE.finditer(advisory):
        segment = match.group(1).casefold()
        if segment not in foreign_segments:
            continue
        version = _clean_version(match.group(2))
        if version:
            versions.add(version)
    return versions


def _interval_has_foreign_bound(
    events: list[Any],
    foreign: set[str],
) -> bool:
    """True when a range interval names a foreign non-zero bound."""
    for event in events:
        if not isinstance(event, dict):
            continue
        for key in ("fixed", "last_affected", "introduced"):
            raw = event.get(key)
            if not isinstance(raw, str) or not raw.strip():
                continue
            cleaned = _clean_version(raw)
            if cleaned and cleaned != "0" and cleaned in foreign:
                return True
    return False


def _drop_foreign_module_bounds(
    seed: str,
    extracted: dict[str, Any] | None,
    flaw: dict[str, Any],
) -> dict[str, Any] | None:
    """Drop extract bounds pinned to a different GitHub module than ``seed``.

    Returns ``None`` (omit) when every interval/version is foreign, or when
    filtering would leave only an open ``introduced: "0"``. Same-module and
    bare-seed extracts pass through unchanged.
    """
    if not extracted:
        return extracted
    foreign = _foreign_bound_versions(seed, flaw)
    if not foreign:
        return extracted

    if "ranges" in extracted:
        kept_ranges: list[dict[str, Any]] = []
        for block in extracted.get("ranges") or []:
            if not isinstance(block, dict):
                continue
            events = block.get("events")
            if not isinstance(events, list) or not events:
                continue
            if _interval_has_foreign_bound(events, foreign):
                continue
            kept_ranges.append(block)
        if not kept_ranges:
            return None
        return {"ranges": kept_ranges}

    if "versions" in extracted:
        kept_versions = [
            version
            for version in extracted.get("versions") or []
            if isinstance(version, str) and _clean_version(version) not in foreign
        ]
        if not kept_versions:
            return None
        return {"versions": kept_versions}
    return extracted


def _matched_affected(
    upstream: dict[str, Any],
    seed: str,
) -> list[dict[str, Any]]:
    """OSV ``affected`` entries for ``seed``, scoped by package name when possible.

    Entries with neither name nor PURL never match a seed, so they cannot
    suppress advisory extract for every component on a multi-seed flaw.
    """
    affected_list = [
        affected
        for affected in (upstream.get("affected") or [])
        if isinstance(affected, dict)
    ]
    if not affected_list:
        return []

    def matches(affected: dict[str, Any]) -> bool:
        names = _affected_package_names(affected)
        if not names:
            return False
        package = affected.get("package")
        ecosystem: str | None = None
        purl: str | None = None
        if isinstance(package, dict):
            raw_eco = package.get("ecosystem")
            if isinstance(raw_eco, str) and raw_eco.strip():
                ecosystem = raw_eco.strip()
            raw_purl = package.get("purl")
            if isinstance(raw_purl, str) and raw_purl.strip():
                purl = raw_purl.strip()
        return any(
            _osv_package_matches(name, seed, ecosystem=ecosystem, purl=purl)
            for name in names
        )

    return [affected for affected in affected_list if matches(affected)]


def _osv_version_ranges(affected_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """ECOSYSTEM/SEMVER range objects from OSV affected entries (GIT skipped)."""
    ranges: list[dict[str, Any]] = []
    for affected in affected_list:
        for version_range in affected.get("ranges") or []:
            if not isinstance(version_range, dict):
                continue
            range_type = str(version_range.get("type") or "").upper()
            if range_type not in _VERSION_RANGE_TYPES:
                continue
            events = version_range.get("events")
            if not isinstance(events, list) or not events:
                continue
            ranges.append({"type": range_type, "events": events})
    return ranges


def _extract_payload(extract: Any) -> dict[str, Any] | None:
    """Dict view of an agent extract model or mapping."""
    if extract is None:
        return None
    if hasattr(extract, "model_dump"):
        payload = extract.model_dump()
    elif isinstance(extract, dict):
        payload = extract
    else:
        return None
    return payload if isinstance(payload, dict) else None


def _ecosystem_ranges_from_extract(
    raw_ranges: Any,
) -> list[dict[str, Any]]:
    """Agent range blocks as ECOSYSTEM events ACE can compare.

    Each introduced→upper-bound interval becomes its own range object so
    ``fixed`` and ``last_affected`` never share one events array. Parallel
    ``introduced: "0"`` + ``fixed`` lines are then rebound so later release
    lines start at the branch point rather than covering earlier fixes.
    Regex stated-fix backfill is not applied here — the reconcile LLM owns
    the final bounds.
    """
    if not isinstance(raw_ranges, list):
        return []
    ranges: list[dict[str, Any]] = []
    for block in raw_ranges:
        block_payload = _extract_payload(block)
        if block_payload is None and isinstance(block, dict):
            block_payload = block
        for events in _ecosystem_event_intervals(block_payload):
            ranges.append({"type": "ECOSYSTEM", "events": events})
    return _rebind_parallel_release_lines(ranges)


def stated_fix_candidate_bounds(advisory_text: str) -> list[str]:
    """Stated-fix version tokens for the reconcile prompt candidate list.

    Parsed from ``before`` / ``prior to`` / ``fixed in`` phrases. Tokens may be
    truncated relative to the advisory (hints only); the reconcile LLM copies
    exact bounds from the text.
    """
    return _stated_fix_versions(advisory_text)


def _stated_fix_versions(advisory_text: str) -> list[str]:
    """Cleaned fix versions from ``before`` / ``prior to`` / ``fixed in`` lists."""
    versions: list[str] = []
    seen: set[str] = set()
    for match in _STATED_FIX_LIST_RE.finditer(advisory_text):
        for token in _STATED_VERSION_TOKEN_RE.findall(match.group(1)):
            cleaned = _clean_version(token)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                versions.append(cleaned)
    return versions


def _fixed_event_versions(ranges: list[dict[str, Any]]) -> set[str]:
    """``fixed`` event tokens already present on extract range objects."""
    have: set[str] = set()
    for block in ranges:
        if not isinstance(block, dict):
            continue
        for event in block.get("events") or []:
            if not isinstance(event, dict):
                continue
            fixed = event.get("fixed")
            if isinstance(fixed, str) and fixed.strip():
                cleaned = _clean_version(fixed)
                if cleaned:
                    have.add(cleaned)
    return have


def _backfill_stated_fix_versions(
    ranges: list[dict[str, Any]],
    advisory_text: str,
) -> list[dict[str, Any]]:
    """Synthesize introduced-0 fixed bands from stated-fix phrases.

    Used only as a missing-extract last resort (empty ``ranges``). Live
    reconcile extracts are not merged with these tokens. Versions come from
    ``before`` / ``prior to`` / ``fixed in`` phrases, including
    ``version(s)`` lists and optional Perl ``_N`` trial suffixes.
    """
    have = _fixed_event_versions(ranges)
    out = list(ranges)
    for fixed in _stated_fix_versions(advisory_text):
        if fixed in have:
            continue
        out.append(
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": fixed}],
            }
        )
        have.add(fixed)
    return out


def _version_sort_key(version: str) -> tuple[int, ...]:
    """Numeric sort key from dotted version components."""
    parts: list[int] = []
    for part in version.split("."):
        match = re.match(r"(\d+)", part)
        parts.append(int(match.group(1)) if match else 0)
    return tuple(parts)


def _release_line_start(previous: str, fixed: str) -> str | None:
    """Branch start for ``fixed`` when it opens a line after ``previous``.

    Returns ``None`` when only the last component differs (same release line,
    patch-only) or the versions cannot be compared as dotted components.
    """
    prev_parts = previous.split(".")
    fix_parts = fixed.split(".")
    if not prev_parts or not fix_parts:
        return None
    limit = min(len(prev_parts), len(fix_parts))
    differ: int | None = None
    for idx in range(limit):
        if _version_sort_key(prev_parts[idx]) != _version_sort_key(fix_parts[idx]):
            differ = idx
            break
    if differ is None:
        if len(prev_parts) == len(fix_parts):
            return None
        differ = limit
    if differ >= len(fix_parts) - 1:
        return None
    start = list(fix_parts)
    for idx in range(differ + 1, len(start)):
        start[idx] = "0"
    return ".".join(start)


def _rebind_parallel_release_lines(
    ranges: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Raise later introduced-0 fixed bands to the parallel release-line start.

    When an extract emits several ``introduced: "0"`` + ``fixed`` intervals
    (common when the advisory only lists fix versions), later release lines
    would incorrectly cover versions already closed by earlier fixes. Keep the
    lowest fix on ``introduced: "0"``; for each later fix whose first differing
    component is not the last component, set ``introduced`` to that fix with
    trailing components zeroed (``3.1.11.0`` after ``3.0.16.0`` → ``3.1.0.0``;
    ``4.3.0`` after ``4.2.7`` → ``4.3.0``, kept even when start equals fixed).
    Same-line patch pairs and ``last_affected`` / non-zero introduced intervals
    are left unchanged.
    """
    zero_fixed: list[tuple[int, str]] = []
    for idx, block in enumerate(ranges):
        if not isinstance(block, dict):
            continue
        events = block.get("events")
        if not isinstance(events, list) or len(events) != 2:
            continue
        first, second = events[0], events[1]
        if not isinstance(first, dict) or not isinstance(second, dict):
            continue
        if first.get("introduced") != "0":
            continue
        fixed = second.get("fixed")
        if not isinstance(fixed, str) or not fixed.strip():
            continue
        zero_fixed.append((idx, fixed))
    if len(zero_fixed) < 2:
        return ranges

    ordered = sorted(zero_fixed, key=lambda item: _version_sort_key(item[1]))
    out = list(ranges)
    previous_fixed = ordered[0][1]
    for idx, fixed in ordered[1:]:
        start = _release_line_start(previous_fixed, fixed)
        previous_fixed = fixed
        if not start:
            continue
        block = out[idx]
        if not isinstance(block, dict):
            continue
        out[idx] = {
            **block,
            "events": [{"introduced": start}, {"fixed": fixed}],
        }
    return out


def _ecosystem_events(block: dict[str, Any] | None) -> list[dict[str, str]]:
    """Flatten extract events into one-key OSV events (tests / callers).

    Prefer ``_ecosystem_event_intervals`` when building persisted ranges so
    distinct upper-bound types stay in separate range objects.
    """
    events: list[dict[str, str]] = []
    for interval in _ecosystem_event_intervals(block):
        events.extend(interval)
    return events


def _ecosystem_event_intervals(
    block: dict[str, Any] | None,
) -> list[list[dict[str, str]]]:
    """One events list per introduced→upper-bound interval.

    Reject the whole block when a supplied bound is non-blank but invalid
    (for example a commit hash). Synthesize ``introduced: "0"`` only when
    that key is absent or blank and a valid upper bound remains. A trailing
    ``introduced`` with no upper bound is kept as an open-ended interval
    (ACE accepts ``introduced``-only ECOSYSTEM ranges).
    """
    if not block:
        return []
    raw_events = block.get("events")
    if not isinstance(raw_events, list):
        return []
    intervals: list[list[dict[str, str]]] = []
    pending_introduced: str | None = None
    for raw in raw_events:
        event = _extract_payload(raw)
        if event is None and isinstance(raw, dict):
            event = raw
        if not isinstance(event, dict):
            continue
        for key in ("introduced", "fixed", "last_affected"):
            raw_value = event.get(key)
            if not isinstance(raw_value, str) or not raw_value.strip():
                continue
            if _clean_version(raw_value) is None:
                return []
        introduced = _clean_version(event.get("introduced"))
        fixed = _clean_version(event.get("fixed"))
        last_affected = _clean_version(event.get("last_affected"))
        if introduced:
            pending_introduced = introduced
        for key, value in (("fixed", fixed), ("last_affected", last_affected)):
            if not value:
                continue
            lower = pending_introduced if pending_introduced is not None else "0"
            intervals.append([{"introduced": lower}, {key: value}])
            pending_introduced = None
    if pending_introduced is not None:
        intervals.append([{"introduced": pending_introduced}])
    return intervals


def _version_list(raw_versions: Any) -> list[str]:
    """Cleaned version strings from an agent ``versions`` list."""
    if not isinstance(raw_versions, list):
        return []
    versions: list[str] = []
    for version in raw_versions:
        cleaned = _clean_version(version)
        if cleaned and cleaned not in versions:
            versions.append(cleaned)
    return versions


def _clean_version(value: Any) -> str | None:
    """Strip a leading ``v`` and reject blank, digit-less, or commit-hash values."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) > 1 and text[0] in "vV" and text[1].isdigit():
        text = text[1:]
    if not text or _is_commit_hash(text):
        return None
    if not any(ch.isdigit() for ch in text):
        return None
    return text


def _is_commit_hash(value: str) -> bool:
    """True for hex commit-like tokens, not dotted or numeric versions."""
    return bool(_COMMIT_HASH_RE.fullmatch(value) and re.search(r"[a-fA-F]", value))


def _osv_package_name(affected: dict[str, Any]) -> str | None:
    """Package name (or PURL path) from one OSV affected entry."""
    package = affected.get("package")
    if not isinstance(package, dict):
        return None
    name = package.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return _osv_purl_path(package.get("purl"))


def _osv_purl_path(purl: Any) -> str | None:
    """Path after ``pkg:<type>/``, without version, qualifiers, or subpath.

    Decodes percent-encoding so npm scopes match (``%40angular/...`` →
    ``@angular/...``).
    """
    if not isinstance(purl, str) or "/" not in purl:
        return None
    # pkg:golang/github.com/foo/bar@v1 -> github.com/foo/bar
    # pkg:npm/%40angular/animation -> @angular/animation
    # pkg:maven/com.example/foo@1.0 -> com.example/foo
    path = purl.split("/", 1)[1]
    path = path.split("@", 1)[0]
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = urllib.parse.unquote(path).strip()
    return path or None


def _go_major_suffix(path: str) -> str | None:
    """Terminal ``/vN`` major-version segment, if present."""
    if "/" not in path:
        return None
    tail = path.rsplit("/", 1)[1]
    return tail if re.fullmatch(r"v[0-9]+", tail) else None


def _strip_go_major(path: str) -> str:
    """Drop a terminal ``/vN`` major-version segment from a Go module path."""
    if _go_major_suffix(path) is None:
        return path
    return path.rsplit("/", 1)[0]


def _maven_coords(name: str) -> tuple[str, str] | None:
    """Parse Maven ``group:artifact`` or two-segment ``group/artifact``."""
    if ":" in name:
        group, _, artifact = name.partition(":")
    else:
        parts = name.split("/")
        if len(parts) != 2:
            return None
        group, artifact = parts
        # Require a dotted groupId so Go hosts like github.com/… stay out
        # when they have more than two segments; two-segment dotted hosts
        # (go.mongodb.org/mongo-driver) are also possible Maven GAV paths
        # from PURLs and are disambiguated by comparing both forms below.
        if "." not in group:
            return None
    group = group.strip()
    artifact = artifact.strip()
    if not group or not artifact:
        return None
    return group, artifact


def _osv_is_go_package(
    ecosystem: str | None = None,
    purl: str | None = None,
) -> bool:
    """True when OSV package metadata identifies a Go module."""
    if isinstance(ecosystem, str) and ecosystem.strip().casefold() in {"go", "golang"}:
        return True
    if isinstance(purl, str):
        folded = purl.strip().casefold()
        if folded.startswith(("pkg:golang/", "pkg:go/")):
            return True
    return False


def _osv_package_matches(
    entry_name: str | None,
    row_name: str,
    *,
    ecosystem: str | None = None,
    purl: str | None = None,
) -> bool:
    """True when an OSV package name refers to the same project as ``row_name``.

    Matches exact names, Go ``/vN`` major aliases (bare↔versioned only when
    explicit majors do not conflict), short seeds against a module's final
    segment, and Maven ``group:artifact`` vs ``group/artifact``. Does not
    treat an arbitrary path child (``…/project/plugin``) as the parent
    module, match scoped npm packages to an unscoped namesake, let an npm
    short name cover a Go module path, or treat a missing name as a
    wildcard.
    """
    if not entry_name:
        return False
    folded = entry_name.casefold().rstrip("/")
    row = row_name.casefold().rstrip("/")
    if folded == row:
        return True

    entry_maven = _maven_coords(folded)
    row_maven = _maven_coords(row)
    # Cross-form Maven identity (colon vs slash). Do not match a short
    # artifact-only seed via this path — that is handled below.
    if entry_maven and row_maven and entry_maven == row_maven:
        return True
    if (
        ":" in folded
        and entry_maven
        and (row == f"{entry_maven[0]}/{entry_maven[1]}" or row == entry_maven[1])
    ):
        return True
    if (
        ":" in row
        and row_maven
        and (folded == f"{row_maven[0]}/{row_maven[1]}" or folded == row_maven[1])
    ):
        return True

    entry_major = _go_major_suffix(folded)
    row_major = _go_major_suffix(row)
    if entry_major and row_major and entry_major != row_major:
        return False

    entry_base = _strip_go_major(folded)
    row_base = _strip_go_major(row)
    if entry_base == row_base:
        return True

    # Short seed vs full module path (after stripping /vN). Exclude scoped
    # npm identities from unscoped shorthand matching.
    if (
        "/" not in row
        and not entry_base.startswith("@")
        and (entry_base == row or entry_base.endswith("/" + row))
    ):
        return True
    # Reverse: short OSV name vs longer seed path. Only for Go records so
    # an npm "bridge" cannot suppress extract for example.com/acme/bridge.
    return bool(
        "/" not in folded
        and not row_base.startswith("@")
        and _osv_is_go_package(ecosystem, purl)
        and (row_base == folded or row_base.endswith("/" + folded))
    )


def _affected_package_names(affected: dict[str, Any]) -> list[str]:
    """Candidate identity strings for one OSV affected entry (name + PURL)."""
    package = affected.get("package")
    if not isinstance(package, dict):
        return []
    names: list[str] = []
    name = package.get("name")
    if isinstance(name, str) and name.strip():
        names.append(name.strip())
    purl_path = _osv_purl_path(package.get("purl"))
    if purl_path and purl_path not in names:
        names.append(purl_path)
    return names


def _empty_explanation() -> str:
    return (
        "The flaw has no component names to map, so no downstream catalog "
        "search was run and no downstream names are suggested."
    )


def _kernel_explanation() -> str:
    return (
        "This flaw names a kernel component. Downstream rebuild rules do not "
        "apply to product kernels, so no downstream names are suggested and "
        "no catalog search is recorded for them."
    )


def _catalog_unavailable_explanation(seeds: list[str]) -> str:
    seed_text = ", ".join(seeds)
    return (
        f"Product and community catalog lookups failed for {seed_text}, so "
        "downstream names could not be confirmed. Existing mappings should be "
        "left unchanged until the catalogs respond again."
    )


def _candidate_explanation(
    seeds: list[str], candidates: list[CandidateHit], promiscuous: list[str]
) -> str:
    """Human-readable summary of soft-label keepers after catalog prefetch."""
    seed_text = ", ".join(seeds)
    keepers = [hit.name for hit in candidates if hit.soft_label in _KEEP_LABELS]
    note = ""
    if promiscuous:
        note = (
            " Wide catalog results were narrowed with *{seed}, {seed}*, and "
            "compat-{seed}* because a host exceeded the promiscuous threshold."
        )
    if not keepers:
        return (
            f"No same-project downstream name was confirmed in the product or "
            f"community catalogs for {seed_text}.{note}"
        )
    return (
        f"Catalog candidates for {seed_text} include soft-label keepers "
        f"{', '.join(keepers[:12])}.{note}"
    )


def _explanation(seeds: list[str], rows: list[DownstreamRow]) -> str:
    """Human-readable summary of final downstream rows for one flaw."""
    seed_text = ", ".join(seeds)
    names = ", ".join(row.name for row in rows if row.rhcos is None)
    if not names:
        return (
            f"No same-project downstream name was confirmed in the product or "
            f"community catalogs for {seed_text}. Names that failed the rebuild, "
            "subpackage, or catalog checks were left out."
        )
    return (
        f"Downstream names for {seed_text} were taken from catalog rows and "
        f"Fedora packages on the same upstream project: {names}. Subpackages, "
        "unrelated rebuilds, and unconfirmed names were left out."
    )


# Public helpers used by the agent toolset.
def query_bomq_components(
    name: str,
    *,
    glob: bool = False,
    community: bool = False,
    get_json: Callable[[str], Any] | None = None,
) -> list[dict[str, Any]]:
    """Query one bomq host for component catalog rows."""
    settings = get_settings()
    host = (settings.bomq_community_url if community else settings.bomq_url).rstrip("/")
    if not host:
        return []
    getter = get_json or http_get_json
    hits = _component_rows(getter, host, name, glob=glob or ("*" in name))
    return [
        {
            "name": hit.name,
            "type": hit.type,
            "build_count": hit.build_count,
        }
        for hit in hits
    ]


def _is_rhcos_only(entry: Any) -> bool:
    """True when an entry is an RHCOS companion with no build_type/ecosystem."""
    return (
        getattr(entry, "rhcos", None) is not None
        and not getattr(entry, "build_type", None)
        and not getattr(entry, "ecosystem", None)
    )


def apply_usage_policy(
    entries: list[Any],
    *,
    vulnerable_unit: str,
    caller_role: str,
    runs_vulnerable_code: list[str],
    importer_only: list[str],
    candidates: list[CandidateHit],
    explanation: str,
    confirm_name: Callable[[str], list[CatalogHit]] | None = None,
    entry_factory: Callable[..., Any] | None = None,
    flaw_seeds: list[str] | None = None,
) -> tuple[list[Any], str]:
    """Keep rows that run the buggy code; gate importer-only by build count.

    Tool-confirmed ``runs_vulnerable_code`` names are restored for every
    caller role. Importer build-count drops apply only when ``caller_role``
    is ``product_feature``. RHCOS companions are kept alongside surviving
    RPM rows and never overwrite them in the row map. Rows are identified
    by (casefolded name, kind, value), so a name cataloged in several
    registries keeps one row per ecosystem (uv pypi + cargo, AEGIS-574).
    Restoration is keyed the same way: a partially returned name regains
    only its missing registry rows.
    """
    counts = _build_counts_from_candidates(candidates)
    catalog_by_name: dict[str, list[CatalogHit]] = {}
    display_names: dict[str, str] = {}
    for hit in candidates:
        folded = hit.name.casefold()
        display_names.setdefault(folded, hit.name)
        catalog_by_name.setdefault(folded, []).append(
            CatalogHit(hit.name, hit.type, hit.build_count)
        )

    runs = {name.casefold() for name in runs_vulnerable_code if name.strip()}
    importers = {name.casefold() for name in importer_only if name.strip()}
    factory = entry_factory or _default_manifest_entry
    gate_importers = caller_role == "product_feature"
    flaw_list = [
        seed for seed in (flaw_seeds or []) if isinstance(seed, str) and seed.strip()
    ]
    flaw_folded = {seed.casefold() for seed in flaw_list}

    # Separate RHCOS companions so they cannot overwrite RPM rows by name.
    # Row identity is (casefolded name, kind, value): one name may carry
    # several registry rows (uv on pypi and cargo, AEGIS-574) that must
    # each survive filtering, while exact key duplicates still collapse.
    by_key: dict[tuple[str, str, str], Any] = {}
    rhcos_by_name: dict[str, Any] = {}
    for entry in entries:
        name = getattr(entry, "name", None)
        if not isinstance(name, str) or not name.strip():
            continue
        folded = name.casefold()
        if _is_rhcos_only(entry):
            rhcos_by_name.setdefault(folded, entry)
            continue
        key = _entry_search_key(entry)
        if key is None:
            continue
        by_key.setdefault((folded, key[0], key[1]), entry)

    def name_present(folded: str) -> bool:
        """True when any surviving row key carries this name."""
        return any(key[0] == folded for key in by_key)

    def drop_name(folded: str) -> None:
        """Remove every row key carrying this name."""
        for key in [key for key in by_key if key[0] == folded]:
            del by_key[key]

    def first_entry(folded: str) -> Any | None:
        """First surviving entry for this name, in insertion order."""
        for key, entry in by_key.items():
            if key[0] == folded:
                return entry
        return None

    seed_by_name: dict[str, str] = {}
    for hit in candidates:
        if not hit.seed:
            continue
        if flaw_folded and hit.seed.casefold() not in flaw_folded:
            continue
        seed_by_name.setdefault(hit.name.casefold(), hit.seed)

    def source_for(name: str) -> str | None:
        folded = name.casefold()
        direct = seed_by_name.get(folded)
        if direct and (not flaw_folded or direct.casefold() in flaw_folded):
            return direct
        # Match the restored name against flaw / candidate seeds before
        # inheriting a sole surviving row's source (openssl vs zlib2).
        if flaw_list:
            matched = _flaw_source_for_name(name, flaw_list)
            if matched:
                return matched
        seeds = list(dict.fromkeys(seed_by_name.values()))
        if seeds:
            matched = _best_seed_for_name(name, seeds, set())
            if matched:
                return matched
            # Sole candidate-map seed is only safe when the flaw itself has
            # one component; otherwise an unrelated restored RPM can inherit
            # the only seed that happened to appear in candidates.
            if len(seeds) == 1 and len(flaw_list) <= 1:
                return seeds[0]
        from_entries = [
            seed
            for entry in by_key.values()
            if isinstance((seed := getattr(entry, "source_component", None)), str)
            and seed.strip()
            and (not flaw_folded or seed.casefold() in flaw_folded)
        ]
        unique = list(dict.fromkeys(from_entries))
        if len(unique) == 1 and len(flaw_list) <= 1:
            return unique[0]
        return None

    omitted: list[str] = []
    kept_importers: list[str] = []

    if gate_importers:
        for folded in list(dict.fromkeys(key[0] for key in by_key)):
            count = counts.get(folded)
            if folded in importers:
                if count is not None and count >= IMPORTER_AFFECT_LIMIT:
                    omitted.append(
                        f"{display_names.get(folded, folded)} ({count} builds)"
                    )
                    drop_name(folded)
                    continue
                entry = first_entry(folded)
                kept_importers.append(
                    f"{getattr(entry, 'name', folded)}"
                    f" ({count if count is not None else 'unknown'} builds)"
                )
                continue
            if folded in runs:
                continue
            # High-count name not classified as running the vulnerable code.
            if count is not None and count >= IMPORTER_AFFECT_LIMIT:
                omitted.append(f"{display_names.get(folded, folded)} ({count} builds)")
                drop_name(folded)

    for name in runs_vulnerable_code:
        folded = name.casefold()
        hits = catalog_by_name.get(folded) or []
        if not hits and confirm_name is not None and not name_present(folded):
            hits = confirm_name(name)
            for hit in hits:
                catalog_by_name.setdefault(hit.name.casefold(), []).append(hit)
                if hit.build_count is not None:
                    current = counts.get(hit.name.casefold())
                    if current is None or hit.build_count > current:
                        counts[hit.name.casefold()] = hit.build_count
                display_names.setdefault(hit.name.casefold(), hit.name)
        if not hits:
            continue
        # One restored row per catalog search key (uv pypi + cargo, AEGIS-574).
        # ``setdefault`` keeps existing identities, so a partially returned
        # name regains only its missing registry rows.
        for entry in _manifest_entries_from_hits(
            name,
            hits,
            factory,
            source_component=source_for(name),
        ):
            key = _entry_search_key(entry)
            if key is None:
                continue
            by_key.setdefault((folded, key[0], key[1]), entry)

    if gate_importers:
        for name in importer_only:
            folded = name.casefold()
            if folded in runs:
                continue
            was_present = name_present(folded)
            count = counts.get(folded)
            if not was_present and count is not None and count >= IMPORTER_AFFECT_LIMIT:
                omitted.append(f"{display_names.get(folded, name)} ({count} builds)")
                continue
            hits = catalog_by_name.get(folded) or []
            if not hits:
                continue
            # Restore per search key: a partially present importer name
            # regains its missing registry rows (uv pypi + cargo, AEGIS-574).
            restored_importer = None
            for entry in _manifest_entries_from_hits(
                name,
                hits,
                factory,
                source_component=source_for(name),
            ):
                key = _entry_search_key(entry)
                if key is None:
                    continue
                identity = (folded, key[0], key[1])
                by_key.setdefault(identity, entry)
                if restored_importer is None:
                    restored_importer = by_key[identity]
            if restored_importer is not None and not was_present:
                kept_importers.append(
                    f"{getattr(restored_importer, 'name', name)}"
                    f" ({count if count is not None else 'unknown'} builds)"
                )

    note_parts: list[str] = []
    if omitted:
        note_parts.append(
            "Omitted importer-only catalog names with "
            f"{IMPORTER_AFFECT_LIMIT}+ builds that do not run "
            f"{vulnerable_unit or 'the vulnerable unit'}: {', '.join(omitted)}."
        )
    if kept_importers:
        note_parts.append(
            "Kept importer-only names below the affect limit "
            f"because they only link a shared module: {', '.join(kept_importers)}."
        )
    note = " ".join(note_parts)
    if note and note not in explanation:
        explanation = f"{explanation.rstrip()} {note}".strip() if explanation else note

    # Preserve relative order of surviving original entries, then additions.
    # Re-attach each RHCOS companion after the first surviving row for that
    # name, once per name.
    ordered: list[Any] = []
    seen: set[tuple[str, str, str]] = set()
    companions_done: set[str] = set()

    def append_with_companion(entry: Any) -> None:
        ordered.append(entry)
        name = getattr(entry, "name", None)
        folded = name.casefold() if isinstance(name, str) else ""
        companion = rhcos_by_name.get(folded)
        if companion is not None and folded not in companions_done:
            companions_done.add(folded)
            ordered.append(companion)

    for entry in entries:
        name = getattr(entry, "name", None)
        if not isinstance(name, str):
            continue
        if _is_rhcos_only(entry):
            continue
        folded = name.casefold()
        key = _entry_search_key(entry)
        if key is None:
            continue
        identity = (folded, key[0], key[1])
        if identity in by_key and identity not in seen:
            seen.add(identity)
            append_with_companion(by_key[identity])
    for identity, entry in by_key.items():
        if identity not in seen:
            seen.add(identity)
            append_with_companion(entry)
    return ordered, explanation


def _build_counts_from_candidates(candidates: list[CandidateHit]) -> dict[str, int]:
    """Max bomq build_count per candidate name (casefolded)."""
    counts: dict[str, int] = {}
    for hit in candidates:
        if hit.build_count is None:
            continue
        folded = hit.name.casefold()
        current = counts.get(folded)
        if current is None or hit.build_count > current:
            counts[folded] = hit.build_count
    return counts


def _default_manifest_entry(**kwargs: Any) -> Any:
    from aegis_ai.features.cve.data_models import ManifestComponentEntry

    return ManifestComponentEntry(**kwargs)


def _entry_search_key(entry: Any) -> tuple[str, str] | None:
    """(kind, value) search key set on a manifest entry, or None."""
    build_type = getattr(entry, "build_type", None)
    if isinstance(build_type, str) and build_type:
        return ("build_type", build_type)
    ecosystem = getattr(entry, "ecosystem", None)
    if isinstance(ecosystem, str) and ecosystem:
        return ("ecosystem", ecosystem)
    rhcos = getattr(entry, "rhcos", None)
    if isinstance(rhcos, str) and rhcos:
        return ("rhcos", rhcos)
    return None


def _manifest_entries_from_hits(
    name: str,
    hits: list[CatalogHit],
    factory: Callable[..., Any],
    *,
    source_component: str | None = None,
) -> list[Any]:
    """Build ManifestComponentEntry rows from catalog hits, one per search key.

    A name cataloged in several registries yields several rows
    (uv on pypi and cargo, AEGIS-574); unclassifiable hits yield none.
    """
    if not isinstance(source_component, str) or not source_component.strip():
        return []
    entries: list[Any] = []
    for kind, value in _classify(hits, _is_module_path(name)):
        kwargs: dict[str, Any] = {
            "name": name,
            "source_component": source_component,
        }
        if kind == "build_type":
            kwargs["build_type"] = value
        else:
            kwargs["ecosystem"] = value
        entries.append(factory(**kwargs))
    return entries


def query_anitya_projects(
    name: str,
    *,
    get_json: Callable[[str], Any] | None = None,
) -> list[dict[str, Any]]:
    """Return same-name Anitya projects with Fedora package names."""
    settings = get_settings()
    base = (settings.anitya_url or "").rstrip("/")
    if not base:
        return []
    getter = get_json or http_get_json
    projects = _anitya_projects(getter, base, name)
    result: list[dict[str, Any]] = []
    for project in projects:
        packages = _fedora_packages(getter, base, project.get("id"))
        result.append(
            {
                "id": project.get("id"),
                "name": project.get("name"),
                "backend": project.get("backend"),
                "homepage": project.get("homepage"),
                "fedora_packages": packages,
            }
        )
    return result
