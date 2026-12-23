import logging
import re
from typing import Any

from pydantic import Field
from pydantic_ai import (
    RunContext,
    Tool,
)
from pydantic_ai.toolsets import FunctionToolset

from aegis_ai import get_settings
from aegis_ai.data_models import FlawID, flaw_id_validator
from aegis_ai.features.cve.lib.kernel import is_kernel_component
from aegis_ai.features.data_models import feature_deps
from aegis_ai.toolsets.tools import BaseToolInput, BaseToolOutput
from aegis_ai.toolsets.tools.osidb.osidb_client import (
    OSIDBClient,
    OSIDBFlawNotFoundError,
    OSIDBUnauthorizedError,
)

logger = logging.getLogger(__name__)

client = OSIDBClient()


class OSIDBToolInput(BaseToolInput):
    cve_id: FlawID = Field(
        ...,
        description="Flaw identifier: a CVE ID (e.g. CVE-2025-12345) or an OSIDB flaw UUID.",
    )


class CVE(BaseToolOutput):
    """data model used to retrieve security flaw data from OSIDB"""

    cve_id: FlawID = Field(
        ...,
        description="Flaw identifier: a CVE ID (e.g. CVE-2025-12345) or an OSIDB flaw UUID.",
    )
    cwe_id: str | None = Field(
        default="",
        description="CVE CWE ID",
    )
    impact: str | None = Field(
        default="",
        description="CVE impact",
    )
    title: str = Field(
        default="",
        description="CVE title",
    )
    statement: str | None = Field(
        default="",
        description="CVE statement",
    )
    mitigation: str | None = Field(
        default="",
        description="CVE mitigation",
    )
    comment_zero: str = Field(
        default="",
        description="CVE comment_zero",
    )
    comments: str = Field(
        default="",
        description="all public comments",
    )
    description: str = Field(
        default="",
        description="CVE cve_description",
    )
    components: list = Field(
        default=[],
        description="list of components",
    )
    references: list = Field(
        default=[],
        description="list of references",
    )
    affects: list = Field(
        default=[],
        description="list of affects",
    )
    cvss_scores: list = Field(
        default=[],
        description="list of cvss scores",
    )
    upstream_data: dict | list | None = Field(
        default=None,
        description=(
            "OSV/collector upstream metadata from OSIDB. Usually a list of "
            "records with upstream_purls (SEMVER/ECOSYSTEM ranges)."
        ),
    )


# derived from `CVE.model_fields`, excludes identity and base-class fields
_CVE_DATA_FIELDS = frozenset(CVE.model_fields) - {"cve_id", "status", "error_message"}


def _serialize_upstream_data(raw: Any) -> list[dict[str, Any]] | dict | None:
    """Turn OSIDB flaw.upstream_data into plain JSON for the CVE model/cache."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, list):
        return None
    serialized: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, dict):
            serialized.append(item)
            continue
        to_dict = getattr(item, "to_dict", None)
        if callable(to_dict):
            payload = to_dict()
            if isinstance(payload, dict):
                serialized.append(payload)
    return serialized


def _has_sufficient_static_context(ctx: dict[str, Any]) -> bool:
    """True when *ctx* carries enough data to skip the OSIDB API call."""
    has_title = bool(ctx.get("title"))
    has_description = bool(
        ctx.get("comment_zero") or ctx.get("cve_description") or ctx.get("description")
    )
    return has_title and has_description


def _apply_static_overrides(cve: CVE, ctx: dict[str, Any]) -> CVE:
    """Override *cve* fields with non-empty values from *ctx* (request takes precedence)."""
    overrides: dict[str, Any] = {}
    for field in _CVE_DATA_FIELDS:
        value = ctx.get(field)
        # OSIM sends "cve_description" instead of "description"
        if not value and field == "description":
            value = ctx.get("cve_description")
        if value:
            overrides[field] = value
    if overrides:
        return CVE.model_validate({**cve.model_dump(), **overrides})
    return cve


def _cve_from_static_context(cve_id: FlawID, ctx: dict[str, Any]) -> CVE:
    """Build a CVE from static_context (OSIM-style dict). Maps cve_description -> description."""
    desc = ctx.get("cve_description") or ctx.get("description") or ""
    return CVE(
        cve_id=cve_id,
        title=ctx.get("title") or "",
        cwe_id=ctx.get("cwe_id") or "",
        impact=ctx.get("impact") or "",
        comment_zero=ctx.get("comment_zero") or "",
        comments=ctx.get("comments") or "",
        statement=ctx.get("statement") or "",
        mitigation=ctx.get("mitigation") or "",
        description=desc,
        components=ctx.get("components") or [],
        references=ctx.get("references") or [],
        affects=ctx.get("affects") or [],
        cvss_scores=ctx.get("cvss_scores") or [],
        upstream_data=ctx.get("upstream_data"),
    )


def _strip_component_prefix_from_title(title: str) -> str | None:
    """Strip a leading 'Component: ' from title when building eval input with
    components excluded (SuggestAffectedComponents eval fairness).

    Only strips when the title matches a clear anchored pattern: starts with
    'Token: ' where Token is a simple identifier (alphanumeric, hyphen, underscore).
    Avoids false positives like 'Use-after-free in the Audio/Video: Playback' or
    'Use-after-free in the DOM: Window' where the colon is mid-sentence.

    Returns the stripped title if the pattern matches, else None (no change).
    """
    if not title or ":" not in title:
        return None
    # Anchored pattern: ^Token: Rest where Token has no spaces/slashes/colons
    m = re.match(r"^([a-zA-Z0-9_-]+):\s+(.+)$", title.strip())
    if not m:
        return None
    rest = m.group(2).strip()
    if not rest or len(m.group(1)) > 50:
        return None
    return rest


def cve_exclude_fields(
    cve: CVE,
    exclude_fields: list[str],
    *,
    strip_component_prefix_for_osidb_cache: bool = False,
):
    """return a CVE object with data removed in fields specified by exclude_fields"""
    # "cve_description" is used in OSIM, "description" is used in OSIDB
    fields_to_exclude = {
        field.replace("cve_description", "description") for field in exclude_fields
    }

    # create a local copy so that we can change the CVE object
    cve = cve.model_copy()
    if "all_cvss_scores" in fields_to_exclude:
        cve.cvss_scores = []
    elif "rh_cvss_score" in fields_to_exclude:
        # exclude RH-provided CVSS
        cve.cvss_scores = [cvss for cvss in cve.cvss_scores if cvss["issuer"] != "RH"]

    # When building eval input from osidb_cache with components excluded (SuggestAffectedComponents
    # eval fairness), strip the leading "Component: " from title so the model infers from description.
    if (
        strip_component_prefix_for_osidb_cache
        and "components" in fields_to_exclude
        and cve.title
    ):
        stripped = _strip_component_prefix_from_title(cve.title)
        if stripped is not None:
            cve = cve.model_copy(update={"title": stripped})

    # finally remove all fields listed in fields_to_exclude
    filtered_dump = cve.model_dump(exclude=fields_to_exclude)
    return CVE(**filtered_dump)


async def cve_retrieve(cve_id: FlawID) -> CVE:
    logger.info(f"[osidb_tool] retrieving {cve_id} from osidb")
    validated_cve_id = flaw_id_validator.validate_python(cve_id)

    try:
        # Retrieval of embargoed flaws is disabled by default, to enable set env var `AEGIS_OSIDB_RETRIEVE_EMBARGOED`
        flaw = await client.get_flaw_data(
            validated_cve_id, get_settings().osidb_retrieve_embargoed
        )

        # This logic is about default constraining LLM access to embargo information ... for additional programmatic safety, user acl always
        # dictates if a user has access or not.
        if not get_settings().osidb_retrieve_embargoed and flaw.embargoed:
            logger.info(
                f"[osidb_tool] retrieved {validated_cve_id} from osidb but it is under embargo and AEGIS_OSIDB_RETRIEVE_EMBARGOED is set 'false'."
            )
            raise ValueError(f"Could not retrieve {cve_id}")

        logger.info(f"[osidb_tool] {validated_cve_id}: {flaw.title}")
        comments = ""
        for i, comment in enumerate(flaw.comments):
            if i >= 15:  # FIXME: remove limit of 15 comments
                break
            if not comment.is_private:
                comments += str(comment.text) + " "
        affects = []
        for affect in flaw.affects:
            affects.append(
                {
                    "affected": affect.affectedness,
                    "ps_module": affect.ps_module,
                    "ps_update_stream": affect.ps_update_stream,
                    "ps_product": affect.ps_product,
                    "ps_component": affect.ps_component,
                    "purl": affect.purl,
                    "impact": affect.impact,
                    "not_affected_justification": affect.not_affected_justification,
                    "delegated_not_affected_justification": affect.delegated_not_affected_justification,
                }
            )
        references = []
        for reference in flaw.references:
            if hasattr(reference, "url") and reference.url:
                references.append(
                    {
                        "url": reference.url,
                    }
                )

        cvss_scores = [
            {
                "issuer": score.issuer,
                "vector": score.vector,
            }
            for score in flaw.cvss_scores
        ]

        return CVE(
            cve_id=flaw.cve_id or cve_id,
            title=flaw.title,
            cwe_id=flaw.cwe_id,
            impact=flaw.impact,
            comment_zero=flaw.comment_zero,
            comments=f"{comments}",
            statement=flaw.statement,
            mitigation=flaw.mitigation,
            description=flaw.cve_description,
            components=flaw.components,
            references=references,
            affects=affects,
            cvss_scores=cvss_scores,
            upstream_data=_serialize_upstream_data(
                getattr(flaw, "upstream_data", None)
            ),
        )
    except OSIDBFlawNotFoundError:
        raise
    except OSIDBUnauthorizedError:
        raise
    except Exception as e:
        logger.error(
            f"We encountered an error during OSIDB retrieval of {validated_cve_id}: {e}"
        )
        raise ValueError(f"Could not retrieve {cve_id} {e}")


@Tool
async def flaw_tool(ctx: RunContext[feature_deps], input: OSIDBToolInput) -> CVE:
    """
    Searches OSIDB by cve_id performing a lookup on CVE entity in OSIDB and returns structured information about it.

    Args:
        ctx: The RunContext provided by the Pydantic-AI agent, containing dependencies.
        cve_lookup_input: An object containing validated CVE ID (ex. CVE-2024-30941).

    Returns:
        CVE: A Pydantic model containing the CVE entity's cve_id, title, description, severity or an error message.
    """
    logger.debug(input.cve_id)

    deps = ctx.deps
    if deps.cve_id is not None and str(input.cve_id) != deps.cve_id:
        logger.info(
            f"osidb_flaw_tool: rejecting lookup for {input.cve_id} "
            f"(expected {deps.cve_id})"
        )
        return CVE(
            cve_id=input.cve_id,
            title=f"Lookup for {input.cve_id} is not permitted — only {deps.cve_id} is being analyzed",
            description="",
        )

    try:
        static_ctx = getattr(ctx.deps, "static_context", None)
        if (
            static_ctx
            and isinstance(static_ctx, dict)
            and _has_sufficient_static_context(static_ctx)
        ):
            cve = _cve_from_static_context(input.cve_id, static_ctx)
            logger.info(
                f"[osidb_tool] Using static context for {input.cve_id} (skipping OSIDB)"
            )
        elif static_ctx and isinstance(static_ctx, dict):
            # Insufficient context — fetch from OSIDB, then let request-provided
            # fields take precedence over the OSIDB data.
            cve = await cve_retrieve(input.cve_id)
            cve = _apply_static_overrides(cve, static_ctx)
            logger.info(
                f"[osidb_tool] Enriched OSIDB data for {input.cve_id} with static context overrides"
            )
        else:
            cve = await cve_retrieve(input.cve_id)
    except OSIDBFlawNotFoundError:
        logger.info(f"Flaw {input.cve_id} not found in OSIDB, returning empty CVE")
        return CVE(
            cve_id=input.cve_id,
            title=f"Flaw {input.cve_id} was not found in OSIDB",
            description="",
        )

    if is_kernel_component(cve.components):
        ctx.deps.is_kernel_cve = True

    if ctx.deps.allowed_reference_urls is None and cve.references:
        ctx.deps.allowed_reference_urls = {
            ref["url"]
            for ref in cve.references
            if isinstance(ref, dict) and ref.get("url")
        }

    # exclude CVE fields according to feature_deps
    exclude = ctx.deps.exclude_osidb_fields + ctx.deps.extra_exclude_osidb_fields
    return cve_exclude_fields(cve, exclude)


@Tool
async def component_count_tool(
    ctx: RunContext[feature_deps], component_name: str
) -> Any:
    """
    Searches OSIDB by component_name returning count of CVE flaws related to given component.

    Args:
        ctx: The RunContext provided by the Pydantic-AI agent, containing dependencies.
        component_name: An object containing component_name (ex. curl).

    Returns:
        An integer flaw count, or 0 when OSIDB authorization fails.
    """
    logger.debug(component_name)
    try:
        return await client.count_component_flaws(
            component_name, include_embargoed=get_settings().osidb_retrieve_embargoed
        )
    except OSIDBUnauthorizedError:
        logger.warning(
            f"[component_count_tool] OSIDB unauthorized when counting flaws for '{component_name}'"
        )
        return 0


# Maximum flaws to return from component_flaw_tool to avoid unbounded memory use.
_COMPONENT_FLAW_LIMIT = 100


@Tool
async def component_flaw_tool(
    ctx: RunContext[feature_deps],
    component_name: str,
    limit: int = _COMPONENT_FLAW_LIMIT,
) -> Any:
    """
    Searches OSIDB by component_name returning CVE flaws related to given component.

    Args:
        ctx: The RunContext provided by the Pydantic-AI agent, containing dependencies.
        component_name: An object containing component_name (ex. curl).
        limit: Maximum number of flaws to return (default 100). Prevents unbounded memory use for large components.

    Returns:
        A list of flaw-like objects (cve_id, title, description, etc.) up to `limit` items.
    """
    logger.debug(component_name)
    try:
        flaws = []
        async for flaw in client.list_component_flaws(
            component_name,
            limit=limit,
            include_embargoed=get_settings().osidb_retrieve_embargoed,
        ):
            flaws.append(flaw.to_dict())
        return flaws
    except OSIDBUnauthorizedError:
        logger.warning(
            f"[component_flaw_tool] OSIDB unauthorized when listing flaws for '{component_name}'"
        )
        return []


_core_toolset: FunctionToolset[feature_deps] = FunctionToolset(
    tools=[flaw_tool],
)
osidb_toolset = _core_toolset.prefixed("osidb")

_component_toolset: FunctionToolset[feature_deps] = FunctionToolset(
    tools=[component_count_tool, component_flaw_tool],
)
osidb_component_toolset = _component_toolset.prefixed("osidb")
