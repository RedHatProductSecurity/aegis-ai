import asyncio
import logging
import time
from typing import Any

import aegis_ai.toolsets.tools.osidb as osidb_tool
from aegis_ai import get_settings
from aegis_ai.data_models import FlawID
from aegis_ai.features import Feature
from aegis_ai.features.cve.data_models import SuggestAffectedPackagesModel
from aegis_ai.features.cve.lib.input_builder import _build_cve_input
from aegis_ai.features.data_models import feature_deps
from aegis_ai.prompt import AegisPrompt

logger = logging.getLogger(__name__)


class SuggestAffectedPackages(Feature):
    """LLM-driven suggestion of source RPM package affectedness."""

    async def exec(self, cve_id: FlawID, static_context: Any = None):
        # Track tools invoked outside the LLM tool-call loop so they
        # appear in ``tools_used`` even though pydantic-ai won't see them.
        """Suggest which packaged NVRs are affected by a flaw."""
        pre_invoked_tools: list[str] = []

        # Resolve affects data for pre-computation of binary RPMs.
        if isinstance(static_context, dict) and isinstance(
            static_context.get("affects"), list
        ):
            affects = static_context["affects"]
        elif self.agent.name == "RHFeatureAgent":
            cve_data = await osidb_tool.cve_retrieve(cve_id)
            affects = cve_data.affects
            retrieved_context = cve_data.model_dump()
            if isinstance(static_context, dict) and "steering_notes" in static_context:
                retrieved_context["steering_notes"] = static_context["steering_notes"]
            static_context = retrieved_context
            pre_invoked_tools.append("osidb_tool")
        else:
            affects = []

        # Pre-compute binary RPMs (deduplicated by unique package+stream)
        # so the LLM reads them from context instead of making per-affect
        # tool calls that would time out on CVEs with many streams.
        if get_settings().use_build_system_tool and affects:
            if await self._enrich_affects_with_binary_rpms(affects):
                pre_invoked_tools.append("list_binary_rpms")
            if isinstance(static_context, dict):
                static_context["affects"] = affects

        # Only use static_context for deps when it contains affects data;
        # otherwise let the OSIDB tool fetch the full flaw record.
        deps_context = (
            static_context
            if isinstance(static_context, dict)
            and isinstance(static_context.get("affects"), list)
            else None
        )
        exclude: list[str] = []
        deps = feature_deps(
            cve_id=str(cve_id),
            exclude_osidb_fields=exclude,
            static_context=deps_context,
        )
        prompt = AegisPrompt(
            user_instruction=(
                "Analyze the CVE and its OSIDB affects data (including PURLs and "
                "product streams) to determine which source RPM packages are affected "
                "by the vulnerability. Use the OSIDB tool to retrieve flaw data."
            ),
            goals="""\
- For each affect entry with a PURL, determine whether the source RPM package is affected by the specific vulnerability described in the CVE.
- Produce a per-package affectedness suggestion with rationale.
- For affected packages with binary RPM data, produce per-binary affectedness assessments in affected_binaries, with optional subcomponent_hint for sub-binary granularity (e.g., a specific kernel module, an HTTP handler within a library).
- Signal low data_quality when the CVE description or affects data is insufficient for confident analysis.
- Provide an overall explanation summarizing the affectedness analysis.
""",
            rules="""\
- Use the osidb_tool with the provided cve_id to retrieve CVE flaw data, including affects with PURLs.
- The affects array is valid in PRE_SECONDARY_ASSESSMENT and later flaw states. In earlier states, the array can be empty or incomplete — this does NOT mean no packages are affected, only that the data is not yet available.
- If the affects array is empty or appears incomplete (e.g., flaw is in an early state like NEW or TRIAGE), set low data_quality and explain that affects data is not yet available.
- If affect entries exist but have null or missing PURLs, treat this as incomplete data — the affected source RPM packages cannot be determined without PURLs. Set low confidence and data_quality, and explain that PURL data is not available.
- Analyze CVE description, references, patches, and comments to understand the technical scope of the vulnerability.
- For each source RPM package identified by PURL in the affects list:
  - Determine whether the package contains the vulnerable code or functionality.
  - Consider the ps_update_stream context — different streams may have different codebases.
  - Provide a concise per-package explanation.
- Use github MCP tool to inspect commit diffs or repository structure when reference URLs are available.
- Each affect entry may include a binary_rpms field listing the binary RPM subpackages produced by that source package in the given stream. If binary_rpms is not present for an affect and you need this information, you may call list_binary_rpms_tool with the package name and ps_update_stream. If an affect entry has binary_rpms_not_found set to true, no build was found for that package/stream combination — do not call list_binary_rpms_tool for it again.
- When binary RPM names are available (from binary_rpms or list_binary_rpms_tool), populate affected_binaries with one BinaryAffectednessEntry per binary RPM. For each binary, set affected to whether the vulnerability impacts that specific binary, and provide a concise one-sentence explanation.
- Use subcomponent_hint on a BinaryAffectednessEntry when the affected component is more specific than the binary itself (e.g., 'XFS kernel module', 'HTTP/2 handler'). Do not use it to list individual source files.
- When binary RPM data is not available, leave affected_binaries empty. The package-level explanation should still describe which sub-components are affected when known.
- The affected field in each AffectedPackageEntry reflects YOUR analysis of whether the package is affected by the vulnerability, considering the technical context.
- Set confidence based on how much technical evidence is available to support your determination.
- Output format: affected_packages (list of AffectedPackageEntry), explanation (string), data_quality, confidence.
""",
            context=_build_cve_input(cve_id, static_context, exclude),
            output_schema=SuggestAffectedPackagesModel.model_json_schema(),
        )

        from aegis_ai.toolsets import build_system_toolset

        result = await self.guarded_run(
            prompt,
            deps=deps,
            output_type=SuggestAffectedPackagesModel,
            toolsets=[build_system_toolset],
        )

        for tool_name in pre_invoked_tools:
            if tool_name not in result.output.tools_used:
                result.output.tools_used.append(tool_name)

        if isinstance(static_context, dict) and isinstance(
            static_context.get("affects"), list
        ):
            self._reattach_build_nvr(result.output, static_context["affects"])

        return result

    @staticmethod
    def _reattach_build_nvr(
        output: SuggestAffectedPackagesModel, affects: list
    ) -> None:
        """Stamp build_nvr deterministically from enriched affects data.

        The LLM may omit or alter build_nvr, so we overwrite it from the
        authoritative enrichment data keyed by (purl, ps_update_stream).
        """
        nvr_map: dict[tuple[str, str], str] = {}
        for a in affects:
            if not isinstance(a, dict):
                continue
            purl = a.get("purl")
            stream = a.get("ps_update_stream")
            nvr = a.get("build_nvr")
            if purl and stream and nvr:
                nvr_map[(purl, stream)] = nvr

        for pkg in output.affected_packages:
            key = (pkg.purl, pkg.ps_update_stream)
            nvr = nvr_map.get(key)
            if nvr is not None:
                pkg.build_nvr = nvr

    @staticmethod
    async def _enrich_affects_with_binary_rpms(affects: list) -> bool:
        """Pre-compute binary RPMs for unique (package, stream) pairs.

        Successful lookups inject a ``binary_rpms`` list into the affect
        dict.  Completed ``not_found`` lookups set ``binary_rpms_not_found``
        to ``True`` so the LLM prompt skips them.  Retryable errors leave
        no marker, keeping the tool-call path open.

        Returns True if at least one lookup was attempted.
        """
        from collections import defaultdict

        from packageurl import PackageURL

        from aegis_ai.toolsets.tools.build_system import (
            ENRICHMENT_TIMEOUT_SECS,
            _lookup_binary_rpms_batch,
        )

        pkg_streams: dict[str, list[str]] = defaultdict(list)
        for a in affects:
            if not isinstance(a, dict):
                continue
            purl_str = a.get("purl")
            stream = a.get("ps_update_stream")
            if purl_str and stream:
                try:
                    pkg_name = PackageURL.from_string(purl_str).name
                except ValueError:
                    continue
                if stream not in pkg_streams[pkg_name]:
                    pkg_streams[pkg_name].append(stream)

        if not pkg_streams:
            return False

        total_pairs = sum(len(s) for s in pkg_streams.values())
        logger.info(
            "[list_binary_rpms] looking up %d unique (package, stream) pairs "
            "(%d packages) from %d affects",
            total_pairs,
            len(pkg_streams),
            len(affects),
        )

        _NOT_FOUND: list[str] = []

        _LookupResult = tuple[list[str] | None, str | None]

        deadline = time.monotonic() + ENRICHMENT_TIMEOUT_SECS

        async def _lookup_package(
            pkg: str, streams: list[str]
        ) -> list[tuple[tuple[str, str], _LookupResult]]:
            """Batch-resolve all streams for one package."""
            try:
                batch = await asyncio.to_thread(
                    _lookup_binary_rpms_batch, pkg, streams, deadline=deadline
                )
            except Exception:
                logger.exception("[list_binary_rpms] %s unexpected error", pkg)
                return [((pkg, s), (None, None)) for s in streams]

            mapped: list[tuple[tuple[str, str], _LookupResult]] = []
            for result in batch:
                key = (result.package, result.ps_update_stream)
                if result.status == "success":
                    logger.info(
                        "[list_binary_rpms] %s/%s -> %d binary RPMs",
                        result.package,
                        result.ps_update_stream,
                        len(result.binary_rpms),
                    )
                    mapped.append((key, (result.binary_rpms, result.build_nvr)))
                elif result.status == "not_found":
                    mapped.append((key, (_NOT_FOUND, None)))
                else:
                    logger.warning(
                        "[list_binary_rpms] %s/%s failed: %s",
                        result.package,
                        result.ps_update_stream,
                        result.error_message,
                    )
                    mapped.append((key, (None, None)))
            return mapped

        batch_results = await asyncio.gather(
            *[_lookup_package(pkg, streams) for pkg, streams in pkg_streams.items()]
        )

        rpm_cache: dict[tuple[str, str], _LookupResult] = {
            k: lr for batch in batch_results for k, lr in batch
        }

        _ENRICHMENT_KEYS = ("binary_rpms", "binary_rpms_not_found", "build_nvr")

        enriched = 0
        for a in affects:
            if not isinstance(a, dict):
                continue
            purl_str = a.get("purl")
            stream = a.get("ps_update_stream")
            if not purl_str or not stream:
                continue
            try:
                pkg_name = PackageURL.from_string(purl_str).name
            except ValueError:
                continue
            key = (pkg_name, stream)
            rpms, build_nvr = rpm_cache.get(key, (None, None))
            if rpms is None:
                continue
            for ek in _ENRICHMENT_KEYS:
                a.pop(ek, None)
            if rpms is _NOT_FOUND:
                a["binary_rpms_not_found"] = True
            else:
                a["binary_rpms"] = rpms
                if build_nvr:
                    a["build_nvr"] = build_nvr
            enriched += 1

        logger.info("[list_binary_rpms] enriched %d/%d affects", enriched, len(affects))
        return bool(pkg_streams)
