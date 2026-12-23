import logging
from typing import Any

from aegis_ai.data_models import FlawID
from aegis_ai.features import Feature
from aegis_ai.features.cve.data_models import SuggestCWEModel
from aegis_ai.features.cve.lib.input_builder import _build_cve_input
from aegis_ai.features.data_models import feature_deps
from aegis_ai.prompt import AegisPrompt
from aegis_ai.toolsets.tools.cwe import cwe_manager

logger = logging.getLogger(__name__)


class SuggestCWE(Feature):
    """Based on current CVE information and context assert CWE(s)."""

    async def exec(
        self,
        cve_id: FlawID,
        static_context: Any = None,
        *,
        extra_exclude_osidb_fields: list[str] | None = None,
    ):
        """Suggest CWE identifiers for a CVE from available flaw context."""
        exclude = ["cwe_id"]
        deps = feature_deps(
            cve_id=str(cve_id),
            exclude_osidb_fields=exclude,
            static_context=static_context,
            extra_exclude_osidb_fields=extra_exclude_osidb_fields or [],
        )

        prompt = AegisPrompt(
            user_instruction="From the CVE JSON, identify the most specific CWE that matches the directly exploitable software weakness. Ignore any pre-labeled CWE.",
            goals="""
                - Prefer the most specific CWE over broad parents.
                - Prefer the directly observable/exploitable weakness over abstract root causes. For example, if a missing return-value check leads to a NULL pointer dereference, prefer CWE-476 (NULL Pointer Dereference) over CWE-252 (Unchecked Return Value).
                - Distinguish between similar-sounding weaknesses. For example, a NULL pointer dereference (CWE-476) is not the same as an uninitialized pointer dereference (CWE-824). Match the CWE to the actual weakness described, not to a superficially similar one.
                - For use-after-free vulnerabilities, prefer CWE-825 (Expired Pointer Dereference) — it covers accessing memory through a pointer after the referenced memory has been freed or released.
                - Return a short explanation and confidence.
            """,
            rules="""
                - Retrieve and summarise additional context strictly from vulnerability reference URLs and CWE tool outputs.
                    - Prefer mitre_cwe tools (retrieve_allowed_cwe_ids, search_cwes, retrieve_cwes) for CWE selection and definitions.
                    - Use github mcp tool to resolve vulnerability reference URLs if present.
                    - Do NOT call external_references_tool — it returns bulk content that is not needed for CWE classification.
                    - Avoid using general-purpose web search or encyclopedic tools for CWE selection unless references are insufficient.
                - Identify set of candidate CWEs - always use the mitre cwe tool retrieve_allowed_cwe_ids to filter candidate CWE list.
                    - Analyze vulnerability, identify CWE that matches root cause of weakness, being careful about memory management and buffer overflows.
                    - When the description or commit message describes a fix (adding a reset, cleanup, or NULL assignment), reason backward to the underlying weakness — what goes wrong when the fix is absent. For example, if the fix prevents use of stale, freed, or dangling memory/pointers/contexts, search for "use-after-free" and "expired pointer dereference".
                    - Perform search using mitre cwe tool cwe_searches to identify candidate CWEs (perform cwe_searches with 2-3 different queries).
                - Use mitre cwe retrieve_cwes tool to get additional information on candidate CWEs.
                - Select the top 2-3 most applicable CWEs (preference on applicability and higher similarity score) from the final set of candidate CWEs.
                - The final list of suggested CWEs should be ranked from most to least applicable to the vulnerability. For example, the first item in the array should be the most applicable CWE based on entire vulnerability analysis.
                Output should include:
                - cwe: Return ordered list of top 2–3 applicable CWE IDs (ex. ["CWE-94"])
                - explanation: 1–2 sentences connecting CVE details to the CWE.
                - confidence: [0.00..1.00].
            """,
            context=_build_cve_input(
                cve_id, static_context, exclude + (extra_exclude_osidb_fields or [])
            ),
            output_schema=SuggestCWEModel.model_json_schema(),
        )

        run_kwargs: dict = {"deps": deps, "output_type": SuggestCWEModel}
        result = await self.guarded_run(prompt, **run_kwargs)
        # Post-process: filter out any disallowed CWE IDs (guardrail in case LLM misses rules)
        await cwe_manager.initialize()
        allowed_cwe_ids = set(cwe_manager.get_allowed_cwe_ids())
        suggested_cwes = result.output.cwe
        filtered_out = [cwe for cwe in suggested_cwes if cwe not in allowed_cwe_ids]
        if filtered_out:
            logger.warning(
                f"{self.__class__.__name__}({cve_id}): filtering out disallowed CWE IDs: {filtered_out}"
            )
            result.output.cwe = [
                cwe for cwe in suggested_cwes if cwe in allowed_cwe_ids
            ]
        return result
