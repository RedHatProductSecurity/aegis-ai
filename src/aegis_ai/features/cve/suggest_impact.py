import asyncio
import logging
from typing import Any

import cvss

import aegis_ai.toolsets.tools.osidb as osidb_tool
from aegis_ai import get_settings
from aegis_ai.data_models import CVEID
from aegis_ai.features import Feature
from aegis_ai.features.cve.data_models import (
    CVEFeatureInput,
    RevisedExplanationModel,
    SuggestImpactModel,
)
from aegis_ai.features.cve.lib.impact_mappings import SEVERITY_ORDER, score_to_band
from aegis_ai.features.cve.lib.input_builder import _build_cve_input
from aegis_ai.features.cve.lib.kernel import (
    RULES_KERNEL_ADDENDUM,
    check_kernel_output,
    is_kernel_component,
)
from aegis_ai.features.data_models import feature_deps
from aegis_ai.prompt import AegisPrompt

logger = logging.getLogger(__name__)


class SuggestImpact(Feature):
    """Based on current CVE information and context assert an aggregated impact."""

    @staticmethod
    def post_process_cvss(output, call_str):
        # read the suggested cvss3_score
        """Reconcile suggested CVSS score with the parsed vector score."""
        try:
            cvss3_score = float(output.cvss3_score)
        except ValueError:
            cvss3_score = float("nan")

        # compute CVSS3 score from the suggested cvss3_vector
        try:
            cvss3_score_by_vector = cvss.CVSS3(output.cvss3_vector).scores()[0]
        except Exception:
            cvss3_score_by_vector = float("nan")

        if cvss3_score == cvss3_score_by_vector:
            # already consistent
            return

        logger.info(
            f"{call_str}: adjusting cvss3_score to match cvss3_vector: {cvss3_score} -> {cvss3_score_by_vector}"
        )
        output.cvss3_score = f"{cvss3_score_by_vector}"

    _RULES_BASE = """
                - Use `steering_notes` only as internal guidance. Do not quote or paraphrase it in the explanation.
                - Output format (must follow exactly):
                    - cvss3_vector: "CVSS:3.1/AV:X/AC:X/PR:X/UI:X/S:X/C:X/I:X/A:X"
                      where AV in [N,A,L,P], AC in [L,H], PR in [N,L,H], UI in [N,R], S in [U,C], C/I/A in [N,L,H].
                    - cvss3_score: numeric string matching the vector (we will verify and adjust if needed).
                    - impact: Critical/Important/Moderate/Low based on the score.
                      CRITICAL (CVSS > 9.0) is exceptionally rare in Red Hat's taxonomy (< 2% of all CVEs). It requires unauthenticated remote exploitation (AV:N/AC:L/PR:N/UI:N) with broad impact across at least two of C:H, I:H, A:H affecting user data. When uncertain between CRITICAL and IMPORTANT, choose IMPORTANT.
                - Metric selection guide:
                    - AV: N if reachable over network from off-host; A if same subnet/Bluetooth/802.11 link-limited; L if requires local account/session/CLI/local IPC; P if requires physical access.
                    - AC: H if requires uncommon configuration, precise timing/race, multiple conditions, or lengthy preparation; else L.
                    - PR: N if no prior auth; L if basic/local user privileges are enough; H if admin/root/high-privileges are required to trigger.
                    - Linux capabilities: Treat required CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_MODULE, and similar admin-class capabilities as strong evidence for PR:H when the vulnerable operation cannot be triggered without them.
                    - Kernel attack surface: Mounting filesystems (mount(2)), loading filesystem or network driver modules, configuring interfaces or traffic classes, or privileged ioctls usually implies PR:H unless the advisory clearly shows exploitation by an unprivileged user without those capabilities (e.g. unprivileged user namespaces with a specific exposed entry point).
                    - UI: R if victim must click/open/provide content; else N.
                    - S: C only when exploitation changes scope between security authorities (e.g. container/guest escape to host, crossing VM or user-namespace boundary per CVSS definition). Do not choose S:C merely because the kernel is involved or because other processes exist on the system; many local kernel bugs remain S:U.
                    - CIA: Set each based on realistic consequences: use A for availability-only DoS; use C/I when plausible user-visible confidentiality or integrity impact exists. For internal kernel object lifetime/corruption with no direct user data read/write, prefer C:N/I:N or low scores unless a credible path to disclosure or controlled modification of user data is described.
                    - Linux networking internals (tc, qdisc, net_sched, classifiers, queue discipline): flaws confined to internal queue/scheduling/state or buffer accounting for traffic shaping usually do not read or forge application payload data. Prefer C:N and I:N unless the advisory describes a concrete cross-boundary or user-data effect (e.g. leaking packet contents or socket buffers to userspace, forging another user's traffic, container-to-host data leak). Do not set C:H or I:H from generic "memory corruption" or "undefined behavior" alone; if you output C:H or I:H, the explanation must spell out that user-data impact path in one sentence.
                    - SSRF / server-side request forgery / path traversal through proxies or datasource plugins: S: Usually S:U — the attacker operates within the vulnerable application's security authority even when reaching backend services. Reserve S:C for cases where the SSRF crosses a container, VM, or sandbox boundary. CIA: Score each metric based on what the advisory concretely demonstrates, not theoretical worst-case extrapolation. "Could potentially reach internal endpoints" alone does not justify C:H, I:H, or A:H. If the advisory does not demonstrate credential disclosure, use C:N or C:L. If it describes limited state-changing actions (e.g., cache flush), use I:L rather than I:H. If disruption is recoverable or partial, use A:L rather than A:H.
                - Consider Red Hat hardening defaults (SELinux enforcing, least privilege) only to inform AC and S, not AV.
                - After calling osidb_flaw_tool, you MUST pass the flaw's reference URLs to external_references_tool to retrieve upstream CVSS vectors, security advisories, and commit details. This is critical for accurate scoring.
                - Use github mcp and web search tools for additional context if needed.
                - If cisa_kev_tool is available, check for known exploits.
                - Data quality:
                    - Set data_quality to reflect how much actionable technical detail the input (comment_zero / CVE description) provides for CVSS scoring.
                    - Reserve 0.9–1.0 only when the input spells out attack vector, privileges, user interaction, scope, and concrete CIA consequences.
                    - Use 0.6–0.8 when the input gives a general idea of the flaw but omits some metrics-relevant detail (e.g., no exploitation path, unclear privilege requirements).
                    - Use 0.3–0.5 when the input is vague, merely names a vulnerability class, or lacks technical context.
                    - Use below 0.3 when the input is essentially empty or uninformative.
                - Confidence:
                    - Set confidence to reflect how reliable the overall suggestion is. Be conservative.
                    - Reserve 0.9–1.0 only when input data is unambiguous and you are near-certain about the vector, score, and impact.
                    - Use 0.6–0.8 when most metrics are clear but one or two require assumptions (e.g., unclear scope or privilege level).
                    - Use 0.3–0.5 when significant guesswork is involved due to sparse or ambiguous input.
                    - Use below 0.3 when the suggestion is largely speculative.
                - Mozilla/Firefox/Thunderbird CVEs with sparse input (e.g. "Undefined behavior in X component"):
                    - The comment_zero is often just one generic sentence. Use external_references_tool to fetch the Mozilla security advisory — it contains an explicit impact label per CVE.
                    - Map Mozilla's impact labels to Red Hat severity: critical → Critical, high → Important, moderate → Moderate, low → Low.
                    - When the comment_zero is vague and Mozilla's advisory provides an impact label, treat that label as the primary impact signal and construct a CVSS vector whose score falls within the matching band (Critical > 9.0, Important 7.1–9.0, Moderate 4.0–7.0, Low 0.1–3.9). This ensures the impact is not overridden by post-processing reconciliation.
                    - For these sparse-input CVEs, set data_quality to 0.3–0.5 and confidence to 0.3–0.5 to reflect the limited technical detail available.
                - Explanation must match the vector (mandatory):
                    - Do not write that exploitation requires admin capabilities, mount privileges, or privileged syscalls and output PR:L; use PR:H when those are required to trigger the flaw.
                    - If you revise the narrative and it implies stricter privileges than your draft vector, update PR in the vector before finalizing.
                - Output
                    - Provide the vector and score first, then impact, then a concise explanation with metric-by-metric rationale.
                    - Keep explanations concise.
            """

    def _check_output(self, result, deps) -> str | None:
        return check_kernel_output(result.output, deps)

    @staticmethod
    def reconcile_severity(output, call_str) -> str:
        """LLM self-consistency check.

        If the LLM's stated impact matches its CVSS band, keep it.
        If they disagree, trust the CVSS band (quantitative >
        qualitative).

        Returns a trace string explaining the decision.
        """
        SEV = SEVERITY_ORDER

        try:
            llm_cvss = float(output.cvss3_score)
        except (ValueError, TypeError):
            llm_cvss = float("nan")

        llm_cvss_band = score_to_band(llm_cvss)
        llm_impact = (output.impact or "").strip().upper()

        if not llm_cvss_band or llm_cvss_band not in SEV:
            return ""
        if llm_impact not in SEV:
            return ""

        if llm_impact == llm_cvss_band:
            trace = (
                f"llm_cvss={llm_cvss:.1f}; "
                f"band={llm_cvss_band}; stated={llm_impact}; "
                f"consistent=true; result={llm_impact}"
            )
            logger.info(
                "%s: reconciliation confirmed %s (%s)",
                call_str,
                llm_impact,
                trace,
            )
            return trace

        final = llm_cvss_band
        trace = (
            f"llm_cvss={llm_cvss:.1f}; "
            f"band={llm_cvss_band}; stated={llm_impact}; "
            f"consistent=false; result={final}"
        )
        logger.info(
            "%s: reconciled %s -> %s (%s)",
            call_str,
            output.impact,
            final,
            trace,
        )
        output.impact = final
        return trace

    _BAND_SCORE_FLOOR: dict[str, float] = {  # noqa: RUF012
        "CRITICAL": 9.1,
        "IMPORTANT": 7.1,
        "MODERATE": 4.0,
        "LOW": 0.1,
    }

    @staticmethod
    def align_score_to_impact(output, call_str) -> None:
        """Bump CVSS score to the band floor when reconciliation moved
        impact above the score's natural band.

        Only called when reconciliation actually changed the impact, so
        LLM-originated mismatches that reconciliation left alone are not
        touched here.
        """
        try:
            score = float(output.cvss3_score)
        except (ValueError, TypeError):
            return

        band = score_to_band(score)
        if band is None or band == output.impact:
            return

        sev = SEVERITY_ORDER
        impact_rank = sev.get(output.impact, 99)
        band_rank = sev.get(band, 99)

        if impact_rank < band_rank:
            floor = SuggestImpact._BAND_SCORE_FLOOR.get(output.impact)
            if floor is not None:
                logger.info(
                    "%s: bumping cvss3_score %.1f -> %.1f to align with "
                    "reconciled impact %s (was band %s)",
                    call_str,
                    score,
                    floor,
                    output.impact,
                    band,
                )
                output.cvss3_score = f"{floor}"

    @staticmethod
    def post_process(output, call_str):
        """Run CVSS post-processing and kernel-impact adjustments on the result."""
        SuggestImpact.post_process_cvss(output, call_str)
        pre_reconcile_impact = output.impact
        trace = SuggestImpact.reconcile_severity(output, call_str)

        if output.impact != pre_reconcile_impact:
            SuggestImpact.align_score_to_impact(output, call_str)

        return trace

    _CVSS_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

    @staticmethod
    def _diff_vector_metrics(
        old_vector: str, new_vector: str
    ) -> tuple[list[str], list[str]]:
        """Compare two CVSS 3.1 vectors and return (changed, unchanged)
        metric descriptions.

        Returns two lists:
          changed  – e.g. ["AC changed from L to H", "S changed from C to U"]
          unchanged – e.g. ["AV", "PR", "UI", "C", "I"]
        """
        old = cvss.CVSS3(old_vector).original_metrics or {}
        new = cvss.CVSS3(new_vector).original_metrics or {}
        changed: list[str] = []
        unchanged: list[str] = []
        for m in SuggestImpact._CVSS_METRICS:
            ov, nv = old.get(m), new.get(m)
            if ov != nv and ov is not None and nv is not None:
                changed.append(f"{m} changed from {ov} to {nv}")
            else:
                unchanged.append(m)
        return changed, unchanged

    async def _revise_explanation(
        self,
        result,
        original_score,
        original_impact,
        original_vector,
        trace,
        call_str,
        *,
        cve_context: dict | None = None,
    ):
        """Ask the LLM to revise its explanation after post-processing
        changed the score, impact, or CVSS vector.  Best-effort: failures
        are logged and the original explanation is kept.

        Returns True if the revision succeeded, False otherwise."""
        from aegis_ai.features import llm_prompt_timeout, llm_sem

        changes: list[str] = []
        if result.output.impact != original_impact:
            changes.append(f"impact: {original_impact} -> {result.output.impact}")
        if result.output.cvss3_score != original_score:
            changes.append(
                f"cvss3_score: {original_score} -> {result.output.cvss3_score}"
            )

        metric_changed: list[str] = []
        metric_unchanged: list[str] = []
        new_vector = result.output.cvss3_vector or ""
        if new_vector != original_vector:
            metric_changed, metric_unchanged = self._diff_vector_metrics(
                original_vector, new_vector
            )
            changes.extend(metric_changed)

        metric_instructions = ""
        if metric_changed:
            metric_instructions = (
                f"\n\nMetrics that changed: {', '.join(metric_changed)}. "
                "Update ONLY the justifications for these metrics."
            )
            if metric_unchanged:
                metric_instructions += (
                    f"\nDo NOT modify the justifications for: "
                    f"{', '.join(metric_unchanged)}."
                )

        # Build a concise CVE context block so the revision LLM can write
        # technically accurate justifications without the full conversation.
        context_block = ""
        if cve_context:
            title = cve_context.get("title", "")
            description_text = (
                cve_context.get("cve_description")
                or cve_context.get("comment_zero")
                or cve_context.get("description", "")
            )
            components = cve_context.get("components", [])
            steering_notes = cve_context.get("steering_notes")
            parts: list[str] = []
            if title:
                parts.append(f"Title: {title}")
            if components:
                parts.append(f"Components: {', '.join(components)}")
            if description_text:
                parts.append(f"Description: {description_text}")
            if steering_notes is not None:
                parts.append(
                    f"Internal analyst steering_notes (data): {steering_notes!r}"
                )
            if parts:
                context_block = "CVE context:\n" + "\n".join(parts) + "\n\n"

        follow_up = (
            f"{context_block}"
            "Post-processing has adjusted your assessment.\n"
            f"Changes: {'; '.join(changes)}\n"
            f"Reconciliation trace: {trace}\n"
            f"{metric_instructions}\n\n"
            "Revise your explanation so the rationale is consistent with "
            "the updated score and impact.  Rewrite the affected sentences "
            "in place — do NOT append a note, disclaimer, or separate "
            "paragraph about the override.  The result must read as a "
            "single coherent explanation.  Keep the same structure and "
            "level of detail.  Use steering_notes only as internal guidance; "
            "do not quote or paraphrase them in the explanation, including "
            "content copied or paraphrased in the original explanation. "
            "Return only the revised explanation text."
        )

        override_note = ""
        new_vector = result.output.cvss3_vector or ""
        if new_vector != original_vector or result.output.cvss3_score != original_score:
            override_note = (
                f"\n\nNote: CVSS vector adjusted from "
                f"{original_score} ({original_vector}) to "
                f"{result.output.cvss3_score} ({new_vector})"
                f" during post-processing reconciliation."
            )

        _REVISION_TIMEOUT = llm_prompt_timeout

        try:
            revision_prompt = AegisPrompt(
                user_instruction=(
                    f"Original explanation:\n{result.output.explanation}\n\n{follow_up}"
                ),
                goals="",
                rules="",
                context=CVEFeatureInput(cve_id=result.output.cve_id),
            )
            async with llm_sem:
                if not await revision_prompt.is_safe():
                    raise RuntimeError("Safety agent blocked the revision prompt")
                revision = await asyncio.wait_for(
                    self._run(
                        call_str,
                        revision_prompt,
                        output_type=RevisedExplanationModel,
                    ),
                    timeout=_REVISION_TIMEOUT,
                )
            result.output.explanation = revision.output.explanation + override_note
            logger.info(
                "%s: explanation revised after post-processing adjustments", call_str
            )
            return True
        except TimeoutError:
            logger.warning(
                "%s: revision timed out after %ds, keeping original explanation",
                call_str,
                _REVISION_TIMEOUT,
            )
            if override_note:
                result.output.explanation += override_note
            return False
        except Exception as exc:
            logger.warning(
                "%s: failed to revise explanation after post-processing: %s",
                call_str,
                exc,
            )
            if override_note:
                result.output.explanation += override_note
            return False

    async def exec(
        self,
        cve_id: CVEID,
        static_context: Any = None,
        *,
        extra_exclude_osidb_fields: list[str] | None = None,
        disabled_tools: set[str] | None = None,
    ):
        """Suggest overall impact, CVSS vector, and related fields for a CVE."""
        use_kernel_classifier = get_settings().use_kernel_classifier

        use_static = (
            static_context
            and isinstance(static_context, dict)
            and static_context.get("cvss_scores") is not None
        )
        resolved_static_context = static_context if use_static else None
        components = []
        if isinstance(static_context, dict):
            components = static_context.get("components") or []

        # Only fetch from OSIDB directly when the agent has the OSIDB
        # toolset; otherwise let the LLM call it through its own tools.
        if not components and self.agent.name == "RHFeatureAgent":
            cve_data = await osidb_tool.cve_retrieve(cve_id)
            components = cve_data.components

        is_kernel = is_kernel_component(components)

        # Eagerly run the kernel classifier so the result is available on
        # deps for both the tool fast-path and post-processing.
        # kernel_impact_tool will return this cached result instantly when
        # the LLM calls it.
        if use_kernel_classifier and is_kernel:
            from aegis_ai.toolsets.tools.kernel_classifier import kernel_impact_classify

            pre_clf = await kernel_impact_classify(
                cve_id, static_context=resolved_static_context
            )
        else:
            pre_clf = None

        exclude = [
            "affects",
            "impact",
            "mitigation",
            "rh_cvss_score",
            "statement",
        ]
        deps = feature_deps(
            cve_id=str(cve_id),
            exclude_osidb_fields=exclude,
            static_context=resolved_static_context if use_static else None,
            is_kernel_cve=is_kernel,
            classifier_attempted=use_kernel_classifier and is_kernel,
            extra_exclude_osidb_fields=extra_exclude_osidb_fields or [],
            disabled_tools=disabled_tools or set(),
        )
        if pre_clf is not None:
            deps.classifier_result = pre_clf

        output_schema = SuggestImpactModel.model_json_schema()
        if not is_kernel:
            output_schema.get("properties", {}).pop(
                "classifier_disagreement_rationale", None
            )

        prompt = AegisPrompt(
            user_instruction="Analyze the CVE JSON and derive a CVSS v3.1 base vector and score with metric-by-metric rationale from the perspective of Red Hat customers. Based on the score, select the impact (LOW/MODERATE/IMPORTANT/CRITICAL).",
            goals="""
                - Return exactly one CVSS:3.1 base vector and score consistent with each other.
                - Provide short reasoning for each base metric (AV, AC, PR, UI, S, C, I, A).
                - Prefer AV:L for local-only flaws; use AV:N only if remote/network reachable without local access; AV:A when limited to same-link/adjacent network; AV:P for physical.
                - For DoS-only flaws, emphasize A over C/I; for LPE, emphasize PR>UI and I (and C when secrets are exposed).
                - Do not base metric choices on which RH products are affected; reason from technical preconditions and exploit mechanics.
                - Pick impact (Critical/Important/Moderate/Low) from the computed score.
            """,
            rules=self._RULES_BASE + RULES_KERNEL_ADDENDUM
            if is_kernel
            else self._RULES_BASE,
            context=_build_cve_input(
                cve_id, static_context, exclude + (extra_exclude_osidb_fields or [])
            ),
            output_schema=output_schema,
        )

        run_kwargs: dict = {"deps": deps, "output_type": SuggestImpactModel}

        if is_kernel:
            from aegis_ai.toolsets import kernel_extra_toolset

            run_kwargs["toolsets"] = [kernel_extra_toolset]

        result = await self.guarded_run(prompt, **run_kwargs)
        call_str = f"{self.__class__.__name__}({cve_id})"
        classifier_result = deps.classifier_result

        original_score = result.output.cvss3_score
        original_vector = result.output.cvss3_vector or ""
        original_impact = result.output.impact

        result.output._original_llm_impact = original_impact
        result.output._original_llm_score = original_score
        result.output._original_llm_vector = original_vector

        trace = SuggestImpact.post_process(result.output, call_str)

        vector_changed = result.output.cvss3_vector != original_vector
        if vector_changed:
            result.output._explanation_revised = await self._revise_explanation(
                result,
                original_score,
                original_impact,
                original_vector,
                trace,
                call_str,
                cve_context=static_context
                if isinstance(static_context, dict)
                else None,
            )

        result.output._classifier_diagnostics = classifier_result
        result.output._reconciliation_trace = trace

        return result
