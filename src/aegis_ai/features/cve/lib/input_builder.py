from typing import Any

from aegis_ai.data_models import FlawID
from aegis_ai.features.cve.data_models import CVEFeatureInput


def _build_cve_input(
    cve_id: FlawID,
    static_context: Any = None,
    exclude_fields: list[str] | None = None,
) -> CVEFeatureInput:
    """Build CVEFeatureInput from static context or an OSIDB retrieval."""
    excluded = {
        f.replace("cve_description", "description") for f in (exclude_fields or [])
    }

    if isinstance(static_context, dict):
        # Pick the first unmasked description source (priority: comment_zero,
        # cve_description/description).  Previous code copied comment_zero
        # into description before applying exclusions, leaking masked text.
        desc_sources = [
            ("comment_zero", static_context.get("comment_zero")),
            (
                "description",
                static_context.get("cve_description")
                or static_context.get("description"),
            ),
        ]
        desc = next((v for key, v in desc_sources if v and key not in excluded), None)

        inp = CVEFeatureInput(
            cve_id=cve_id,
            title=static_context.get("title"),
            description=desc,
            cwe_id=static_context.get("cwe_id"),
            impact=static_context.get("impact"),
            statement=static_context.get("statement"),
            mitigation=static_context.get("mitigation"),
            comment_zero=static_context.get("comment_zero"),
            comments=static_context.get("comments"),
            components=static_context.get("components"),
            references=static_context.get("references"),
            affects=static_context.get("affects"),
            cvss_scores=static_context.get("cvss_scores"),
            steering_notes=static_context.get("steering_notes"),
        )
    else:
        inp = CVEFeatureInput(cve_id=cve_id)

    if excluded:
        updates: dict[str, Any] = {}
        # Apply full-field exclusions first so partial filters don't overwrite them.
        for normalized in excluded:
            if normalized == "all_cvss_scores":
                updates["cvss_scores"] = None
            elif (
                normalized not in ("rh_cvss_score",)
                and normalized in CVEFeatureInput.model_fields
            ):
                updates[normalized] = None
        # Partial filter: keep non-RH scores only when the full field is not already excluded.
        if (
            "rh_cvss_score" in excluded
            and "cvss_scores" not in updates
            and inp.cvss_scores is not None
        ):
            updates["cvss_scores"] = [
                s
                for s in inp.cvss_scores
                if not (isinstance(s, dict) and s.get("issuer") == "RH")
            ]
        if updates:
            inp = inp.model_copy(update=updates)

    return inp
