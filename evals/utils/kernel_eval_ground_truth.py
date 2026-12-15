"""Shared OSIDB ground-truth normalization for the kernel eval CSV tools.

Used by evals/features/cve/generate_kernel_eval_csv.py and
scripts/update_kernel_eval_csv.py. The runtime kernel classifier
(src/aegis_ai/kernel_classifier) keeps its own copy on purpose: it
prefers NIST scores, while eval ground truth prefers Red Hat's.
"""

# Issuer preference for picking the best CVSS 3.x score; Red Hat's own
# assessment wins.
CVSS_ISSUER_PRIORITY = ["RH", "NIST", "CVEORG", "OSV", "CISA"]


def pick_best_cvss3(cvss_scores: list[dict]) -> tuple[float | None, str]:
    """Select the best CVSS 3.x score and vector, preferring RH's assessment.

    Returns (score, vector) where score is None and vector "" if unavailable.
    """
    best_score: float | None = None
    best_vector = ""
    best_priority = len(CVSS_ISSUER_PRIORITY) + 1

    for entry in cvss_scores:
        vector = entry.get("vector", "")
        issuer = entry.get("issuer", "")
        if not vector or "CVSS:3" not in vector:
            continue

        try:
            priority = CVSS_ISSUER_PRIORITY.index(issuer)
        except ValueError:
            priority = len(CVSS_ISSUER_PRIORITY)

        if priority >= best_priority:
            continue

        score = entry.get("score")
        if score is not None:
            best_score = float(score)
            best_vector = vector
            best_priority = priority
            continue

        try:
            import cvss as cvss_lib

            best_score = cvss_lib.CVSS3(vector).scores()[0]
            best_vector = vector
            best_priority = priority
        except Exception:  # noqa: S110
            pass

    return best_score, best_vector


def normalize_impact(raw: str) -> str:
    """Normalize OSIDB impact: 'IMPORTANT' -> 'Important'."""
    mapping = {
        "CRITICAL": "Critical",
        "IMPORTANT": "Important",
        "MODERATE": "Moderate",
        "LOW": "Low",
        "NONE": "None",
    }
    return mapping.get(raw.upper(), raw.title()) if raw else ""
