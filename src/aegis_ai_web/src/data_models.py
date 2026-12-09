"""
Feedback-related data models and schemas for Aegis Web API.

This module contains all data models and schemas related to the feedback feature,
including the Pydantic model for API requests and the canonical schema for logging.
"""

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from aegis_ai.data_models import CVEID
from aegis_ai.features.cve.data_models import STEERING_NOTES_MAX_LENGTH


class FeatureError(BaseModel):
    error: str = Field(..., description="Exception class name")
    detail: str = Field(..., description="Human-readable error message")


class CVEAnalysisRequestBase(BaseModel):
    model_config = {"extra": "allow"}

    cve_id: CVEID = Field(..., description="CVE identifier (e.g. CVE-2025-12345)")
    steering_notes: str | None = Field(
        default=None,
        max_length=STEERING_NOTES_MAX_LENGTH,
        description="Internal analyst notes providing additional flaw context",
    )
    agent: str | None = Field(
        default=None,
        description="Agent to use: 'public' (no OSIDB tools) or 'redhat' (with OSIDB tools). "
        "Defaults to the server-configured agent (AEGIS_WEB_FEATURE_AGENT).",
    )


class CVESingleAnalysisRequest(CVEAnalysisRequestBase):
    pass


class CVEMultiAnalysisRequest(CVEAnalysisRequestBase):
    features: list[str] | None = Field(
        default=None,
        description="Feature names to run. If omitted or empty, a default set of stable features is run.",
    )


class CVEMultiAnalysisResponse(BaseModel):
    results: dict[str, Any] = Field(
        default_factory=dict,
        description="Feature name to output model (or null on failure).",
    )
    errors: dict[str, FeatureError] = Field(
        default_factory=dict,
        description="Feature name to error detail (only for failures).",
    )


class Feedback(BaseModel):
    """
    Data structure for feedback.

    All fields are stored without modification to preserve original data.
    CSV escaping is handled automatically by the csv library during logging.
    """

    feature: str = Field(..., min_length=1, max_length=100)
    cve_id: CVEID = Field(...)
    email: str = Field(..., min_length=1, max_length=100)
    request_time: str | None = Field("", max_length=50)
    actual: str | None = Field("", max_length=5000)  # Increased for longer values
    expected: str | None = Field("", max_length=5000)  # Increased for longer values
    accept: bool = Field(False)
    rejection_comment: str | None = Field("", max_length=5000)


@dataclass(frozen=True)
class FeedbackSchema:
    """
    Canonical schema for feedback log entries.

    This schema defines the exact fields and their order for both:
    - Pipe-delimited log format
    - CSV export format

    All fields must be present in both formats in the same order.
    """

    # Field names in order - set in __post_init__
    FIELDS: list[str] = field(init=False)

    def __post_init__(self):
        # Use object.__setattr__ to set frozen dataclass field
        object.__setattr__(
            self,
            "FIELDS",
            [
                "datetime",  # Timestamp with millisecond precision
                "feature",  # Feature name (e.g., suggest-impact)
                "cve_id",  # CVE identifier
                "email",  # User email address
                "actual",  # Actual value from system
                "expected",  # Expected value from user
                "request_time",  # Original request timestamp
                "accept",  # User acceptance (True/False)
                "rejection_comment",  # Comment provided when rejecting the result
                "version",  # AEGIS version at time of feedback
            ],
        )

    @property
    def field_names(self) -> list[str]:
        """Get list of field names in order."""
        return self.FIELDS

    @property
    def csv_headers(self) -> list[str]:
        """Get CSV header names (same as field names)."""
        return self.FIELDS

    def validate_parsed_log(self, parsed_data: dict[str, str] | None) -> bool:
        """
        Validate that parsed log data contains exactly the schema fields with non-None values.

        Args:
            parsed_data: Dictionary from parse_log_line()

        Returns:
            True if valid, False otherwise
        """
        if parsed_data is None:
            return False

        parsed_fields = set(parsed_data.keys())
        schema_fields = set(self.FIELDS)

        # Check field names match
        if parsed_fields != schema_fields:
            return False

        # Check that all values are strings (not None)
        # CSV reader returns None for missing columns
        return all(v is not None for v in parsed_data.values())

    def validate_csv_headers(self, csv_headers: list[str]) -> bool:
        """
        Validate that CSV headers match the schema exactly.

        Args:
            csv_headers: List of CSV header names

        Returns:
            True if valid, False otherwise
        """
        return csv_headers == self.FIELDS

    def get_field_description(self, field_name: str) -> str | None:
        """
        Get description for a field.

        Args:
            field_name: Name of the field

        Returns:
            Description string or None if field not found
        """
        descriptions = {
            "datetime": "Timestamp with millisecond precision (YYYY-MM-DD HH:MM:SS.mmm)",
            "feature": "Feature name (e.g., suggest-impact, suggest-cwe)",
            "cve_id": "CVE identifier (e.g., CVE-2025-23395)",
            "email": "User email address",
            "actual": "Actual value returned by the system",
            "expected": "Expected value provided by the user",
            "request_time": "Timestamp of the original request",
            "accept": "Whether the user accepted the result (True/False)",
            "rejection_comment": "Comment provided by the user when rejecting the result",
            "version": "AEGIS version at time of feedback submission",
        }
        return descriptions.get(field_name)


# Singleton instance
FEEDBACK_SCHEMA = FeedbackSchema()


class ProgrammaticFeedback(BaseModel):
    """
    Data structure for programmatic feedback collected when user saves a flaw.

    Captures the AI suggested value and the actual submitted value for comparison.
    The acceptance_score and llmjudge_explanation are calculated server-side
    and should not be sent by clients.
    """

    # unspecified fields in the payload will result in a ValidationError
    model_config = {"extra": "forbid"}

    feature: str = Field(..., min_length=1, max_length=100)
    cve_id: CVEID = Field(...)
    email: str = Field(..., min_length=1, max_length=100)
    suggested_value: str | None = Field("", max_length=5000)
    submitted_value: str | None = Field("", max_length=5000)


@dataclass(frozen=True)
class ProgrammaticFeedbackSchema:
    """
    Canonical schema for programmatic feedback log entries.

    This schema defines the exact fields and their order for CSV logging.
    """

    FIELDS: list[str] = field(init=False)

    def __post_init__(self):
        object.__setattr__(
            self,
            "FIELDS",
            [
                "datetime",  # Timestamp with millisecond precision
                "feature",  # Feature name (e.g., suggest-impact)
                "cve_id",  # CVE identifier
                "email",  # User email address
                "suggested_value",  # Value suggested by AI
                "submitted_value",  # Value actually submitted by user
                "acceptance_score",  # Score 0-1 or empty
                "llmjudge_explanation",  # Explanation from LLMJudge for the score
                "version",  # AEGIS version at time of feedback
            ],
        )

    @property
    def field_names(self) -> list[str]:
        """Get list of field names in order."""
        return self.FIELDS

    @property
    def csv_headers(self) -> list[str]:
        """Get CSV header names (same as field names)."""
        return self.FIELDS

    def validate_parsed_log(self, parsed_data: dict[str, str] | None) -> bool:
        """
        Validate that parsed log data contains required schema fields.

        This validation is lenient to support backward compatibility with old CSV files
        that may be missing newer fields (like llmjudge_explanation). Missing fields
        are tolerated and will be filled with empty strings during read operations.

        Args:
            parsed_data: Dictionary from parse_log_line()

        Returns:
            True if valid (contains all required fields), False otherwise
        """
        if parsed_data is None:
            return False

        # Required fields that must always be present
        required_fields = {
            "datetime",
            "feature",
            "cve_id",
            "email",
            "suggested_value",
            "submitted_value",
            "acceptance_score",
            "version",
        }

        # Check that all required fields are present (but allow extra fields from new schema)
        parsed_keys = set(parsed_data.keys())
        if not required_fields.issubset(parsed_keys):
            return False

        # All present fields must have non-None values
        return all(v is not None for v in parsed_data.values())


# Singleton instance
PROGRAMMATIC_FEEDBACK_SCHEMA = ProgrammaticFeedbackSchema()


def validate_log_parser_output(parsed_data: dict[str, str] | None) -> bool:
    """
    Convenience function to validate parsed log data.

    Args:
        parsed_data: Dictionary from parse_log_line()

    Returns:
        True if valid, raises AssertionError otherwise
    """
    is_valid = FEEDBACK_SCHEMA.validate_parsed_log(parsed_data)

    if not is_valid:
        if parsed_data is None:
            raise AssertionError("Parsed data is None")

        parsed_fields = set(parsed_data.keys())
        schema_fields = set(FEEDBACK_SCHEMA.FIELDS)

        missing = schema_fields - parsed_fields
        extra = parsed_fields - schema_fields

        error_msg = []
        if missing:
            error_msg.append(f"Missing fields: {sorted(missing)}")
        if extra:
            error_msg.append(f"Extra fields: {sorted(extra)}")

        raise AssertionError(
            f"Parsed log data does not match schema. {' '.join(error_msg)}"
        )

    return True


def validate_csv_headers(csv_headers: list[str]) -> bool:
    """
    Convenience function to validate CSV headers.

    Args:
        csv_headers: List of CSV header names

    Returns:
        True if valid, raises AssertionError otherwise
    """
    is_valid = FEEDBACK_SCHEMA.validate_csv_headers(csv_headers)

    if not is_valid:
        raise AssertionError(
            f"CSV headers {csv_headers} do not match schema {FEEDBACK_SCHEMA.FIELDS}"
        )

    return True


class BotFeatureKPI(BaseModel):
    """Per-feature KPI metrics for osidb-bot auto-processing."""

    suggested: int = Field(
        ...,
        ge=0,
        description=(
            "Flaw fields the bot made a suggestion for (type=AI-Bot), counted "
            "once per field even if it was re-suggested (only possible via "
            "`osidb-bot --force`). Because kept and modified reflect one "
            "accept-or-modify decision per field (the latest suggestion only), "
            "suggested is >= kept + modified -- a checkable data-integrity bound."
        ),
    )
    skipped: int = Field(
        ...,
        ge=0,
        description=(
            "Flaw fields the bot skipped on quality gates (type=AI-Bot-Skipped), "
            "counted once per field even if it was re-skipped (only possible via "
            "`osidb-bot --force`)."
        ),
    )
    kept: int = Field(
        ...,
        ge=0,
        description="Fields whose latest bot suggestion still matches the current OSIDB value",
    )
    modified: int = Field(
        ...,
        ge=0,
        description="Fields whose latest bot suggestion differs from the current OSIDB value",
    )
    acceptance_rate: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description=(
            "Percentage of compared fields kept unchanged, "
            "kept / (kept + modified) * 100 (0.0-100.0)"
        ),
    )
    avg_data_quality: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Average data_quality score across entries that reported one. "
            "None when no entry recorded a data_quality value."
        ),
    )
    avg_confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Average confidence score across entries that reported one. "
            "None when no entry recorded a confidence value."
        ),
    )
    avg_suggestion_deviation: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Average normalized deviation (0.0 = exact match, 1.0 = maximum "
            "divergence) between modified suggestions and current values, "
            "using the same weighted scoring as evals. "
            "None when no deviation data is available."
        ),
    )


class BotKPIEntry(BaseModel):
    """A compact bot record, included with detail=true.

    For each CVE/feature, count suggestions and skips once and compare only the
    latest in-window suggestion. Deviation is against the current flaw value,
    not a historical snapshot. Null deviation means the record was not scored.
    """

    cve_id: str
    feature: str
    datetime: str | None
    aegis_version: str = Field(
        default="", description="Empty for unknown historical versions"
    )
    type: str
    deviation: float | None
    data_quality: float | None
    confidence: float | None


class BotKPIProgress(BaseModel):
    """osidb-bot KPI cache refresh progress."""

    selected_flaws: int = Field(
        ...,
        ge=0,
        description="Flaws matching the request's selection filters.",
    )
    refreshed_flaws: int = Field(
        ...,
        ge=0,
        description=(
            "Of the selected flaws, those already refreshed in the KPI cache "
            "at the time of this response."
        ),
    )
    complete: bool = Field(
        ...,
        description="True when every selected flaw is refreshed in the cache.",
    )


class BotKPIResponse(BaseModel):
    """Response model for osidb-bot KPI metrics endpoint.

    Every response carries the best-effort aggregate over the selection's
    cached flaws. When the cache is incomplete (not all selected flaws have
    been refreshed from OSIDB yet), ``progress.complete`` is false and the
    client should retry the same request; each retry refreshes up to
    ``limit`` more stale flaws. Until then the totals are approximate in
    both directions: flaws not yet refreshed are missing, while stale
    cached flaws are still scored from data a refresh may change or drop.
    """

    total_flaws_processed: int = Field(
        ...,
        ge=0,
        description=(
            "Number of bot-processed flaws that contributed to the result: those "
            "with at least one suggestion whose timestamp falls in the selected "
            "time range, or all bot-processed flaws when no range is given. "
            "Best-effort until progress.complete is true: it can undercount "
            "flaws not yet refreshed, and overcount stale flaws still scored "
            "from outdated cached data."
        ),
    )
    features: dict[str, BotFeatureKPI] = Field(
        ...,
        description=(
            "Per-feature KPI metrics keyed by field name. Best-effort until "
            "progress.complete is true: partial values can undercount flaws "
            "not yet refreshed and overcount stale cached ones."
        ),
    )
    entries: list[BotKPIEntry] | None = Field(
        default=None,
        description=(
            "Compact suggestion/skip records for the selected flaws, only "
            "with detail=true. Best-effort until progress.complete is "
            "true: records for flaws not yet refreshed are missing, and "
            "stale flaws appear with their cached records. Once complete, "
            "the response carries the whole selection's entries, so very "
            "large selections produce proportionally large responses -- "
            "filter by component or date to bound them."
        ),
    )
    available_components: list[str] | None = Field(
        default=None,
        description=(
            "Sorted unique affected components in the selected bot flaws, "
            "only with detail=true. Best-effort until progress.complete "
            "is true: components from flaws not yet refreshed are "
            "missing, and stale flaws contribute their cached components."
        ),
    )
    progress: BotKPIProgress | None = Field(
        default=None,
        description=(
            "Cache refresh progress. complete=true means the cache holds "
            "every selected flaw at its selection's indexed watermarks; "
            "until then, retry the same request."
        ),
    )


class KPIComponentDetails(BaseModel):
    """
    Component-level feedback diff for a KPI entry.

    Populated only for component features when ``detail=true`` is passed to the
    KPI endpoint.
    """

    suggested_components: list[str] | None = Field(
        default=None,
        description="Components suggested by AEGIS",
    )


class KPIEntry(BaseModel):
    """
    Individual KPI entry model.

    Contains datetime, acceptance status, and AEGIS version for a feedback entry.
    When ``detail=true`` is passed to the KPI endpoint, optional fields are
    populated with CVE and component feedback context.
    """

    datetime: str = Field(
        ...,
        description="Timestamp of the feedback entry (format: YYYY-MM-DD HH:MM:SS.mmm or YYYY-MM-DD HH:MM:SS)",
    )
    accepted: bool = Field(..., description="Whether the feedback was accepted")
    aegis_version: str = Field(
        default="",
        description="AEGIS version at time of feedback (may be empty string if not available)",
    )
    cve_id: str | None = Field(
        default=None,
        description="CVE identifier (included when detail=true)",
    )
    feedback_source: str | None = Field(
        default=None,
        description="Feedback origin: manual or programmatic (included when detail=true)",
    )
    components: "KPIComponentDetails | None" = Field(
        default=None,
        description="Component feedback diff (included when detail=true for component features)",
    )


class FeatureKPI(BaseModel):
    """
    Feature KPI model for CVE analysis feedback.

    Contains the acceptance score percentage and filtered log entries for a feature.
    Entries include both standard user feedback and programmatic (automatic) feedback.
    """

    acceptance_percentage: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Acceptance score as a percentage (0.0 to 100.0, e.g., 75.0 for 75%)",
    )
    entries: list[KPIEntry] = Field(
        ...,
        description="List of log entries filtered by feature, sorted by datetime",
    )
    available_versions: list[str] | None = Field(
        default=None,
        description="Unfiltered versions for this feature, including superseded programmatic records; only with detail=true. Empty string means unknown.",
    )
