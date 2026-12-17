#!/usr/bin/env python3
"""
Tests for feedback_schema.py

Run with: pytest src/aegis_ai_web/tests/test_feedback_schema.py -v
"""

import dataclasses
from typing import Any, cast

import pytest

from aegis_ai_web.src.data_models import FEEDBACK_SCHEMA


class TestFeedbackSchema:
    """Test cases for FeedbackSchema class."""

    def test_schema_fields_defined(self):
        """Test that schema has fields defined."""
        assert FEEDBACK_SCHEMA.FIELDS is not None
        assert len(FEEDBACK_SCHEMA.FIELDS) > 0

    def test_schema_field_names(self):
        """Test that schema contains expected fields."""
        expected_fields = [
            "datetime",
            "feature",
            "cve_id",
            "email",
            "actual",
            "expected",
            "request_time",
            "accept",
            "rejection_comment",
            "version",
        ]

        assert FEEDBACK_SCHEMA.field_names == expected_fields

    def test_validate_parsed_log_valid(self):
        """Test validation of valid parsed log data."""
        valid_data = {
            "datetime": "2025-11-20 13:07:26.894",
            "feature": "suggest-impact",
            "cve_id": "CVE-2025-23395",
            "email": "user@example.com",
            "actual": "IMPORTANT",
            "expected": "CRITICAL",
            "request_time": "",
            "accept": "False",
            "rejection_comment": "",
            "version": "1.0.0",
        }

        assert FEEDBACK_SCHEMA.validate_parsed_log(valid_data) is True

    def test_validate_parsed_log_missing_field(self):
        """Test validation fails with missing field."""
        invalid_data = {
            "datetime": "2025-11-20 13:07:26.894",
            "feature": "suggest-impact",
            "cve_id": "CVE-2025-23395",
            # Missing: email, actual, expected, request_time, accept
        }

        assert FEEDBACK_SCHEMA.validate_parsed_log(invalid_data) is False

    def test_validate_parsed_log_extra_field(self):
        """Test validation fails with extra field."""
        invalid_data = {
            "datetime": "2025-11-20 13:07:26.894",
            "feature": "suggest-impact",
            "cve_id": "CVE-2025-23395",
            "email": "user@example.com",
            "actual": "IMPORTANT",
            "expected": "CRITICAL",
            "request_time": "",
            "accept": "False",
            "rejection_comment": "",
            "version": "1.0.0",
            "extra_field": "should not be here",  # Extra field
        }

        assert FEEDBACK_SCHEMA.validate_parsed_log(invalid_data) is False

    def test_validate_parsed_log_none(self):
        """Test validation fails with None."""
        assert FEEDBACK_SCHEMA.validate_parsed_log(None) is False

    def test_validate_parsed_log_none_values(self):
        """Test validation fails when all keys are present but at least one value is None."""
        invalid_data = {
            "datetime": "2025-11-20 13:07:26.894",
            "feature": "suggest-impact",
            "cve_id": "CVE-2025-23395",
            "email": None,  # None value
            "actual": "IMPORTANT",
            "expected": "CRITICAL",
            "request_time": "",
            "accept": "False",
            "rejection_comment": "",
            "version": "1.0.0",
        }

        # Cast to expected type for type checker; we're intentionally testing None values
        assert (
            FEEDBACK_SCHEMA.validate_parsed_log(cast(dict[str, str], invalid_data))
            is False
        )


class TestSchemaIntegration:
    """Integration tests ensuring schema is used correctly."""

    def test_schema_consistency(self):
        """Test that schema is consistent across different access methods."""
        # All these should return the same list
        fields1 = FEEDBACK_SCHEMA.field_names
        fields2 = FEEDBACK_SCHEMA.FIELDS

        assert fields1 == fields2

    def test_schema_immutable(self):
        """Test that schema fields cannot be modified."""
        original_fields = FEEDBACK_SCHEMA.field_names.copy()

        # Schema is frozen, so this should raise FrozenInstanceError (a subclass of AttributeError)
        with pytest.raises(dataclasses.FrozenInstanceError):
            cast(Any, FEEDBACK_SCHEMA).FIELDS = ["new", "fields"]

        # Verify fields unchanged
        assert FEEDBACK_SCHEMA.field_names == original_fields


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
