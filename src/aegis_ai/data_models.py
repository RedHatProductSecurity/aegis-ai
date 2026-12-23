# common data models/fields

from typing import Annotated

import cvss
from pydantic import BaseModel, BeforeValidator, Field, StringConstraints, TypeAdapter


def is_cvss_valid(cvss_str: str, cvss_fw: str = "CVSS3") -> bool:
    """Return True if cvss_str is a valid vector for the given CVSS framework."""
    try:
        cvss_constructor = getattr(cvss, cvss_fw)
        cvss_constructor(cvss_str)
        return True

    except cvss.CVSSError:
        return False


def _make_cvss_validator(cvss_fw: str):
    """Factory returning a pydantic validator for CVSS strings."""

    def _validator(v: str) -> str:
        if not is_cvss_valid(v, cvss_fw):
            raise ValueError(f"'{v}' is not a valid {cvss_fw} vector.")
        return v

    return _validator


def _make_cvss_model(cvss_fw: str):
    """Factory returning a pydantic model for CVSS strings."""
    return Annotated[
        str,
        StringConstraints(
            strict=True,
            strip_whitespace=True,
        ),
        BeforeValidator(_make_cvss_validator(cvss_fw)),
    ]


# cvss3 field
CVSS3Vector = _make_cvss_model("CVSS3")

# cvss4_field
CVSS4Vector = _make_cvss_model("CVSS4")

# cve id field
CVEID = Annotated[
    str,
    StringConstraints(
        pattern=r"^CVE-[0-9]{4}-[0-9]{4,16}$",
        strict=True,
        strip_whitespace=True,
    ),
]
# create dynamic CVEID validator
cveid_validator = TypeAdapter(CVEID)

# flaw UUID field (canonical lowercase form)
FlawUUID = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        strict=True,
        strip_whitespace=True,
    ),
]

# flaw identifier: either a CVE ID or a UUID
FlawID = CVEID | FlawUUID
flaw_id_validator = TypeAdapter(FlawID)


def is_cve_id(flaw_id: FlawID) -> bool:
    """Return True when *flaw_id* is a CVE identifier (not a UUID)."""
    return flaw_id.startswith("CVE-")


# cwe id field
CWEID = Annotated[
    str,
    StringConstraints(
        pattern=r"^CWE-[0-9]{1,5}$",
        strict=True,
        strip_whitespace=True,
    ),
]
# create dynamic CWEID validator
cweid_validator = TypeAdapter(CWEID)


class SafetyReport(BaseModel):
    is_safe: bool = Field(description="True if the prompt is safe, False otherwise.")
    reason: str | None = Field(
        None, description="The reason for the classification, if unsafe."
    )
