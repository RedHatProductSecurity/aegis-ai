"""
Python module to provide programmatic bindings for the OSV.dev REST API.

This module provides an OSVClient class for querying the Open Source
Vulnerability (OSV) database API.

deps: pip install requests
"""

from typing import Any

import requests
from pydantic import Field
from pydantic_ai import RunContext, Tool
from requests import RequestException

from aegis_ai import logger
from aegis_ai.data_models import FlawID, is_cve_id
from aegis_ai.features.data_models import feature_deps
from aegis_ai.toolsets.tools import (
    BaseToolInput,
    default_tool_http_headers,
)
from aegis_ai.toolsets.tools.osv_common import filter_osv_response

# timeout in seconds for GET requests
REQUEST_TIMEOUT_GET = 5

JsonBlob = dict[str, Any]


class OSVToolInput(BaseToolInput):
    cve_id: FlawID = Field(
        ...,
        description="Flaw identifier: a CVE ID (e.g. CVE-2025-12345) or an OSIDB flaw UUID.",
    )


class OSVClient:
    """
    python client for the https://osv.dev REST API.

    Provides a method for querying vulnerabilities by ID.
    """

    def __init__(self, base_url: str = "https://api.osv.dev/v1"):
        """
        Initializes the OSVClient.

        Args:
            base_url: The base URL for the OSV API. Defaults to v1.
        """
        self.base_url = base_url.rstrip("/")
        self._session = requests.Session()
        self._session.headers.update(default_tool_http_headers)

    def _get(self, endpoint: str) -> JsonBlob:
        """Helper for GET requests."""
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        try:
            response = self._session.get(
                url, timeout=REQUEST_TIMEOUT_GET, headers=default_tool_http_headers
            )
            response.raise_for_status()
            return response.json()
        except RequestException as e:
            logger.warning(f"API request failed: {e}")
            return {}

    def get_vuln_by_id(self, vuln_id: str) -> JsonBlob:
        """
        Retrieves the full vulnerability details for a specific OSV ID.

        Args:
            vuln_id: The OSV vulnerability ID (e.g., "OSV-2020-4048").

        Returns:
            A dictionary containing the vulnerability data.
        """
        logger.info(f"{vuln_id}: OSVClient: querying OSV.dev")
        return self._get(f"vulns/{vuln_id}")


async def osv_vulnerability_lookup(cve_id: FlawID):
    """ """  # noqa: D419
    if not is_cve_id(cve_id):
        logger.info(f"osv_vulnerability_lookup: skipping non-CVE flaw ID {cve_id}")
        return {}

    client = OSVClient()
    return client.get_vuln_by_id(cve_id)


@Tool
async def osv_dev_cve_tool(ctx: RunContext[feature_deps], input: OSVToolInput):
    """
    Lookup CVE definition in osv.dev and return as much metadata as possible.
    """
    deps = ctx.deps
    if deps.cve_id is not None and str(input.cve_id) != deps.cve_id:
        logger.info(
            f"osv_dev_cve_tool: rejecting lookup for {input.cve_id} "
            f"(expected {deps.cve_id})"
        )
        return {}
    logger.info(f"Looking up osv.dev vulnerability for {input.cve_id}...")
    raw = await osv_vulnerability_lookup(input.cve_id)
    return filter_osv_response(raw)
