import logging
from typing import Any

import aegis_ai.toolsets.tools.osidb as osidb_tool
from aegis_ai.data_models import FlawID
from aegis_ai.features import DeterministicFeature, DeterministicResult
from aegis_ai.features.cve.data_models import (
    AffectedComponentEntry,
    QueryAffectedComponentsModel,
)

logger = logging.getLogger(__name__)


class QueryAffectedComponents(DeterministicFeature):
    """Deterministic query: return affected components from OSIDB affects data."""

    async def exec(self, cve_id: FlawID, static_context: Any = None):
        """Query already-known affected components for a flaw."""
        cve = await osidb_tool.cve_retrieve(cve_id)

        entries = [
            AffectedComponentEntry(
                ps_update_stream=affect["ps_update_stream"],
                purl=affect["purl"],
            )
            for affect in cve.affects
            if affect.get("affected") == "AFFECTED"
            and affect.get("purl")
            and affect.get("ps_update_stream")
        ]

        output = QueryAffectedComponentsModel(
            cve_id=cve_id,
            affected_components=entries,
        )

        logger.info(f"QueryAffectedComponents({cve_id}) = {output.printable_outcome()}")
        return DeterministicResult(output)
