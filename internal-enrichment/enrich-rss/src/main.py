"""Run the Enrich RSS internal-enrichment connector."""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import ReportProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        connector = InternalEnrichmentConnector(
            settings=ConnectorSettings(),
            enrichment_processors=[ReportProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
