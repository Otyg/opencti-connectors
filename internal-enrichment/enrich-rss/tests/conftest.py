"""Fixtures shared by Enrich RSS tests."""

import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connector.enrichment_processors import ReportProcessor  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import OrganizationAuthor  # noqa: E402


class TestConnectorSettings(ConnectorSettings):
    """Settings that never read local files or environment variables."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "ae417d68-c25f-59c0-bfde-e8e285fcb4a0",
                    "name": "Test Enrich RSS",
                    "scope": "Report",
                    "log_level": "error",
                },
                "enrich_rss": {},
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    return TestConnectorSettings()


@pytest.fixture
def report_message() -> EnrichmentMessage:
    report_id = "report--11111111-1111-4111-8111-111111111111"
    report = {
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "name": "APT 29 exploits CVE-2026-12345",
        "description": "A short RSS summary",
        "external_references": [
            {
                "source_name": "APT 29 exploits CVE-2026-12345",
                "url": "https://example.test/article",
                "description": (
                    "Example Feed APT 29 exploits CVE-2026-12345. "
                    "Retrieved 2026-12-06T10:20:30.000Z."
                ),
            }
        ],
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "extension_type": "property-extension",
                "content": (
                    "<article>APT 29 uses CVE-2026-12345 in nginx to attack "
                    "webhosting in Europe.</article>"
                ),
            }
        },
    }
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-report-id",
                "entity_type": "Report",
                "objectMarking": [],
            },
            "stix_entity": report,
            "stix_objects": [report],
            "from_playbook": False,
        }
    )


@pytest.fixture
def processor(connector_settings) -> ReportProcessor:
    processor = ReportProcessor()
    processor.inject_dependencies(settings=connector_settings)
    processor.author = OrganizationAuthor(name="Enrich RSS")
    return processor
