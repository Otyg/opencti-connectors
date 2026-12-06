"""Connector composition tests."""

from typing import Any

import pytest
from connector import ConnectorSettings
from connector.enrichment_processors import ReportProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector


def build_settings(connector_config: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "connector": connector_config,
                    "enrich_rss": {},
                }
            )

    return FakeConnectorSettings()


def test_connector_accepts_default_report_scope():
    settings = build_settings({})
    connector = InternalEnrichmentConnector(
        settings=settings,
        enrichment_processors=[ReportProcessor()],
    )
    assert connector.settings == settings


def test_connector_refuses_scope_without_processor():
    settings = build_settings({"scope": "Report,Note"})
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[ReportProcessor()],
        )
