"""Configuration validation tests."""

from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def settings_from(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_accept_minimal_configuration():
    settings = settings_from(
        {"opencti": {"url": "http://localhost:8080", "token": "test-token"}}
    )
    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert isinstance(settings.enrich_rss, BaseConfigModel)
    assert settings.connector.scope == ["Report"]
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.enrich_rss.require_rss_reference is True
    assert settings.enrich_rss.observable_types == ["Software"]


def test_settings_parse_lists_and_matching_limits():
    settings = settings_from(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "enrich_rss": {
                "entity_types": "Vulnerability,Identity,Location",
                "observable_types": "Software",
                "minimum_name_length": 4,
                "max_matches": 12,
            },
        }
    )
    assert settings.enrich_rss.entity_types == [
        "Vulnerability",
        "Identity",
        "Location",
    ]
    assert settings.enrich_rss.minimum_name_length == 4
    assert settings.enrich_rss.max_matches == 12


@pytest.mark.parametrize(
    "enrich_rss",
    [
        {"minimum_name_length": 0},
        {"max_matches": 0},
        {"cache_ttl_seconds": -1},
    ],
)
def test_settings_reject_invalid_matching_values(enrich_rss):
    with pytest.raises(ConfigValidationError):
        settings_from(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "enrich_rss": enrich_rss,
            }
        )
