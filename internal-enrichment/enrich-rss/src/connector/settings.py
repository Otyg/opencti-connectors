"""Configuration of the Enrich RSS internal-enrichment connector."""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Common internal-enrichment settings with connector-specific defaults."""

    id: str = Field(
        description="A UUID v4 identifying the connector.",
        default="ae417d68-c25f-59c0-bfde-e8e285fcb4a0",
    )
    name: str = Field(description="The connector name.", default="Enrich RSS")
    scope: ListFromString = Field(
        description="The OpenCTI entity types enriched by the connector.",
        default=["Report"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of reports the connector may enrich.",
        default=TLPLevel.AMBER,
    )


class EnrichRssConfig(BaseConfigModel):
    """Settings controlling entity matching and relation creation."""

    require_rss_reference: bool = Field(
        description=(
            "Only enrich reports carrying the external-reference signature written "
            "by OpenCTI RSS ingestion."
        ),
        default=True,
    )
    entity_types: ListFromString = Field(
        description=(
            "OpenCTI domain-object types considered when matching article text. "
            "Parent types include their specialized child types."
        ),
        default=[
            "Attack-Pattern",
            "Campaign",
            "Course-Of-Action",
            "Identity",
            "Infrastructure",
            "Intrusion-Set",
            "Location",
            "Malware",
            "Threat-Actor",
            "Tool",
            "Vulnerability",
        ],
    )
    observable_types: ListFromString = Field(
        description="OpenCTI cyber-observable types considered when matching text.",
        default=["Software"],
    )
    cache_ttl_seconds: int = Field(
        description="How long the catalog of existing OpenCTI entities is cached.",
        default=900,
        ge=0,
    )
    minimum_name_length: int = Field(
        description="Shortest ordinary entity name or alias matched in article text.",
        default=3,
        ge=1,
    )
    max_matches: int = Field(
        description="Maximum number of entity relations created for one report.",
        default=50,
        ge=1,
        le=1000,
    )
    relationship_type: str = Field(
        description="STIX relationship type created from the report to each match.",
        default="related-to",
        min_length=1,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All settings accepted by the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    enrich_rss: EnrichRssConfig = Field(default_factory=EnrichRssConfig)
