"""Enrich RSS-created reports with relations to mentioned OpenCTI entities."""

from __future__ import annotations

import re
from html import unescape
from html.parser import HTMLParser
from typing import Any

from connector.entity_matcher import EntityMatch, OpenCTIEntityMatcher
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    BaseIdentifiedObject,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel
from pycti import OpenCTIApiClient

OCTI_EXTENSION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
RSS_REFERENCE_DESCRIPTION = re.compile(r"\. Retrieved \d{4}-\d{2}-\d{2}T[\d:.]+Z\.$")


class _HTMLTextExtractor(HTMLParser):
    """Small dependency-free HTML-to-text converter for report content."""

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._ignored_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self._ignored_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._ignored_depth:
            self._ignored_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._ignored_depth:
            self.parts.append(data)


def html_to_text(value: str | None) -> str:
    """Return readable, whitespace-normalized text from an HTML fragment."""
    if not value:
        return ""
    parser = _HTMLTextExtractor()
    parser.feed(value)
    return re.sub(r"\s+", " ", unescape(" ".join(parser.parts))).strip()


def report_text(message: EnrichmentMessage) -> str:
    """Combine the report title, RSS summary and fetched full article content."""
    entity = message.stix_entity
    extensions = getattr(entity, "extensions", None) or {}
    octi_extension = extensions.get(OCTI_EXTENSION, {})
    values = [
        getattr(entity, "name", None),
        getattr(entity, "description", None),
        octi_extension.get("content"),
        getattr(entity, "x_opencti_content", None),
    ]
    return "\n".join(html_to_text(value) for value in values if value)


def has_rss_reference(name: str | None, references: list[dict[str, Any]]) -> bool:
    """Return whether references contain OpenCTI RSS ingestion's signature."""
    return any(
        reference.get("source_name") == name
        and str(reference.get("url", "")).lower().startswith(("http://", "https://"))
        and RSS_REFERENCE_DESCRIPTION.search(reference.get("description") or "")
        for reference in references
    )


def is_rss_report(message: EnrichmentMessage) -> bool:
    """Return whether the report has OpenCTI RSS ingestion's reference signature."""
    entity = message.stix_entity
    return has_rss_reference(
        getattr(entity, "name", None),
        getattr(entity, "external_references", None) or [],
    )


def _standalone_existing_object(stix_object: dict[str, Any]) -> dict[str, Any]:
    """Remove outbound STIX references not present in the enrichment bundle."""
    return {
        key: value
        for key, value in stix_object.items()
        if key not in {"created_by_ref", "object_marking_refs", "object_refs"}
        and not key.endswith("_ref")
        and not key.endswith("_refs")
    }


class ReportProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Find existing entities named in an RSS report and relate them to it."""

    handled_entity_types = frozenset({"Report"})

    def can_process(self, message: EnrichmentMessage) -> bool:
        """Accept configured reports, restricted to RSS reports by default."""
        if not super().can_process(message):
            return False
        return not self.settings.enrich_rss.require_rss_reference or is_rss_report(
            message
        )

    def post_init(self) -> None:
        """Create the platform client, shared entity catalog and STIX dependencies."""
        api = OpenCTIApiClient(
            url=str(self.settings.opencti.url),
            token=self.settings.opencti.token.get_secret_value(),
            log_level=self.settings.connector.log_level,
        )
        config = self.settings.enrich_rss
        self.matcher = OpenCTIEntityMatcher(
            api=api,
            entity_types=list(config.entity_types),
            observable_types=list(config.observable_types),
            cache_ttl_seconds=config.cache_ttl_seconds,
            minimum_name_length=config.minimum_name_length,
        )
        self.author = OrganizationAuthor(name="Enrich RSS")

    def collect(self, message: EnrichmentMessage) -> list[EntityMatch]:
        """Find mentions and fetch STIX for only the existing entities that matched."""
        text = report_text(message)
        if not text:
            self.logger.warning(
                "Report has no title or article text to match",
                meta=message.to_log_metadata(),
            )
            return []

        try:
            candidates = self.matcher.find_candidates(
                text=text,
                excluded_standard_id=message.stix_entity.id,
                max_matches=self.settings.enrich_rss.max_matches,
            )
        except Exception as err:
            raise DataRetrievalError(
                "Could not load existing entities from OpenCTI"
            ) from err

        matches: list[EntityMatch] = []
        for candidate, matched_term in candidates:
            try:
                stix_object = self.matcher.export(candidate)
            except Exception as err:
                self.logger.warning(
                    "Matched entity could not be exported and was skipped",
                    meta={
                        **message.to_log_metadata(),
                        "matched_entity_id": candidate.internal_id,
                        "matched_standard_id": candidate.standard_id,
                        "error": str(err),
                    },
                )
                continue
            matches.append(
                EntityMatch(
                    candidate=candidate,
                    matched_term=matched_term,
                    stix_object=stix_object,
                )
            )
        return matches

    def transform(
        self, data: list[EntityMatch], message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject | dict[str, Any]]:
        """Create relations and add matched entities to the report's contents."""
        if not data:
            return []

        tlp_marking = self._report_tlp_marking(message)
        objects: list[BaseIdentifiedObject | dict[str, Any]] = [
            self.author,
            tlp_marking,
        ]
        source = Reference(id=message.stix_entity.id)
        for match in data:
            target = Reference(id=match.candidate.standard_id)
            objects.append(_standalone_existing_object(match.stix_object))
            objects.append(
                Relationship(
                    type=self.settings.enrich_rss.relationship_type,
                    source=source,
                    target=target,
                    description=(
                        "Automatically linked because the existing entity was "
                        f"mentioned as '{match.matched_term}' in the RSS article."
                    ),
                    author=self.author,
                    markings=[tlp_marking],
                )
            )
        report = message.stix_entity.model_dump()
        existing_refs = report.get("object_refs") or []
        object_refs = list(
            dict.fromkeys(
                [*existing_refs, *(match.candidate.standard_id for match in data)]
            )
        )
        if object_refs != existing_refs:
            # A relationship pointing back to this report would create a cycle
            # in the STIX bundle if the report also referenced that relationship.
            objects.append({**report, "object_refs": object_refs})
        return objects

    @staticmethod
    def _report_tlp_marking(message: EnrichmentMessage) -> TLPMarking:
        """Use the report's highest TLP on generated relations."""
        levels = [TLPLevel(level) for level in message.enrichment_entity.tlp_levels]
        order = {
            TLPLevel.CLEAR: 0,
            TLPLevel.WHITE: 0,
            TLPLevel.GREEN: 1,
            TLPLevel.AMBER: 2,
            TLPLevel.AMBER_STRICT: 3,
            TLPLevel.RED: 4,
        }
        return TLPMarking(level=max(levels, key=order.get, default=TLPLevel.CLEAR))
