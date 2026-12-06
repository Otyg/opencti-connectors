"""Report enrichment processor tests."""

import json
from unittest.mock import MagicMock

from connector.enrichment_processors import ReportProcessor
from connector.enrichment_processors.report_processor import is_rss_report, report_text
from connector.entity_matcher import EntityCandidate, EntityMatch
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk.connectors.internal_enrichment._bundle_manager import BundleManager
from connectors_sdk.models import Relationship, TLPMarking
from connectors_sdk.models.enums import TLPLevel
from pycti.utils.opencti_stix2_splitter import OpenCTIStix2Splitter


def candidate(name, standard_id, entity_type):
    return EntityCandidate(
        internal_id=f"internal-{name}",
        standard_id=standard_id,
        entity_type=entity_type,
        terms=(name,),
    )


def test_report_processor_implements_enrichment_contract():
    assert issubclass(ReportProcessor, BaseEnrichmentProcessor)
    assert ReportProcessor.handled_entity_types == frozenset({"Report"})


def test_processor_accepts_rss_reports_and_rejects_other_reports(
    processor, report_message
):
    assert is_rss_report(report_message) is True
    assert processor.can_process(report_message) is True

    generic_stix = report_message.stix_entity.model_copy(
        update={"external_references": []}
    )
    generic_message = report_message.model_copy(update={"stix_entity": generic_stix})
    assert is_rss_report(generic_message) is False
    assert processor.can_process(generic_message) is False


def test_report_text_combines_title_summary_and_html_content(report_message):
    text = report_text(report_message)
    assert "APT 29 exploits CVE-2026-12345" in text
    assert "A short RSS summary" in text
    assert "nginx to attack webhosting in Europe" in text
    assert "<article>" not in text


def test_collect_searches_article_and_exports_only_matches(processor, report_message):
    apt = candidate(
        "APT29",
        "intrusion-set--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "Intrusion-Set",
    )
    processor.matcher = MagicMock()
    processor.matcher.find_candidates.return_value = [(apt, "APT29")]
    processor.matcher.export.return_value = {
        "type": "intrusion-set",
        "id": apt.standard_id,
        "name": "APT29",
    }

    matches = processor.collect(report_message)

    assert len(matches) == 1
    assert matches[0].candidate == apt
    processor.matcher.find_candidates.assert_called_once()
    assert "nginx" in processor.matcher.find_candidates.call_args.kwargs["text"]
    processor.matcher.export.assert_called_once_with(apt)


def test_transform_creates_deterministic_relations_to_existing_entities(
    processor, report_message
):
    apt = candidate(
        "APT29",
        "intrusion-set--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "Intrusion-Set",
    )
    cve = candidate(
        "CVE-2026-12345",
        "vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "Vulnerability",
    )
    matches = [
        EntityMatch(
            candidate=apt,
            matched_term="APT29",
            stix_object={
                "type": "intrusion-set",
                "id": apt.standard_id,
                "name": "APT29",
                "created_by_ref": "identity--missing",
            },
        ),
        EntityMatch(
            candidate=cve,
            matched_term="CVE-2026-12345",
            stix_object={
                "type": "vulnerability",
                "id": cve.standard_id,
                "name": "CVE-2026-12345",
            },
        ),
    ]

    original_ref = "tool--eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    original_refs = [original_ref, apt.standard_id]
    original_report = report_message.stix_entity.model_copy(
        update={"object_refs": original_refs},
    )
    report_message = report_message.model_copy(update={"stix_entity": original_report})
    objects = processor.transform(matches, report_message)
    relationships = [obj for obj in objects if isinstance(obj, Relationship)]
    [report] = [
        obj for obj in objects if isinstance(obj, dict) and obj["type"] == "report"
    ]
    existing_entities = [
        obj for obj in objects if isinstance(obj, dict) and obj["type"] != "report"
    ]

    assert report == {
        **original_report.model_dump(),
        "object_refs": [original_ref, apt.standard_id, cve.standard_id],
    }
    assert original_report.object_refs == original_refs
    assert len(relationships) == 2
    assert {relationship.target.id for relationship in relationships} == {
        apt.standard_id,
        cve.standard_id,
    }
    assert all(
        relationship.source.id == report_message.stix_entity.id
        for relationship in relationships
    )
    assert all(relationship.type == "related-to" for relationship in relationships)
    assert {entity["id"] for entity in existing_entities} == {
        apt.standard_id,
        cve.standard_id,
    }
    assert "created_by_ref" not in existing_entities[0]

    first_ids = [relationship.to_stix2_object().id for relationship in relationships]
    second_ids = [
        relationship.to_stix2_object().id
        for relationship in processor.transform(matches, report_message)
        if isinstance(relationship, Relationship)
    ]
    assert first_ids == second_ids


def test_transform_returns_nothing_without_matches(processor, report_message):
    assert processor.transform([], report_message) == []


def test_transform_inherits_the_reports_highest_tlp(processor, report_message):
    marked_entity = report_message.enrichment_entity.model_copy(
        update={
            "objectMarking": [
                {"definition_type": "TLP", "definition": "TLP:GREEN"},
                {"definition_type": "TLP", "definition": "TLP:AMBER"},
            ]
        }
    )
    marked_message = report_message.model_copy(
        update={"enrichment_entity": marked_entity}
    )
    cve = candidate(
        "CVE-2026-12345",
        "vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "Vulnerability",
    )
    match = EntityMatch(
        candidate=cve,
        matched_term="CVE-2026-12345",
        stix_object={
            "type": "vulnerability",
            "id": cve.standard_id,
            "name": "CVE-2026-12345",
        },
    )

    objects = processor.transform([match], marked_message)

    [marking] = [obj for obj in objects if isinstance(obj, TLPMarking)]
    [relationship] = [obj for obj in objects if isinstance(obj, Relationship)]
    assert marking.level == TLPLevel.AMBER
    assert relationship.markings == [marking]


def test_real_pycti_cleanup_keeps_report_membership_and_direct_relationship(
    processor, report_message
):
    """Keep both links after SDK bundle replacement and pycti cleanup."""
    cve = candidate(
        "CVE-2026-12345",
        "vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "Vulnerability",
    )
    match = EntityMatch(
        candidate=cve,
        matched_term="CVE-2026-12345",
        stix_object={
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": cve.standard_id,
            "created": "2026-01-01T00:00:00Z",
            "modified": "2026-01-01T00:00:00Z",
            "name": "CVE-2026-12345",
            "created_by_ref": "identity--99999999-9999-4999-8999-999999999999",
        },
    )
    new_objects = processor.transform([match], report_message)
    relationship = next(obj for obj in new_objects if isinstance(obj, Relationship))
    bundle_manager = BundleManager(
        MagicMock(), {"stix_objects": report_message.stix_objects}
    )
    bundle = {
        "type": "bundle",
        "id": "bundle--22222222-2222-4222-8222-222222222222",
        "objects": bundle_manager._update_original_bundle(new_objects),
    }

    _, _, chunks = OpenCTIStix2Splitter().split_bundle_with_expectations(
        bundle=json.dumps(bundle),
        cleanup_inconsistent_bundle=True,
    )
    retained = {
        obj["id"]: obj for chunk in chunks for obj in json.loads(chunk)["objects"]
    }

    assert relationship.to_stix2_object().id in retained
    assert cve.standard_id in retained
    assert retained[report_message.stix_entity.id]["object_refs"] == [cve.standard_id]
