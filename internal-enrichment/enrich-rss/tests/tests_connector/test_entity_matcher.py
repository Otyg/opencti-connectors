"""Entity catalog and boundary-aware mention matching tests."""

from unittest.mock import MagicMock

import pytest
from connector.entity_matcher import OpenCTIEntityMatcher


def build_matcher(api, cache_ttl_seconds=900):
    return OpenCTIEntityMatcher(
        api=api,
        entity_types=["Threat-Actor", "Vulnerability", "Identity", "Location"],
        observable_types=["Software"],
        cache_ttl_seconds=cache_ttl_seconds,
        minimum_name_length=3,
    )


def test_matches_example_entities_by_name_alias_and_observable_value():
    api = MagicMock()
    api.stix_domain_object.list.return_value = [
        {
            "id": "actor-internal",
            "standard_id": "intrusion-set--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "entity_type": "Intrusion-Set",
            "name": "Cozy Bear",
            "aliases": ["APT29"],
        },
        {
            "id": "cve-internal",
            "standard_id": "vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "entity_type": "Vulnerability",
            "name": "CVE-2026-12345",
        },
        {
            "id": "europe-internal",
            "standard_id": "location--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "entity_type": "Region",
            "name": "Europe",
        },
    ]
    api.stix_cyber_observable.list.return_value = [
        {
            "id": "software-internal",
            "standard_id": "software--dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            "entity_type": "Software",
            "observable_value": "nginx",
        }
    ]
    matcher = build_matcher(api)

    matches = matcher.find_candidates(
        "APT 29 uses CVE-2026-12345 in nginx to attack webhosting in Europe",
        excluded_standard_id="report--eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        max_matches=10,
    )

    assert {candidate.standard_id for candidate, _ in matches} == {
        "intrusion-set--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "location--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "software--dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    }


def test_uses_word_boundaries_and_ignores_short_aliases():
    api = MagicMock()
    api.stix_domain_object.list.return_value = [
        {
            "id": "one",
            "standard_id": "tool--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "entity_type": "Tool",
            "name": "net",
            "aliases": ["IT"],
        }
    ]
    api.stix_cyber_observable.list.return_value = []
    matcher = build_matcher(api)

    matches = matcher.find_candidates(
        "The internet service is available within it.",
        excluded_standard_id="report--eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        max_matches=10,
    )

    assert matches == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("The servers are affected and need updates.", set()),
        ("THE SERVERS ARE AFFECTED AND NEED UPDATES.", set()),
        (
            "Servers in Andorra and the United Arab Emirates are affected.",
            {"Andorra", "United Arab Emirates"},
        ),
        (
            "Servers in the Principality of Andorra are affected.",
            {"Principality of Andorra"},
        ),
    ],
)
def test_country_matching_ignores_short_codes_but_keeps_names(text, expected):
    api = MagicMock()
    api.stix_domain_object.list.return_value = [
        {
            "id": "andorra",
            "standard_id": "location--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "entity_type": "Country",
            "name": "Andorra",
            "x_opencti_aliases": ["AND", "AD", "Principality of Andorra"],
        },
        {
            "id": "emirates",
            "standard_id": "location--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "entity_type": "Country",
            "name": "United Arab Emirates",
            "x_opencti_aliases": ["ARE", "AE"],
        },
    ]
    api.stix_cyber_observable.list.return_value = []

    matches = build_matcher(api).find_candidates(text, "report--x", max_matches=10)

    assert {term for _, term in matches} == expected


def test_catalog_is_cached_and_match_limit_is_enforced():
    api = MagicMock()
    api.stix_domain_object.list.return_value = [
        {
            "id": str(index),
            "standard_id": f"tool--00000000-0000-4000-8000-{index:012d}",
            "entity_type": "Tool",
            "name": f"Product{index}",
        }
        for index in range(3)
    ]
    api.stix_cyber_observable.list.return_value = []
    matcher = build_matcher(api)

    first = matcher.find_candidates(
        "Product0 Product1 Product2", "report--x", max_matches=2
    )
    matcher.find_candidates("Product0", "report--x", max_matches=2)

    assert len(first) == 2
    api.stix_domain_object.list.assert_called_once()
    api.stix_cyber_observable.list.assert_called_once()


def test_export_reuses_existing_standard_id():
    api = MagicMock()
    matcher = build_matcher(api)
    candidate = MagicMock(
        internal_id="internal-id",
        standard_id="vulnerability--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        entity_type="Vulnerability",
    )
    api.stix2.get_stix_bundle_or_object_from_entity_id.return_value = {
        "type": "vulnerability",
        "id": candidate.standard_id,
        "name": "CVE-2026-12345",
    }

    exported = matcher.export(candidate)

    assert exported["id"] == candidate.standard_id
    api.stix2.get_stix_bundle_or_object_from_entity_id.assert_called_once_with(
        entity_type="Vulnerability",
        entity_id="internal-id",
        only_entity=True,
    )
