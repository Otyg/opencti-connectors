"""Match report text against entities that already exist in OpenCTI."""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any


@dataclass(frozen=True)
class EntityCandidate:
    """A searchable view of one existing OpenCTI entity."""

    internal_id: str
    standard_id: str
    entity_type: str
    terms: tuple[str, ...]


@dataclass(frozen=True)
class EntityMatch:
    """An entity and the name or alias by which it matched the article."""

    candidate: EntityCandidate
    matched_term: str
    stix_object: dict[str, Any]


def _normalized(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


@lru_cache(maxsize=100_000)
def _term_pattern(term: str) -> re.Pattern[str]:
    """Compile a boundary-aware name pattern.

    Identifier-like names containing both letters and digits allow whitespace,
    hyphens or underscores between letter/digit groups. Consequently ``APT29``
    also matches ``APT 29``, while normal names still require their punctuation.
    """
    normalized = _normalized(term).strip()
    compact = re.fullmatch(r"[a-z0-9 _-]+", normalized)
    has_letters = any(character.isalpha() for character in normalized)
    has_digits = any(character.isdigit() for character in normalized)
    if compact and has_letters and has_digits:
        groups = re.findall(r"[a-z]+|[0-9]+", normalized)
        expression = r"[\s_-]*".join(re.escape(group) for group in groups)
    else:
        pieces = re.split(r"\s+", normalized)
        expression = r"\s+".join(re.escape(piece) for piece in pieces)
    return re.compile(rf"(?<!\w){expression}(?!\w)", re.IGNORECASE)


def _entity_terms(entity: dict[str, Any], minimum_length: int) -> tuple[str, ...]:
    is_country = entity.get("entity_type") == "Country"
    values: list[Any] = [
        entity.get("name"),
        entity.get("observable_value"),
        entity.get("value"),
    ]
    for alias_field in ("aliases", "x_opencti_aliases"):
        aliases = entity.get(alias_field) or []
        values.extend(aliases if isinstance(aliases, list) else [aliases])

    unique: dict[str, str] = {}
    for value in values:
        if not isinstance(value, str):
            continue
        value = value.strip()
        if len(value) < minimum_length:
            continue
        # Two- and three-letter country codes can be ordinary words (AND, ARE).
        if is_country and re.fullmatch(r"[a-z]{2,3}", _normalized(value)):
            continue
        unique.setdefault(_normalized(value), value)
    return tuple(unique.values())


class OpenCTIEntityMatcher:
    """Cache existing entities, find textual mentions and export matched entities."""

    _SDO_ATTRIBUTES = """
        id
        standard_id
        entity_type
        parent_types
        ... on AttackPattern { name aliases }
        ... on Campaign { name aliases }
        ... on CourseOfAction { name x_opencti_aliases }
        ... on Individual { name x_opencti_aliases }
        ... on Organization { name x_opencti_aliases }
        ... on Sector { name x_opencti_aliases }
        ... on System { name x_opencti_aliases }
        ... on Infrastructure { name aliases }
        ... on IntrusionSet { name aliases }
        ... on City { name x_opencti_aliases }
        ... on Country { name x_opencti_aliases }
        ... on Region { name x_opencti_aliases }
        ... on Position { name x_opencti_aliases }
        ... on Malware { name aliases }
        ... on ThreatActor { name aliases }
        ... on Tool { name aliases }
        ... on Vulnerability { name x_opencti_aliases }
    """
    _SCO_ATTRIBUTES = "id standard_id entity_type observable_value"

    def __init__(
        self,
        api: Any,
        entity_types: list[str],
        observable_types: list[str],
        cache_ttl_seconds: int,
        minimum_name_length: int,
    ) -> None:
        self.api = api
        self.entity_types = entity_types
        self.observable_types = observable_types
        self.cache_ttl_seconds = cache_ttl_seconds
        self.minimum_name_length = minimum_name_length
        self._catalog: tuple[EntityCandidate, ...] = ()
        self._catalog_loaded_at: float | None = None

    def _load_catalog(self) -> tuple[EntityCandidate, ...]:
        now = time.monotonic()
        if (
            self._catalog_loaded_at is not None
            and now - self._catalog_loaded_at < self.cache_ttl_seconds
        ):
            return self._catalog

        entities: list[dict[str, Any]] = []
        if self.entity_types:
            entities.extend(
                self.api.stix_domain_object.list(
                    types=self.entity_types,
                    getAll=True,
                    customAttributes=self._SDO_ATTRIBUTES,
                )
            )
        if self.observable_types:
            entities.extend(
                self.api.stix_cyber_observable.list(
                    types=self.observable_types,
                    getAll=True,
                    customAttributes=self._SCO_ATTRIBUTES,
                )
            )

        candidates: dict[str, EntityCandidate] = {}
        for entity in entities:
            internal_id = entity.get("id")
            standard_id = entity.get("standard_id")
            entity_type = entity.get("entity_type")
            terms = _entity_terms(entity, self.minimum_name_length)
            if not all(
                isinstance(item, str)
                for item in (internal_id, standard_id, entity_type)
            ):
                continue
            if not terms:
                continue
            candidates[standard_id] = EntityCandidate(
                internal_id=internal_id,
                standard_id=standard_id,
                entity_type=entity_type,
                terms=terms,
            )

        self._catalog = tuple(candidates.values())
        self._catalog_loaded_at = now
        return self._catalog

    def find_candidates(
        self, text: str, excluded_standard_id: str, max_matches: int
    ) -> list[tuple[EntityCandidate, str]]:
        """Return existing entities mentioned in text, once per STIX ID."""
        normalized_text = _normalized(text)
        matches: list[tuple[EntityCandidate, str]] = []
        for candidate in self._load_catalog():
            if candidate.standard_id == excluded_standard_id:
                continue
            matching_terms = [
                term
                for term in candidate.terms
                if _term_pattern(term).search(normalized_text)
            ]
            if not matching_terms:
                continue
            matches.append((candidate, max(matching_terms, key=len)))

        matches.sort(key=lambda item: (-len(item[1]), item[0].standard_id))
        return matches[:max_matches]

    def export(self, candidate: EntityCandidate) -> dict[str, Any]:
        """Export the matched existing entity as one STIX object."""
        exported = self.api.stix2.get_stix_bundle_or_object_from_entity_id(
            entity_type=candidate.entity_type,
            entity_id=candidate.internal_id,
            only_entity=True,
        )
        if not isinstance(exported, dict):
            raise ValueError("OpenCTI returned no STIX object for the matched entity")
        if exported.get("type") == "bundle":
            objects = exported.get("objects") or []
            exported = next(
                (item for item in objects if item.get("id") == candidate.standard_id),
                None,
            )
            if exported is None:
                raise ValueError(
                    "The exported bundle did not contain the matched entity"
                )
        return exported
