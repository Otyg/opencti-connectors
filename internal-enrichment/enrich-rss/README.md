# OpenCTI Enrich RSS Connector

Enrich RSS links reports created by OpenCTI's RSS ingestion to entities that already
exist in the platform. It does not create guessed entities. When a report title,
description or fetched article body mentions an existing name or alias, the connector
creates a deterministic `related-to` relationship from the report to that entity.

For example, the article text:

> APT 29 uses CVE-2026-12345 in nginx to attack webhosting in Europe.

is linked to existing records for APT29, CVE-2026-12345, the nginx Software
observable and the Europe Location, when those records exist in OpenCTI.

## Matching behavior

- The report `name`, `description` and OpenCTI `content` extension are searched.
- By default, only reports with the external-reference signature written by OpenCTI's
  RSS ingestion are accepted. This can be disabled for other reports.
- HTML is converted to text before matching.
- Names, STIX aliases and OpenCTI aliases are matched case-insensitively with word
  boundaries. This avoids matching `net` inside `internet`.
- Identifier-like aliases tolerate whitespace, hyphens and underscores between
  letter and number groups, so `APT29` also matches `APT 29`.
- Names shorter than `ENRICH_RSS_MINIMUM_NAME_LENGTH` are ignored by default.
- For countries, two- and three-letter terms are always excluded from matching.
  This prevents country codes such as `AND` and `ARE` from matching ordinary words.
- Existing target STIX IDs are reused; rerunning the connector does not create
  duplicate entities or relationships.
- Matched objects are added to the report's contents, where OpenCTI lists them
  under Entities or Observables. The connector also emits the direct relationship,
  which inherits the report's highest TLP marking.
- The searchable entity catalog is cached for `ENRICH_RSS_CACHE_TTL_SECONDS`.

The full article body can be populated first with the `report-article-fetcher`
connector. Without it, matching still uses the RSS title and summary stored on the
report.

## Installation

Requirements:

- Python 3.12
- OpenCTI Platform compatible with the pinned `pycti` version
- An OpenCTI token that can list and export the configured entity types

Build and run with Docker:

```shell
docker build -t opencti/connector-enrich-rss:latest .
docker compose up -d
```

For a manual installation, copy `config.yml.sample` to `config.yml`, install
`src/requirements.txt`, then run `python src/main.py`.

## Configuration

Generic `OPENCTI_*` and `CONNECTOR_*` options follow the standard internal
enrichment connector configuration. Important connector-specific options are:

| Environment variable | Default | Description |
| --- | --- | --- |
| `ENRICH_RSS_REQUIRE_RSS_REFERENCE` | `true` | Restrict enrichment to reports created by OpenCTI RSS ingestion. |
| `ENRICH_RSS_ENTITY_TYPES` | threat, identity, location and vulnerability types | Domain-object types searched by name and alias. Parent types include child types. |
| `ENRICH_RSS_OBSERVABLE_TYPES` | `Software` | Observable types searched by their displayed value. |
| `ENRICH_RSS_CACHE_TTL_SECONDS` | `900` | Seconds before existing entities are loaded again. Set to `0` to refresh for every report. |
| `ENRICH_RSS_MINIMUM_NAME_LENGTH` | `3` | Shortest ordinary name or alias eligible for matching. |
| `ENRICH_RSS_MAX_MATCHES` | `50` | Safety limit for relations from one report. |
| `ENRICH_RSS_RELATIONSHIP_TYPE` | `related-to` | Relationship type created from report to match. |

The default connector scope is `Report`. Automatic enrichment is disabled in the
sample so it can be enabled deliberately after verifying match quality. A playbook can
run `report-article-fetcher` followed by this connector for full-article matching.

## False positives and performance

Name matching is intentionally deterministic and explainable; it is not contextual
NER. Generic product, organization or location names can still be ambiguous. Raise
`ENRICH_RSS_MINIMUM_NAME_LENGTH`, narrow `ENRICH_RSS_ENTITY_TYPES`, or curate aliases
in OpenCTI if a dataset produces noisy matches.

The first report after a cache refresh lists the configured existing entities. Only
matched entities are exported and added to the enrichment bundle. Large installations
should narrow the configured types and use a non-zero cache TTL.
