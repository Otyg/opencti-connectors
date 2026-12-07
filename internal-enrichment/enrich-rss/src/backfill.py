"""Queue existing RSS reports for the running Enrich RSS connector."""

import argparse
import math
import time
from datetime import datetime, timezone
from typing import Any, Iterator

from connector import ConnectorSettings
from connector.enrichment_processors.report_processor import has_rss_reference
from pycti import OpenCTIApiClient

PAGE_SIZE = 100

REPORTS_QUERY = """
query BackfillReports($first: Int, $after: ID) {
  reports(first: $first, after: $after, orderBy: created_at, orderMode: asc) {
    edges {
      node {
        id
        name
        created_at
        externalReferences(first: 100) {
          edges { node { source_name url description } }
          pageInfo { hasNextPage endCursor }
        }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

REFERENCES_QUERY = """
query BackfillReportReferences($id: String!, $first: Int, $after: ID) {
  report(id: $id) {
    externalReferences(first: $first, after: $after) {
      edges { node { source_name url description } }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""

QUEUE_QUERY = """
mutation BackfillEnrichment($id: ID!, $connectorId: ID!) {
  stixCoreObjectEdit(id: $id) {
    askEnrichment(connectorId: $connectorId) { id }
  }
}
"""


def _next_cursor(connection: dict[str, Any], previous: str | None) -> str | None:
    page = connection["pageInfo"]
    if not page["hasNextPage"]:
        return None
    cursor = page["endCursor"]
    if not cursor or cursor == previous:
        raise ValueError("OpenCTI returned an invalid pagination cursor")
    return cursor


def _is_rss(api: OpenCTIApiClient, report: dict[str, Any]) -> bool:
    references = report["externalReferences"]
    after = None
    while True:
        if has_rss_reference(
            report["name"], [edge["node"] for edge in references["edges"]]
        ):
            return True
        after = _next_cursor(references, after)
        if after is None:
            return False
        result = api.query(
            REFERENCES_QUERY, {"id": report["id"], "first": PAGE_SIZE, "after": after}
        )
        references = result["data"]["report"]["externalReferences"]


def iter_rss_reports(
    api: OpenCTIApiClient, before: datetime
) -> Iterator[dict[str, Any]]:
    """Find RSS reports created before the backfill started, page by page."""
    after = None
    while True:
        result = api.query(REPORTS_QUERY, {"first": PAGE_SIZE, "after": after})
        reports = result["data"]["reports"]
        for edge in reports["edges"]:
            report = edge["node"]
            created_at = datetime.fromisoformat(
                report["created_at"].replace("Z", "+00:00")
            )
            if created_at >= before:
                return
            if _is_rss(api, report):
                yield report
        after = _next_cursor(reports, after)
        if after is None:
            return


def backfill(
    api: OpenCTIApiClient,
    connector_id: str,
    before: datetime,
    dry_run: bool,
    delay: float,
) -> int:
    """Queue each RSS report; return the number found, not the number enriched."""
    count = 0
    for report in iter_rss_reports(api, before):
        if not dry_run:
            result = api.query(
                QUEUE_QUERY, {"id": report["id"], "connectorId": connector_id}
            )
            edit = result["data"]["stixCoreObjectEdit"]
            if not edit or not (edit.get("askEnrichment") or {}).get("id"):
                raise ValueError(f"OpenCTI did not queue report {report['id']}")
        count += 1
        print(f"{'Would queue' if dry_run else 'Queued'} {report['id']}", flush=True)
        if not dry_run and delay:
            time.sleep(delay)
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="List without queueing.")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.1,
        help="Seconds between requests (default: 0.1).",
    )
    args = parser.parse_args()
    if not math.isfinite(args.delay) or args.delay < 0:
        parser.error("--delay must be a non-negative finite number")

    before = datetime.now(timezone.utc)
    settings = ConnectorSettings()
    api = OpenCTIApiClient(
        url=str(settings.opencti.url),
        token=settings.opencti.token.get_secret_value(),
        log_level=settings.connector.log_level,
    )
    if not args.dry_run:
        connector = api.connector.read(settings.connector.id)
        if not connector or connector["connector_type"] != "INTERNAL_ENRICHMENT":
            raise ValueError("Configured connector ID is not an enrichment connector")
        if not connector["active"]:
            raise ValueError("Configured enrichment connector is not active")
    count = backfill(api, settings.connector.id, before, args.dry_run, args.delay)
    print(f"{count} RSS reports {'found' if args.dry_run else 'queued'}")


if __name__ == "__main__":
    main()
