"""Tests for the one-off RSS backfill."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from backfill import (
    QUEUE_QUERY,
    REFERENCES_QUERY,
    REPORTS_QUERY,
    backfill,
    iter_rss_reports,
)

BEFORE = datetime(2026, 12, 7, tzinfo=timezone.utc)


def connection(nodes, cursor=None):
    return {
        "edges": [{"node": node} for node in nodes],
        "pageInfo": {"hasNextPage": cursor is not None, "endCursor": cursor},
    }


def report(report_id, references, created_at="2026-12-01T00:00:00Z"):
    return {
        "id": report_id,
        "name": "Article",
        "created_at": created_at,
        "externalReferences": references,
    }


RSS_REFERENCE = {
    "source_name": "Article",
    "url": "https://example.test/article",
    "description": "Feed Article. Retrieved 2026-12-01T00:00:00.000Z.",
}


def test_backfill_paginates_reports_and_references_and_queues_only_rss():
    api = MagicMock()

    def query(query_text, variables):
        if query_text == QUEUE_QUERY:
            return {"data": {"stixCoreObjectEdit": {"askEnrichment": {"id": "work"}}}}
        if query_text == REFERENCES_QUERY:
            assert variables["id"] == "rss-1"
            assert variables["after"] == "ref-cursor"
            return {
                "data": {
                    "report": {
                        "externalReferences": connection([RSS_REFERENCE]),
                    }
                }
            }
        assert query_text == REPORTS_QUERY
        if variables["after"] is None:
            return {
                "data": {
                    "reports": connection(
                        [
                            report("non-rss", connection([])),
                            report("rss-1", connection([], "ref-cursor")),
                        ],
                        "report-cursor",
                    )
                }
            }
        assert variables["after"] == "report-cursor"
        return {
            "data": {
                "reports": connection(
                    [
                        report("rss-2", connection([RSS_REFERENCE])),
                        report(
                            "new",
                            connection([RSS_REFERENCE]),
                            "2026-12-07T00:00:00Z",
                        ),
                    ]
                )
            }
        }

    api.query.side_effect = query
    assert backfill(api, "connector-id", BEFORE, dry_run=False, delay=0) == 2
    assert [
        call.args[1] for call in api.query.call_args_list if call.args[0] == QUEUE_QUERY
    ] == [
        {"id": "rss-1", "connectorId": "connector-id"},
        {"id": "rss-2", "connectorId": "connector-id"},
    ]


def test_dry_run_does_not_queue():
    api = MagicMock()
    api.query.return_value = {
        "data": {"reports": connection([report("rss", connection([RSS_REFERENCE]))])}
    }
    assert backfill(api, "connector-id", BEFORE, dry_run=True, delay=0) == 1
    assert all(call.args[0] != QUEUE_QUERY for call in api.query.call_args_list)


def test_invalid_pagination_cursor_is_an_error():
    api = MagicMock()
    api.query.return_value = {
        "data": {
            "reports": {
                "edges": [],
                "pageInfo": {"hasNextPage": True, "endCursor": None},
            }
        }
    }
    with pytest.raises(ValueError, match="pagination cursor"):
        list(iter_rss_reports(api, BEFORE))


def test_enrichment_failure_is_not_reported_as_queued(capsys):
    api = MagicMock()
    api.query.side_effect = [
        {"data": {"reports": connection([report("rss", connection([RSS_REFERENCE]))])}},
        ValueError("API error"),
    ]

    with pytest.raises(ValueError, match="API error"):
        backfill(api, "connector-id", BEFORE, dry_run=False, delay=0)

    assert "Queued rss" not in capsys.readouterr().out


def test_missing_enrichment_result_is_an_error():
    api = MagicMock()
    api.query.side_effect = [
        {"data": {"reports": connection([report("rss", connection([RSS_REFERENCE]))])}},
        {"data": {"stixCoreObjectEdit": {"askEnrichment": None}}},
    ]

    with pytest.raises(ValueError, match="did not queue report rss"):
        backfill(api, "connector-id", BEFORE, dry_run=False, delay=0)
