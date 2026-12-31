import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.sql_extractor import SQLEvidenceExtractor


def test_sql_extractor_collects_explicit_source_resource_id(tmp_path):
    sql = """
    CREATE TABLE search_documents_primary (
        resource_id TEXT PRIMARY KEY,
        display_name TEXT,
        email TEXT,
        source_resource_id TEXT,
        indexed_at TEXT
    );
    INSERT INTO search_documents_primary VALUES (
        'search_001',
        'Alex Rivera',
        'alex.rivera@example.com',
        'account_042',
        '2026-09-09T22:12:00Z'
    );
    """
    p = tmp_path / "search.sql"
    p.write_text(sql, encoding="utf-8")

    recs = SQLEvidenceExtractor.extract_records_from_sql(
        str(p), "ev_search", "search_service", "2026-09-10T08:45:00Z"
    )
    assert len(recs) == 1
    assert "alex.rivera@example.com" in recs[0]["subject_keys"]
    assert recs[0]["linked_resource_ids"] == {"account_042"}
