import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.log_extractor import LogEvidenceExtractor
from auditor.evidence_extractors.sql_extractor import SQLEvidenceExtractor
from auditor.identity_resolver.resolver import IdentityProfile
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_log_raw_lines_parsed_for_active_data_flow():
    ev = [
        {
            "file_id": "ev_log",
            "file_path": "events.log",
            "captured_at": "2026-09-15T11:59:00Z",
            "origin": "observability",
            "system_id": "integration_service",
            "resource_id": "data_flow_101",
            "subject_keys": {"alice@example.com"},
            "raw_lines": [
                "2026-09-15T11:58:00Z level=WARN service=integration_service trace_id=tr-1 resource_id=data_flow_101 enabled=true"
            ],
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c1", "2026-09-15T12:00:00Z", IdentityProfile("user_1"), ev, [])
    assert res["data_flow_101"].is_active_flow is True
    assert res["data_flow_101"].is_compliant is False


def test_sqlite_integer_restore_allowed_flagged():
    ev = [
        {
            "file_id": "ev_sql",
            "file_path": "inv.sql",
            "captured_at": "2026-09-16T08:00:00Z",
            "origin": "inventory",
            "system_id": "backup_service",
            "resource_id": "backup_202",
            "subject_keys": {"bob@example.com"},
            "raw_item": {"resource_id": "backup_202", "restore_allowed": 1},
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c2", "2026-09-16T09:00:00Z", IdentityProfile("user_2"), ev, [])
    assert res["backup_202"].is_restore_risk is True
    assert res["backup_202"].is_compliant is False


def test_sql_extractor_recurses_into_record_json_document(tmp_path):
    sql = """
    CREATE TABLE records (resource_id TEXT, origin_system TEXT, record_json TEXT);
    INSERT INTO records VALUES (
      'search_303',
      'search_service',
      '{"resource_id":"search_303","document":{"display_name":"Cara","email":"cara@example.com","customer_reference":"user_3"}}'
    );
    """
    p = tmp_path / "snap.sql"
    p.write_text(sql, encoding="utf-8")
    recs = SQLEvidenceExtractor.extract_records_from_sql(str(p), "ev_sql", "replica", "2026-09-21T10:00:00Z")
    assert len(recs) == 1
    assert "cara@example.com" in recs[0]["subject_keys"]
    assert "user_3" in recs[0]["subject_keys"]


def test_reconstructor_parses_record_json_string_for_analytics_pii():
    ev = [
        {
            "file_id": "ev_sql",
            "file_path": "rep.sql",
            "captured_at": "2026-09-21T10:00:00Z",
            "origin": "replica",
            "system_id": "analytics_platform",
            "resource_id": "analytics_404",
            "subject_keys": {"dave@example.com"},
            "raw_item": {
                "resource_id": "analytics_404",
                "record_json": json.dumps({"user_id": "user_4", "email": "dave@example.com"}),
            },
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c4", "2026-09-21T10:00:00Z", IdentityProfile("user_4"), ev, [])
    assert res["analytics_404"].is_pii_exposed is True
    assert res["analytics_404"].is_compliant is False


def test_reconstructor_parses_pdf_support_attachment_text():
    ev = [
        {
            "file_id": "ev_pdf",
            "file_path": "synthetic/documents/support_attachment.pdf",
            "captured_at": "2026-09-12T07:30:00Z",
            "origin": "support_platform",
            "system_id": "support_platform",
            "resource_id": "support_505",
            "subject_keys": {"eve@example.com"},
            "raw_text": "DELIVERY ADDRESS CORRECTION REQUEST support_505 eve@example.com",
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c5", "2026-09-12T08:00:00Z", IdentityProfile("user_5"), ev, [])
    assert res["support_505"].data_category == "SUPPORT_ATTACHMENT"
    assert res["support_505"].is_present is True
    assert res["support_505"].is_compliant is False


def test_log_extractor_skips_literal_null_keys(tmp_path):
    p = tmp_path / "trace.log"
    p.write_text(
        "2026-09-26T09:54:09Z level=DEBUG service=analytics_platform trace_id=t1 resource_id=analytics_606 lookup_key=null email=null\n",
        encoding="utf-8",
    )
    recs = LogEvidenceExtractor.extract_records_from_log(str(p), "ev_log", "readback", "2026-09-26T10:00:00Z")
    assert len(recs) == 1
    assert "null" not in recs[0]["subject_keys"]
