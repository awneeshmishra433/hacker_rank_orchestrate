import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.json_extractor import JSONEvidenceExtractor
from auditor.evidence_extractors.txt_extractor import TextEvidenceExtractor


def test_json_snapshot_bundle_uses_manifest_captured_at(tmp_path):
    bundle = {
        "snapshots": [
            {
                "data_store": "account_service",
                "captured_at": "2026-09-09T12:00:00Z",
                "records": [
                    {
                        "resource_id": "account_1001",
                        "email": "alice@example.com",
                        "account_status": "ACTIVE",
                    }
                ],
            }
        ]
    }
    p = tmp_path / "bundle.json"
    p.write_text(json.dumps(bundle), encoding="utf-8")

    manifest_ts = "2026-09-17T12:00:00Z"
    recs = JSONEvidenceExtractor.extract_records_from_json(
        str(p), "ev_bundle", "records_bundle", manifest_ts
    )
    assert len(recs) == 1
    assert recs[0]["captured_at"] == manifest_ts
    assert recs[0]["snapshot_captured_at"] == "2026-09-09T12:00:00Z"
    assert recs[0]["captured_at"] > "2026-09-15T12:00:00Z"


def test_json_records_schema_uses_manifest_captured_at(tmp_path):
    doc = {
        "origin": "export_service",
        "captured_at": "2026-09-01T00:00:00Z",
        "records": [
            {"resource_id": "export_42", "email": "bob@example.com"}
        ],
    }
    p = tmp_path / "records.json"
    p.write_text(json.dumps(doc), encoding="utf-8")

    manifest_ts = "2026-09-20T00:00:00Z"
    recs = JSONEvidenceExtractor.extract_records_from_json(
        str(p), "ev_rec", "export_service", manifest_ts
    )
    assert len(recs) == 1
    assert recs[0]["captured_at"] == manifest_ts
    assert recs[0]["snapshot_captured_at"] == "2026-09-01T00:00:00Z"


def test_txt_extractor_uses_manifest_captured_at(tmp_path):
    p = tmp_path / "handover.txt"
    p.write_text(
        "- 2026-09-01T10:00:00Z | search_service | search_1 | SEARCH_INDEX_ENTRY | PRESENT | carol@example.com\n",
        encoding="utf-8",
    )
    manifest_ts = "2026-09-20T10:00:00Z"
    recs = TextEvidenceExtractor.extract_records_from_txt(
        str(p), "ev_txt", "handover", manifest_ts
    )
    assert len(recs) == 1
    assert recs[0]["captured_at"] == manifest_ts
    assert recs[0]["event_time"] == "2026-09-01T10:00:00Z"
