import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.json_extractor import JSONEvidenceExtractor
from auditor.identity_resolver.resolver import IdentityProfile
from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_json_records_schema_uses_item_system_record_type_and_result(tmp_path):
    doc = {
        "origin": "integration_management_service",
        "records": [
            {
                "recorded_at": "2026-08-12T09:00:00Z",
                "system": "search_service",
                "resource_id": "search_1110",
                "record_type": "SEARCH_INDEX_ENTRY",
                "result": "FOUND",
                "subject_reference": "alice@example.com",
            },
            {
                "recorded_at": "2026-08-12T09:00:00Z",
                "system": "support_platform",
                "resource_id": "support_4442",
                "record_type": "SUPPORT_MESSAGE",
                "result": "IDENTIFIABLE",
                "subject_reference": "alice@example.com",
            },
            {
                "recorded_at": "2026-08-12T09:00:00Z",
                "system": "account_service",
                "resource_id": "account_4079",
                "record_type": "USER_PROFILE",
                "result": "NOT_FOUND",
                "subject_reference": "alice@example.com",
            },
        ],
    }
    p = tmp_path / "ledger.json"
    p.write_text(json.dumps(doc), encoding="utf-8")

    recs = JSONEvidenceExtractor.extract_records_from_json(
        str(p), "ev_ledger", "integration_management_service", "2026-08-12T09:00:00Z"
    )
    by_rid = {r["resource_id"]: r for r in recs}
    assert by_rid["search_1110"]["system_id"] == "search_service"
    assert by_rid["search_1110"]["data_category"] == "SEARCH_INDEX_ENTRY"
    assert by_rid["search_1110"]["status"] == "FOUND"
    assert by_rid["support_4442"]["system_id"] == "support_platform"
    assert by_rid["support_4442"]["status"] == "IDENTIFIABLE"
    assert by_rid["account_4079"]["system_id"] == "account_service"

    res = StateReconstructor.reconstruct_for_case("c1", "2026-08-12T09:00:00Z", IdentityProfile("user_1"), recs, [])
    status, steps = PlanBuilder.build_plan(True, res)
    assert status == "INCOMPLETE"
    findings = {(s["system_id"], s["resource_id"], s["operation"]) for s in steps if s["phase"] == "FINDING"}
    assert findings == {
        ("search_service", "search_1110", "REPORT_REMAINING_RECORD"),
        ("support_platform", "support_4442", "REPORT_EXPOSED_PII"),
    }
