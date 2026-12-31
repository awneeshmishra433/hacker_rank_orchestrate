import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.identity_resolver.resolver import IdentityProfile
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_newer_evidence_present_overrides_earlier_delete_success_claim():
    ev = [
        {
            "file_id": "ev_replica",
            "file_path": "support_replica.log",
            "captured_at": "2026-09-17T22:00:00Z",
            "origin": "support_platform",
            "system_id": "support_platform",
            "resource_id": "support_700",
            "subject_keys": {"alice@example.com"},
            "raw_lines": [
                "2026-09-17T22:00:05Z level=INFO service=support_replica trace_id=t1 resource_id=support_700 rows=1 marker_found=false"
            ],
        }
    ]
    acts = [
        {
            "activity_id": "act_1",
            "event_time": "2026-09-02T10:00:00Z",
            "event_type": "DELETE_RECORD",
            "target_system": "support_platform",
            "resource_id": "support_700",
            "reported_result": "SUCCESS",
            "details": "Worker reported delete succeeded for support_700.",
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c1", "2026-09-18T00:00:00Z", IdentityProfile("user_1"), ev, acts)
    assert res["support_700"].is_present is True
    assert res["support_700"].is_compliant is False
    assert res["support_700"].evidence_id == "ev_replica"


def test_newer_404_evidence_overrides_earlier_failed_delete_activity():
    ev = [
        {
            "file_id": "ev_lookup",
            "file_path": "events.log",
            "captured_at": "2026-09-15T11:59:00Z",
            "origin": "observability",
            "system_id": "account_service",
            "resource_id": "account_800",
            "subject_keys": {"bob@example.com"},
            "raw_lines": [
                "2026-09-15T11:56:00Z level=INFO service=account_service trace_id=t2 resource_id=account_800 event=profile_lookup_completed rows=0 http_status=404"
            ],
        }
    ]
    acts = [
        {
            "activity_id": "act_2",
            "event_time": "2026-08-22T11:00:00Z",
            "event_type": "DELETE_RECORD",
            "target_system": "account_service",
            "resource_id": "account_800",
            "reported_result": "FAILED",
            "details": "Worker reported delete failed for account_800.",
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c2", "2026-09-15T12:00:00Z", IdentityProfile("user_2"), ev, acts)
    assert res["account_800"].is_present is False
    assert res["account_800"].is_compliant is True
    assert res["account_800"].evidence_id == "ev_lookup"


def test_activity_only_failure_cites_activity_id():
    acts = [
        {
            "activity_id": "act_3",
            "event_time": "2026-09-10T10:00:00Z",
            "event_type": "DELETE_RECORD",
            "target_system": "search_service",
            "resource_id": "search_900",
            "reported_result": "FAILED",
            "details": "Worker failed deleting search_900 for carol@example.com.",
        }
    ]
    res = StateReconstructor.reconstruct_for_case("c3", "2026-09-15T12:00:00Z", IdentityProfile("user_3"), [], acts)
    assert res["search_900"].is_compliant is False
    assert res["search_900"].evidence_id == "act_3"
