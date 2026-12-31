import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.identity_resolver.resolver import IdentityProfile
from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_support_attachment_from_txt_uses_delete_policy():
    ev = [
        {
            "file_id": "ev_txt",
            "file_path": "handover.txt",
            "captured_at": "2026-10-01T12:00:00Z",
            "origin": "account_service",
            "system_id": "support_platform",
            "resource_id": "support_100",
            "data_category": "SUPPORT_ATTACHMENT",
            "status": "FOUND",
            "subject_keys": {"alice@example.com"},
            "raw_line": "- 2026-10-01T12:00:00Z | support_platform | support_100 | SUPPORT_ATTACHMENT | FOUND | alice@example.com",
        }
    ]
    resources = StateReconstructor.reconstruct_for_case("c1", "2026-10-01T12:00:00Z", IdentityProfile("user_1"), ev, [])
    rules = [
        {"data_category": "SUPPORT_ATTACHMENT", "required_action": "DELETE"},
        {"data_category": "SUPPORT_MESSAGE", "required_action": "REDACT"},
    ]
    status, steps = PlanBuilder.build_plan(True, resources, deletion_rules=rules)
    assert status == "INCOMPLETE"
    ops = [(s["phase"], s["operation"], s["state"]) for s in steps]
    assert ops == [
        ("FINDING", "REPORT_REMAINING_RECORD", "PRESENT"),
        ("REMEDIATION", "DELETE_RECORD", "ABSENT"),
        ("VERIFICATION", "VERIFY_RECORD_ABSENT", "ABSENT"),
    ]


def test_support_message_uses_redact_policy():
    ev = [
        {
            "file_id": "ev_txt",
            "file_path": "handover.txt",
            "captured_at": "2026-10-01T12:00:00Z",
            "origin": "support_platform",
            "system_id": "support_platform",
            "resource_id": "support_200",
            "data_category": "SUPPORT_MESSAGE",
            "status": "EXPOSED",
            "subject_keys": {"bob@example.com"},
        }
    ]
    resources = StateReconstructor.reconstruct_for_case("c2", "2026-10-01T12:00:00Z", IdentityProfile("user_2"), ev, [])
    rules = [{"data_category": "SUPPORT_MESSAGE", "required_action": "REDACT"}]
    status, steps = PlanBuilder.build_plan(True, resources, deletion_rules=rules)
    assert status == "INCOMPLETE"
    ops = [(s["phase"], s["operation"], s["state"]) for s in steps]
    assert ops == [
        ("FINDING", "REPORT_EXPOSED_PII", "PRESENT"),
        ("REMEDIATION", "REDACT_RECORD", "REDACTED"),
        ("VERIFICATION", "VERIFY_RECORD_REDACTED", "REDACTED"),
    ]


def test_legal_hold_record_is_retained():
    ev = [
        {
            "file_id": "ev_txt",
            "file_path": "handover.txt",
            "captured_at": "2026-10-01T12:00:00Z",
            "origin": "account_service",
            "system_id": "account_service",
            "resource_id": "account_300",
            "data_category": "USER_PROFILE",
            "status": "NOT_FOUND",
            "subject_keys": {"carol@example.com"},
        },
        {
            "file_id": "ev_txt",
            "file_path": "handover.txt",
            "captured_at": "2026-10-01T12:00:00Z",
            "origin": "legal_service",
            "system_id": "legal_service",
            "resource_id": "legal_300",
            "data_category": "LEGAL_HOLD_RECORD",
            "status": "FOUND",
            "subject_keys": {"carol@example.com"},
        },
    ]
    resources = StateReconstructor.reconstruct_for_case("c3", "2026-10-01T12:00:00Z", IdentityProfile("user_3"), ev, [])
    rules = [
        {"data_category": "USER_PROFILE", "required_action": "DELETE"},
        {"data_category": "LEGAL_HOLD_RECORD", "required_action": "RETAIN"},
    ]
    status, steps = PlanBuilder.build_plan(True, resources, deletion_rules=rules)
    assert status == "COMPLETE"
    assert [(s["phase"], s["operation"], s["state"], s["resource_id"]) for s in steps] == [
        ("VERIFICATION", "VERIFY_RECORD_ABSENT", "ABSENT", "account_300"),
        ("VERIFICATION", "VERIFY_RECORD_PRESENT", "PRESENT", "legal_300"),
    ]
