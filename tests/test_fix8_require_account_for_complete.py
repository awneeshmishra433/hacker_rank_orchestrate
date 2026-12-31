import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import ResourceState


def test_complete_rejected_without_account_or_tombstone():
    audit = ResourceState("security_service", "audit_record_10", "SECURITY_AUDIT_LOG")
    audit.is_compliant = True
    audit.evidence_id = "ev_1"
    status, steps = PlanBuilder.build_plan(True, {"audit_record_10": audit})
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []


def test_complete_allowed_with_verified_account():
    acc = ResourceState("account_service", "account_10", "USER_PROFILE")
    acc.is_compliant = True
    acc.evidence_id = "ev_1"
    status, steps = PlanBuilder.build_plan(True, {"account_10": acc})
    assert status == "COMPLETE"
    assert len(steps) == 1


def test_complete_allowed_with_verified_tombstone():
    tomb = ResourceState("identity_service", "tombstone_10", "ACCOUNT_TOMBSTONE")
    tomb.is_compliant = True
    tomb.evidence_id = "ev_1"
    status, steps = PlanBuilder.build_plan(True, {"tombstone_10": tomb})
    assert status == "COMPLETE"
    assert len(steps) == 1
