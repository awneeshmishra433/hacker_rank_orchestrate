import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import ResourceState


def test_empty_resources_returns_insufficient_evidence():
    status, steps = PlanBuilder.build_plan(is_deletion_auth=True, resources={})
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []


def test_non_deletion_request_returns_not_applicable():
    status, steps = PlanBuilder.build_plan(is_deletion_auth=False, resources={})
    assert status == "NOT_APPLICABLE"
    assert steps == []


def test_complete_without_account_or_tombstone_returns_insufficient_evidence():
    search = ResourceState("search_service", "search_1", "SEARCH_INDEX_ENTRY")
    search.is_compliant = True
    search.evidence_id = "ev_1"
    status, steps = PlanBuilder.build_plan(True, {"search_1": search})
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []


def test_complete_without_evidence_id_returns_insufficient_evidence():
    acc = ResourceState("account_service", "account_1", "USER_PROFILE")
    acc.is_compliant = True
    acc.evidence_id = ""
    status, steps = PlanBuilder.build_plan(True, {"account_1": acc})
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []
