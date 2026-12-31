import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import ResourceState


def test_incomplete_plan_orders_phases_and_disables_flows_and_restores_first():
    acc = ResourceState("account_service", "account_1", "USER_PROFILE")
    acc.is_compliant = True
    acc.evidence_id = "ev_1"

    search = ResourceState("search_service", "search_1", "SEARCH_INDEX_ENTRY")
    search.is_present = True
    search.is_compliant = False
    search.evidence_id = "ev_1"

    support = ResourceState("support_platform", "support_1", "SUPPORT_MESSAGE")
    support.is_pii_exposed = True
    support.is_compliant = False
    support.evidence_id = "ev_1"

    analytics = ResourceState("analytics_platform", "analytics_1", "ANALYTICS_PROFILE")
    analytics.is_pii_exposed = True
    analytics.is_compliant = False
    analytics.evidence_id = "ev_1"

    flow = ResourceState("integration_service", "data_flow_1", "DATA_FLOW")
    flow.is_active_flow = True
    flow.is_compliant = False
    flow.evidence_id = "ev_1"

    backup = ResourceState("backup_service", "backup_1", "BACKUP_ARCHIVE")
    backup.is_restore_risk = True
    backup.is_compliant = False
    backup.evidence_id = "ev_1"

    audit = ResourceState("security_service", "audit_record_1", "SECURITY_AUDIT_LOG")
    audit.is_compliant = True
    audit.evidence_id = "ev_1"

    resources = {
        r.resource_id: r
        for r in (acc, search, support, analytics, flow, backup, audit)
    }

    status, steps = PlanBuilder.build_plan(True, resources)
    assert status == "INCOMPLETE"
    assert [s["step_no"] for s in steps] == list(range(1, len(steps) + 1))

    phases = [s["phase"] for s in steps]
    assert phases == (
        ["FINDING"] * 5 + ["REMEDIATION"] * 5 + ["VERIFICATION"] * 7
    )

    remediation_ops = [s["operation"] for s in steps if s["phase"] == "REMEDIATION"]
    assert remediation_ops == [
        "DISABLE_DATA_FLOW",
        "BLOCK_RESTORE",
        "DELETE_RECORD",
        "REDACT_RECORD",
        "ANONYMIZE_RECORD",
    ]

    for s in steps:
        if s["phase"] == "FINDING":
            assert s["evidence_id"] == "ev_1"
        else:
            assert s["evidence_id"] == ""
