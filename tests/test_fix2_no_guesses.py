import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.image_extractor import ImageEvidenceExtractor
from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import ResourceState


def test_image_extractor_does_not_guess_from_activity_timestamps(tmp_path):
    fake = tmp_path / "screen.png"
    fake.write_bytes(b"not a real png")
    activities = [
        {
            "event_type": "LINK_RESOURCE_IDENTITY",
            "event_time": "2026-09-26T11:10:00Z",
            "resource_id": "account_9999",
            "target_system": "account_service",
            "details": "Linked account_9999 to user_99 and alice@example.com",
        }
    ]
    result = ImageEvidenceExtractor.extract_records_from_image(
        str(fake), "ev_img", "admin_console", "2026-09-26T11:00:00Z", activities
    )
    assert result == []


def test_plan_builder_returns_insufficient_evidence_when_empty():
    status, steps = PlanBuilder.build_plan(is_deletion_auth=True, resources={})
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []


def test_plan_builder_returns_insufficient_evidence_without_backing_evidence_id():
    res = ResourceState("account_service", "account_123", "USER_PROFILE")
    res.is_compliant = True
    res.evidence_id = ""
    status, steps = PlanBuilder.build_plan(
        is_deletion_auth=True, resources={"account_123": res}, default_evidence_id=""
    )
    assert status == "INSUFFICIENT_EVIDENCE"
    assert steps == []
