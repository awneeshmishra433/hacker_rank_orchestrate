import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.log_extractor import LogEvidenceExtractor
from auditor.identity_resolver.resolver import IdentityProfile
from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_log_extractor_preserves_quoted_phone_in_scan_key_and_matched_value(tmp_path):
    p = tmp_path / "events.log"
    p.write_text(
        '2026-09-15T11:51:36Z level=DEBUG service=support_platform trace_id=tr-1 event=attachment_scan_started scan_key="+1 555 010 9999"\n'
        '2026-09-15T11:51:46Z level=WARN service=support_platform trace_id=tr-1 resource_id=support_900 event=attachment_pii_scan matched_value="+1 555 010 9999" file=doc.pdf\n',
        encoding="utf-8",
    )
    recs = LogEvidenceExtractor.extract_records_from_log(str(p), "ev_log", "obs", "2026-09-15T12:00:00Z")
    assert len(recs) == 1
    assert "+1 555 010 9999" in recs[0]["subject_keys"]

    res = StateReconstructor.reconstruct_for_case("c1", "2026-09-15T12:00:00Z", IdentityProfile("user_1"), recs, [])
    status, steps = PlanBuilder.build_plan(True, res)
    assert status == "INCOMPLETE"
    assert steps[0]["operation"] == "REPORT_REMAINING_RECORD"
    assert steps[1]["operation"] == "DELETE_RECORD"
