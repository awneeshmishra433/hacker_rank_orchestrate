import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evidence_extractors.sql_extractor import SQLEvidenceExtractor
from auditor.identity_resolver.resolver import IdentityProfile
from auditor.plan_builder.builder import PlanBuilder
from auditor.state_reconstructor.reconstructor import StateReconstructor


def test_sql_analytics_profiles_table_not_misclassified_as_account(tmp_path):
    sql = """
    CREATE TABLE customer_analytics_profiles (
        resource_id TEXT, user_id TEXT, email TEXT, phone TEXT, email_hash TEXT
    );
    INSERT INTO customer_analytics_profiles VALUES (
        'analytics_4010', NULL, 'alice@example.com', NULL, NULL
    );
    """
    p = tmp_path / "analytics.sql"
    p.write_text(sql, encoding="utf-8")

    recs = SQLEvidenceExtractor.extract_records_from_sql(
        str(p), "ev_inv", "inventory", "2026-06-18T11:44:03Z"
    )
    assert len(recs) == 1
    assert recs[0]["system_id"] == "analytics_platform"

    res = StateReconstructor.reconstruct_for_case("c1", "2026-06-18T12:00:00Z", IdentityProfile("user_1"), recs, [])
    status, steps = PlanBuilder.build_plan(True, res)
    assert status == "INCOMPLETE"
    assert steps[0]["operation"] == "REPORT_EXPOSED_PII"
    assert steps[0]["system_id"] == "analytics_platform"
