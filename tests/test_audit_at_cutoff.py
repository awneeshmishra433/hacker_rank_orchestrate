import csv
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.main import run_audit


def _write_csv(path, headers, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(headers)
        w.writerows(rows)


def test_evidence_and_activity_after_audit_at_are_excluded(tmp_path):
    ds = tmp_path / "ds"
    ev_dir = ds / "evidence" / "records"
    ev_dir.mkdir(parents=True)

    _write_csv(
        ds / "user_identities.csv",
        ["user_id", "name", "email", "phone", "email_hash", "updated_at"],
        [["user_1", "Pat Kim", "pat@example.com", "+1 555 0100", "hash1", "2026-01-01T00:00:00Z"]],
    )
    _write_csv(
        ds / "user_audit_log.csv",
        ["audit_id", "user_id", "changed_at", "field_name", "old_value", "new_value"],
        [],
    )
    _write_csv(
        ds / "deletion_rules.csv",
        ["rule_id", "data_category", "condition", "required_action"],
        [
            ["rule_01", "USER_PROFILE", "Always", "DELETE"],
            ["rule_03", "SEARCH_INDEX_ENTRY", "Always", "DELETE"],
        ],
    )
    # Earlier evidence confirms account_1 is absent at 2026-09-10
    early_bundle = {
        "snapshots": [
            {
                "data_store": "account_service",
                "captured_at": "2026-09-10T09:00:00Z",
                "records": [
                    {
                        "resource_id": "account_1",
                        "customer_reference": "user_1",
                        "email": "pat@example.com",
                        "status_code": 404,
                    }
                ],
            }
        ]
    }
    (ev_dir / "early.json").write_text(json.dumps(early_bundle), encoding="utf-8")

    # Later bundle has an INNER timestamp before audit_at, but manifest captured_at AFTER audit_at!
    late_bundle = {
        "snapshots": [
            {
                "data_store": "search_service",
                "captured_at": "2026-09-09T09:00:00Z",
                "records": [
                    {
                        "resource_id": "search_1",
                        "email": "pat@example.com",
                    }
                ],
            }
        ]
    }
    (ev_dir / "late.json").write_text(json.dumps(late_bundle), encoding="utf-8")

    _write_csv(
        ds / "evidence_files.csv",
        ["file_id", "file_path", "origin", "captured_at"],
        [
            ["ev_early", "evidence/records/early.json", "account_service", "2026-09-10T10:00:00Z"],
            ["ev_late", "evidence/records/late.json", "search_service", "2026-09-20T10:00:00Z"],
        ],
    )
    # Activity AFTER audit_at must also be ignored
    _write_csv(
        ds / "system_activity.csv",
        ["activity_id", "event_time", "event_type", "source_system", "target_system", "resource_id", "reported_result", "details"],
        [
            [
                "act_future",
                "2026-09-16T10:00:00Z",
                "SYNC_RECORD",
                "connector",
                "search_service",
                "search_future",
                "SUCCESS",
                "Synced search_future for pat@example.com",
            ]
        ],
    )

    req_csv = tmp_path / "reqs.csv"
    _write_csv(
        req_csv,
        ["case_id", "email", "requested_at", "reported_status", "reported_at", "audit_at", "request_text"],
        [
            [
                "c_cutoff",
                "pat@example.com",
                "2026-09-01T00:00:00Z",
                "COMPLETE",
                "2026-09-05T00:00:00Z",
                "2026-09-15T00:00:00Z",
                "Please delete my account and all personal data.",
            ]
        ],
    )
    out_csv = tmp_path / "out.csv"
    run_audit(str(req_csv), str(out_csv), dataset_dir=str(ds))

    rows = list(csv.DictReader(open(out_csv, encoding="utf-8")))
    assert len(rows) == 1
    assert rows[0]["deletion_status"] == "COMPLETE"
    steps = json.loads(rows[0]["steps_json"])
    assert len(steps) == 1
    assert steps[0]["resource_id"] == "account_1"
    assert steps[0]["evidence_id"] == "ev_early"
