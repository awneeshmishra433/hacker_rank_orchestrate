import csv
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evaluation.main import score_predictions


def _write_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case_id", "deletion_status", "steps_json"])
        w.writerows(rows)


def test_empty_expected_and_empty_predicted_counts_as_full_lcs_match(tmp_path):
    truth = tmp_path / "truth.csv"
    pred = tmp_path / "pred.csv"
    _write_csv(truth, [["c1", "NOT_APPLICABLE", "[]"]])
    _write_csv(pred, [["c1", "NOT_APPLICABLE", "[]"]])

    results = score_predictions(str(pred), str(truth))
    assert results["case_status_accuracy"] == 1.0
    assert results["exact_sequence_accuracy"] == 1.0
    assert results["average_lcs_ratio"] == 1.0


def test_empty_expected_and_non_empty_predicted_counts_as_zero_lcs(tmp_path):
    truth = tmp_path / "truth.csv"
    pred = tmp_path / "pred.csv"
    step = [
        {
            "step_no": 1,
            "phase": "VERIFICATION",
            "system_id": "account_service",
            "resource_id": "account_1",
            "operation": "VERIFY_RECORD_ABSENT",
            "state": "ABSENT",
            "evidence_id": "ev_1",
        }
    ]
    _write_csv(truth, [["c1", "NOT_APPLICABLE", "[]"]])
    _write_csv(pred, [["c1", "COMPLETE", json.dumps(step)]])

    results = score_predictions(str(pred), str(truth))
    assert results["average_lcs_ratio"] == 0.0
