import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.evaluation.main import score_predictions
from auditor.main import run_audit


def test_rebuilt_synthetic_extra_cases_end_to_end(tmp_path):
    fixture_dir = os.path.join(os.path.dirname(__file__), "fixtures", "extra_cases")
    input_csv = os.path.join(fixture_dir, "extra_requests.csv")
    truth_csv = os.path.join(fixture_dir, "extra_ground_truth.csv")
    pred_csv = tmp_path / "extra_pred.csv"

    run_audit(input_csv, str(pred_csv), dataset_dir=fixture_dir)
    results = score_predictions(str(pred_csv), truth_csv)

    assert results["total_cases"] == 4
    assert results["case_status_accuracy"] == 1.0
    assert results["step_f1"] == 1.0
    assert results["exact_sequence_accuracy"] == 1.0
