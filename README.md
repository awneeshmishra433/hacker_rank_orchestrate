# Ghost Data Audit

A deterministic, rule-based deletion-audit pipeline that checks whether a customer's authorized data-deletion request actually completed across databases, logs, JSON exports, text records, and PDF documents.

> **Status:** Cleaned public repository (Phase 5). Full documentation and static demo page will be added in Phase 6.

## Run

```bash
pip install -r requirements.txt
python auditor/main.py --dataset-dir demo_data --input demo_data/deletion_requests.csv --output demo_output.csv
python -m pytest tests/ -v
```

## Notes

- This is a rule-based pipeline with no external model calls and no API keys required.
- Screenshot OCR is not configured; PNG files are not guessed from activity timestamps.
- `INSUFFICIENT_EVIDENCE` extends the contest's original three statuses (`COMPLETE`, `INCOMPLETE`, `NOT_APPLICABLE`) and is scored as wrong against them.
- The 32-case development-set scores reported in [evaluation/evaluation_report.md](evaluation/evaluation_report.md) require HackerRank's dataset to reproduce: https://github.com/interviewstreet/hackerrank-orchestrate-october26
- Built with AI coding assistance.
