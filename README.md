# Ghost Data Audit

A deterministic, rule-based deletion-audit pipeline that checks whether a customer's authorized data-deletion request actually completed across SQL snapshots, JSON exports, logs, text records, and PDF documents.

Started at **HackerRank Orchestrate (October 2026)** and improved afterwards with AI coding assistance. This is a **rule-based pipeline** — not an AI agent, with no external model calls and no API keys required.

- **Live Demo (synthetic data):** https://awneeshmishra433.github.io/hacker_rank_orchestrate/
- **Repository:** https://github.com/awneeshmishra433/hacker_rank_orchestrate

## Problem

Deletion workflows often report `COMPLETE` while personal data remains in replicas, search indexes, analytics tables, support attachments, exports, or backups — or while active connectors and restore paths can recreate deleted data. This tool reconstructs the state at each case's `audit_at` cutoff from direct evidence rather than trusting workflow claims.

## How It Works

1. **Intent Classification** (`auditor/rule_engine/intent_classifier.py`) — Checks whether `request_text` authorizes deletion (English, Spanish, French, Portuguese, Japanese, Korean) and rejects access, export, correction, and opt-out requests as `NOT_APPLICABLE`.
2. **Identity Resolution** (`auditor/identity_resolver/resolver.py`) — Chains current and historical emails, phones, and SHA-256 email hashes from `user_identities.csv` and `user_audit_log.csv`.
3. **Evidence Extraction** (`auditor/evidence_extractors/`) — Parses `.json`, `.sql` (SQLite in-memory), `.log`, `.txt`, and `.pdf` (`pypdf`). Enforces manifest `captured_at <= audit_at` and follows only explicit identifiers and same-row/object links (`source_resource_id`, etc.) — no user-number or time-window guessing.
4. **State Reconstruction** (`auditor/state_reconstructor/reconstructor.py`) — Prioritizes newer direct evidence over earlier `system_activity.csv` claims (`SUCCESS` / `FAILED` / `PARTIAL`).
5. **Plan Building & Validation** (`auditor/plan_builder/builder.py`, `auditor/validator/output_validator.py`) — Applies `deletion_rules.csv`, orders phases `FINDING` → `REMEDIATION` → `VERIFICATION` (disabling flows and blocking restores before changing data), and returns `INSUFFICIENT_EVIDENCE` if no account or tombstone record was verified.

## How to Run

```bash
pip install -r requirements.txt

# Run the synthetic test suite (no external dataset needed)
python -m pytest tests/ -v

# Run the pipeline on the included synthetic demo dataset
python auditor/main.py --dataset-dir demo_data --input demo_data/deletion_requests.csv --output demo_output.csv

# Regenerate the static demo data and preview locally
python scripts/build_demo_data.py
python -m http.server 8000 --directory docs
```

Score predictions against any ground-truth CSV (both arguments are required):

```bash
python auditor/evaluation/main.py path/to/predictions.csv path/to/ground_truth.csv
```

## Real Results

### 32-Case Development Set (HackerRank starter dataset)

Reproducing these scores requires HackerRank's dataset (not redistributed here): https://github.com/interviewstreet/hackerrank-orchestrate-october26

These 32 cases are a **development set**, not a held-out test set. `INSUFFICIENT_EVIDENCE` extends the contest's original three statuses and is scored as **wrong**.

| Stage | Status Acc | False `COMPLETE` | False `INCOMPLETE` | Step F1 | Exact Seq | Avg LCS |
|---|---:|---:|---:|---:|---:|---:|
| Untouched baseline | 75.00% | 6 | 2 | 57.47% | 18.75% | 45.35% |
| After fixes (before account/tombstone gate) | 90.62% | 0 | 0 | 87.32% | 25.00% | 69.59% |
| Current (requires verified account or tombstone) | **75.00%** | **0** | **0** | **82.70%** | **25.00%** | **61.25%** |

**Why status accuracy is 75.00%:** Requiring a verified `account_service` or `identity_service` tombstone record before reporting `COMPLETE` intentionally lowered status accuracy from `90.62%` to `75.00%`. In 8 of the 32 cases, no non-PNG evidence up to `audit_at` explicitly linked an account or tombstone to the subject, so the pipeline reports `INSUFFICIENT_EVIDENCE` instead of assuming `COMPLETE`.

### Synthetic Extra Cases & Spot Audits

- **4 synthetic extra cases** (`tests/fixtures/extra_cases/`): `100.00%` status accuracy, `100.00%` step F1, `100.00%` exact sequence, `100.00%` avg LCS.
- **Two disjoint 10-case manual audits of `COMPLETE` predictions** (`seed=42` and `seed=7` on the 518-case run) each uncovered 1 real false `COMPLETE` caused by general extractor bugs (`customer_analytics_profiles` table order in SQL; quoted phone keys in logs), both fixed with regression tests.

See [evaluation/evaluation_report.md](evaluation/evaluation_report.md) and [docs/RULES.md](docs/RULES.md) for details.

## Limitations

- **No screenshot OCR:** `.png` files return no records rather than guessing from activity timestamps.
- **Unlinked anonymized/account records:** Records with `null` identifiers or missing explicit links cannot be tied back to a user without guessing.
- **Keyword-based intent:** Novel phrasings or typos outside the multilingual lexicon may be misclassified as `NOT_APPLICABLE`.

## What I Learned

- **Evidence beats workflow claims:** Never mark a deletion complete from `reported_status` or `reported_result`, and never let internal JSON timestamps bypass a file's manifest `captured_at`.
- **Measure honestly:** Catching a self-comparing scorer, removing heuristics, and randomly auditing `COMPLETE` outputs surfaced bugs that aggregate accuracy hid.
- **Fail closed:** Reporting `INSUFFICIENT_EVIDENCE` with zero false `COMPLETE` results is far safer than guessing an account ID or citing an unrelated file.

## License

MIT — see [LICENSE](LICENSE).
