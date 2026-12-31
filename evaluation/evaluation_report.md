# Evaluation Report

This report records only metrics produced by running the code in this repository. No fabricated model usage, token counts, or unverified claims are included.

> **Reproducing the 32-case scores:** The 32-case development-set metrics below require HackerRank's dataset, which is not redistributed in this repository. You can obtain the starter repository here:
> https://github.com/interviewstreet/hackerrank-orchestrate-october26
>
> The 32 public sample cases are a **development set**, not a held-out test set.

## 1. Scorer Fix

Previously, `auditor/evaluation/main.py` (formerly `code/evaluation/main.py`) defaulted both CLI arguments to `dataset/sample_output.csv`, comparing ground truth to itself and printing `100.00%`. It now requires both `predictions_csv` and `ground_truth_csv` positional arguments and counts an empty expected plan matched by an empty predicted plan as a full LCS match (`1.0`).

## 2. Development-Set Progression (32 Cases)

`INSUFFICIENT_EVIDENCE` extends the contest's original three statuses and is scored as **wrong** by `auditor/evaluation/main.py`.

| Stage | Status Acc | False `COMPLETE` | False `INCOMPLETE` | `INSUFFICIENT_EVIDENCE` | Step P | Step R | Step F1 | Exact Seq | Avg LCS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Untouched baseline | 75.00% | 6 | 2 | 0 | 64.52% | 51.81% | 57.47% | 18.75% | 45.35% |
| Enforce manifest `captured_at` | 78.12% | 6 | 1 | 0 | 79.73% | 61.14% | 69.21% | 18.75% | 54.37% |
| Remove guesses, fake image extractor, fallback evidence, empty `COMPLETE` | 84.38% | 1 | 0 | 4 | 91.50% | 72.54% | 80.92% | 12.50% | 59.91% |
| Parsing fixes (`raw_lines`, SQLite flags, nested `record_json`, PDF text) | 87.50% | 1 | 0 | 3 | 91.30% | 76.17% | 83.05% | 12.50% | 63.87% |
| Direct evidence over activity claims + `activity_id` citations | 90.62% | 0 | 0 | 3 | 94.97% | 78.24% | 85.80% | 18.75% | 67.63% |
| Policy mapping from `deletion_rules.csv` | 90.62% | 0 | 0 | 3 | 95.65% | 79.79% | 87.01% | 21.88% | 68.81% |
| JSON item-level `system` / `record_type` / `result` parsing | 90.62% | 0 | 0 | 3 | 95.65% | 79.79% | 87.01% | 21.88% | 68.81% |
| Explicit same-row/object resource links (`source_resource_id`) | 90.62% | 0 | 0 | 3 | 95.68% | 80.31% | 87.32% | 25.00% | 69.59% |
| Require verified account/tombstone for `COMPLETE` (current) | **75.00%** | **0** | **0** | **8** | **95.27%** | **73.06%** | **82.70%** | **25.00%** | **61.25%** |

Final 32-case confusion matrix:
`{('COMPLETE', 'INSUFFICIENT_EVIDENCE'): 8, ('COMPLETE', 'COMPLETE'): 2, ('INCOMPLETE', 'INCOMPLETE'): 22}`

Exact Sequence Accuracy briefly dropped from `18.75%` to `12.50%` after removing coincidental account-number and unrelated fallback-evidence guesses, then climbed to `25.00%` once evidence parsing, policy mapping, and explicit `source_resource_id` chaining were fixed. Requiring a verified account or tombstone before returning `COMPLETE` intentionally lowered Status Accuracy from `90.62%` to `75.00%` (8 `COMPLETE` cases lack an explicit non-PNG link to an account/tombstone record and are therefore reported as `INSUFFICIENT_EVIDENCE` rather than assumed `COMPLETE`).

## 3. Manual Spot Audits of `COMPLETE` Predictions (518-Case Run)

Two disjoint random samples of 10 `COMPLETE` cases each (fixed seeds) were manually inspected against all non-PNG evidence and activity records up to `audit_at`:

- **Sample 1 (`seed=42`, 10 of 56 `COMPLETE`):** 9 verified `COMPLETE`; 1 false `COMPLETE` caused by `sql_extractor.py` checking `'profile' in table_name` before `'analytics' in table_name` (misclassifying analytics profile tables as `account_service`). Fixed generally; 3 of 518 cases flipped `COMPLETE → INCOMPLETE`.
- **Sample 2 (`seed=7`, 10 of 44 remaining `COMPLETE`):** 9 verified `COMPLETE`; 1 false `COMPLETE` caused by `log_extractor.py` omitting `scan_key`/`matched_value`/`phone` and truncating quoted phone values at whitespace, plus `reconstructor.py` not recognizing `attachment_pii_scan` as `SUPPORT_ATTACHMENT`. Fixed generally; 3 of 518 cases flipped (`COMPLETE → INCOMPLETE: 1`, `INSUFFICIENT_EVIDENCE → INCOMPLETE: 2`).

Final 518-case status distribution after both fixes:
`{'INCOMPLETE': 336, 'INSUFFICIENT_EVIDENCE': 120, 'COMPLETE': 52, 'NOT_APPLICABLE': 10}`

*(Note: 100% of the remaining 32 `COMPLETE` cases have not been manually audited, and PNG screenshots are not inspected because OCR is not configured.)*

## 4. Synthetic Extra Cases (`tests/fixtures/extra_cases/`)

The original 4 extra cases referenced emails absent from `user_identities.csv` and only matched 1 of 4 statuses. They were rebuilt as self-contained synthetic fixtures covering English exposed support PII, Japanese active account profile, Spanish active data flow matched via historical email, and a German GDPR Art. 15 access request (`NOT_APPLICABLE`):

```text
python auditor/main.py --dataset-dir tests/fixtures/extra_cases --input tests/fixtures/extra_cases/extra_requests.csv --output "$env:TEMP\rebuilt_extra_pred.csv"
python auditor/evaluation/main.py "$env:TEMP\rebuilt_extra_pred.csv" tests/fixtures/extra_cases/extra_ground_truth.csv

Total Cases: 4
Case-Level Status Accuracy: 100.00%
Confusion Matrix: {('INCOMPLETE', 'INCOMPLETE'): 3, ('NOT_APPLICABLE', 'NOT_APPLICABLE'): 1}
Step Precision: 100.00%
Step Recall: 100.00%
Step F1: 100.00%
Exact Sequence Accuracy: 100.00%
Average LCS Ratio: 100.00%
```

## 5. Known Limitations

- **No screenshot OCR:** `.png` evidence files return zero records rather than fabricating links from timestamps.
- **Unlinked anonymized records:** Records whose identifying fields are all `null` cannot be linked back to a specific deletion subject without guessing.
- **Unlinked account/audit records:** When post-deletion evidence does not link an `account_*` or `tombstone_*` record explicitly to the subject, the pipeline returns `INSUFFICIENT_EVIDENCE` rather than assuming `COMPLETE`.
- **No LLM / external API:** Intent classification is keyword/pattern based; novel phrasings or typos outside the lexicon may be misclassified as `NOT_APPLICABLE`.
- **Record-type ambiguity:** When a log line does not declare whether a `support_platform` or `analytics_platform` item is an attachment vs message or secondary identifier vs analytics profile, the pipeline defaults to `deletion_rules.csv`'s category default (`REDACT` / `ANONYMIZE`).
