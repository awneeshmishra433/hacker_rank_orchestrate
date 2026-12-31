# Ghost Data Audit

A rule-based Python pipeline that checks whether a customer's data deletion **actually happened**, or only says it did.

**[▶ Live demo](https://awneeshmishra433.github.io/hacker_rank_orchestrate/)** (synthetic data)

![Demo showing six synthetic audit cases](docs/images/demo-overview.png)

### Example: a verified deletion (`demo_01`)

The activity log only reported a partial deletion, but newer evidence shows the account is gone. Files captured after the audit time are excluded.

![Identifiers, activity claims and matched evidence for demo_01](docs/images/demo-evidence.png)

The result is backed by three verification checks, each citing its evidence.

![Findings, remediation plan and verification checks for demo_01](docs/images/demo-verification.png)

## The problem

A deletion workflow can report "Complete" while personal data still sits in replicas, search indexes, support attachments or backups. A sync job can even bring it back. This tool treats workflow reports as claims and checks them against the evidence.

## What it does

1. Decides whether the request really asks for deletion.
2. Links the person's current and old identifiers.
3. Reads SQL, JSON, log, text and PDF evidence captured up to the audit time.
4. Works out what is still present, exposed, syncing or restorable.
5. Produces ordered findings, remediation steps and verification checks.

| Result | Meaning |
| --- | --- |
| `COMPLETE` | Deletion verified, including the account or tombstone record |
| `INCOMPLETE` | Data or a recreation risk remains |
| `NOT_APPLICABLE` | The person did not ask for deletion |
| `INSUFFICIENT_EVIDENCE` | Not enough proof to say either way |

## Run it locally

```bash
git clone https://github.com/awneeshmishra433/hacker_rank_orchestrate
cd hacker_rank_orchestrate
pip install -r requirements.txt pytest

python -m pytest tests/ -q

python auditor/main.py --dataset-dir demo_data --input demo_data/deletion_requests.csv --output demo_output.csv

python -m http.server 8765 --bind 127.0.0.1 --directory docs
```

Then open http://127.0.0.1:8765/.

## Results

Measured on the 32 sample cases from HackerRank's challenge. I used these cases to find and fix bugs, so they are a **development set**, not a test on unseen data.

| Measure | Contest version | Now |
| --- | --- | --- |
| False `COMPLETE` (data remains, reported as gone) | 6 | **0** |
| Step F1 | 57.47% | **82.70%** |
| Exact step sequence | 18.75% | **25.00%** |
| Status accuracy | 75.00% | 75.00% |

Status accuracy did not rise because 8 cases now return `INSUFFICIENT_EVIDENCE` where the sample answer is `COMPLETE`. The tool refuses to confirm a deletion it cannot prove.

The HackerRank dataset is not included here. To reproduce these scores, get it from the [challenge starter repository](https://github.com/interviewstreet/hackerrank-orchestrate-october26). More detail is in the [evaluation report](evaluation/evaluation_report.md).

## Limitations

- No OCR, so screenshot evidence is ignored.
- Records with no identifier cannot be linked to a person.
- Intent detection is keyword based and can miss unusual wording.
- The live demo shows saved pipeline results; it does not run Python in the browser.

## What I learned

- A score is only useful if the scorer is checked. My first version compared the answer file with itself and showed 100%.
- Guessing can look like accuracy. Removing guessed account IDs exposed what the tool really knew.
- Spot-checking individual results found bugs that the summary scores missed.

## Background

Started at HackerRank Orchestrate (October 2026), "Ghost Data Still Exists", and improved afterwards with AI coding assistance.

## Contact

- **Awneesh Mishra**
- Email: [awneeshmishra433@gmail.com](mailto:awneeshmishra433@gmail.com)
- GitHub: [github.com/awneeshmishra433](https://github.com/awneeshmishra433)

## License

[MIT](LICENSE)
