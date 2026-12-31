# Deletion Audit Rules

This document describes the rules actually implemented by the `auditor/` package.

## 1. Intent Classification

`auditor/rule_engine/intent_classifier.py` determines whether `request_text` authorizes deletion.

- Non-deletion patterns (access requests, exports, corrections, marketing opt-outs, keeping an account active) return `False` → status `NOT_APPLICABLE`, `steps_json = []`.
- Deletion keywords/stems cover English, Spanish, French, Portuguese, Japanese, and Korean.
- Requests matching no deletion keyword return `NOT_APPLICABLE`.

## 2. Identity Resolution

`auditor/identity_resolver/resolver.py` resolves a request email (case-insensitive) against:

1. `user_identities.csv` (current email snapshot).
2. `user_audit_log.csv` (`field_name == 'email'`, `old_value` or `new_value`).

Once a `user_id` is found, all current and historical `email`, `phone`, and `email_hash` values for that `user_id` are collected into the subject's identifier set.

## 3. Temporal Cutoff (`audit_at`)

- Evidence files use their **manifest `captured_at`** from `evidence_files.csv` for cutoff checks (`captured_at <= audit_at`).
- Internal snapshot timestamps inside JSON bundles or `.txt` lines are preserved separately (`snapshot_captured_at`, `event_time`) and never override the manifest `captured_at` to leak later files into earlier audits.
- Activity events in `system_activity.csv` are filtered to `event_time <= audit_at`.

## 4. Evidence Extraction & Linking

- **Supported formats:** `.json`, `.sql` (SQLite in-memory), `.log`, `.txt`, `.pdf` (`pypdf`).
- **Unsupported format:** `.png` screenshots. OCR is not configured, so `ImageEvidenceExtractor` returns `[]` rather than guessing from activity timestamps.
- **Explicit links only:** Resources are connected to a subject strictly through explicit identifiers in the same row, object, trace, or document (emails, `user_id`, phones including quoted values with spaces, 64-hex hashes), plus explicit same-row/object foreign-key fields (`source_resource_id`, `parent_resource_id`, `target_resource_id`, `related_resource_id`, `account_id`). No linking by user-ID numbers or time windows is performed.
- **Normalized systems (9):** `account_service`, `search_service`, `analytics_platform`, `support_platform`, `export_service`, `integration_service`, `backup_service`, `security_service`, `identity_service`. Specific table/resource names (e.g., `customer_analytics_profiles`) are checked before generic `profile`.

## 5. Evidence vs Activity Claims

- Direct evidence is processed in chronological order so the latest observation wins.
- `system_activity.csv` `reported_result` values (`SUCCESS`, `FAILED`, `PARTIAL`) are treated as claims: they **never** override direct evidence with `captured_at >= event_time`.
- When an activity itself is the only proof of a violation (no evidence file covers the resource), the finding cites the `activity_id` as `evidence_id`.

## 6. Policy Mapping (`deletion_rules.csv`)

`auditor/plan_builder/builder.py` loads `deletion_rules.csv` and applies actions by `data_category`:

| Data Category | Required Action | Remediation | Verification |
|---|---|---|---|
| `USER_PROFILE` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `SECONDARY_IDENTIFIER` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `SEARCH_INDEX_ENTRY` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `CACHE_ENTRY` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `SUPPORT_MESSAGE` | `REDACT` | `REDACT_RECORD` | `VERIFY_RECORD_REDACTED` |
| `SUPPORT_ATTACHMENT` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `ANALYTICS_PROFILE` | `ANONYMIZE` | `ANONYMIZE_RECORD` | `VERIFY_RECORD_ANONYMIZED` |
| `PRODUCT_TELEMETRY` | `ANONYMIZE` | `ANONYMIZE_RECORD` | `VERIFY_RECORD_ANONYMIZED` |
| `USER_EXPORT` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `MARKETING_PROFILE` | `DELETE` | `DELETE_RECORD` | `VERIFY_RECORD_ABSENT` |
| `EMAIL_DELIVERY_LOG` | `REDACT` | `REDACT_RECORD` | `VERIFY_RECORD_REDACTED` |
| `SECURITY_AUDIT_LOG` | `RETAIN` | *(none)* | `VERIFY_RECORD_PRESENT` |
| `LEGAL_HOLD_RECORD` | `RETAIN` | *(none)* | `VERIFY_RECORD_PRESENT` |
| `BACKUP_ARCHIVE` | `RETAIN` (block restore) | `BLOCK_RESTORE` | `VERIFY_RESTORE_BLOCKED` |
| `ACCOUNT_TOMBSTONE` | `REDACT` | `REDACT_RECORD` | `VERIFY_RECORD_REDACTED` |

Active data flows (`DATA_FLOW` / `integration_service`) are remediated with `DISABLE_DATA_FLOW` and verified with `VERIFY_DATA_FLOW_DISABLED`.

## 7. Statuses & `INSUFFICIENT_EVIDENCE`

- `NOT_APPLICABLE`: request does not authorize deletion (`steps_json = []`).
- `INCOMPLETE`: one or more findings violate policy or pose a recreation/restore risk. Plan phases run strictly `FINDING` → `REMEDIATION` → `VERIFICATION`. Remediation order disables data flows and blocks restores before modifying records. Findings cite `file_id` or `activity_id`; remediation and post-remediation verification steps use empty `evidence_id`.
- `COMPLETE`: all discovered resources are compliant, every verification step cites direct evidence, **and** at least one `account_service` (`USER_PROFILE`) or `identity_service` (`ACCOUNT_TOMBSTONE`) record was verified.
- `INSUFFICIENT_EVIDENCE`: extends the contest's original three statuses (`steps_json = []`). Returned whenever no resources are discovered, a verification step lacks a backing `evidence_id`, or no account/tombstone record was verified. Scored as wrong against the original three-status benchmark.
