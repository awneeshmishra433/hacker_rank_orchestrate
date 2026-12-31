import argparse
import csv
import json
import os
import sys

# Ensure code package is on python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from auditor.config import (
    DEFAULT_INPUT, DEFAULT_OUTPUT, DATASET_DIR
)
from auditor.loaders.dataset_loader import DatasetLoader
from auditor.identity_resolver.resolver import IdentityResolver, IdentityProfile
from auditor.rule_engine.intent_classifier import IntentClassifier
from auditor.state_reconstructor.reconstructor import StateReconstructor, ResourceState
from auditor.plan_builder.builder import PlanBuilder
from auditor.validator.output_validator import OutputValidator

from auditor.evidence_extractors.json_extractor import JSONEvidenceExtractor
from auditor.evidence_extractors.sql_extractor import SQLEvidenceExtractor
from auditor.evidence_extractors.log_extractor import LogEvidenceExtractor
from auditor.evidence_extractors.pdf_extractor import PDFEvidenceExtractor
from auditor.evidence_extractors.image_extractor import ImageEvidenceExtractor
from auditor.evidence_extractors.txt_extractor import TextEvidenceExtractor

def build_full_evidence_catalog(manifest: dict, activities: list, dataset_dir: str = DATASET_DIR) -> list:
    catalog = []
    for fid, meta in manifest.items():
        fpath = os.path.join(dataset_dir, meta['file_path'])
        ext = os.path.splitext(fpath)[1].lower()
        if ext == '.json':
            catalog.extend(JSONEvidenceExtractor.extract_records_from_json(fpath, fid, meta['origin'], meta['captured_at']))
        elif ext == '.sql':
            catalog.extend(SQLEvidenceExtractor.extract_records_from_sql(fpath, fid, meta['origin'], meta['captured_at']))
        elif ext == '.log':
            catalog.extend(LogEvidenceExtractor.extract_records_from_log(fpath, fid, meta['origin'], meta['captured_at']))
        elif ext == '.pdf':
            catalog.extend(PDFEvidenceExtractor.extract_records_from_pdf(fpath, fid, meta['origin'], meta['captured_at']))
        elif ext == '.png':
            catalog.extend(ImageEvidenceExtractor.extract_records_from_image(fpath, fid, meta['origin'], meta['captured_at'], activities))
        elif ext == '.txt':
            catalog.extend(TextEvidenceExtractor.extract_records_from_txt(fpath, fid, meta['origin'], meta['captured_at']))
    return catalog

def run_audit(input_csv: str, output_csv: str, dataset_dir: str = DATASET_DIR):
    print(f"Starting Deletion Audit Pipeline...")
    print(f"Input: {input_csv}")
    print(f"Output: {output_csv}")

    loader = DatasetLoader(dataset_dir)
    user_identities = loader.load_user_identities()
    user_audit_logs = loader.load_user_audit_log()
    system_activities = loader.load_system_activity()
    deletion_rules = loader.load_deletion_rules()
    evidence_manifest = loader.load_evidence_manifest()
    requests = loader.load_requests(input_csv)

    print(f"Loaded {len(requests)} requests to audit.")
    resolver = IdentityResolver(user_identities, user_audit_logs)

    # Pre-index activities by resource_id and by explicit subject identifiers
    import re
    email_re = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
    uid_re = re.compile(r'\buser_\d+\b', re.IGNORECASE)
    hash_re = re.compile(r'\b[a-f0-9]{64}\b', re.IGNORECASE)

    act_by_res = {}
    act_by_subject = {}

    for a in system_activities:
        rid = a['resource_id']
        act_by_res.setdefault(rid, []).append(a)

        det = a['details'].lower()
        found_keys = (
            set(email_re.findall(det))
            | set(uid_re.findall(det))
            | set(hash_re.findall(det))
        )
        for k in found_keys:
            act_by_subject.setdefault(k.strip('.,;'), []).append(a)

    print("Building evidence catalog across all evidence files...")
    evidence_catalog = build_full_evidence_catalog(evidence_manifest, system_activities, dataset_dir=dataset_dir)
    print(f"Evidence catalog ready: {len(evidence_catalog)} items indexed.")

    output_rows = []

    for req in requests:
        case_id = req['case_id']
        req_email = req['email']
        audit_at = req['audit_at']
        request_text = req['request_text']

        # 1. Intent check
        is_auth = IntentClassifier.is_deletion_authorized(request_text)
        if not is_auth:
            output_rows.append({
                'case_id': case_id,
                'deletion_status': 'NOT_APPLICABLE',
                'steps_json': '[]'
            })
            continue

        # 2. Identity resolution
        profile = resolver.resolve(req_email)
        target_keys = set(profile.emails) | set(profile.phones) | set(profile.email_hashes)
        if profile.user_id:
            target_keys.add(profile.user_id.lower())

        # 3. Discover evidence records on or before audit_at matching this subject
        case_evidence = [
            e for e in evidence_catalog
            if e['captured_at'] <= audit_at and (e['subject_keys'] & target_keys)
        ]

        # 4. Discover activities on or before audit_at linked by explicit identifiers
        seen_act_ids = set()
        case_activities = []
        for k in target_keys:
            for a in act_by_subject.get(k, []):
                if a['event_time'] <= audit_at and a['activity_id'] not in seen_act_ids:
                    seen_act_ids.add(a['activity_id'])
                    case_activities.append(a)

        # Include activities for resources explicitly linked to this subject via evidence
        # or via explicit same-row/object reference fields (e.g., source_resource_id)
        linked_rids = {e['resource_id'] for e in case_evidence} | {a['resource_id'] for a in case_activities}
        for e in case_evidence:
            linked_rids.update(e.get('linked_resource_ids') or ())
        for rid in sorted(linked_rids):
            for a in act_by_res.get(rid, []):
                if a['event_time'] <= audit_at and a['activity_id'] not in seen_act_ids:
                    seen_act_ids.add(a['activity_id'])
                    case_activities.append(a)

        # 5. Reconstruct operational state (no guessed account IDs or fallback evidence)
        resources = StateReconstructor.reconstruct_for_case(
            case_id=case_id,
            audit_at=audit_at,
            profile=profile,
            case_evidence=case_evidence,
            case_activities=case_activities
        )

        # 6. Build plan using dataset/deletion_rules.csv (never cite unrelated fallback evidence)
        status, steps = PlanBuilder.build_plan(
            is_deletion_auth=is_auth,
            resources=resources,
            default_evidence_id="",
            deletion_rules=deletion_rules,
        )

        output_rows.append({
            'case_id': case_id,
            'deletion_status': status,
            'steps_json': json.dumps(steps)
        })

    # Sort output rows by case_id
    output_rows.sort(key=lambda r: r['case_id'])

    # Write output CSV
    os.makedirs(os.path.dirname(os.path.abspath(output_csv)), exist_ok=True)
    with open(output_csv, mode='w', encoding='utf-8', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['case_id', 'deletion_status', 'steps_json'])
        for r in output_rows:
            writer.writerow([r['case_id'], r['deletion_status'], r['steps_json']])

    print(f"Successfully generated {len(output_rows)} rows to {output_csv}")

    # Validate output
    is_valid, errors = OutputValidator.validate_file(output_csv, expected_cases=len(output_rows))
    if not is_valid:
        print(f"Validation warnings/errors ({len(errors)}):")
        for err in errors[:10]:
            print(f"  {err}")
    else:
        print("Output file passed all validation checks successfully!")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Ghost Data Still Exists - Deletion Audit Pipeline")
    parser.add_argument('--input', type=str, default=DEFAULT_INPUT, help="Path to input deletion requests CSV")
    parser.add_argument('--output', type=str, default=DEFAULT_OUTPUT, help="Path to output predictions CSV")
    parser.add_argument('--dataset-dir', type=str, default=DATASET_DIR, help="Path to dataset directory containing identity, activity, rule, and evidence files")
    args = parser.parse_args()

    run_audit(args.input, args.output, dataset_dir=args.dataset_dir)
