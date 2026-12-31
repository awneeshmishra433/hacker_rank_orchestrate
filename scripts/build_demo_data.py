"""Generate static demo JSON by running the real auditor pipeline on demo_data/."""

import json
import os
import re
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from auditor.identity_resolver.resolver import IdentityResolver
from auditor.loaders.dataset_loader import DatasetLoader
from auditor.main import build_full_evidence_catalog
from auditor.plan_builder.builder import PlanBuilder
from auditor.rule_engine.intent_classifier import IntentClassifier
from auditor.state_reconstructor.reconstructor import StateReconstructor


def _snippet_for_evidence(ev: dict) -> str:
    if ev.get("raw_lines"):
        return " | ".join(str(x) for x in ev["raw_lines"])
    if ev.get("raw_line"):
        return str(ev["raw_line"])
    if ev.get("raw_text"):
        return str(ev["raw_text"])[:300]
    if ev.get("raw_item"):
        item = {k: v for k, v in ev["raw_item"].items() if k != "record_json_parsed"}
        return json.dumps(item, ensure_ascii=False)
    return ""


def build_demo_payload(dataset_dir: str) -> dict:
    loader = DatasetLoader(dataset_dir)
    user_identities = loader.load_user_identities()
    user_audit_logs = loader.load_user_audit_log()
    system_activities = loader.load_system_activity()
    deletion_rules = loader.load_deletion_rules()
    evidence_manifest = loader.load_evidence_manifest()
    requests = loader.load_requests(os.path.join(dataset_dir, "deletion_requests.csv"))

    resolver = IdentityResolver(user_identities, user_audit_logs)
    evidence_catalog = build_full_evidence_catalog(
        evidence_manifest, system_activities, dataset_dir=dataset_dir
    )

    email_re = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
    uid_re = re.compile(r"\buser_\d+\b", re.IGNORECASE)
    hash_re = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)

    act_by_res = {}
    act_by_subject = {}
    for a in system_activities:
        act_by_res.setdefault(a["resource_id"], []).append(a)
        det = a["details"].lower()
        found_keys = set(email_re.findall(det)) | set(uid_re.findall(det)) | set(hash_re.findall(det))
        for k in found_keys:
            act_by_subject.setdefault(k.strip(".,;"), []).append(a)

    cases = []
    for req in requests:
        case_id = req["case_id"]
        req_email = req["email"]
        audit_at = req["audit_at"]
        request_text = req["request_text"]

        is_auth = IntentClassifier.is_deletion_authorized(request_text)
        profile = resolver.resolve(req_email)
        target_keys = set(profile.emails) | set(profile.phones) | set(profile.email_hashes)
        if profile.user_id:
            target_keys.add(profile.user_id.lower())

        excluded_after_cutoff = [
            {
                "file_id": fid,
                "file_path": meta["file_path"],
                "origin": meta["origin"],
                "captured_at": meta["captured_at"],
            }
            for fid, meta in sorted(evidence_manifest.items())
            if meta["captured_at"] > audit_at
        ]

        if not is_auth:
            cases.append(
                {
                    "case_id": case_id,
                    "email": req_email,
                    "requested_at": req["requested_at"],
                    "reported_status": req["reported_status"],
                    "reported_at": req["reported_at"],
                    "audit_at": audit_at,
                    "request_text": request_text,
                    "deletion_authorized": False,
                    "deletion_status": "NOT_APPLICABLE",
                    "identifiers": profile.to_dict(),
                    "evidence_matched": [],
                    "evidence_excluded_after_cutoff": excluded_after_cutoff,
                    "activities_matched": [],
                    "findings": [],
                    "remediations": [],
                    "verifications": [],
                    "steps": [],
                }
            )
            continue

        case_evidence = [
            e
            for e in evidence_catalog
            if e["captured_at"] <= audit_at and (e["subject_keys"] & target_keys)
        ]

        seen_act_ids = set()
        case_activities = []
        for k in target_keys:
            for a in act_by_subject.get(k, []):
                if a["event_time"] <= audit_at and a["activity_id"] not in seen_act_ids:
                    seen_act_ids.add(a["activity_id"])
                    case_activities.append(a)

        linked_rids = {e["resource_id"] for e in case_evidence} | {a["resource_id"] for a in case_activities}
        for e in case_evidence:
            linked_rids.update(e.get("linked_resource_ids") or ())
        for rid in sorted(linked_rids):
            for a in act_by_res.get(rid, []):
                if a["event_time"] <= audit_at and a["activity_id"] not in seen_act_ids:
                    seen_act_ids.add(a["activity_id"])
                    case_activities.append(a)

        resources = StateReconstructor.reconstruct_for_case(
            case_id=case_id,
            audit_at=audit_at,
            profile=profile,
            case_evidence=case_evidence,
            case_activities=case_activities,
        )

        status, steps = PlanBuilder.build_plan(
            is_deletion_auth=is_auth,
            resources=resources,
            default_evidence_id="",
            deletion_rules=deletion_rules,
        )

        ev_rows = []
        for e in sorted(case_evidence, key=lambda x: (x["captured_at"], x["file_id"], x["resource_id"])):
            rel_path = os.path.relpath(e["file_path"], dataset_dir).replace("\\", "/")
            ev_rows.append(
                {
                    "file_id": e["file_id"],
                    "file_path": rel_path,
                    "origin": e["origin"],
                    "captured_at": e["captured_at"],
                    "system_id": e["system_id"],
                    "resource_id": e["resource_id"],
                    "data_category": e.get("data_category", ""),
                    "status": e.get("status", ""),
                    "matched_keys": sorted(e["subject_keys"] & target_keys),
                    "linked_resource_ids": sorted(e.get("linked_resource_ids") or ()),
                    "snippet": _snippet_for_evidence(e),
                }
            )

        act_rows = [
            {
                "activity_id": a["activity_id"],
                "event_time": a["event_time"],
                "event_type": a["event_type"],
                "target_system": a["target_system"],
                "resource_id": a["resource_id"],
                "reported_result": a["reported_result"],
                "details": a["details"],
            }
            for a in sorted(case_activities, key=lambda x: (x["event_time"], x["activity_id"]))
        ]

        cases.append(
            {
                "case_id": case_id,
                "email": req_email,
                "requested_at": req["requested_at"],
                "reported_status": req["reported_status"],
                "reported_at": req["reported_at"],
                "audit_at": audit_at,
                "request_text": request_text,
                "deletion_authorized": True,
                "deletion_status": status,
                "identifiers": profile.to_dict(),
                "evidence_matched": ev_rows,
                "evidence_excluded_after_cutoff": excluded_after_cutoff,
                "activities_matched": act_rows,
                "findings": [s for s in steps if s["phase"] == "FINDING"],
                "remediations": [s for s in steps if s["phase"] == "REMEDIATION"],
                "verifications": [s for s in steps if s["phase"] == "VERIFICATION"],
                "steps": steps,
            }
        )

    cases.sort(key=lambda c: c["case_id"])
    return {
        "data_notice": "100% synthetic demo dataset — fictional identities and records generated via scripts/build_demo_data.py.",
        "source_dataset": "demo_data/",
        "repo_url": "https://github.com/awneeshmishra433/hacker_rank_orchestrate",
        "cases": cases,
    }


def main():
    dataset_dir = os.path.join(REPO_ROOT, "demo_data")
    out_path = os.path.join(REPO_ROOT, "docs", "data.json")
    payload = build_demo_payload(dataset_dir)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    print(f"Wrote {len(payload['cases'])} synthetic cases to {out_path}")


if __name__ == "__main__":
    main()
