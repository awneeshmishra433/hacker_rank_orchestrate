import json
import re
from typing import Dict, List, Any, Optional, Set
from auditor.identity_resolver.resolver import IdentityProfile


def _is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val == 1
    if isinstance(val, str):
        return val.strip().lower() in ('true', '1', 'yes')
    return False


def _has_non_null_value(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return val.strip().lower() not in ('', 'null', 'none')
    return bool(val)


def _has_non_null_kv(text: str, field_names: List[str]) -> bool:
    pattern = r'(?:^|[\s,{])(?:' + '|'.join(field_names) + r')=[\'"]?([^\s\'",}]+)'
    for m in re.finditer(pattern, text, re.IGNORECASE):
        if m.group(1).strip().lower() not in ('', 'null', 'none'):
            return True
    return False


def _extract_raw_fields(ev: Dict[str, Any]) -> Dict[str, Any]:
    raw = dict(ev.get('raw_item') or {})
    rj = raw.get('record_json_parsed')
    if rj is None and raw.get('record_json'):
        if isinstance(raw['record_json'], dict):
            rj = raw['record_json']
        elif isinstance(raw['record_json'], str):
            try:
                rj = json.loads(raw['record_json'])
            except Exception:
                rj = None
    if isinstance(rj, dict):
        for k, v in rj.items():
            if k not in raw or not _has_non_null_value(raw.get(k)):
                raw[k] = v
        for nested_key in ('document', 'profile'):
            nested = rj.get(nested_key)
            if isinstance(nested, dict):
                for k, v in nested.items():
                    if k not in raw or not _has_non_null_value(raw.get(k)):
                        raw[k] = v
    return raw


def _combined_text(ev: Dict[str, Any]) -> str:
    parts = []
    if ev.get('raw_lines'):
        parts.extend(str(x) for x in ev['raw_lines'])
    if ev.get('raw_line'):
        parts.append(str(ev['raw_line']))
    if ev.get('raw_text'):
        parts.append(str(ev['raw_text']))
    return '\n'.join(parts)


class ResourceState:
    def __init__(self, system_id: str, resource_id: str, data_category: str):
        self.system_id = system_id
        self.resource_id = resource_id
        self.data_category = data_category
        self.is_present = False
        self.is_pii_exposed = False
        self.is_active_flow = False
        self.is_restore_risk = False
        self.is_compliant = True
        self.evidence_id = ""
        self.evidence_time = ""
        self.latest_activity_time = ""
        self.latest_activity_type = ""
        self.latest_activity_result = ""

class StateReconstructor:
    """
    Reconstructs the true operational state of each resource at audit_at.
    """

    @staticmethod
    def reconstruct_for_case(
        case_id: str,
        audit_at: str,
        profile: IdentityProfile,
        case_evidence: List[Dict[str, Any]],
        case_activities: List[Dict[str, Any]]
    ) -> Dict[str, ResourceState]:
        
        resources: Dict[str, ResourceState] = {}

        # 1. Register resources from evidence in chronological order so latest evidence wins
        for ev in sorted(case_evidence, key=lambda x: (x.get('captured_at', ''), x.get('file_id', ''))):
            rid = ev['resource_id']
            sys_id = ev['system_id']
            fid = ev['file_id']
            cap_at = ev['captured_at']
            
            if rid not in resources:
                cat = StateReconstructor._infer_category(sys_id, rid)
                resources[rid] = ResourceState(sys_id, rid, cat)
            
            res = resources[rid]
            # Track latest evidence covering this resource and reset state if newer
            if cap_at >= res.evidence_time:
                res.evidence_time = cap_at
                res.evidence_id = fid
                res.is_present = False
                res.is_pii_exposed = False
                res.is_active_flow = False
                res.is_restore_risk = False
                res.is_compliant = True

            # Assess state from raw evidence if available
            ev_cat = (ev.get('data_category') or '').strip().upper()
            if ev_cat:
                res.data_category = ev_cat

            ev_status = (ev.get('status') or '').strip().upper()
            if ev_status in ('FOUND', 'PRESENT', 'EXPOSED', 'IDENTIFIABLE', 'ACTIVE'):
                if res.data_category == 'DATA_FLOW' or sys_id == 'integration_service':
                    res.is_active_flow = True
                    res.is_compliant = False
                elif res.data_category == 'BACKUP_ARCHIVE' or sys_id == 'backup_service':
                    res.is_restore_risk = True
                    res.is_compliant = False
                elif ev_status in ('EXPOSED', 'IDENTIFIABLE'):
                    res.is_pii_exposed = True
                    res.is_compliant = False
                elif res.data_category not in ('SECURITY_AUDIT_LOG', 'LEGAL_HOLD_RECORD'):
                    res.is_present = True
                    res.is_compliant = False
                continue
            elif ev_status in ('ABSENT', 'NOT_FOUND', 'DELETED', 'REDACTED', 'ANONYMIZED', 'DISABLED', 'BLOCKED', 'RETAINED'):
                res.is_present = False
                res.is_pii_exposed = False
                res.is_active_flow = False
                res.is_restore_risk = False
                res.is_compliant = True
                continue

            raw = _extract_raw_fields(ev)
            raw_line = _combined_text(ev)
            raw_line_lower = raw_line.lower()
            raw_text = ev.get('raw_text') or ''
            fpath_lower = (ev.get('file_path') or '').lower()

            # Check status indicators in evidence
            if sys_id == 'account_service':
                status = raw.get('account_status') or ''
                if status == 'ACTIVE':
                    res.is_present = True
                    res.is_compliant = False
                elif 'http_status=404' in raw_line_lower or '404' in raw_line_lower or raw.get('status_code') == 404 or ('profile_lookup_completed' in raw_line_lower and 'rows=0' in raw_line_lower):
                    res.is_present = False
                elif 'http_status=200' in raw_line_lower or raw.get('status_code') == 200 or ('profile_lookup_completed' in raw_line_lower and 'rows=1' in raw_line_lower):
                    res.is_present = True
                    res.is_compliant = False

            elif sys_id == 'search_service':
                if 'http_status=404' in raw_line_lower or 'rows=0' in raw_line_lower:
                    res.is_present = False
                else:
                    res.is_present = True
                    res.is_compliant = False

            elif sys_id == 'analytics_platform':
                if 'contact_lookup_completed' in raw_line_lower and 'rows=1' in raw_line_lower:
                    res.is_present = True
                    res.is_compliant = False
                elif (
                    _has_non_null_value(raw.get('email'))
                    or _has_non_null_value(raw.get('phone'))
                    or _has_non_null_value(raw.get('email_hash'))
                    or _has_non_null_value(raw.get('user_id'))
                    or _has_non_null_value(raw.get('customer_reference'))
                    or 'IDENTIFIABLE' in raw_line
                    or _has_non_null_kv(raw_line, ['email', 'phone', 'email_hash', 'user_id', 'customer_reference'])
                ):
                    res.is_pii_exposed = True
                    res.is_compliant = False

            elif sys_id == 'support_platform':
                if (
                    'attachment' in rid.lower()
                    or 'attachment' in fpath_lower
                    or 'attachment_pii_scan' in raw_line_lower
                    or 'event=attachment_' in raw_line_lower
                    or (raw_text and ('correction request' in raw_text.lower() or 'identity document' in raw_text.lower()))
                ):
                    res.data_category = 'SUPPORT_ATTACHMENT'
                    res.is_present = True
                    res.is_compliant = False
                elif 'rows=1' in raw_line_lower or 'marker_found=false' in raw_line_lower:
                    res.is_present = True
                    res.is_compliant = False
                elif (
                    _has_non_null_value(raw.get('requester_email'))
                    or _has_non_null_value(raw.get('requester_phone'))
                    or _has_non_null_value(raw.get('requester_name'))
                    or _has_non_null_value(raw.get('email'))
                    or _has_non_null_value(raw.get('phone'))
                    or 'IDENTIFIABLE' in raw_line
                    or 'message_pii_scan' in raw_line_lower
                    or _has_non_null_kv(raw_line, ['requester_email', 'requester_phone', 'requester_name', 'email', 'phone'])
                ):
                    res.is_pii_exposed = True
                    res.is_compliant = False

            elif sys_id == 'identity_service':
                # Tombstone: stable user_id is permitted, direct identifiers are not
                if (
                    _has_non_null_value(raw.get('name'))
                    or _has_non_null_value(raw.get('full_name'))
                    or _has_non_null_value(raw.get('display_name'))
                    or _has_non_null_value(raw.get('email'))
                    or _has_non_null_value(raw.get('phone'))
                    or _has_non_null_value(raw.get('email_hash'))
                    or _has_non_null_kv(raw_line, ['name', 'full_name', 'display_name', 'email', 'phone', 'email_hash'])
                ):
                    res.is_pii_exposed = True
                    res.is_compliant = False

            elif sys_id == 'integration_service':
                if (
                    _is_truthy(raw.get('enabled'))
                    or 'enabled=true' in raw_line_lower
                    or 'ACTIVE' in raw_line
                ):
                    res.is_active_flow = True
                    res.is_compliant = False

            elif sys_id == 'backup_service':
                if (
                    _is_truthy(raw.get('restore_allowed'))
                    or _is_truthy(raw.get('eligible'))
                    or 'restore_allowed=true' in raw_line_lower
                    or 'eligible=true' in raw_line_lower
                    or 'deletion_block=false' in raw_line_lower
                    or 'ACTIVE' in raw_line
                    or 'eligible="true"' in raw_line_lower
                ):
                    res.is_restore_risk = True
                    res.is_compliant = False

            elif sys_id == 'export_service':
                if 'http_status=404' in raw_line_lower or 'rows=0' in raw_line_lower:
                    res.is_present = False
                else:
                    res.is_present = True
                    res.is_compliant = False

        # 2. Incorporate system activities up to audit_at.
        # Direct evidence outranks earlier or same-time workflow claims.
        for act in sorted(case_activities, key=lambda x: (x['event_time'], x.get('activity_id', ''))):
            rid = act['resource_id']
            if rid not in resources:
                sys_id = act['target_system']
                sys_id = StateReconstructor._normalize_system(rid, sys_id)
                cat = StateReconstructor._infer_category(sys_id, rid)
                resources[rid] = ResourceState(sys_id, rid, cat)

            res = resources[rid]
            ev_type = act['event_type']
            result = act['reported_result']
            act_time = act['event_time']
            act_id = act.get('activity_id', '')
            res.latest_activity_time = act_time
            res.latest_activity_type = ev_type
            res.latest_activity_result = result

            has_newer_or_same_evidence = bool(res.evidence_time and res.evidence_time >= act_time)

            if ev_type == 'DELETE_RECORD':
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_present = False
                    res.is_compliant = True
                elif result in ['FAILED', 'PARTIAL']:
                    res.is_present = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'SYNC_RECORD':
                # Re-creation only applies when not contradicted by newer direct evidence
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_present = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'ANONYMIZE_RECORD':
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_pii_exposed = False
                    res.is_compliant = True
                elif result in ['FAILED', 'PARTIAL']:
                    res.is_pii_exposed = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'REDACT_RECORD':
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_pii_exposed = False
                    res.is_compliant = True
                elif result in ['FAILED', 'PARTIAL']:
                    res.is_pii_exposed = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'DISABLE_DATA_FLOW':
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_active_flow = False
                    res.is_compliant = True
                elif result in ['FAILED', 'PARTIAL']:
                    res.is_active_flow = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'BLOCK_RESTORE':
                if has_newer_or_same_evidence:
                    continue
                if result == 'SUCCESS':
                    res.is_restore_risk = False
                    res.is_compliant = True
                elif result in ['FAILED', 'PARTIAL']:
                    res.is_restore_risk = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'CHECK_DATA_FLOW':
                if has_newer_or_same_evidence:
                    continue
                if 'remains enabled' in act['details']:
                    res.is_active_flow = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

            elif ev_type == 'CHECK_RESTORE_ACCESS':
                if has_newer_or_same_evidence:
                    continue
                if 'can still be restored' in act['details']:
                    res.is_restore_risk = True
                    res.is_compliant = False
                    if not res.evidence_id and act_id:
                        res.evidence_id = act_id

        return resources

    @staticmethod
    def _normalize_system(rid: str, sys_name: str) -> str:
        if 'account' in rid or 'account' in sys_name: return 'account_service'
        elif 'search' in rid or 'search' in sys_name: return 'search_service'
        elif 'analytics' in rid or 'analytics' in sys_name: return 'analytics_platform'
        elif 'support' in rid or 'support' in sys_name: return 'support_platform'
        elif 'export' in rid or 'export' in sys_name: return 'export_service'
        elif 'data_flow' in rid or 'connector' in sys_name or 'integration' in sys_name: return 'integration_service'
        elif 'backup' in rid or 'backup' in sys_name: return 'backup_service'
        elif 'audit' in rid or 'security' in sys_name: return 'security_service'
        elif 'tombstone' in rid: return 'identity_service'
        return sys_name

    @staticmethod
    def _infer_category(sys_id: str, rid: str) -> str:
        if sys_id == 'account_service': return 'USER_PROFILE'
        elif sys_id == 'search_service': return 'SEARCH_INDEX_ENTRY'
        elif sys_id == 'analytics_platform': return 'ANALYTICS_PROFILE'
        elif sys_id == 'support_platform':
            return 'SUPPORT_ATTACHMENT' if 'attachment' in rid else 'SUPPORT_MESSAGE'
        elif sys_id == 'export_service': return 'USER_EXPORT'
        elif sys_id == 'integration_service': return 'DATA_FLOW'
        elif sys_id == 'backup_service': return 'BACKUP_ARCHIVE'
        elif sys_id == 'security_service': return 'SECURITY_AUDIT_LOG'
        elif sys_id == 'identity_service': return 'ACCOUNT_TOMBSTONE'
        return 'UNKNOWN'

