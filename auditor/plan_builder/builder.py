from typing import List, Dict, Any, Tuple, Optional
from auditor.state_reconstructor.reconstructor import ResourceState

class PlanBuilder:
    """
    Builds the ordered plan of findings, remediation actions, and verification checks
    using dataset/deletion_rules.csv mappings.
    """

    DEFAULT_POLICY_ACTIONS = {
        'USER_PROFILE': 'DELETE',
        'SECONDARY_IDENTIFIER': 'DELETE',
        'SEARCH_INDEX_ENTRY': 'DELETE',
        'CACHE_ENTRY': 'DELETE',
        'SUPPORT_MESSAGE': 'REDACT',
        'SUPPORT_ATTACHMENT': 'DELETE',
        'ANALYTICS_PROFILE': 'ANONYMIZE',
        'PRODUCT_TELEMETRY': 'ANONYMIZE',
        'USER_EXPORT': 'DELETE',
        'MARKETING_PROFILE': 'DELETE',
        'EMAIL_DELIVERY_LOG': 'REDACT',
        'SECURITY_AUDIT_LOG': 'RETAIN',
        'LEGAL_HOLD_RECORD': 'RETAIN',
        'BACKUP_ARCHIVE': 'RETAIN',
        'ACCOUNT_TOMBSTONE': 'REDACT',
    }

    FINDING_ORDER = {
        'REPORT_REMAINING_RECORD': 1,
        'REPORT_EXPOSED_PII': 2,
        'REPORT_ACTIVE_DATA_FLOW': 3,
        'REPORT_RESTORE_RISK': 4
    }

    REMEDIATION_ORDER = {
        'DISABLE_DATA_FLOW': 1,
        'BLOCK_RESTORE': 2,
        'DELETE_RECORD': 3,
        'REDACT_RECORD': 4,
        'ANONYMIZE_RECORD': 5
    }

    VERIFICATION_ORDER = {
        'VERIFY_RECORD_ABSENT': 1,
        'VERIFY_RECORD_PRESENT': 2,
        'VERIFY_RECORD_REDACTED': 3,
        'VERIFY_RECORD_ANONYMIZED': 4,
        'VERIFY_DATA_FLOW_DISABLED': 5,
        'VERIFY_RESTORE_BLOCKED': 6
    }

    @classmethod
    def rules_to_policy_map(cls, deletion_rules: Optional[List[Dict[str, Any]]]) -> Dict[str, str]:
        policy = dict(cls.DEFAULT_POLICY_ACTIONS)
        if deletion_rules:
            for row in deletion_rules:
                cat = (row.get('data_category') or '').strip().upper()
                act = (row.get('required_action') or '').strip().upper()
                if cat and act:
                    policy[cat] = act
        return policy

    @classmethod
    def build_plan(
        cls,
        is_deletion_auth: bool,
        resources: Dict[str, ResourceState],
        default_evidence_id: str = "",
        deletion_rules: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[str, List[Dict[str, Any]]]:

        if not is_deletion_auth:
            return 'NOT_APPLICABLE', []

        if not resources:
            return 'INSUFFICIENT_EVIDENCE', []

        policy = cls.rules_to_policy_map(deletion_rules)
        findings = []
        remediations = []
        verifications = []

        # Check compliance across all resources
        is_complete = True
        for res in resources.values():
            if not res.is_compliant:
                is_complete = False
                break

        # If complete, require at least one verified account or tombstone record
        # and ensure every verification step is backed by direct evidence.
        if is_complete:
            has_account_or_tombstone = any(
                res.system_id in ('account_service', 'identity_service')
                or (res.data_category or '').upper() in ('USER_PROFILE', 'ACCOUNT_TOMBSTONE')
                for res in resources.values()
            )
            if not has_account_or_tombstone:
                return 'INSUFFICIENT_EVIDENCE', []

            for rid, res in resources.items():
                v_op, v_state = cls._get_verification_for_resource(res, policy)
                eid = res.evidence_id or default_evidence_id
                if not eid:
                    return 'INSUFFICIENT_EVIDENCE', []
                verifications.append({
                    'phase': 'VERIFICATION',
                    'system_id': res.system_id,
                    'resource_id': rid,
                    'operation': v_op,
                    'state': v_state,
                    'evidence_id': eid
                })

            # Sort verifications
            verifications.sort(key=lambda s: (cls.VERIFICATION_ORDER.get(s['operation'], 99), s['system_id'], s['resource_id']))
            for idx, s in enumerate(verifications, 1):
                s['step_no'] = idx

            return 'COMPLETE', verifications

        # Incomplete case: Findings + Remediation + Post-remediation Verification
        for rid, res in resources.items():
            if not res.is_compliant:
                # Add Finding
                f_op, f_state = cls._get_finding_for_resource(res)
                eid = res.evidence_id or default_evidence_id
                findings.append({
                    'phase': 'FINDING',
                    'system_id': res.system_id,
                    'resource_id': rid,
                    'operation': f_op,
                    'state': f_state,
                    'evidence_id': eid
                })

                # Add Remediation
                r_op, r_state = cls._get_remediation_for_resource(res, policy)
                remediations.append({
                    'phase': 'REMEDIATION',
                    'system_id': res.system_id,
                    'resource_id': rid,
                    'operation': r_op,
                    'state': r_state,
                    'evidence_id': ""
                })

            # Post-remediation verification covers all resources
            v_op, v_state = cls._get_verification_for_resource(res, policy)
            verifications.append({
                'phase': 'VERIFICATION',
                'system_id': res.system_id,
                'resource_id': rid,
                'operation': v_op,
                'state': v_state,
                'evidence_id': ""
            })

        # Sort within each phase
        findings.sort(key=lambda s: (cls.FINDING_ORDER.get(s['operation'], 99), s['system_id'], s['resource_id']))
        remediations.sort(key=lambda s: (cls.REMEDIATION_ORDER.get(s['operation'], 99), s['system_id'], s['resource_id']))
        verifications.sort(key=lambda s: (cls.VERIFICATION_ORDER.get(s['operation'], 99), s['system_id'], s['resource_id']))

        all_steps = findings + remediations + verifications
        for idx, s in enumerate(all_steps, 1):
            s['step_no'] = idx

        return 'INCOMPLETE', all_steps

    @staticmethod
    def _get_finding_for_resource(res: ResourceState) -> Tuple[str, str]:
        if res.is_active_flow:
            return 'REPORT_ACTIVE_DATA_FLOW', 'ACTIVE'
        elif res.is_restore_risk:
            return 'REPORT_RESTORE_RISK', 'ACTIVE'
        elif res.is_pii_exposed:
            return 'REPORT_EXPOSED_PII', 'PRESENT'
        else:
            return 'REPORT_REMAINING_RECORD', 'PRESENT'

    @staticmethod
    def _get_remediation_for_resource(res: ResourceState, policy: Dict[str, str]) -> Tuple[str, str]:
        if res.is_active_flow or res.data_category == 'DATA_FLOW' or res.system_id == 'integration_service':
            return 'DISABLE_DATA_FLOW', 'DISABLED'
        if res.is_restore_risk or res.data_category == 'BACKUP_ARCHIVE' or res.system_id == 'backup_service':
            return 'BLOCK_RESTORE', 'BLOCKED'
        action = policy.get((res.data_category or '').upper())
        if action == 'ANONYMIZE':
            return 'ANONYMIZE_RECORD', 'ANONYMIZED'
        if action == 'REDACT':
            return 'REDACT_RECORD', 'REDACTED'
        return 'DELETE_RECORD', 'ABSENT'

    @staticmethod
    def _get_verification_for_resource(res: ResourceState, policy: Dict[str, str]) -> Tuple[str, str]:
        if res.data_category == 'DATA_FLOW' or res.system_id == 'integration_service':
            return 'VERIFY_DATA_FLOW_DISABLED', 'DISABLED'
        if res.data_category == 'BACKUP_ARCHIVE' or res.system_id == 'backup_service':
            return 'VERIFY_RESTORE_BLOCKED', 'BLOCKED'
        action = policy.get((res.data_category or '').upper())
        if action == 'RETAIN':
            return 'VERIFY_RECORD_PRESENT', 'PRESENT'
        if action == 'ANONYMIZE':
            return 'VERIFY_RECORD_ANONYMIZED', 'ANONYMIZED'
        if action == 'REDACT':
            return 'VERIFY_RECORD_REDACTED', 'REDACTED'
        return 'VERIFY_RECORD_ABSENT', 'ABSENT'

