import sqlite3
import json
import os
from typing import List, Dict, Any, Set

class SQLEvidenceExtractor:
    """
    Executes and extracts structured records from SQL snapshot files using SQLite in-memory databases.
    """

    @staticmethod
    def extract_records_from_sql(file_path: str, file_id: str, origin: str, captured_at: str) -> List[Dict[str, Any]]:
        extracted = []
        if not os.path.exists(file_path):
            return extracted

        try:
            conn = sqlite3.connect(':memory:')
            with open(file_path, mode='r', encoding='utf-8') as f:
                conn.executescript(f.read())
            
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = [r[0] for r in cur.fetchall()]

            for t in tables:
                if t == 'snapshot_scope':
                    continue

                cur.execute(f"PRAGMA table_info({t});")
                cols = [c[1] for c in cur.fetchall()]
                cur.execute(f"SELECT * FROM {t};")

                for row in cur.fetchall():
                    row_dict = dict(zip(cols, row))
                    rid = row_dict.get('resource_id')
                    keys: Set[str] = set()

                    for ck in ['customer_reference', 'user_id', 'email', 'phone', 'email_hash', 'owner_email', 'requester_email', 'subject_reference', 'customer_email']:
                        val = row_dict.get(ck)
                        if val is not None and str(val).strip().lower() not in ('', 'null', 'none'):
                            keys.add(str(val).strip().lower())

                    # Check nested record_json (including nested document/profile/hits)
                    if 'record_json' in row_dict and row_dict['record_json']:
                        try:
                            rj = json.loads(row_dict['record_json']) if isinstance(row_dict['record_json'], str) else row_dict['record_json']
                            if isinstance(rj, dict):
                                row_dict['record_json_parsed'] = rj
                                if not rid:
                                    rid = rj.get('resource_id')
                                SQLEvidenceExtractor._collect_keys(rj, keys)
                        except Exception:
                            pass

                    if not rid:
                        continue

                    # Determine system_id (check specific table names before generic 'profile')
                    sys_name = row_dict.get('origin_system')
                    if not sys_name and 'record_json' in row_dict and isinstance(row_dict['record_json'], dict):
                        sys_name = row_dict['record_json'].get('origin_system')
                    
                    if not sys_name:
                        t_low = t.lower()
                        rid_low = str(rid).lower()
                        if 'analytics' in t_low or rid_low.startswith('analytics_'): sys_name = 'analytics_platform'
                        elif 'search' in t_low or rid_low.startswith('search_'): sys_name = 'search_service'
                        elif 'support' in t_low or rid_low.startswith('support_'): sys_name = 'support_platform'
                        elif 'export' in t_low or rid_low.startswith('export_'): sys_name = 'export_service'
                        elif 'connector' in t_low or 'integration' in t_low or rid_low.startswith('data_flow_'): sys_name = 'integration_service'
                        elif 'backup' in t_low or rid_low.startswith('backup_'): sys_name = 'backup_service'
                        elif 'audit' in t_low or 'security' in t_low or rid_low.startswith('audit_record_'): sys_name = 'security_service'
                        elif 'tombstone' in t_low or rid_low.startswith('tombstone_'): sys_name = 'identity_service'
                        elif 'account' in t_low or 'profile' in t_low or rid_low.startswith('account_'): sys_name = 'account_service'
                        else: sys_name = origin

                    # Normalize system_id
                    s_low = str(sys_name).lower()
                    rid_low = str(rid).lower()
                    if 'analytics' in s_low or rid_low.startswith('analytics_'): sys_name = 'analytics_platform'
                    elif 'search' in s_low or rid_low.startswith('search_'): sys_name = 'search_service'
                    elif 'support' in s_low or rid_low.startswith('support_'): sys_name = 'support_platform'
                    elif 'export' in s_low or rid_low.startswith('export_'): sys_name = 'export_service'
                    elif 'connector' in s_low or 'integration' in s_low or rid_low.startswith('data_flow_'): sys_name = 'integration_service'
                    elif 'backup' in s_low or rid_low.startswith('backup_'): sys_name = 'backup_service'
                    elif 'audit' in s_low or 'security' in s_low or rid_low.startswith('audit_record_'): sys_name = 'security_service'
                    elif 'tombstone' in s_low or rid_low.startswith('tombstone_'): sys_name = 'identity_service'
                    elif 'account' in s_low or rid_low.startswith('account_'): sys_name = 'account_service'

                    linked_rids: Set[str] = set()
                    for lk in SQLEvidenceExtractor._LINK_KEYS:
                        lv = row_dict.get(lk)
                        if lv is not None and str(lv).strip().lower() not in ('', 'null', 'none'):
                            linked_rids.add(str(lv).strip())
                    rj_parsed = row_dict.get('record_json_parsed')
                    if isinstance(rj_parsed, dict):
                        SQLEvidenceExtractor._collect_links(rj_parsed, linked_rids)
                    linked_rids.discard(rid)

                    extracted.append({
                        'file_id': file_id,
                        'file_path': file_path,
                        'captured_at': captured_at,
                        'origin': origin,
                        'system_id': sys_name,
                        'resource_id': rid,
                        'subject_keys': keys,
                        'linked_resource_ids': linked_rids,
                        'table': t,
                        'raw_item': row_dict
                    })

            conn.close()
        except Exception as e:
            pass

        return extracted

    _ID_KEYS = (
        'customer_reference', 'user_id', 'email', 'phone', 'email_hash',
        'owner_email', 'requester_email', 'subject_reference', 'customer_email',
    )
    _LINK_KEYS = (
        'source_resource_id', 'parent_resource_id', 'target_resource_id',
        'related_resource_id', 'account_id',
    )

    @staticmethod
    def _collect_keys(obj: Any, keys: Set[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in SQLEvidenceExtractor._ID_KEYS and v is not None:
                    norm = str(v).strip().lower()
                    if norm not in ('', 'null', 'none'):
                        keys.add(norm)
                elif isinstance(v, (dict, list)):
                    SQLEvidenceExtractor._collect_keys(v, keys)
        elif isinstance(obj, list):
            for item in obj:
                SQLEvidenceExtractor._collect_keys(item, keys)

    @staticmethod
    def _collect_links(obj: Any, links: Set[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in SQLEvidenceExtractor._LINK_KEYS and v is not None:
                    norm = str(v).strip()
                    if norm.lower() not in ('', 'null', 'none'):
                        links.add(norm)
                elif isinstance(v, (dict, list)):
                    SQLEvidenceExtractor._collect_links(v, links)
        elif isinstance(obj, list):
            for item in obj:
                SQLEvidenceExtractor._collect_links(item, links)

