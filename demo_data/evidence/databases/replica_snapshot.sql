BEGIN TRANSACTION;
CREATE TABLE search_documents_primary (resource_id TEXT PRIMARY KEY, display_name TEXT, email TEXT, source_resource_id TEXT, indexed_at TEXT);
INSERT INTO search_documents_primary VALUES ('search_202', 'Liam Okafor', 'liam.okafor@example.com', 'account_202', '2026-09-14T17:00:00Z');

CREATE TABLE customer_analytics_profiles (resource_id TEXT PRIMARY KEY, user_id TEXT, email TEXT, phone TEXT, email_hash TEXT);
INSERT INTO customer_analytics_profiles VALUES ('analytics_202', 'demo_user_2', 'liam.okafor@example.com', NULL, NULL);

CREATE TABLE backup_archives (resource_id TEXT PRIMARY KEY, customer_reference TEXT, customer_email TEXT, restore_allowed INTEGER, updated_at TEXT);
INSERT INTO backup_archives VALUES ('backup_303', 'demo_user_3', 'sofia.old@example.com', 1, '2026-09-14T17:30:00Z');

CREATE TABLE deleted_customer_references (resource_id TEXT PRIMARY KEY, origin_system TEXT, subject_reference TEXT, name TEXT, email TEXT, phone TEXT, email_hash TEXT);
INSERT INTO deleted_customer_references VALUES ('tombstone_101', 'identity_service', 'demo_user_1', NULL, NULL, NULL, NULL);
COMMIT;
