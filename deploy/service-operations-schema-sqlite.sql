-- Explicit stopped-server upgrade from v6. Verify the backup first.
-- Invoke sqlite3 with -bail. This adds storage, not an active epoch.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TEMP TABLE service_version_guard(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO service_version_guard
SELECT user_version=6
   AND (SELECT application_id FROM pragma_application_id)=0
   AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN(
       'groups','devices','identities','rollout_plans','rollout_stages','rollout_probes',
       'recovery_provider_keys','recovery_challenges','recovery_proofs',
       'recovery_health_challenges','recovery_health_proofs'))=11
   AND EXISTS(SELECT 1 FROM sqlite_schema WHERE type='index' AND name='recovery_proofs_nonce_accepted_at')
   AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)
FROM pragma_user_version;

-- BEGIN V7 DEFINITIONS
CREATE TABLE service_operation_epochs(
    id TEXT PRIMARY KEY NOT NULL CHECK(length(CAST(id AS BLOB))=32 AND length(id)=32 AND id NOT GLOB '*[^0-9a-f]*' AND id<>printf('%032d',0)),
    started_at INTEGER NOT NULL CHECK(started_at>=0),
    closed_at INTEGER CHECK(closed_at>=started_at)
) STRICT;
CREATE UNIQUE INDEX service_operation_one_active_epoch ON service_operation_epochs((1)) WHERE closed_at IS NULL;
CREATE TABLE service_operations(
    id TEXT PRIMARY KEY NOT NULL CHECK(length(CAST(id AS BLOB))=32 AND length(id)=32 AND id NOT GLOB '*[^0-9a-f]*' AND id<>printf('%032d',0)),
    epoch TEXT NOT NULL REFERENCES service_operation_epochs(id),
    device_id TEXT NOT NULL REFERENCES devices(id),
    group_id TEXT NOT NULL REFERENCES groups(id),
    credential BLOB NOT NULL CHECK(length(credential)=32) REFERENCES identities(digest),
    request TEXT NOT NULL CHECK(length(CAST(request AS BLOB)) BETWEEN 1 AND 2048),
    created_at INTEGER NOT NULL CHECK(created_at>=0)
) STRICT;
CREATE TABLE service_operation_issues(
    operation_id TEXT PRIMARY KEY NOT NULL REFERENCES service_operations(id),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    deadline INTEGER NOT NULL CHECK(deadline>issued_at AND deadline-issued_at<=120),
    UNIQUE(operation_id,issued_at,deadline)
) STRICT;
CREATE TABLE service_operation_results(
    operation_id TEXT PRIMARY KEY NOT NULL REFERENCES service_operations(id),
    issued_at INTEGER,
    deadline INTEGER,
    terminal_at INTEGER NOT NULL CHECK(terminal_at>=0),
    outcome TEXT NOT NULL CHECK(outcome IN('applied','denied','uncertain')),
    receipt TEXT NOT NULL CHECK(length(CAST(receipt AS BLOB)) BETWEEN 1 AND 2048),
    FOREIGN KEY(operation_id,issued_at,deadline) REFERENCES service_operation_issues(operation_id,issued_at,deadline),
    CHECK((issued_at IS NULL AND deadline IS NULL AND outcome='denied')
       OR (issued_at IS NOT NULL AND deadline IS NOT NULL AND terminal_at>=issued_at
           AND (outcome='uncertain' OR terminal_at<deadline)))
) STRICT;
-- END V7 DEFINITIONS

DROP TABLE service_version_guard;
PRAGMA user_version=7;
COMMIT;
