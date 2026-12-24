CREATE TABLE service_operation_epochs(
    id TEXT PRIMARY KEY NOT NULL CHECK(id ~ '^[0-9a-f]{32}$' AND id<>repeat('0',32)),
    started_at BIGINT NOT NULL CHECK(started_at>=0),
    closed_at BIGINT CHECK(closed_at>=started_at)
);
CREATE UNIQUE INDEX service_operation_one_active_epoch ON service_operation_epochs((1)) WHERE closed_at IS NULL;
CREATE TABLE service_operations(
    id TEXT PRIMARY KEY NOT NULL CHECK(id ~ '^[0-9a-f]{32}$' AND id<>repeat('0',32)),
    epoch TEXT NOT NULL REFERENCES service_operation_epochs(id),
    device_id TEXT NOT NULL REFERENCES devices(id),
    group_id TEXT NOT NULL REFERENCES groups(id),
    credential BYTEA NOT NULL CHECK(length(credential)=32) REFERENCES identities(digest),
    request TEXT NOT NULL CHECK(octet_length(request) BETWEEN 1 AND 2048),
    created_at BIGINT NOT NULL CHECK(created_at>=0)
);
CREATE TABLE service_operation_issues(
    operation_id TEXT PRIMARY KEY NOT NULL REFERENCES service_operations(id),
    issued_at BIGINT NOT NULL CHECK(issued_at>=0),
    deadline BIGINT NOT NULL CHECK(deadline>issued_at AND deadline-issued_at<=120),
    UNIQUE(operation_id,issued_at,deadline)
);
CREATE TABLE service_operation_results(
    operation_id TEXT PRIMARY KEY NOT NULL REFERENCES service_operations(id),
    issued_at BIGINT,
    deadline BIGINT,
    terminal_at BIGINT NOT NULL CHECK(terminal_at>=0),
    outcome TEXT NOT NULL CHECK(outcome IN('applied','denied','uncertain')),
    receipt TEXT NOT NULL CHECK(octet_length(receipt) BETWEEN 1 AND 2048),
    FOREIGN KEY(operation_id,issued_at,deadline) REFERENCES service_operation_issues(operation_id,issued_at,deadline),
    CHECK((issued_at IS NULL AND deadline IS NULL AND outcome='denied')
       OR (issued_at IS NOT NULL AND deadline IS NOT NULL AND terminal_at>=issued_at
           AND (outcome='uncertain' OR terminal_at<deadline)))
);

DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT ON service_operation_epochs,service_operations,service_operation_issues,service_operation_results TO stratum_app;
        GRANT UPDATE(closed_at) ON service_operation_epochs TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (7);
