CREATE TABLE recovery_provider_keys(
    device_id TEXT PRIMARY KEY REFERENCES devices(id),
    public_key TEXT NOT NULL CHECK(public_key ~ '^[0-9a-f]{64}$' AND public_key<>repeat('0',64)),
    registered_at BIGINT NOT NULL CHECK(registered_at>=0)
);
CREATE TABLE recovery_challenges(
    nonce TEXT PRIMARY KEY CHECK(nonce ~ '^[0-9a-f]{64}$' AND nonce<>repeat('0',64)),
    task_id BIGINT NOT NULL REFERENCES tasks(id),
    attempt BIGINT NOT NULL CHECK(attempt>0),
    device_id TEXT NOT NULL REFERENCES recovery_provider_keys(device_id),
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    payload TEXT NOT NULL CHECK(length(payload) BETWEEN 2 AND 8192),
    issued_at BIGINT NOT NULL CHECK(issued_at>=0),
    expires_at BIGINT NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=300),
    UNIQUE(nonce,task_id,attempt)
);
CREATE TABLE recovery_proofs(
    nonce TEXT PRIMARY KEY,
    task_id BIGINT NOT NULL,
    attempt BIGINT NOT NULL,
    proof TEXT NOT NULL CHECK(length(proof) BETWEEN 2 AND 16384),
    accepted_at BIGINT NOT NULL CHECK(accepted_at>=0),
    FOREIGN KEY(nonce,task_id,attempt) REFERENCES recovery_challenges(nonce,task_id,attempt),
    UNIQUE(task_id,attempt)
);
DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT ON recovery_provider_keys,recovery_challenges,recovery_proofs TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (5);
