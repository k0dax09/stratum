CREATE UNIQUE INDEX recovery_proofs_nonce_accepted_at ON recovery_proofs(nonce,accepted_at);
CREATE TABLE recovery_health_challenges(
    nonce TEXT PRIMARY KEY CHECK(nonce ~ '^[0-9a-f]{64}$' AND nonce<>repeat('0',64)),
    recovery_nonce TEXT NOT NULL CHECK(nonce<>recovery_nonce),
    prior_accepted_at BIGINT NOT NULL CHECK(prior_accepted_at>=0),
    payload TEXT NOT NULL CHECK(length(payload) BETWEEN 2 AND 8192),
    issued_at BIGINT NOT NULL CHECK(issued_at>=prior_accepted_at),
    expires_at BIGINT NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=120),
    FOREIGN KEY(recovery_nonce,prior_accepted_at) REFERENCES recovery_proofs(nonce,accepted_at),
    UNIQUE(nonce,issued_at,expires_at)
);
CREATE TABLE recovery_health_proofs(
    nonce TEXT PRIMARY KEY,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    proof TEXT NOT NULL CHECK(length(proof) BETWEEN 2 AND 16384),
    accepted_at BIGINT NOT NULL CHECK(accepted_at>=issued_at AND accepted_at<=expires_at),
    FOREIGN KEY(nonce,issued_at,expires_at) REFERENCES recovery_health_challenges(nonce,issued_at,expires_at)
);
DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT ON recovery_health_challenges,recovery_health_proofs TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (6);
