CREATE TABLE rollout_stages(
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    stage TEXT NOT NULL CHECK(stage IN('test','pilot','production')),
    batch_id BIGINT NOT NULL UNIQUE REFERENCES batches(id),
    approved_at BIGINT NOT NULL DEFAULT(floor(extract(epoch FROM clock_timestamp()))::bigint),
    PRIMARY KEY(rollout_id,stage)
);
DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT ON rollout_stages TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (3);
