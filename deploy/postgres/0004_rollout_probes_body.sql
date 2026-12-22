CREATE TABLE rollout_probes(
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    target_stage TEXT NOT NULL CHECK(target_stage IN('pilot','production')),
    prior_stage TEXT NOT NULL CHECK(prior_stage IN('test','pilot')),
    batch_id BIGINT NOT NULL UNIQUE REFERENCES batches(id),
    created_at BIGINT NOT NULL DEFAULT(floor(extract(epoch FROM clock_timestamp()))::bigint),
    CHECK(target_stage='production' OR prior_stage='test'),
    PRIMARY KEY(rollout_id,target_stage,prior_stage,batch_id)
);
DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT ON rollout_probes TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (4);
