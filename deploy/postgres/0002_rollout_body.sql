CREATE TABLE rollout_plans(
    id TEXT PRIMARY KEY,
    plan TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'open' CHECK(phase IN ('open','stopped')),
    reason TEXT,
    created_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM clock_timestamp()))::bigint),
    stopped_at BIGINT,
    CHECK ((phase='open' AND reason IS NULL AND stopped_at IS NULL)
        OR (phase='stopped' AND reason IS NOT NULL AND char_length(reason) BETWEEN 1 AND 256 AND stopped_at IS NOT NULL))
);
DO $grant$
BEGIN
    IF EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app') THEN
        GRANT SELECT,INSERT,UPDATE ON rollout_plans TO stratum_app;
    END IF;
END
$grant$;
INSERT INTO stratum_schema_migrations(version) VALUES (2);
