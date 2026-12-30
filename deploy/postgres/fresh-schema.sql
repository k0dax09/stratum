-- One-shot schema for a genuinely fresh dedicated database created by bootstrap-alt.sh.
-- Existing installations use the numbered migration runners, never this file.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path=public,pg_catalog;
SET LOCAL stratum.schema_target TO '7';
SELECT pg_advisory_xact_lock(821243,2);
SELECT pg_advisory_xact_lock(821243,1);
DO $fresh$
BEGIN
    IF EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
       OR EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
       OR EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace) THEN
        RAISE EXCEPTION 'fresh schema requires empty public schema';
    END IF;
    IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='stratum_app' AND rolcanlogin
                      AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
                      AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls)
       OR EXISTS(SELECT FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname='stratum_app'))
       OR EXISTS(SELECT FROM pg_database WHERE datname=current_database()
                 AND datdba=(SELECT oid FROM pg_roles WHERE rolname='stratum_app')) THEN
        RAISE EXCEPTION 'fresh schema requires the dedicated restricted runtime role';
    END IF;
END
$fresh$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
\ir 0001_body.sql
\ir 0002_rollout_body.sql
\ir 0003_rollout_stages_body.sql
\ir 0004_rollout_probes_body.sql
\ir 0005_recovery_body.sql
\ir 0006_recovery_health_body.sql
\ir 0007_service_operations_body.sql
-- Preserve the established v1 runtime rights. Each later body already grants
-- its own exact relations; restrict the fresh rollout mutation to used columns.
GRANT USAGE ON SCHEMA public TO stratum_app;
GRANT SELECT ON stratum_schema_migrations TO stratum_app;
GRANT SELECT, INSERT ON groups, identities, revoked_agent_keys, batches, events TO stratum_app;
GRANT SELECT, INSERT, UPDATE ON devices, invitations, key_reissue_invitations, tasks TO stratum_app;
GRANT SELECT, INSERT, DELETE ON group_packages TO stratum_app;
GRANT USAGE, SELECT ON batches_id_seq, tasks_id_seq, events_id_seq TO stratum_app;
REVOKE UPDATE ON rollout_plans FROM stratum_app;
GRANT UPDATE(phase,reason,stopped_at) ON rollout_plans TO stratum_app;
\ir schema-check.sql
\ir rollout-schema-check.sql
DO $ledger$
BEGIN
    IF (SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations)
        IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7] THEN
        RAISE EXCEPTION 'fresh schema did not initialize exact versions 1 through 7';
    END IF;
END
$ledger$;
COMMIT;
