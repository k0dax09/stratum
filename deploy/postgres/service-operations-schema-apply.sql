-- Explicit stopped-server upgrade, existing schema v6 is required.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path=public,pg_catalog;
SET LOCAL stratum.schema_target TO '7';
SELECT pg_advisory_xact_lock(821243,2);
SELECT pg_advisory_xact_lock(821243,1);
\ir schema-check.sql
\ir rollout-schema-check.sql
DO $check$
BEGIN
    IF (SELECT max(version) FROM stratum_schema_migrations)<6 THEN
        RAISE EXCEPTION 'recovery health v6 required before service operation storage v7';
    END IF;
END
$check$;
SELECT max(version)=6 AS upgrade FROM stratum_schema_migrations \gset
\if :upgrade
DO $check$
BEGIN
    IF EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND application_name='stratum-core') THEN
        RAISE EXCEPTION 'stop Stratum before upgrading its schema';
    END IF;
END
$check$;
\ir 0007_service_operations_body.sql
\endif
\ir schema-check.sql
\ir rollout-schema-check.sql
COMMIT;
