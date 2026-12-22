-- Invoke via psql -X -f; no connection configuration is stored here.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = public, pg_catalog;
-- Serialize invocations of the migration bundle. This is not a runtime writer lock.
SELECT pg_advisory_xact_lock(821243, 2);
\ir schema-target.sql
SELECT (to_regclass('public.stratum_schema_migrations') IS NULL) AS fresh \gset
\if :fresh
DO $check$
BEGIN
    IF EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace) THEN
        RAISE EXCEPTION 'Stratum schema is unversioned but public is not empty; refusing bootstrap';
    END IF;
END
$check$;
\ir 0001_body.sql
\endif
\ir schema-check.sql
SELECT (max(version) < :target) AS upgrade FROM stratum_schema_migrations \gset
\if :upgrade
\ir schema-upgrade.sql
\endif
\ir schema-check.sql
SELECT (max(version) = :target) AS at_target FROM stratum_schema_migrations \gset
\if :at_target
\else
DO $$ BEGIN RAISE EXCEPTION 'Stratum upgrade did not record the bundled target version'; END $$;
\endif
COMMIT;
