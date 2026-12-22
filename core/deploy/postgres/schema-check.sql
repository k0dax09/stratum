DO $check$
DECLARE
    latest integer := current_setting('stratum.schema_target')::integer;
    versions integer[];
    expected text;
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_class WHERE oid = to_regclass('public.stratum_schema_migrations') AND relkind = 'r'
    ) THEN
        RAISE EXCEPTION 'Stratum schema version ledger is not a table';
    END IF;
    SELECT array_agg(version ORDER BY version) INTO versions FROM public.stratum_schema_migrations;
    IF versions IS NULL OR versions[1] <> 1 OR
       versions <> ARRAY(SELECT generate_series(1, cardinality(versions))) THEN
        RAISE EXCEPTION 'Stratum schema versions are missing, unknown or inconsistent: %', versions;
    END IF;
    IF versions[cardinality(versions)] > latest THEN
        RAISE EXCEPTION 'Stratum schema version % is newer than supported %', versions[cardinality(versions)], latest;
    END IF;
    FOREACH expected IN ARRAY ARRAY[
        'groups','group_packages','devices','identities','invitations',
        'revoked_agent_keys','key_reissue_invitations','batches','tasks','events'
    ] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class
            WHERE oid = to_regclass('public.' || expected) AND relkind = 'r'
        ) THEN
            RAISE EXCEPTION 'Stratum v1 schema is inconsistent: required table % is missing', expected;
        END IF;
    END LOOP;
END
$check$;
