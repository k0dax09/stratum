-- Additional check for the opt-in v2 rollout registry; v1 remains accepted.
DO $check$
DECLARE latest integer;
BEGIN
    SELECT max(version) INTO latest FROM public.stratum_schema_migrations;
    IF latest >= 2 THEN
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid=to_regclass('public.rollout_plans') AND relkind='r')
          OR (SELECT count(*) FROM information_schema.columns
              WHERE table_schema='public' AND table_name='rollout_plans'
              AND column_name IN ('id','plan','phase','reason','created_at','stopped_at')) <> 6 THEN
            RAISE EXCEPTION 'Stratum v2 rollout registry missing or inconsistent';
        END IF;
    ELSIF to_regclass('public.rollout_plans') IS NOT NULL THEN
        RAISE EXCEPTION 'Stratum rollout registry is unversioned';
    END IF;
    IF latest >= 3 THEN
        IF NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.rollout_stages') AND relkind='r')
          OR (SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='rollout_stages' AND column_name IN ('rollout_id','stage','batch_id','approved_at'))<>4 THEN
            RAISE EXCEPTION 'Stratum v3 stage registry missing or inconsistent';
        END IF;
    ELSIF to_regclass('public.rollout_stages') IS NOT NULL THEN
        RAISE EXCEPTION 'Stratum stage registry is unversioned';
    END IF;
    IF latest >= 4 THEN
        IF NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.rollout_probes') AND relkind='r')
          OR (SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='rollout_probes' AND column_name IN ('rollout_id','target_stage','prior_stage','batch_id','created_at'))<>5 THEN
            RAISE EXCEPTION 'Stratum v4 probe registry missing or inconsistent';
        END IF;
    ELSIF to_regclass('public.rollout_probes') IS NOT NULL THEN
        RAISE EXCEPTION 'Stratum probe registry is unversioned';
    END IF;
    IF latest = 5 THEN
        IF NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.recovery_provider_keys') AND relkind='r')
          OR NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.recovery_challenges') AND relkind='r')
          OR NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.recovery_proofs') AND relkind='r')
          OR (SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='recovery_provider_keys' AND column_name IN ('device_id','public_key','registered_at'))<>3
          OR (SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='recovery_challenges' AND column_name IN ('nonce','task_id','attempt','device_id','rollout_id','payload','issued_at','expires_at'))<>8
          OR (SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='recovery_proofs' AND column_name IN ('nonce','task_id','attempt','proof','accepted_at'))<>5 THEN
            RAISE EXCEPTION 'Stratum v5 recovery registry missing or inconsistent';
        END IF;
    ELSIF to_regclass('public.recovery_provider_keys') IS NOT NULL
       OR to_regclass('public.recovery_challenges') IS NOT NULL
       OR to_regclass('public.recovery_proofs') IS NOT NULL THEN
        RAISE EXCEPTION 'Stratum recovery registry is unversioned';
    END IF;
END
$check$;
