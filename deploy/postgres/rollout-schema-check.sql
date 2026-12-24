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
    IF latest >= 5 THEN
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
    IF latest >= 6 THEN
        IF NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.recovery_health_challenges') AND relkind='r')
          OR NOT EXISTS(SELECT FROM pg_class WHERE oid=to_regclass('public.recovery_health_proofs') AND relkind='r')
          OR (SELECT array_agg(attname::text||':'||format_type(atttypid,atttypmod) ORDER BY attnum) FROM pg_attribute WHERE attrelid=to_regclass('public.recovery_health_challenges') AND attnum>0 AND NOT attisdropped AND attnotnull AND attgenerated='' AND attidentity='') IS DISTINCT FROM ARRAY['nonce:text','recovery_nonce:text','prior_accepted_at:bigint','payload:text','issued_at:bigint','expires_at:bigint']
          OR (SELECT array_agg(attname::text||':'||format_type(atttypid,atttypmod) ORDER BY attnum) FROM pg_attribute WHERE attrelid=to_regclass('public.recovery_health_proofs') AND attnum>0 AND NOT attisdropped AND attnotnull AND attgenerated='' AND attidentity='') IS DISTINCT FROM ARRAY['nonce:text','issued_at:bigint','expires_at:bigint','proof:text','accepted_at:bigint']
          OR (SELECT count(*) FROM pg_attribute WHERE attrelid=to_regclass('public.recovery_health_challenges') AND attnum>0 AND NOT attisdropped)<>6
          OR (SELECT count(*) FROM pg_attribute WHERE attrelid=to_regclass('public.recovery_health_proofs') AND attnum>0 AND NOT attisdropped)<>5
          OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.recovery_health_challenges') AND contype='p' AND conkey=ARRAY[1]::smallint[])
          OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.recovery_health_challenges') AND contype='u' AND conkey=ARRAY[1,5,6]::smallint[])
          OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.recovery_health_proofs') AND contype='p' AND conkey=ARRAY[1]::smallint[])
          OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.recovery_health_challenges') AND contype='f' AND convalidated AND NOT condeferrable AND confrelid=to_regclass('public.recovery_proofs') AND conkey=ARRAY[2,3]::smallint[] AND confkey=ARRAY[1,5]::smallint[] AND confupdtype='a' AND confdeltype='a')
          OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.recovery_health_proofs') AND contype='f' AND convalidated AND NOT condeferrable AND confrelid=to_regclass('public.recovery_health_challenges') AND conkey=ARRAY[1,2,3]::smallint[] AND confkey=ARRAY[1,5,6]::smallint[] AND confupdtype='a' AND confdeltype='a')
          OR NOT EXISTS(SELECT FROM pg_index i WHERE i.indexrelid=to_regclass('public.recovery_proofs_nonce_accepted_at') AND i.indrelid=to_regclass('public.recovery_proofs') AND i.indisunique AND i.indisvalid AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnatts=2 AND i.indnkeyatts=2 AND (SELECT array_agg(a.attname::text ORDER BY k.ordinality) FROM unnest(i.indkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum)=ARRAY['nonce','accepted_at']) THEN
            RAISE EXCEPTION 'Stratum v6 recovery health registry missing or inconsistent';
        END IF;
    ELSIF to_regclass('public.recovery_health_challenges') IS NOT NULL
       OR to_regclass('public.recovery_health_proofs') IS NOT NULL
       OR to_regclass('public.recovery_proofs_nonce_accepted_at') IS NOT NULL THEN
        RAISE EXCEPTION 'Stratum recovery health registry is unversioned';
    END IF;
END
$check$;

-- Exact V7 registry shape. This is executed by psql migration and Rust startup.
DO $service_check$
DECLARE
    latest integer;
    spec record;
    target oid;
    active_idx oid := to_regclass('public.service_operation_one_active_epoch');
BEGIN
    SELECT max(version) INTO latest FROM public.stratum_schema_migrations;
    FOR spec IN SELECT * FROM (VALUES
        ('service_operation_epochs', ARRAY['id:text:true','started_at:bigint:true','closed_at:bigint:false'], 0),
        ('service_operations', ARRAY['id:text:true','epoch:text:true','device_id:text:true','group_id:text:true','credential:bytea:true','request:text:true','created_at:bigint:true'], 4),
        ('service_operation_issues', ARRAY['operation_id:text:true','issued_at:bigint:true','deadline:bigint:true'], 1),
        ('service_operation_results', ARRAY['operation_id:text:true','issued_at:bigint:false','deadline:bigint:false','terminal_at:bigint:true','outcome:text:true','receipt:text:true'], 2)
    ) AS shapes(tab,cols,foreign_keys) LOOP
        target := to_regclass('public.'||spec.tab);
        IF latest < 7 THEN
            IF target IS NOT NULL OR active_idx IS NOT NULL THEN
                RAISE EXCEPTION 'Stratum service operation registry is unversioned';
            END IF;
            CONTINUE;
        END IF;
        IF NOT EXISTS(SELECT FROM pg_class WHERE oid=target AND relkind='r' AND relpersistence='p')
           OR (SELECT array_agg(attname::text||':'||format_type(atttypid,atttypmod)||':'||attnotnull::text ORDER BY attnum) FROM pg_attribute WHERE attrelid=target AND attnum>0 AND NOT attisdropped) IS DISTINCT FROM spec.cols
           OR EXISTS(SELECT FROM pg_attribute WHERE attrelid=target AND attnum>0 AND (attisdropped OR attgenerated<>'' OR attidentity<>''))
           OR NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=target AND contype='p' AND conkey=ARRAY[1]::smallint[] AND convalidated AND NOT condeferrable)
           OR (SELECT count(*) FROM pg_constraint WHERE conrelid=target AND contype='f')<>spec.foreign_keys
           OR EXISTS(SELECT FROM pg_trigger WHERE tgrelid=target AND NOT tgisinternal) THEN
            RAISE EXCEPTION 'Stratum v7 service operation registry missing or inconsistent: %', spec.tab;
        END IF;
    END LOOP;
    IF latest < 7 THEN RETURN; END IF;

    FOR spec IN SELECT * FROM (VALUES
        ('service_operations','service_operation_epochs',ARRAY[2]::smallint[],ARRAY['id']),
        ('service_operations','devices',ARRAY[3]::smallint[],ARRAY['id']),
        ('service_operations','groups',ARRAY[4]::smallint[],ARRAY['id']),
        ('service_operations','identities',ARRAY[5]::smallint[],ARRAY['digest']),
        ('service_operation_issues','service_operations',ARRAY[1]::smallint[],ARRAY['id']),
        ('service_operation_results','service_operations',ARRAY[1]::smallint[],ARRAY['id']),
        ('service_operation_results','service_operation_issues',ARRAY[1,2,3]::smallint[],ARRAY['operation_id','issued_at','deadline'])
    ) AS links(src,dst,source_key,destination_key) LOOP
        IF NOT EXISTS(
            SELECT FROM pg_constraint c
            WHERE c.conrelid=to_regclass('public.'||spec.src)
              AND c.confrelid=to_regclass('public.'||spec.dst)
              AND c.contype='f' AND c.convalidated AND NOT c.condeferrable
              AND c.confupdtype='a' AND c.confdeltype='a' AND c.confmatchtype='s'
              AND c.conkey=spec.source_key
              AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                   FROM unnest(c.confkey) WITH ORDINALITY k(num,ord)
                   JOIN pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.num)=spec.destination_key
        ) THEN RAISE EXCEPTION 'Stratum v7 service operation registry has an invalid binding: % -> %', spec.src, spec.dst;
        END IF;
    END LOOP;
    IF NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.service_operation_issues') AND contype='u' AND conkey=ARRAY[1,2,3]::smallint[] AND convalidated AND NOT condeferrable)
       OR NOT EXISTS(SELECT FROM pg_index i WHERE i.indexrelid=active_idx AND i.indrelid=to_regclass('public.service_operation_epochs')
          AND i.indisunique AND i.indisvalid AND i.indisready AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indkey[0]=0
          AND pg_get_expr(i.indexprs,i.indrelid)='1'
          AND regexp_replace(pg_get_expr(i.indpred,i.indrelid),'[()]','','g')='closed_at IS NULL') THEN
        RAISE EXCEPTION 'Stratum v7 service operation registry has an invalid epoch or issue key';
    END IF;
END
$service_check$;
