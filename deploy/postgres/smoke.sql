-- Synthetic data only; leave the database empty after the smoke.
BEGIN;
DO $test$
DECLARE
    batch BIGINT;
    task BIGINT;
BEGIN
    IF (SELECT array_agg(version ORDER BY version) FROM stratum_schema_migrations) IS DISTINCT FROM ARRAY[1] THEN
        RAISE EXCEPTION 'expected schema version 1';
    END IF;
    INSERT INTO groups VALUES ('lab'), ('other');
    INSERT INTO group_packages VALUES ('lab', 'bash');
    INSERT INTO devices(id, group_id) VALUES ('lab-pc', 'lab');
    -- Synthetic digests, not credentials.
    INSERT INTO identities VALUES (decode('01','hex'), 'lab-pc', 'agent', 'lab'),
                                  (decode('02','hex'), 'lab-pc', 'agent', 'lab'),
                                  (decode('03','hex'), 'lab-op', 'operator', 'lab');
    INSERT INTO invitations VALUES (decode('04','hex'), 'lab-pc', 'lab', 123, decode('02','hex'));
    INSERT INTO key_reissue_invitations(digest) VALUES (decode('04','hex'));
    INSERT INTO revoked_agent_keys VALUES (decode('01','hex'));
    INSERT INTO batches(actor, request_key, group_id, action)
      VALUES ('operator/lab-op', 'a', 'lab', '{"type":"package_check","package":"bash"}')
      RETURNING id INTO batch;
    INSERT INTO tasks(batch_id, device_id) VALUES (batch, 'lab-pc') RETURNING id INTO task;
    INSERT INTO events(group_id, actor, event, object)
      VALUES ('lab', 'operator/lab-op', 'batch.dispatched', batch::text);
    IF NOT EXISTS (SELECT 1 FROM tasks WHERE id=task AND status='queued'
                   AND attempt=0 AND detail IS NULL AND lease_until IS NULL) THEN
        RAISE EXCEPTION 'task defaults changed';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM events WHERE at > 0 AND attempt IS NULL) THEN
        RAISE EXCEPTION 'event defaults changed';
    END IF;
    BEGIN
        INSERT INTO batches(actor, request_key, group_id, action)
          VALUES ('operator/lab-op', 'a', 'other', '{}');
        RAISE EXCEPTION 'duplicate actor/key accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO tasks(batch_id, device_id) VALUES (batch, 'lab-pc');
        RAISE EXCEPTION 'duplicate task/device accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO identities VALUES (decode('05','hex'), 'lab-op', 'viewer', 'other');
        RAISE EXCEPTION 'duplicate operator/viewer identifier accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        UPDATE tasks SET status='impossible' WHERE id=task;
        RAISE EXCEPTION 'invalid task status accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO devices(id, group_id) VALUES ('orphan', 'unknown');
        RAISE EXCEPTION 'missing group accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
END
$test$;
ROLLBACK;

DO $test$
BEGIN
    IF EXISTS (SELECT 1 FROM groups) OR EXISTS (SELECT 1 FROM batches)
       OR EXISTS (SELECT 1 FROM tasks) OR EXISTS (SELECT 1 FROM events) THEN
        RAISE EXCEPTION 'database fixture escaped rollback';
    END IF;
END
$test$;
