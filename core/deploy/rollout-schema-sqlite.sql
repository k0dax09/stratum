-- Explicit rollout registry migration for a detached backed-up server DB.
-- Run using sqlite3 -bail with Stratum stopped. Never use on an agent DB.
BEGIN IMMEDIATE;
CREATE TEMP TABLE rollout_version_guard (ok INTEGER NOT NULL CHECK (ok=1));
INSERT INTO rollout_version_guard SELECT
    user_version IN (0,2)
    AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN
        ('groups','group_packages','devices','identities','invitations',
         'revoked_agent_keys','key_reissue_invitations','batches','tasks','events'))=10
    AND (user_version=2)=(EXISTS(SELECT 1 FROM sqlite_schema WHERE name='rollout_plans' AND type='table'))
FROM pragma_user_version;
CREATE TABLE IF NOT EXISTS rollout_plans (
    id TEXT PRIMARY KEY NOT NULL,
    plan TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'open' CHECK (phase IN ('open','stopped')),
    reason TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    stopped_at INTEGER,
    CHECK ((phase='open' AND reason IS NULL AND stopped_at IS NULL)
        OR (phase='stopped' AND reason IS NOT NULL AND length(reason) BETWEEN 1 AND 256
            AND stopped_at IS NOT NULL))
);
INSERT INTO rollout_version_guard SELECT
    count(*)=6 AND sum(name IN ('id','plan','phase','reason','created_at','stopped_at'))=6
FROM pragma_table_info('rollout_plans');
DROP TABLE rollout_version_guard;
PRAGMA user_version=2;
COMMIT;
