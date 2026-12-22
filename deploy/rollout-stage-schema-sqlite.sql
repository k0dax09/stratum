-- Explicit schema v3, apply only to a stopped, backed-up v2 server DB.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TEMP TABLE stage_version_guard(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO stage_version_guard SELECT user_version IN(2,3)
    AND EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='rollout_plans')
    AND (user_version=3)=(EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='rollout_stages'))
FROM pragma_user_version;
CREATE TABLE IF NOT EXISTS rollout_stages(
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    stage TEXT NOT NULL CHECK(stage IN('test','pilot','production')),
    batch_id INTEGER NOT NULL UNIQUE REFERENCES batches(id),
    approved_at INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(rollout_id,stage)
);
INSERT INTO stage_version_guard SELECT count(*)=4 AND sum(name IN('rollout_id','stage','batch_id','approved_at'))=4 FROM pragma_table_info('rollout_stages');
DROP TABLE stage_version_guard;
PRAGMA user_version=3;
COMMIT;
