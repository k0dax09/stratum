-- Explicit schema v4, after v3, stopped server and verified backup only.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TEMP TABLE probe_version_guard(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO probe_version_guard SELECT user_version IN(3,4)
    AND EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='rollout_stages')
    AND (user_version=4)=(EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='rollout_probes'))
FROM pragma_user_version;
CREATE TABLE IF NOT EXISTS rollout_probes(
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    target_stage TEXT NOT NULL CHECK(target_stage IN('pilot','production')),
    prior_stage TEXT NOT NULL CHECK(prior_stage IN('test','pilot')),
    batch_id INTEGER NOT NULL UNIQUE REFERENCES batches(id),
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    CHECK(target_stage='production' OR prior_stage='test'),
    PRIMARY KEY(rollout_id,target_stage,prior_stage,batch_id)
);
INSERT INTO probe_version_guard SELECT count(*)=5 AND sum(name IN('rollout_id','target_stage','prior_stage','batch_id','created_at'))=5 FROM pragma_table_info('rollout_probes');
DROP TABLE probe_version_guard;
PRAGMA user_version=4;
COMMIT;
