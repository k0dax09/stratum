-- Explicit schema v5, server stopped and backup verified; no fence clearance.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TEMP TABLE recovery_version_guard(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO recovery_version_guard SELECT user_version IN(4,5)
    AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN('rollout_plans','rollout_stages','rollout_probes'))=3
    AND (SELECT count(*) FROM sqlite_schema WHERE name IN('recovery_provider_keys','recovery_challenges','recovery_proofs'))=CASE user_version WHEN 4 THEN 0 ELSE 3 END
FROM pragma_user_version;
CREATE TABLE IF NOT EXISTS recovery_provider_keys(
    device_id TEXT PRIMARY KEY NOT NULL REFERENCES devices(id),
    public_key TEXT NOT NULL CHECK(length(public_key)=64 AND public_key NOT GLOB '*[^0-9a-f]*' AND public_key<>printf('%064d',0)),
    registered_at INTEGER NOT NULL CHECK(registered_at>=0)
);
CREATE TABLE IF NOT EXISTS recovery_challenges(
    nonce TEXT PRIMARY KEY NOT NULL CHECK(length(nonce)=64 AND nonce NOT GLOB '*[^0-9a-f]*' AND nonce<>printf('%064d',0)),
    task_id INTEGER NOT NULL REFERENCES tasks(id),
    attempt INTEGER NOT NULL CHECK(attempt>0),
    device_id TEXT NOT NULL REFERENCES recovery_provider_keys(device_id),
    rollout_id TEXT NOT NULL REFERENCES rollout_plans(id),
    payload TEXT NOT NULL CHECK(length(payload) BETWEEN 2 AND 8192),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=300),
    UNIQUE(nonce,task_id,attempt)
);
CREATE TABLE IF NOT EXISTS recovery_proofs(
    nonce TEXT PRIMARY KEY NOT NULL,
    task_id INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    proof TEXT NOT NULL CHECK(length(proof) BETWEEN 2 AND 16384),
    accepted_at INTEGER NOT NULL CHECK(accepted_at>=0),
    FOREIGN KEY(nonce,task_id,attempt) REFERENCES recovery_challenges(nonce,task_id,attempt),
    UNIQUE(task_id,attempt)
);
INSERT INTO recovery_version_guard SELECT count(*)=3 AND sum(name IN('device_id','public_key','registered_at'))=3 FROM pragma_table_info('recovery_provider_keys');
INSERT INTO recovery_version_guard SELECT count(*)=8 AND sum(name IN('nonce','task_id','attempt','device_id','rollout_id','payload','issued_at','expires_at'))=8 FROM pragma_table_info('recovery_challenges');
INSERT INTO recovery_version_guard SELECT count(*)=5 AND sum(name IN('nonce','task_id','attempt','proof','accepted_at'))=5 FROM pragma_table_info('recovery_proofs');
DROP TABLE recovery_version_guard;
PRAGMA user_version=5;
COMMIT;
