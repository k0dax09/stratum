-- Experimental explicit v6 storage only. Stop server and verify backup first.
-- No health route, provider invocation, fence clearance, or task mutation.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TEMP TABLE health_version_guard(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO health_version_guard
SELECT user_version IN(5,6)
    AND (SELECT application_id FROM pragma_application_id)=0
    AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN('rollout_plans','rollout_stages','rollout_probes','recovery_provider_keys','recovery_challenges','recovery_proofs'))=6
    AND (SELECT count(*) FROM sqlite_schema WHERE name IN('recovery_health_challenges','recovery_health_proofs','recovery_proofs_nonce_accepted_at'))=CASE user_version WHEN 5 THEN 0 ELSE 3 END
FROM pragma_user_version;
INSERT INTO health_version_guard SELECT count(*)=5 AND sum(name IN('nonce','task_id','attempt','proof','accepted_at') AND hidden=0)=5 FROM pragma_table_xinfo('recovery_proofs');
-- This exact indexed pair binds the new observation to the accepted v5 proof.
CREATE UNIQUE INDEX IF NOT EXISTS recovery_proofs_nonce_accepted_at ON recovery_proofs(nonce,accepted_at);
CREATE TABLE IF NOT EXISTS recovery_health_challenges(
    nonce TEXT PRIMARY KEY NOT NULL CHECK(length(nonce)=64 AND nonce NOT GLOB '*[^0-9a-f]*' AND nonce<>printf('%064d',0)),
    recovery_nonce TEXT NOT NULL CHECK(nonce<>recovery_nonce),
    prior_accepted_at INTEGER NOT NULL CHECK(prior_accepted_at>=0),
    payload TEXT NOT NULL CHECK(length(payload) BETWEEN 2 AND 8192),
    issued_at INTEGER NOT NULL CHECK(issued_at>=prior_accepted_at),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=120),
    FOREIGN KEY(recovery_nonce,prior_accepted_at) REFERENCES recovery_proofs(nonce,accepted_at),
    UNIQUE(nonce,issued_at,expires_at)
);
CREATE TABLE IF NOT EXISTS recovery_health_proofs(
    nonce TEXT PRIMARY KEY NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    proof TEXT NOT NULL CHECK(length(proof) BETWEEN 2 AND 16384),
    accepted_at INTEGER NOT NULL CHECK(accepted_at>=issued_at AND accepted_at<=expires_at),
    FOREIGN KEY(nonce,issued_at,expires_at) REFERENCES recovery_health_challenges(nonce,issued_at,expires_at)
);
INSERT INTO health_version_guard SELECT count(*)=6 AND sum(name IN('nonce','recovery_nonce','prior_accepted_at','payload','issued_at','expires_at') AND hidden=0)=6 FROM pragma_table_xinfo('recovery_health_challenges');
INSERT INTO health_version_guard SELECT count(*)=5 AND sum(name IN('nonce','issued_at','expires_at','proof','accepted_at') AND hidden=0)=5 FROM pragma_table_xinfo('recovery_health_proofs');
INSERT INTO health_version_guard SELECT EXISTS(SELECT 1 FROM pragma_index_list('recovery_proofs') WHERE name='recovery_proofs_nonce_accepted_at' AND "unique"=1 AND partial=0) AND (SELECT group_concat(name,',') FROM (SELECT name FROM pragma_index_info('recovery_proofs_nonce_accepted_at') ORDER BY seqno))='nonce,accepted_at';
INSERT INTO health_version_guard SELECT
              (SELECT group_concat(name||':'||type||':'||pk,',') FROM (SELECT * FROM pragma_table_xinfo('recovery_health_challenges') ORDER BY cid))='nonce:TEXT:1,recovery_nonce:TEXT:0,prior_accepted_at:INTEGER:0,payload:TEXT:0,issued_at:INTEGER:0,expires_at:INTEGER:0'
              AND (SELECT count(*) FROM pragma_table_xinfo('recovery_health_challenges') WHERE "notnull"=1 AND hidden=0)=6
              AND (SELECT group_concat(name||':'||type||':'||pk,',') FROM (SELECT * FROM pragma_table_xinfo('recovery_health_proofs') ORDER BY cid))='nonce:TEXT:1,issued_at:INTEGER:0,expires_at:INTEGER:0,proof:TEXT:0,accepted_at:INTEGER:0'
              AND (SELECT count(*) FROM pragma_table_xinfo('recovery_health_proofs') WHERE "notnull"=1 AND hidden=0)=5
              AND (SELECT group_concat("table"||':'||"from"||':'||"to",',') FROM (SELECT * FROM pragma_foreign_key_list('recovery_health_challenges') ORDER BY id,seq))='recovery_proofs:recovery_nonce:nonce,recovery_proofs:prior_accepted_at:accepted_at'
              AND (SELECT group_concat("table"||':'||"from"||':'||"to",',') FROM (SELECT * FROM pragma_foreign_key_list('recovery_health_proofs') ORDER BY id,seq))='recovery_health_challenges:nonce:nonce,recovery_health_challenges:issued_at:issued_at,recovery_health_challenges:expires_at:expires_at'
              AND EXISTS(SELECT 1 FROM pragma_index_list('recovery_health_challenges') AS i WHERE i."unique"=1 AND i.partial=0 AND (SELECT group_concat(name,',') FROM (SELECT name FROM pragma_index_info(i.name) ORDER BY seqno))='nonce,issued_at,expires_at');
DROP TABLE health_version_guard;
PRAGMA user_version=6;
COMMIT;
