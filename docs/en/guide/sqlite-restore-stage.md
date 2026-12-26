# Offline SQLite recovery verification

This utility creates an **inactive copy** of a verified server SQLite v0/v1 snapshot for a separate lab rehearsal. It does not back up a running database, restore a server in place or modify its input. PostgreSQL uses a separate [dump/restore procedure](https://github.com/k0dax09/stratum/blob/main/deploy/postgres/README.md).

## Boundaries and preparation

- Obtain a detached consistent backup using a safe SQLite method. Stop the server and verify no process is writing to the source database. Do not copy a running SQLite file without its WAL.
- Store the snapshot with mode 0400. The source and new-directory parent must belong to a dedicated unprivileged user, directories have mode 0700, and all ancestors must be real and not writable by others. In particular, do not use shared `/tmp`.
- Keep the SHA-256 of the consistent backup in a separate trusted location. Computing a new hash for an already suspicious file does not prove provenance. A snapshot contains sensitive data including credential digests and action history.
- Separately retain a consistent signed-module catalog, admission log, trust settings, TLS materials and agent local databases. These are not inside server SQLite; the tool does not search for or copy them automatically.

From the exact checkout root after building the standard core:

```bash
python3 tools/sqlite-restore-stage.py \
  --core "$PWD/core/target/debug/stratum-core" \
  --expected-sha256 "$PREVIOUSLY_VERIFIED_SHA256" \
  /absolute/private-backup/snapshot.sqlite \
  /absolute/private-rehearsal/new-stage
```

The tool checks the standard `sqlite-snapshot-check`, hash and exact current base schema (including indexes and constraints) twice; it rejects unfinished tasks, leases, foreign schema objects, wrong hashes, links and overwrites. It does not change database version. The new directory name is created exclusively after checks; inside is a mode-0400 `snapshot.sqlite` with a single hard link. JSON contains only version, size, hashes, unfinished-task count and `activated:false`. Successful rehearsal does not mean the file can be activated automatically. If writing is interrupted, do not use staging remnants without complete new verification.

**All v2–v7 snapshots are rejected** even if well formed: an old rollout, recovery fence or server epoch for a one-shot operation cannot safely resume automatically from backup. Legacy v0/v1 with modified historical DDL is also rejected rather than repaired in place. Even a valid v0/v1 copy can be stale and lack later revocations, policy changes or completed operations. Production recovery requires separate reconciliation and switch-over procedures; this tool does not automate that.

## Laboratory rehearsal of the standard server

```bash
python3 tests/integration/sqlite-restore-stage.py
python3 tests/integration/alpha-demo.py --expect-blocked --restore-rehearsal
```

The second test uses only independently created test identities, a temporary HTTPS CA, two standard agents and a signed SDK module. After the first run, it stops all processes, obtains a consistent copy via SQLite backup API on a separate copy of the stopped database with its WAL (SQLite never opens original files), checks the stage, creates a separate catalog and admission log and starts only its lab server. Previous IDs, results, signatures/catalog records and audit are retained; the previously enrolled agents return new inventory without reenrollment. All stopped source file hashes and repeated absence of duplicates are checked.

The limited mode only verifies refusal to execute an external module; for a positive sandbox test, see [alpha demo acceptance](/en/guide/alpha-demo).
