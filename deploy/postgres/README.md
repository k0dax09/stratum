# PostgreSQL server schema draft (D1)

Fresh ALT p11 server installations use the explicit PostgreSQL profile; the
standalone binary without a backend setting retains SQLite for compatibility,
and device-local storage remains SQLite. PostgreSQL uses the postgres-storage
feature and the same server router. This is not a production deployment or
automatic migration. Do not point the test
files at an existing database.

`0001_server.sql` is a single bootstrap transaction for an empty database.
It versions the layout, preserves server tables/constraints and stores
credential digests in BYTEA, IDs and Unix seconds as BIGINT, and typed action
JSON as canonical TEXT (not JSONB). Compare action strings exactly until the
API contract changes. Stable SQL ordering of ASCII identifiers uses C
collation. Identity values can have gaps; the task cursor is exclusive, not
a row count. The SQL is not a SQLite-to-PostgreSQL import tool.

## Isolated smoke

Use an already-provisioned **disposable ALT p11** guest with official
PostgreSQL server/client tools, networking disabled and no user data mounted.
Only mount this directory read-only and a short private scratch path (e.g.
`/work`) backed by disposable project-local storage. Run in the guest as an
unprivileged user:

```sh
bash -n schema-smoke.sh
STRATUM_PG_SMOKE_TMP=/work bash schema-smoke.sh --isolated-alt-p11
```

Set `STRATUM_PG_BINDIR` to the absolute official tool directory if
`pg_config --bindir` does not find `initdb`, `pg_ctl`, `createdb`, and
`psql`. The script allocates a new cluster/database, accepts socket
connections only from its private scratch directory, installs schema 1 once
and verifies integrity using synthetic data. It removes the cluster after
the smoke. It never connects to a SQL server configured by the caller.

## Next implementation and acceptance

Introduce a server-only async storage interface for operation-level
transactions, not a generic SQL compatibility layer. Keep TLS, roles and
wire payloads shared across backends. Use database time and current lease
attempt in atomic claim/report; recheck revoked credentials inside each
state-changing agent transaction. Preserve atomic idempotent dispatch
(actor/key deduplication, group snapshot, optional expected-device check,
task inserts and audit) and enrollment/reissue. PostgreSQL sequences alone
do **not** order transaction commits: preserve cursor visibility and ordered
audit through serialized writers initially, including across connections,
before replacing the approach with narrower locking. Schema alone does not
enforce that two linked entities have the same group; handlers must retain
those checks, as SQLite does.

Run the existing HTTP contract suite for both backends and a real ALT agent
against an empty isolated PostgreSQL server. Specifically check scope
denials, concurrent duplicate/mismatched dispatch, delayed claim,
expired/replayed lease reports, revoked credential refusal, atomic rollback,
and history after server restart. Existing database import, backup/restore,
and multi-server production deployment remain separate tasks.

## Versioned schema rehearsal

For a disposable dedicated database connected through its private Unix socket,
use `psql -X -f schema-apply.sql`. Configure the connection out of band; the
bundle stores no credentials. It serializes migration runners with a
transaction-scoped advisory lock, applies the bundled v1 on an empty public
schema, and leaves an existing v1 untouched. It rejects unversioned non-empty
schemas, missing required v1 tables, and unexpected ledger versions. Validation
is a structural guard, not a full catalog or existing data consistency audit.
Do not run this with Stratum writers or against a production database.

`0001_server.sql` remains the self-contained legacy fixture input for native
drivers. `0001_body.sql` contains the same v1 SQL, without the legacy outer
transaction, so the versioned runner can commit schema and ledger together.
The smoke checks that these sources are identical apart from that wrapper.

The only shipped target is v1. The smoke stages a private test-only v2 bundle,
injects a failure after DDL, a row, and a version update, verifies that nothing
from v2 commits, then verifies a clean retry and repeat invocation. No v2 table,
feature, or import path is deployed. This does not perform SQLite data migration,
change any backend default, or support online upgrades.

## Synthetic SQLite data import rehearsal

Build the test example in the prepared official ALT p11 Rust image, using the
existing offline Cargo cache and output mount:

```sh
cargo build --locked --offline --example sqlite_import_fixture
```

In the offline PostgreSQL 18 image, mount `core/` read-only at `/src`, the
resulting executable read-only at `/opt/sqlite-import-fixture`, and a fresh
project-local temporary directory writable at `/work`. Use the same rootless,
unprivileged and network-disabled options as for the schema smoke. Then run:

```sh
STRATUM_PG_BINDIR=/usr/bin STRATUM_PG_SMOKE_TMP=/work \
  bash /src/deploy/postgres/schema-smoke.sh --isolated-alt-p11 --sqlite-import
```

This rehearsal creates its own synthetic SQLite database from the real schema
and reads it using a read-only connection, checking that the file did not
change. It does not accept an existing database. A new private PostgreSQL v1
database receives selected rows (groups, package catalog, devices, batches,
tasks and events) inside one transaction. It verifies exact selected-row
contents in both directions, preserved IDs and audit data, and transactional
sequence restart, including the SQLite tasks high-water mark. A foreign-key
failure rolls back inserted rows and a repeated import refuses the occupied
target. Staged files and both databases are disposable.

Both test variants use synthetic data only. Active leases
are refused; server settings, live databases and backup/restore are excluded.
Neither mode changes the server or agent defaults.

For credential cutover, also mount the normal feature-enabled
`stratum-core` at `/opt/stratum-core` and the stock `cli/stratumctl` at
`/opt/stratumctl`, and use `--sqlite-import-credentials` instead. The runner
creates a disposable SCRAM-authenticated PostgreSQL Unix-socket cluster and
a source SQLite database with synthetic active and revoked credential
digests, one pending invitation, one consumed invitation and a superseded
replacement. The credentials and SQL payload stay in private fixture
scratch, are not logged, and are removed at exit. It verifies exact
selected-row equality and rollback, rejects a source with an active lease,
then starts the ordinary loopback HTTPS server on the migrated PostgreSQL
database. The same stock agent uses its prepared existing local enrollment
without enrolling again, while the revoked agent cannot claim. Scoped CLI
dispatch, invitation retry/denial, new pending enrollment and audit/ID
continuity after restart are checked. The helper generates the synthetic
source and cannot import an existing user database. The explicit offline command below is separate.

## Internal server storage

The core feature `postgres-storage` builds read-side equivalents for active
scoped identity, group list, device list and device cards using the same
storage types as SQLite. It also implements atomic agent claim/report with
in-transaction identity/scope checks and an advisory writer gate. Future PG
writers must use the same gate to preserve commit order for cursor reads.
HTTP authorization and interpretation of the inventory text remain shared
API responsibilities. No routes or fallback are added.

Build tests in the prepared official ALT p11 Rust image with the existing
project-local offline caches (including the cached PostgreSQL dependencies):

```sh
cargo test --locked --offline --features postgres-storage --lib --no-run
```

Mount the printed test executable at `/opt/read-test` and the read-only
`core/tests/postgres-experiment/run-alt.sh` at `/opt/run-alt.sh` in the existing
offline ALT p11 PostgreSQL 18 image. Use the same rootless and private writable
`/work` setup as that experiment. Run
`bash /opt/run-alt.sh /opt/read-test --read-storage`. The isolated test
bootstraps v1 and checks revoked and unknown identities, group ordering,
missing versus empty groups, device isolation, nulls, and latest applied
inventory ignoring failed or foreign-group observations. The same test
exercises lease order/timeout, same-attempt replay, stale and revoked-key
rejection, audit and transactional rollback for claim/report. Internal PG
dispatch serializes every current typed built-in action with the normal request
validation and batch result. It checks expected device roster and, for grouped
checks and package-install requests, the current catalog under the writer gate.
It verifies scoped operators inside the transaction. Replay returns the recorded tasks without rechecking a changed
catalog. The socket test also checks sorted fanout, conflict, audit-trigger
rollback, and actual claim of a dispatched task. Internal PG invitation issue
and first enrollment share normal credential validation and configured-admin
collision checking. They reserve digests across identities and invitations
under the writer gate, retain audit atomically, and permit only an exact
active-key retry while the invitation is valid. The private socket fixture
tests expiry, key collisions, revocation denial and rollback. Revocation and
replacement preserve the revoked key reservation, supersede pending replacement
invitations and fence previous lease attempts. Internal group creation and
direct device/viewer/operator registration also audit in the same transaction.
Task and audit lists share the normal server response types and honor group
filtering, device filters, exclusive cursors, sort direction, and list bounds.
Internal catalog listing and replacement share package normalization, no-op
audit policy, scope checks and the writer gate. The fixture verifies the
remaining operation types as queued records only. In particular it does not
run a package installation or grant any new action capability to an agent.
The internal storage regressions below do not themselves exercise HTTP.

## Normal-server local opt-in (experimental)

Build `stratum-core` with `--features postgres-storage`. Initialize a dedicated
disposable PostgreSQL schema with `psql -X -f schema-apply.sql` before starting
Stratum. The server checks the existing v1 structure and configured admin
credential reservation before it listens; it does not create or migrate the
database. Keep the usual Stratum TLS certificate/key and admin token, and
bind the HTTPS listener to loopback. Select:

- `STRATUM_CORE_BACKEND=postgres`
- `STRATUM_CORE_PG_SOCKET_DIR`: absolute directory containing the PostgreSQL
  Unix socket; TCP is not supported in this mode
- `STRATUM_CORE_PG_DATABASE`, `STRATUM_CORE_PG_USER` and
  `STRATUM_CORE_PG_PASSWORD`; use a protected service environment
- `STRATUM_CORE_PG_PORT`: socket suffix, defaults to 5432

Leaving the selector unset (or setting it to `sqlite`) retains the usual
`STRATUM_CORE_DB`. An explicit PostgreSQL start never opens or falls back to
SQLite. Loss of the single bounded PostgreSQL connection fails requests
closed; restart the server to reconnect. Database diagnostics do not print
credentials or raw server error messages. This is not high availability.

To reproduce the same normal HTTPS server + stock CLI/agent on both databases:
in the prepared offline ALT p11 Rust fixture, run
`cargo build --locked --offline --features postgres-storage --bin stratum-core`.
Use the existing offline PostgreSQL 18 runner, with that binary at
`/opt/agent`, unmodified `cli/stratumctl` at `/opt/stratumctl`, the existing
`run-alt.sh`, `http-smoke.sh`, v1 schema mounts and private writable `/work`.
Run `bash /opt/run-alt.sh /opt/agent --core-parity /opt/agent`. This runs the
same server command for both databases and compares the stock CLI/agent
enrollment, read-only RPM and inventory, persisted audit and restart. It also
checks refused startup and loss of connection without creating a fallback
SQLite file. This parity command does not install packages or change defaults.
Credential migration is exercised separately by the synthetic cutover above.

## Explicit offline migration command (experimental)

Use a build with `--features postgres-storage`. Stop the SQLite server and
prepare a verified, detached SQLite backup or export; **never pass the live
database**. Keep the original backup unchanged. Stage a separate copy in a
private directory with mode `0400` on the file, no symlinks, hard links, or
`-wal`/`-shm`/`-journal` companions. The entry point never writes to that copy.
It checks the expected SQLite schema, integrity, foreign keys, credential
bindings and the absence of active leases before it considers PostgreSQL.
Inputs above 64 MiB or the 32 MiB migration payload limit are rejected.

```sh
stratum-core migrate-sqlite /absolute/private/snapshot.sqlite
stratum-core migrate-sqlite --apply /absolute/private/snapshot.sqlite
```

The first command only prints counts and does not contact PostgreSQL. For
`--apply`, configure the same Unix socket, database, user, password and server
admin token as above. Pre-initialize a **dedicated empty** PostgreSQL v1
database using the schema script, keep all server processes stopped, and
apply explicitly. The command checks for a connected Stratum server and
rejects occupied targets. This check supplements, not replaces, stopping
all processes and withholding access to the target. It rejects a configured
admin token already reserved by the source. Apply takes the schema and
runtime writer gates and rolls back on any failed data validation. It
checks exact imported rows and adjusts ID sequences in that same
transaction. If commit acknowledgement is lost, inspect the target before
retrying. Data and credential digests are bound parameters and are not
printed. Never enable SQL bind-parameter logging during migration.

The credential smoke runs the **actual** plan/apply command with synthetic
data, tests an injected target failure and occupied-target refusal, then
starts the normal server and stock agent on the migrated state. This does
not automate a verified backup, restore, live migration or a production
cutover, and does not enable PostgreSQL by default.

## Backup and recovery rehearsal (local PostgreSQL 18)

Stop the Stratum server before this offline procedure. Use a dedicated
database role with the privileges needed to read the whole source schema and
own the restored objects. Keep the configured administrator token, service
configuration, TLS files and each agent's private local enrollment database
outside the SQL archive; restore those separately without rotating keys by
accident. Protect the dump as credential material. It contains server-side
credential digests and device/audit data even though it contains no raw
enrollment keys.

Use PostgreSQL 18 tools, a private directory with umask 077, a local
authenticated Unix socket, and a protected password file (mode 0600) for
libpq. The roles, database names and socket directory below are placeholders;
never restore on top of the source:

```sh
umask 077
export PGHOST=/absolute/private/pg-socket PGUSER=stratum_recovery
export PGPASSFILE=/absolute/private/recovery.pgpass
pg_dump --format=custom --no-owner --no-privileges \
  --dbname=stratum_migrated --file=stratum.dump
createdb --maintenance-db=postgres stratum_restored
pg_restore --exit-on-error --single-transaction --no-owner --no-privileges \
  --dbname=stratum_restored stratum.dump
```

Point the normal opt-in Stratum server at `STRATUM_CORE_PG_DATABASE=stratum_restored`
with the original HTTPS origin and administrator credential. Check schema v1,
known task IDs/detail and ordered audit; verify that an existing scoped
operator can dispatch a read-only package check and the existing agent can
report it using its local key without enrolling again. Check that a revoked
agent still fails. A restore must not advance the original database's
sequence/history. Do not bootstrap an empty Stratum schema before
`pg_restore`; the archive contains the schema and its version ledger.

### Disk-backed ALT p11 QEMU acceptance

From the repository root, after building the native ALT
`stratum-core --features postgres-storage` and `sqlite_import_fixture` example,
set these paths to previously prepared **project-local** artifacts:

```sh
export STRATUM_ALT_PODMAN_STORE="$PWD/core/target/a1-podman"
export STRATUM_ALT_QEMU_KERNEL="$PWD/core/target/ALT_VM_SEED/vmlinuz"
export STRATUM_ALT_QEMU_EARLY="$PWD/core/target/ALT_DISK_SEED/early.gz"
export STRATUM_ALT_NATIVE_BINARY="$PWD/core/target/ALT_NATIVE/target/debug/stratum-core"
export STRATUM_ALT_IMPORT_FIXTURE="$PWD/core/target/ALT_NATIVE/target/debug/examples/sqlite_import_fixture"
bash tests/alt-p11/storage/alt-p11-pg-restore-qemu.sh
```

The packaged ALT kernel and disk early-init image must be from the same
kernel release. The runner uses the already-present official ALT p11-derived
`localhost/stratum-d1-pg-p11` image only to stage the guest's packages.
It boots a **fresh ext4 /dev/vda guest** with no NIC; the recovery scenario and
ordinary CLI/agent execute unprivileged in that VM, not in Podman. Source and
restored databases share one disposable PostgreSQL instance but are separate
databases; this is not an independent-host or disaster-recovery-system test.
The shell prints the exact serial log path. The success log must include
`STRATUM_DISK_ROOT=/dev/vda:ext4`, `STRATUM_PG_QEMU_EXIT=0` and the authenticated
dump/restore PASS marker. Package installs are not part of the scenario.

## Fresh ALT p11 installation profile

The normal binary still defaults to SQLite without configuration. A clean
`install.sh server` from the native archive instead stages a PostgreSQL
configuration for a **new dedicated local server**, without changing an old
`server.env` or existing SQLite state. Use official ALT p11 PostgreSQL 18
with the vendor service and the empty default data directory. Run in the
unpacked release:

```sh
sudo bash install.sh server
sudo bash postgres/bootstrap-alt.sh --fresh-local-alt-p11
sudo systemctl enable --now stratum-server
```

The bootstrap is deliberately one-shot and does not install system packages.
It initializes a socket-only SCRAM cluster, applies schema versions 1–7 in a single
fresh-only transaction as the database owner,
and grants an unprivileged app identity only required table actions and
sequence usage. PostgreSQL comes up before Stratum via a local service drop-in.
The protected root-only service environment holds the admin credential and
database password; the TLS key is readable only by root and the Stratum
server group. The generated certificates are for a local HTTPS pilot only.
No role, password, config or file from an existing PostgreSQL deployment is
changed; a nonempty/partial install needs operator review rather than a retry.

### Optional compact settings (new dedicated ALT p11 only)

The default invocation uses the vendor PostgreSQL settings. A second explicit
flag (`--pg-profile=compact`) selects an experimental small-instance profile
when the bootstrap creates a genuinely new dedicated cluster. Do not run it against
existing or externally administered PostgreSQL, and do not rerun a partial setup.
It sets `shared_buffers=32MB`, `max_connections=20`, `work_mem=2MB`,
`maintenance_work_mem=32MB` only. It requires effective values from the protected
root-owned strict include `/etc/stratum/postgres-compact.conf`, socket-only access,
`fsync`, `synchronous_commit`, `full_page_writes`, and `autovacuum` on. Failure
stops the newly started dedicated service and retains partial data/configuration
for operator recovery; it never silently falls back to default values.

Do not interpret settings as actual memory consumption or a RAM limit. A native
PG18.7 offline 16-agent ABBA experiment on 2026-12-27 (Stratum `5818ff3`)
against the prepared image's unusual defaults
(4 GiB shared buffers, 800 connections) measured about 461 → 66 MiB PG process-tree
PSS, not an upstream-default or large-fleet benchmark. The unprivileged
`compact-profile-smoke.sh --isolated-alt-p11` checks config and rollback on a
private synthetic cluster; `alt-p11-pg-fresh-qemu.sh --pg-profile=compact` is a
separate actual installation acceptance path and must be run on a disposable
VM with the exact archive before release claims.

An operator who explicitly wants to revert **their own dedicated instance**
should arrange maintenance, backup the database and configuration (including the
compact include), verify the original vendor values fit available RAM/connections,
stop `stratum-server` then the dedicated PostgreSQL service, and replace the
root-owned include atomically with a comment-only file (mode 0644, root-owned).
Keep the strict include in `postgresql.conf`. Restart PostgreSQL, verify its
actual restored settings, local socket and durability/authentication, then start
Stratum. If verification fails, stop PostgreSQL, atomically restore the saved
compact file, restart and recheck; do not start Stratum on failed verification.
No database files are deleted, no automatic rebootstrap, no restart/update of
someone else's database, and upgrades leave this explicit local configuration intact.

The packaged read-only pilot was designed for a single machine. Both server
and agent may run in one guest via loopback; this does not provide a networked
multi-machine pilot or an RPM installer. For reproducible QEMU acceptance use
the same offline ALT disk seed paths as the restore runner above, pass the
native archive as `STRATUM_ALT_INSTALL_ARCHIVE`, and run
`bash tests/alt-p11/storage/alt-p11-pg-fresh-qemu.sh`. The test installs from that archive,
verifies database privilege and file permissions, verifies a SQLite staging
reinstall preserves configuration/state, and uses the stock server/agent
services for inventory and a Bash check without any package install permission.

## Two independent ALT p11 guests: isolated read-only pilot

The normal PostgreSQL profile remains loopback HTTPS. A separate-agent pilot
may explicitly set `STRATUM_CORE_PG_ALLOW_PRIVATE_HTTPS=1` and bind Stratum
HTTPS to a **concrete private IPv4** address (RFC1918). This still rejects
wildcard and public addresses, and requires TLS. The database itself remains
Unix-socket-only. Keep this server bind inside an isolated lab: it is not a
permission to expose a listener on a school or production LAN.

Use the same offline native release archive and prepared ALT disk boot files
as for the fresh-install test. From the repository root:

```sh
export STRATUM_ALT_PODMAN_STORE="$PWD/core/target/a1-podman"
export STRATUM_ALT_QEMU_KERNEL="$PWD/core/target/ALT_VM_SEED/vmlinuz"
export STRATUM_ALT_QEMU_EARLY="$PWD/core/target/ALT_DISK_SEED/early.gz"
export STRATUM_ALT_INSTALL_ARCHIVE="$PWD/core/target/ALT_NATIVE/target/dist/stratum-linux-x86_64.tar.gz"
bash tests/alt-p11/storage/alt-p11-pg-pilot-qemu.sh
```

Requires matching official ALT e1000 kernel module artifacts in the existing
offline systemd fixture image and QEMU with Unix-stream network support.
The script creates separate writable ext4 disks and connects only their
emulated Ethernet adapters with a Unix stream socket in project scratch:
no bridge, tap, NAT, port forwarding, default route or physical LAN.
The server uses the PostgreSQL default for a fresh installed profile, while
the separate agent image has no PostgreSQL server. Both run the stock
systemd services and use a one-run CA with hostname validation. The
synthetic agent key is directly provisioned; the distinct operator key is
limited to the test group. Neither uses the administrator's key.

The agent service starts once, then stops. The stock CLI queues inventory
and a Bash check while the agent is inactive, verifies both remain queued
and that replay returns the existing task, then starts the agent again.
The independent serial logs must show applied results, group scope, no
duplicate audit, and clean shutdown. This is an isolated two-guest test,
not a deployment on real machines. No package install grants are given or
exercised in the test.


## Explicit v5 recovery storage (experimental)

After a verified backup and server stop, an owner of an already upgraded
v4 database may apply `psql -X -f recovery-schema-apply.sql`. The new
tables record per-device public keys, scoped expiring challenges and
proof receipts unique by task/attempt. The runtime role has SELECT/INSERT
only. This does not expose a recovery endpoint or change tasks/fences.
Old versions remain unchanged; startup does not migrate them, and the
v1 SQLite importer is not a migration path for v5.


### Experimental recovery health storage v6

After the explicit v5 schema and a verified backup, stop the server and run
`psql -X -f recovery-health-schema-apply.sql` as the schema owner in the
isolated database. The same script can be reapplied at v6 without rewriting
history. It checks the existing recovery registry and refuses an online
upgrade while a Stratum server session is present. The new tables are
append-only for `stratum_app` (SELECT/INSERT only). They bind each health
challenge to the nonce and accepted timestamp of a v5 recovery proof,
bound the validity to at most 120 seconds, and bind one stored proof to its
exact challenge interval.

The opt-in v6 API issues a fresh health challenge to an administrator and
accepts an Ed25519 health proof over HTTPS from the exact enrolled agent.
No automatic provider, task, device fence or rollout state is changed.
A manually inserted row alone is not cryptographic evidence or authorization.

### Experimental service operation storage v7

Stop Stratum, verify the v6 backup, then explicitly run
`psql -X -f service-operations-schema-apply.sql` as the schema owner.
This adds independent service-control epochs, immutable operation
requests, one issue per operation, and one durable terminal outcome.
Existing v1–v6 servers remain supported; recovery health v6 continues
to work on v7. The application role has SELECT/INSERT on these tables
and UPDATE only on the epoch closure column. No ordinary task queue
or device execution is changed; no epoch is activated by migration.
A fresh epoch, no reissue after deadline, exact enrolled credential,
and explicit uncertainty fence are prerequisites of the unfinished
service-control transport. See [architecture](../../docs/architecture/service-control.md).
Native isolated ALT p11/PG18.7 migration, read-only validation and repository lifecycle checks passed. No service operation is dispatched by this implementation.
Never restore a server backup and resume one-shot issuance with its old epoch.
