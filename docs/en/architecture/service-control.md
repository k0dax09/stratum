# Experimental service-control boundary

`service.read` observation and service control are fundamentally distinct capabilities. A module receives no D-Bus, system account or right to call `systemctl`. Future separate `service.control` permission must belong to a local privileged intermediary and explicitly authorized administrative action, not a module.

## Implemented

Isolated laboratory executable `core/tests/service-helper-experiment`. Outside main Cargo workspace and production distribution; standard agent communicates only through separate explicitly granted lab commands (below). Runs only in explicitly marked ALT p11 QEMU with ext4 root on `/dev/vda`, no NIC, as root socket-activated helper on one Unix socket. No physical-host operation. Ordinary read-only `service.read` provides no access.

Local root-owned policy (`0600`, separate directory `0700`) sets exact nonzero UID and allowed operations for the **single inert test service** `stratum-service-control-fixture.service`. `SO_PEERCRED` check precedes reading bounded frame, one request up to 512 bytes in legacy profile (768 for separate signed lease) with absolute two-second deadline. No wildcard, alias, templates, unit parameters, shell, unit modification, systemd reload or network/SSH/Stratum service management. Unit file must be protected root-owned regular file with exact predefined content `/usr/bin/sleep infinity`; systemd Id, Names and FragmentPath match exactly, drop-ins empty, daemon reload not needed and no confirmed pending job. Ambiguous state rejected.

In systemd, an inactive unit without references may be unloaded by GC. On reload its monotonic timestamp is zero: loss of observation, not proof of stop of current instance. The initial native lab actually returned `UNCERTAIN` after stopping with such reset. Corrected lab root-owned inert target `stratum-service-control-fixture-retain.target` retains only exact fixture unit through `Wants` (setup enables target and stops fixture once before test). Helper verifies exact target file bytes, canonical Id/Names, active state, no jobs/drop-ins and exact Wants before/after reading service property. Zero timestamp rejected; strict post-state threshold not relaxed. Not a recommendation to add such targets for working services.

All OS requests have fixed absolute paths and argv: `systemctl --system show` with bounded property list or `start`, `stop`, `restart` with `--no-ask-password`, `--job-mode=fail` and one exact unit after `--`. No user-supplied command, environment or stdin. Invocation has timeout; output bounded and not returned as command result. Common systemd manager remains trusted OS component.

## Protocol and replay

Lab messages (TSV, one frame until EOF):

```text
observe<TAB>stratum-service-control-fixture.service<LF>
control<TAB>ACTION_ID<TAB>OP<TAB>UNIT<TAB>BOOT_ID<TAB>STATE<TAB>INVOCATION_ID<TAB>STATE_CHANGE_MONOTONIC<LF>
```

- Observation returns `OK` and exact boot ID, `active/running` or `inactive/dead` state, InvocationID (or `-` for inactive unit) and monotonic state-change timestamp.
- Control passes the same observed pin and separate unique nonzero 128-bit action ID; op `start`, `stop` or `restart`. Exact UID and op must be locally allowed.
- Precondition matched immediately before durable intent and again immediately after. `start` already active and `stop` already inactive with exact pin are recorded noop. Restart only with exact current active InvocationID. Actual start/restart success needs new InvocationID and later state-change timestamp on same boot; stop needs inactive and later timestamp. Otherwise `UNCERTAIN`.
- Root-only journal locked in separate directory, one file per action ID. Intent `pending` written and file + directory fsync completed **before** systemctl invocation. Receipt atomically replaces intent and separately synced. If process dies after intent write, replay returns `UNCERTAIN`, no effect. Exact matching ID/request with final receipt returns historical result without repeating observation or change, even if state later changes. Different payload under accepted action ID rejected.
- If command does not succeed, timeout, manager lost, changed pin between intent/invocation, unconfirmed post-state or uncertain final durability, returns `UNCERTAIN`. No automatic repeat, rollback or intent deletion. Denials before intent do nothing; operator must consciously formulate a fresh attempt under a new ID.
- Journal up to 1024 entries, never evicts old IDs. Unknown temporary file after crash blocks new operations until manual investigation; corrupted record not treated as new. No protection against privileged root, entire system substitution or old disk restoration.

## Separate experimental V7 server storage

Internal one-shot-operation library and distinct opt-in HTTPS transport, **not attached** to ordinary claim/report, automatic agent dispatch or production startup. Migration only explicitly on stopped v6 server with verified backup. Prior v1–v6 schemas retained; v7 retains earlier rollout/recovery semantics. PostgreSQL and SQLite share typed transition state machine and separate transaction adapters. Ordinary retryable `Action` is not extended.

```text
service_operation_epochs         unique active epoch and history
service_operations               immutable ID / device / group /
                                 fingerprint enrolment / epoch / exact pin
service_operation_issues         PK operation_id, exactly one issuance,
                                 issued_at + deadline from DB clock
service_operation_results        PK operation_id, final outcome /
                                 typed report or fence reason
```

State derived from records: `queued` (no issue/result), `issued` (single issue), `applied`, `denied`, `uncertain` (single terminal record). PostgreSQL allows application only SELECT/INSERT on records and epoch closure; SQLite protects with keys/relationships and common transaction discipline. No changing status back to `queued`, attempt reset, history deletion or new issuance under same ID. Only one lab service, pin includes boot ID, state, InvocationID and nonzero monotonic timestamp. Fingerprint is not access key and not exposed.

Admission and issuance reserve at most one unfinished operation per device. Matching ID and exact prior input return historical record; changed ID reuse denied. One-shot issue persisted before response (fixed 90-second lease from DB time; schema max 120). Repeated issue never returns assignment. After expiry, current enrollment loss, epoch replacement or backward clock, issued operation becomes `uncertain`, unissued `denied`. Next access to operation/device or epoch rotation persists record transactionally; late result denied. No background issuance or auto retry.

With `uncertain` **entire device remains blocked** for new service-control IDs including after key/epoch change. No fence release endpoint. Changing policy requires explicit reconciliation. New ID allowed after pre-issue denial or confirmed certain final result; future permission will be checked separately. Report bound to current authenticated device/group/credential, exact ID/epoch and both issue timestamps; attached post pin verified with typed start/stop/restart semantics. Canonical receipts compared; exact final replay within lease creates no duplicate. Late, revoked or epoch-changed receipts rejected even if apparently correct.

Transitions and accompanying `service.queued`, `service.issued`, `service.applied`, `service.denied`, `service.uncertain` events atomic. All PostgreSQL writers use same advisory gate, SQLite `BEGIN IMMEDIATE`. Audit write failure rolls back entire transaction; discovered fence persists even on rejected issue/receipt request. Storage errors not treated as success.

Epoch activated via explicit admin HTTPS request (below). Startup **does not** create epoch automatically. Process does not reuse old epoch after restart; repeat activation within same process returns same random ID. After backup restore, stop all old processes, verify backup and launch new process with fresh activation before operation issue. Online DB restoration is not allowed. Old backup and old epoch alone do not protect against repeated effects outside DB; independent helper journal must not be rolled back with it. No complete production lifecycle, do not use on working fleet. Migration opens no socket, invokes no systemctl and creates no active epoch/operation.

```sh
# Only on stopped server after verified v6 backup.
sqlite3 -bail /absolute/private/server.sqlite < deploy/service-operations-schema-sqlite.sql
# PostgreSQL 18, schema owner, explicitly configured isolated DB:
psql -X -f deploy/postgres/service-operations-schema-apply.sql
```

Separate native ALT p11 QEMU (PostgreSQL 18.7, separate Unix socket without NIC) verified actual v6→v7 migration, denial on active server connection and unversioned tables, read-only schema gate and preserved v6 data. Same guest verified one-shot issue, exact receipt replay, expired-operation denial, durable device fence, enrollment/epoch replacement, audit failure rollback and unchanged ordinary queue. Guest exited 0. Migration/tests not intended for working fleets.

## Experimental HTTPS transport v7

Only explicitly configured HTTPS and `STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=1` on v7 server. Without flag or activation 503; HTTP 403 regardless of proxy headers. Only lab operations with single literal unit `stratum-service-control-fixture.service`. CLI sends exact request and does not execute command or launch helper.

```sh
# In isolated lab with configured STRATUM_CORE_URL, CA and admin token.
stratumctl service-operation-epoch --lab-only
# Prepare request.json to schema: fixed unique 32 hex ID,
# returned epoch, exact device/group, command and actual before pin.
stratumctl service-operation-submit request.json --lab-only
stratumctl service-operation-inspect 1234567890abcdef1234567890abcdef
```

Request `request.json` (illustration, not actual observation):

```json
{
  "id":"1234567890abcdef1234567890abcdef",
  "epoch":"11111111111111111111111111111111",
  "device":"pc-lab",
  "group":"lab",
  "command":{
    "unit":"stratum-service-control-fixture.service",
    "verb":"restart",
    "before":{
      "boot":"22222222222222222222222222222222",
      "state":"active",
      "invocation":"33333333333333333333333333333333",
      "changed":42
    }
  }
}
```

Generate fresh ID locally with `openssl rand -hex 16`, retain original ID and JSON for replay of same request. Do not substitute example values for actual pin.

Admin admission/inspect return current record (200), exact issue and terminal, no digest. Claim only by authorized own-device agent with specified epoch and known ID (no automatic polling/discovery). Returns assignment exactly once (200), then 204 or denial. Receipt must match ID, epoch, created issue interval; deadline 90 seconds from DB clock. Exact valid receipt replay returns current record; late 409, foreign/revoked identity 403/401. Epoch checked every transaction, so replacement by another instance blocks old instance from issuing; same process repeated activation cannot reissue old epoch. Next epoch requires restart and explicit activation. Do not issue experimental operations on working fleet.

Lost claim response means uncertainty: server never repeats assignment; expiry or epoch change creates permanent uncertainty fence. Stock agent does not poll endpoint normally or invoke root helper automatically. Only explicit lab commands below can invoke helper. Confirmation of synthetic test result is not actual service transition.

[OpenAPI draft](/api/service-operations-draft.openapi.json) describes schemas and roles. Full check `python tests/integration/service-operations-api.py` with local debug build and jsonschema.

Confirmed on local SQLite through actual pinned HTTPS and stock CLI with JSON Schema: v6/disabled/foreign role/foreign device denied, four racing claims yielded exactly one assignment, exact receipt replay without new record, revoked/reenrolled credential denied, actual 90-second deadline expired without clock or DB lease change, after restart new epoch recorded uncertainty of prior issued operation. Ordinary queue remained empty.

Same check passed in separate actual ALT p11 QEMU PostgreSQL 18.7 on new DB after distinct migration/V7 storage checks. Native server/stock CLI; synthetic receipts, actual 90-second wait, guest exit 0 and poweroff. JSON Schema checked in host fixture; native guest scenario verifies transport, status and specific fields without installing jsonschema. For reproduction at runner `tests/alt-p11/rollout/alt-p11-service-operations-pg-qemu.sh` additionally set `STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY` to native debug server. Do not attach actual helper/working services to this transport.

## Stock agent: explicit local experiment

Only in the same designated no-NIC ALT p11 QEMU guest as helper. No production service, capability advertisement or automatic polling. Agent requires separate grant; module read-only `service.read` is not control right. Root invocation forbidden.

```sh
export STRATUM_CORE_SERVICE_OPERATION_GRANT=service.control.experiment
# Executed as ordinary UID allowed by root fixture policy.
stratum-core agent-service-operation-observe
# Copy observation JSON into command.before of exact admin request.

# Run needs actual previously saved enrollment identity:
export STRATUM_CORE_SERVICE_OPERATION_DEVICE=pc-lab
export STRATUM_CORE_SERVICE_OPERATION_GROUP=lab
# STRATUM_CORE_URL=https://127.0.0.1:PORT
# STRATUM_CORE_CA_CERT and STRATUM_CORE_AGENT_DB — verified CA and private DB.
# Do not set STRATUM_CORE_AGENT_TOKEN: override forbidden.
stratum-core agent-service-operation-run OP_ID EPOCH
```

Before claim agent checks fixed socket `/run/stratum-service-helper-experiment.sock`: root protected directories, root ownership and mode 0660, no links, same inode, root peer by SO_PEERCRED. No server request if verified actual read-only observation cannot be obtained. Nonblocking connect, bounded frames and I/O deadline. Then only numeric loopback HTTPS with explicit CA, no redirects/proxy, from verified stored identity. Credential lock guards concurrent local reissue; server DB rechecks active key.

One claim, exact ID/epoch; server assignment also contains device/group, command and both timestamps. Must match expected; wrong scope may leave issued lease but **does not send control frame**. 90-second interval, local skew up to 5 seconds, claim bounded 8 seconds, wall/monotonic comparison (2-second tolerance), minimum 65 seconds remaining before control, helper I/O up to 55 seconds. Premature, expired or uncertain lease does not authorize execution. Stale before pin definite denial, helper rechecks actual pin. Prior unsigned lab protocol sends no cryptographically verifiable lease to helper. Separate [signed lease experiment](/en/architecture/service-lease) adds root-side pinned key/scope/epoch, anchored clock and signed assignment verification before effect; not yet native ALT p11 QA. Both laboratory only, no production policy. Verified result sent at most once through same HTTPS; no submission if time/clocks already uncertain. No claim, control frame or receipt repeated; uncertainty/lost response requires admin inspect, not auto retry. On connectivity loss server expiry/epoch switch retains permanent fence.

Successful receipt-transfer output strict JSON record. `applied` means verified after; for start already active and stop already inactive noop with same before/after. `denied` means safe denial before effect; transport success is not operational success (see phase). `uncertain` returns record if receipt accepted and nonzero exit; receipt loss prints error only, admin inspect shows current record. No requeue, unfence, other units, shell or root capability.

Native linked check `tests/alt-p11/rollout/alt-p11-service-operations-e2e-qemu.sh` in one no-NIC ALT p11 QEMU guest with PostgreSQL 18.7 and actual PID1: stock CLI → saved enrollment → stock agent → root-owned socket → actual inert unit → exact server receipt. Start/restart/stop confirmed by state and PID/InvocationID; historical helper receipt replay and stock claim replay leave PID/InvocationID unchanged, stale pin denied. Wrong UID/grant/token override/epoch left queued, wrong expected scope left issued without helper journal; ordinary tasks 0. Additional guest-only relay at same pinned HTTPS endpoint, strictly fixed routes, withheld exactly one receipt after actual restart. Agent reported receipt unconfirmed; repeated claim returned 204 with no new PID/InvocationID. Without clock or DB changes actual 90-second deadline expired, admin inspect returned uncertain/lease_expired, new ID for same enrollment denied 409. Unsafe socket mode denied before claim; exact start already active noop with unchanged PID. Ordinary queue empty. Guest exit 0 and shutdown. Single guest lab, not distributed physical-PC verification.

## Constraints before a full product

`systemctl` has no atomic compare-and-swap between property check and job launch. Checks and `--job-mode=fail` reduce risk but do not guarantee no competing external operator. Approved root unit encompasses dependency graph, drop-ins and executable code, not just names. Current implementation intentionally permits one known inert unit in closed guest; do not expand to working devices.

Existing `Action` and both SQLite/PostgreSQL queues assume ordinary expired-lease retry. **Restart must not simply be added as another repeatable Action.** Internal V7 storage above provides separate identity and no reissue plus separate HTTPS experiment but lacks production epoch lifecycle/reconciliation. Next steps: full production lifecycle, separate production grant/policy, service-manager dependency considerations, reconciliation, compatible capabilities and native distributed tests. A single QEMU guest does not prove physical device operation. No production deployment modifications before testing. Native lab does not imply school fleet readiness.

## Verification

```sh
cargo test --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline
cargo clippy --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline --all-targets -- -D warnings
```

Separate QEMU runner `tests/alt-p11/rollout/alt-p11-service-helper-qemu.sh` needs prepared test ALT p11 raw disk, matching kernel/initrd and natively built helper binary; all in project test-build directory. Runner creates separate root-disk copy, adds lab files only and runs guest without NIC. Do not run guest case on host.

Runner variables (absolute paths in project test builds):

```sh
STRATUM_ALT_SERVICE_HELPER_SEED=/absolute/test/agent.ext4 \
STRATUM_ALT_SERVICE_HELPER_BINARY=/absolute/test/stratum-service-helper-experiment \
STRATUM_ALT_QEMU_KERNEL=/absolute/test/vmlinuz \
STRATUM_ALT_QEMU_EARLY=/absolute/test/early.gz \
bash tests/alt-p11/rollout/alt-p11-service-helper-qemu.sh
```

Full native ALT p11 scenario confirmed, kernel 6.12.120, ext4, no NIC: foreign UID did not get control; foreign unit, verb and stale pin rejected; pending intent after test failure not reexecuted; start, restart and stop gave exact observations, restart changed InvocationID once, replay/historical receipts did not change state. Guest exit 0 and poweroff. Earlier separate run confirmed safe `UNCERTAIN` on timestamp loss after GC. Lab test, not authorization for working services.

## Group read-only index of uncertain operations

`GET /v1/reconciliation/fences?group=lab&source=service` remains readable for v7 history after restart or disabling experimental issue. Authenticated operator and observer see only their group; administrator must select group. Unlike exact `service-operations/{id}`, index does not settle or create terminal record. Compares active process/DB epoch, current device credential and issue expiry against stored values. If conditions no longer hold, displays uncertainty with `terminal_at:null`; persisted uncertainty retains time and reason. Unissued, successful and definitely denied operations excluded.

The `rollout` source shows only issued incomplete tasks of stopped plan already blocking queue. Compact task/plan link index, not repeat cryptographic recovery-proof verification or assurance of physical operation completion. Even accepted recovery/health receipt alone does not release fence. No new service or rollout control right.
