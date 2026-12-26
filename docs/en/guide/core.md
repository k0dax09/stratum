# Stratum Core

Rust and Axum core with server SQLite/PostgreSQL; local agent retains SQLite. New ALT p11 server profile uses PostgreSQL, while local demonstration below uses SQLite. Administrator registers groups, devices and staff. Operator assigns tasks only to their group. Observer reads its registry, tasks and log. Device receives and confirms only its own tasks using individual key. Enrollment sets permanent device group membership for this prototype.

`device_label` sets a label in local SQLite on each demo agent. Action/report contract is defined by Rust types in `core/src/contract.rs`. The action `device_label` runs inside agent. Separate module `os_release` runs under Bubblewrap. Agent performs built-in inventory and package checks too. Installing missing packages requires separate assignment and client authorization. DNS and system groups remain development directions. `server` and `agent-once` support HTTPS and local test HTTP on loopback. Over HTTPS the agent can enroll with a one-time invitation. Administrator can revoke a key and issue an invitation to reissue it for same device.

## Build and tests

Commands run from repository root.

```bash
cargo build --locked --manifest-path core/Cargo.toml
cargo test --locked --manifest-path core/Cargo.toml --workspace
cargo test --locked --manifest-path core/Cargo.toml --workspace --features postgres-storage
```

With populated Cargo cache add `--offline`.

### Optional compact build

For separate size/resource evaluation, optional Cargo profile `release-compact`:

```sh
cargo build --locked --offline --profile release-compact -p stratum-core --features postgres-storage
```

With populated cache the binary is `core/target/release-compact/stratum-core`. Profile optimizes size, uses thin LTO, one codegen unit and strips symbols. Standard `--release`, `deploy/build.sh` and default ALT RPM unchanged. Compact file passed local HTTPS/SQLite; separate ALT p11/PostgreSQL acceptance still needed.

## Local verification

Run block in Bash from repository root. Needs `curl`, `jq`, `openssl` and `sqlite3`. Example uses port 8092, temporary databases and separate random key per participant.

```bash
set -euo pipefail
umask 077
demo=$(mktemp -d)
bin=core/target/debug/stratum-core
url=http://127.0.0.1:8092
admin=$(openssl rand -hex 32)
operator=$(openssl rand -hex 32)
device_a=$(openssl rand -hex 32)
device_b=$(openssl rand -hex 32)

STRATUM_CORE_ADMIN_TOKEN="$admin" STRATUM_CORE_DB="$demo/server.sqlite" "$bin" server &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; rm -rf "$demo"' EXIT

api() {
  token=$1
  path=$2
  shift 2
  curl --noproxy '*' -fsS -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' "$url/v1/$path" "$@"
}
for _ in {1..50}; do
  if api "$admin" groups >/dev/null 2>&1; then break; fi
  sleep 0.1
done

api "$admin" groups -d '{"id":"class-a"}'
api "$admin" groups -d '{"id":"class-b"}'
api "$admin" devices -d "$(jq -nc --arg token "$device_a" \
  '{id:"pc-a", group:"class-a", token:$token}')"
api "$admin" devices -d "$(jq -nc --arg token "$device_b" \
  '{id:"pc-b", group:"class-b", token:$token}')"
api "$admin" operators -d "$(jq -nc --arg token "$operator" \
  '{id:"operator-a", group:"class-a", role:"operator", token:$token}')"

assignment='{"group":"class-a","action":{"type":"device_label","label":"Class A"}}'
api "$operator" tasks -H 'Idempotency-Key: demo-1' -d "$assignment" | jq -e '.task_ids == [1]'
api "$operator" tasks -H 'Idempotency-Key: demo-1' -d "$assignment" | jq -e '.task_ids == [1]'

STRATUM_CORE_URL="$url" STRATUM_CORE_AGENT_TOKEN="$device_a" \
  STRATUM_CORE_AGENT_DB="$demo/pc-a.sqlite" "$bin" agent-once
STRATUM_CORE_URL="$url" STRATUM_CORE_AGENT_TOKEN="$device_b" \
  STRATUM_CORE_AGENT_DB="$demo/pc-b.sqlite" "$bin" agent-once

api "$operator" 'tasks?group=class-a' | jq -e \
  'length == 1 and (.[0] | .status == "applied" and .device == "pc-a" and .detail == "Class A")'
api "$operator" 'events?group=class-a' | jq -e \
  'map(.event) | .[-3:] == ["batch.dispatched", "task.leased", "task.applied"]'
test "$(sqlite3 "$demo/pc-a.sqlite" 'SELECT label FROM device_label')" = "Class A"
test ! -e "$demo/pc-b.sqlite"
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer $operator" "$url/v1/tasks?group=class-b")" = 403
```

## Secure agent connection

Server accepts PEM certificate chain in `STRATUM_CORE_TLS_CERT` and one unencrypted PEM key in `STRATUM_CORE_TLS_KEY`. Set both paths. Each PEM file (chain, key, client CA) limited to 1 MiB; regular files and configured symlinks to them supported, no FIFO/devices. Certificate must contain DNS name or IP used by agent. For network access set interface address and port in `STRATUM_CORE_BIND`. Full TLS config mandatory outside loopback. Chain file starts with server certificate then intermediates. Before opening DB server checks private-key correspondence to first certificate (RSA, ECDSA P-256/P-384, Ed25519); mismatched pair aborts launch. This does not check chain trust, expiry or name: client checks those on connect.

For manual enrollment pass HTTPS address in `STRATUM_CORE_URL`, trusted PEM CA certificate or certificate set in `STRATUM_CORE_CA_CERT` and individual device key in `STRATUM_CORE_AGENT_TOKEN`. Transfer certificate via trusted channel before first connection. Agent verifies chain/name. Server identifies device by key and issues only its own tasks. Device key transmitted within TLS.

Without TLS configuration server launches demonstration HTTP on loopback. For HTTPS agent needs configured trusted certificate. HTTP allowed only for numeric loopback with no CA and ordinary demo tasks. Signed modules and scripts cannot be assigned, claimed or reported over HTTP; their routes need HTTPS even on loopback.

### Enrollment, revocation and reissue

Administrator creates invitation via `POST /v1/invitations`, specifying future device ID, existing group and lifetime in seconds.

```json
{"device":"room-demo","group":"group-a","ttl_seconds":600}
```

`201` response contains invitation key in `token`. Deliver to appropriate operator via trusted channel. Agent receives code from stdin over HTTPS. It generates its individual key and saves in private SQLite. Configure server address, trusted CA and DB path in advance. Bash:

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/path/to/stratum-ca.pem
export STRATUM_CORE_AGENT_DB=/path/to/private/device.sqlite
read -rs -p 'Код приглашения: ' stratum_invitation
printf '\n'
printf '%s\n' "$stratum_invitation" | core/target/debug/stratum-core agent-enroll
unset stratum_invitation
core/target/debug/stratum-core agent-once
```

Local file for new enrollment created with mode `0600`. New agent SQLite (including label-only file) created private. Agent checks schema before mutation, does not add tables to server/foreign SQLite; links and shared writes forbidden. Local mutation and saved-key read require exact ordinary-column set, reject hidden/generated columns. Stock Stratum schema does not set `PRAGMA application_id`, so agent, server and detached-copy verifier reject explicitly marked foreign format (nonzero ID), do not reset marker. Prior label-only DB mode `0644` remains compatible; DB containing key must be private. Do not use same file for server/agent. Address must appear in server certificate. Already enrolled agent uses saved key automatically if `STRATUM_CORE_AGENT_TOKEN` absent. If enrollment response lost, retry with same invitation and DB before expiry. Server accepts replay only with same device key.

For revocation admin calls `DELETE /v1/devices/{id}/key`. Device and audit remain in registry. Old key loses access to task claim/report. Revocation cannot undo completed client actions. For reissue call `POST /v1/devices/{id}/key/reissue` with body `{"ttl_seconds":600}`. Server issues one-time invitation for revoked device. Repeat invitation commands on device substituting `agent-reissue` for `agent-enroll` and same DB. Lost response: replay with same DB/invitation before expiry. Reissue retains ID, group, tasks and audit. Local enrollment/reissue commands serialized on private SQLite inode: parallel command does not change pending key or send another invitation. If old CLI without lock changes pending state, new command reports no false success; admin can issue fresh invitation after revocation if needed. Replay same invitation after response loss still uses prior saved key.

### systemd service

Install binary at `/usr/local/bin/stratum-core` and copy `deploy/stratum-agent.service` to `/etc/systemd/system/`. Create system user/group `stratum-agent`. Before enrollment create `/var/lib/stratum-agent` owned by `stratum-agent:stratum-agent`, mode `0700`. Configure server address/trusted CA in `/etc/stratum/agent.env`.

```ini
STRATUM_CORE_URL=https://stratum.example:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
```

Run `agent-enroll` and `agent-reissue` as `stratum-agent` with these same settings and `STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite`. After first enrollment run `sudo systemctl daemon-reload` and `sudo systemctl enable --now stratum-agent`. After reissue run `sudo systemctl restart stratum-agent`. Check state with `systemctl status stratum-agent`, audit with `sudo journalctl -u stratum-agent`. On revocation agent exits 77 and systemd waits for manual restart after reissue.

### Two virtual-machine test

Host needs Python 3, QEMU user networking, OpenSSL, cpio, iproute2, kmod, sqlite3, zstd. Test builds two temporary initramfs with host system utilities and boots kernel from `/usr/lib/modules/<version>/vmlinuz`. Designed for Linux x86-64 with virtio PCI and virtio net drivers. Server on host, each client in separate VM.

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts --enrollment
```

Use installed kernel version. For each VM checks invalid CA, mismatched server name and correct-certificate connection. Then compares target device label and verifies out-of-group agent receives no tasks. `--enrollment` also enrolls both VMs by invitation, checks foreign-key reuse denial and confirms revoking one does not block the other.

Service test also needs `fakeroot`, `mkfs.ext4` and ALT p11 root filesystem tar with `systemd`, `iproute2`, `sqlite3`. For example install packages from p11 in image based on `alt:p11`, export with Docker.

```sh
container=$(docker create stratum-alt-p11-systemd-test)
docker export "$container" -o /tmp/stratum-alt-p11-systemd.tar
docker rm "$container"
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts \
  --alt-rootfs /tmp/stratum-alt-p11-systemd.tar
```

This mode boots two independent ALT p11/systemd VMs. First VM stops service after revocation, enrolls new key, restarts service and completes task with same device ID. Second continues receiving tasks. Test verifies both machine results against server records. Needs ext4 and virtio-blk built into booted kernel, virtio net and virtio rng drivers. Lab used systemd `258.9-alt2` from p11 and host kernel `6.18.68-2-lts`. Stock ALT kernel and physical clients remain separate verification.

## First external module {#external-module}

`os_release` performs safe Linux-version reading. Linux run needs Bubblewrap at `/usr/bin/bwrap` supporting `--disable-userns`, allowed user namespaces, C compiler with static libc, Bash, Python 3, OpenSSL, curl and jq. From repository root:

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
bash core/tests/os-release.sh
```

Script builds module, runs temporary server with two test devices. Verifies permission denial, manifest-version check, group scope, report matching `os-release` and process isolation.

For manual installation build a separate static executable and place as `module` next to `manifest.json`.

```sh
module_dir=$(mktemp -d)
cp modules/os-release/manifest.json "$module_dir/"
cc -std=c17 -O2 -Wall -Wextra -Werror -static \
  modules/os-release/module.c -o "$module_dir/module"
export STRATUM_CORE_OS_RELEASE_MODULE_DIR="$module_dir"
export STRATUM_CORE_OS_RELEASE_GRANT=os_release.read
```

For systemd service install files into agent-readable directory writable only by admin. Add both variables with absolute directory path to `/etc/stratum/agent.env` and restart service. Remove grant variable and restart to disable execution.

Operator assigns `POST /v1/tasks` to own group with `Idempotency-Key` and example body:

```json
{"group":"class-a","action":{"type":"os_release"}}
```

Result in `GET /v1/tasks?group=class-a`. Early scenario verified separately on Linux host; stock ALT p11 external module Bubblewrap and group package assessment verified separately. Current results on status page.

Local SDK for Rust modules in `sdk`, includes observation type and JSON read/write helpers. Rust example next to C example. Both use one manifest and protocol. [os_release contract](/en/architecture/modules#os-release-contract).

## HTTP API

| Method and path | Access |
| --- | --- |
| `POST /v1/groups`, `POST /v1/devices`, `POST /v1/operators` | Administrator |
| `POST /v1/invitations`, `DELETE /v1/devices/{id}/key`, `POST /v1/devices/{id}/key/reissue` | Administrator |
| `POST /v1/agent/enroll` | Valid invitation and HTTPS |
| `GET /v1/groups` | Admin sees all groups, staff sees own group |
| `GET /v1/devices?group=…`, `GET /v1/tasks?group=…`, `GET /v1/events?group=…` | Admin, target-group staff |
| `GET /v1/devices/{id}?group=…`, `GET /v1/packages?group=…` | Admin, target-group staff |
| `PUT /v1/packages?group=…` | Admin, target-group operator |
| `POST /v1/tasks` | Admin, target-group operator. Required header `Idempotency-Key` |
| `POST /v1/agent/claim`, `POST /v1/agent/tasks/{id}/report` | Device agent |

Timestamps in Unix seconds. Task/event lists return up to 200 records ordered by ID. Next page use `after` equal to last ID. Last-seen updated on claim and result confirmation.

Assignment retains target roster at send time. Same request with same key and operator returns original batch/tasks. Key reuse with different action/group gives HTTP 409. Agent claims first unfinished task. Ordinary lease 30 seconds, package-list check 150 seconds, list installation up to 30 minutes. After expiry same task ID reissued with next attempt number. Connectivity loss after label application is safe for this module: replay agent checks retained ID/label. Core accepts report only for current own-device lease and confirms identical already stored report again. `applied` and `failed` complete task. Manual retry after `failed` uses new assignment key. JSON claim response capped at 32 KiB irrespective of HTTP framing. Limit exceeded, corrupted JSON or invalid ID/attempt (≤0) or lease timestamp (<0) means agent neither executes nor submits terminal report; server waits for expiry. Agent checks timestamp shape without comparing to own clock.

Enrollment, assignment, delivery and acknowledgment log within same state-change transaction. Staff/device keys stored as hashes in server DB. Do not send keys to application log; use separate server/agent files in SQLite demo. Restart using same files/keys; PostgreSQL retain connection config and use separate migration procedure.

## Experimental rollout schemas v2–v6 {#rollout-registry-v2}

Previously verified v1 remains default. Upgrade to v2 contains only separate plan table and does not change agent contract or existing tasks. Not activation of production rollout.

After backup and stopping Stratum, **explicitly** apply appropriate SQL from release archive to dedicated server DB, not agent DB:

- PostgreSQL DB owner invokes `psql -X -f postgres/rollout-schema-apply.sql` over configured private dedicated Stratum DB connection. Script refuses running `stratum-core`, checks ledger and grants runtime role `stratum_app` only read/insert/update on new table. No connection config/password changes.
- SQLite after stopped server and verified backup: `sqlite3 -bail /absolute/path/to/server.sqlite < rollout-schema-sqlite.sql`. Script verifies initial version/tables, transactionally creates new table and marks `user_version=2`.

For first server stage after successful v2, stop server separately and apply next archive SQL: `postgres/rollout-stage-schema-apply.sql` (PG) or `rollout-stage-schema-sqlite.sql` (SQLite via `sqlite3 -bail`). Explicit v3 with stage/assignment binding. Ensure backup, do not apply to agent DB. After v3, same explicit migration `postgres/rollout-probe-schema-apply.sql` or `rollout-probe-schema-sqlite.sql` enables v4 (fresh pilot/production check history). v2–v6 never automatically enabled on install/launch.

Before creating SQLite base tables server recognizes existing server DB and checks consistency of version with explicit rollout/recovery tables and column sets, plus exact ordinary columns of all existing base tables (reject hidden/generated additions). Agent DB, foreign SQLite, missing base tables in already versioned v2–v6 and inconsistent tables rejected. Recognized legacy v0/v1 retains old behavior of adding missing base tables. Check is not full integrity/SQL constraint audit: if failure, do not manually increase `user_version`, stop server and verify backup and required migration.

In SQLite server after schema verification creates optional physical index `devices_by_group(group_id,id)`: small group member lookup no longer scans foreign devices. No logical schema migration: `user_version`, rows, API and queue unchanged; absent index in old v0–v7 acceptable, same-name structure of wrong shape denied before creating base tables. Old/new detached backups supported by prior checks/staging, other indexes/constraints unchanged. For large existing DB plan downtime, verified backup and free space before new Core startup: index construction uses disk and write lock. For rollback previous binary compatible with optional index; in stopped verified server DB removing **only** this index in transaction (`DROP INDEX devices_by_group`) deletes optimization only. New Core recreates on startup. This does not establish PostgreSQL acceleration.

Reading task history by exact `batch_id` in SQLite uses existing unique index `(batch_id, device_id)`; selected-device filter within batch uses exact condition too. Row order, `after` cursor, 5/200 bounds, group verification and response fields unchanged. No new indexes, migration or writes.

Offline verify **detached copy**, not operational file, with no PostgreSQL connection or SQLite writes:

```sh
stratum-core sqlite-snapshot-check /absolute/private/snapshot.sqlite
```

Pass a regular backup file mode 0400, up to 64 MiB, no WAL/SHM/journal, symbolic/hard links. Opens immutable read-only snapshot and checks version/known tables, `quick_check`, foreign keys and basic device/group/credential relations. JSON contains SHA-256 of source bytes, size, row counts for known tables and unfinished-lease count; no keys/tasks/inventory content. Hash rechecked after read. Lease existence reported but not canceled; separate PostgreSQL migration still refuses active leases. Successful verification does not prove agent completion or verified physical recovery.

v0/v1 has separate [inactive recovery rehearsal](/en/guide/sqlite-restore-stage) with pinned SHA-256 and unfinished-task denial.

Experimental v5 after v4: `postgres/recovery-schema-apply.sql` or `recovery-schema-sqlite.sql` (same backup, stopped server and dedicated server DB requirements). Adds separate public provider key, short-lived challenge and proof receipt tables. Challenge link and unique task/attempt prevent duplicate proof records. Admin can bind one public key to active agent via [API](/en/api/#recovery-provider-public-key); replacement/reuse for different device forbidden and audited. Challenge/signature verification via API; accepted proof stored separately. No fence release yet: tables or bound key do not authorize continuing issue.

**Experimental v6, fresh recovery check.** After explicit v5 on stopped server with verified backup, separately apply `postgres/recovery-health-schema-apply.sql` or `recovery-health-schema-sqlite.sql`. Previous schema versions and v5 routes retained. Two tables bind health challenge to exact prior accepted recovery proof including acceptance time and permit one health proof per nonce within original interval up to 120 seconds. PostgreSQL grants app only SELECT/INSERT for new tables; existing rights not expanded. Admin explicitly requests with `stratumctl rollout-health-challenge ID TASK_ID`. API verifies previous proof, active enrollment and signed fresh state, but does not apply provider, release fence or change original task. Do not manually insert proofs into operational DB: SQL constraints alone do not verify Ed25519.

Repeating same migration on target version does not change records. Old v1 servers work with new core but registry 503 before v2, server first-stage assignment 503 before v3. Do not run old binary against new schema: it does not know server stop or corresponding reissue guard. Existing `migrate-sqlite` supports only old v1 snapshot with empty v1 PostgreSQL target; v2–v6 source/target denied before transfer (plans not silently lost). v2–v6 cross-DB migration needs separate verified procedure.

[Rollout registry routes](/en/api/).

## Snapshot provider preflight {#snapshot-preflight}

One-shot diagnosis (can run as agent user, no persistent process/root required):

```sh
stratum-core snapshot-preflight
```

Reads mount table, root FS type, backing device kind (block / lvm / crypt / unknown), actual RPM DB path and available space estimate. Checks `/boot`, optional `/boot/efi`, `/usr`, `/etc`, `/var`, `/opt`, RPM DB; separate/unknown critical mounts block candidate including mounts beneath these directories (e.g. `/usr/lib` or `/var/lib/rpm`) even on same Btrfs device. `uncovered_critical` contains all affected critical paths: separate RPM DB under `/var` flags both `var` and `rpm_db`. Outputs JSON with `uncovered_critical`, `missing_critical`, `available_bytes_estimate`.

Ordinary ext4 (including possible LVM) gets no local-snapshot authorization. Btrfs with root subvolume `@`, available estimate and visible shared critical-path mounting may return `candidate="btrfs_root_at"` but **always** `verified=false`. Only a preliminary research signal. Does not check nested subvolumes without separate mount, actual data/metadata reservation, all side effects of RPM and boot/ESP recovery. Creates no snapshot, disk write or rollout permission. Provider support requires separate creation/verification/recovery test.

Verified on separate ALT p11 QEMU: unprivileged user observed ext4 and estimated free space, all critical paths covered by root mount but `candidate=null`, `verified=false`. Installed synthetic RPM unchanged, guest exit 0. `@/@home` layout checked in synthetic tests, not actual Btrfs rollout. Sources: [ALT Education 11.3: BtrFS partition preparation](https://docs.altlinux.org/ru-RU/alt-education/11.3/html-single/alt-education/index.html), [Btrfs: nested subvolumes not included recursively](https://btrfs.readthedocs.io/en/stable/btrfs-subvolume.html), [Btrfs: free space estimates](https://btrfs.readthedocs.io/en/stable/btrfs-filesystem.html).

### Separate Btrfs disk test

Isolated ALT p11 QEMU gained new 512 MiB Btrfs disk (not root). Through documented Linux UAPI kernel created read-only snapshot of test subvolume. Source-file change left snapshot unchanged; writes to snapshot denied. Another writable copy restored original content. Nested subvolume deliberately excluded; original nested area unchanged. RPM on ext4 root disk unchanged. Guest exit 0.

This verifies a primitive on separate disk, not root/boot/RPM DB/fleet recovery. Do not use lab script as system tool.

### Actual guest Btrfs root test

A separate new 4 GiB Btrfs image built ALT p11 root with `@` and `@home`. Guest booted from `@` with actual ALT kernel direct boot. Before tested signed inert RPM 1.0→2.0, read-only `root-before` created. Separate offline rescue VM made writable `restored-root` from unchanged snapshot without deleting active `@`. Booting `restored-root` returned RPM 1.0 and original marker; changes in separately mounted `@home` preserved. Active `@` retained 2.0, all four boots exit 0.

This proves root RPM state restoration **in a laboratory VM with direct kernel boot**. Bootloader installation, UEFI/ESP, LUKS, other layouts/packages and automated recovery on actual computers are not tested. System snapshot not production receipt.

### Btrfs snapshot lineage verification (lab)

Separate read-only experimental helper program checks filesystem ID, root/snapshot UUID and subvolume IDs, parent UUID, generation and read-only flag via Linux Btrfs UAPI. Canonical TSV receipt uses snapshot UUID as 32-character ID; a separate writable restored copy must have exactly that snapshot UUID as parent. In actual ALT p11 QEMU with read-only copy of root experiment result, incorrect lineage/changed receipt rejected, image SHA-256 matched. Data obtained after experiment, so check alone does not prove pre-update approval or server fence release. Next lab check binds receipt to exact update.

### Btrfs pre-update receipt (lab)

On separate disk ALT p11 QEMU root-only program issued canonical v2 receipt before RPM update; experimental Unix-socket helper checked snapshot ID and receipt SHA-256. Wrong ID/changed generation even with recomputed SHA-256 rejected. Confirmed unprivileged request updated inert signed RPM 1.0→2.0, replay idempotent. Offline rescue and restored boot confirmed original snapshot lineage, RPM 1.0 and preserved separate `@home`; all four guest runs exit 0. Snapshot metadata generation may increase when creating restored copy: verify exact generation before update, after recovery verify unchanged creation/change transaction IDs and lineage. Still lab helper, not server fence-release mechanism.

### Signed recovery proof (contract)

Lab setup in separate ALT p11 QEMU created Ed25519 key and intended one-use short-lived challenge outside restored root. After booting restored Btrfs root with actual RPM 1.0 and RPM integrity check, local fixture signed kernel snapshot/boot information together with exact task. Rust verifier with pinned public key accepted signed proof; wrong task, signed wrong version and signed wrong parent UUID rejected. Both guest runs exit 0. Contract/trusted signature test, not server key registration, not DB replay protection or release of device fence. Separate server transactional protocol and admin approval required.

#### One-shot proof transport

Server refuses proof over plain HTTP even on loopback. `stratum-core agent-recovery-proof-submit` reads stdin JSON signed by separate trusted root provider and sends through same verified HTTPS origin/CA and active agent key. Requires `STRATUM_CORE_RECOVERY_PROOF_GRANT=recovery.proof.submit`. Client bounds input/response and verifies exact nonce/task/attempt and `fence_cleared=false`. No persistent process, private-key storage or local fence-release permission.

For separately issued v6 health challenge and already signed JSON:

```sh
STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT=recovery.health.proof.submit \
  stratum-core agent-recovery-health-proof-submit < health-proof.json
```

Uses existing `STRATUM_CORE_URL`, `STRATUM_CORE_AGENT_DB`, `STRATUM_CORE_CA_CERT` and active private local enrollment credential (or explicitly set agent token). Extra arguments forbidden, input max 16 KiB, receipt 4 KiB. Agent checks signed JSON shape, UUID/nonce, exact observation-to-restored-root binding, but server verifies Ed25519, DB-time expiry and current enrollment. Response accepted only with HTTP 201, exact nonce/task/attempt/time and `fence_cleared=false`; all denials terminate with error without retries or local state changes. Agent does not automatically run signature provider.

### Linked Btrfs recovery proof in two ALT p11 guests

Test device with actual Btrfs root and PostgreSQL server connected only by private QEMU Unix-stream Ethernet. Before update created real read-only snapshot, receipt and provider key outside @. Stock unprivileged agent received exact RPM update 1.0→2.0 with snapshot ID. Test SQL constraint deliberately refused report audit after successful local update; server transaction left uncertain task, stopped plan and issued challenge after test lease expiry.

Separate offline rescue VM restored root from unchanged snapshot, active @ retained RPM 2.0. Restored root booted with RPM 1.0 and actual integrity check, separate @home retained modification. Provider observed kernel lineage in isolated network/mount namespaces, signed exact challenge; private key stayed in guest. Stock one-shot HTTPS transport of unprivileged agent submitted proof. Server accepted it, recorded one audit, rejected replay, accepted fresh heartbeat of original agent but did not authorize subsequent task.

On stopped plan admin stock CLI issued separate v6 health challenge for previous accepted recovery proof (120 seconds DB clock); only public JSON transferred through read-only virtual disk. Second boot of same restored Btrfs root reobserved actual kernel lineage, RPM 1.0 and retained @home. Provider signed fresh challenge under distinct Ed25519 domain in network-private namespace; stock unprivileged agent submitted already signed proof over HTTPS. PostgreSQL 18 confirmed exact previous observation with different boot ID, retained one health receipt/audit, replay 409. Original attempt stayed leased/uncertain_fenced, next task queued/attempt 0. **Full clean run: nine QEMU boots exit 0 and normal poweroff.** Runner updates only temporary TLS identity of lab images so expired fixture certificates do not break reproducibility; TLS verification remains enabled.

End-to-end laboratory verification of trusted provider, not independent hardware attestation or ready automated rollback: SQL fault and lease expiry artificial, direct kernel boot; separate explicit fence release, production bootloader/ESP, other layouts, actual packages and physical devices unverified.
