# Command line

`stratumctl` works with the core API. Requires Bash, curl, jq and column. Help works without connection. All remote module/script commands require HTTPS; ordinary inventory/package checks permit local loopback test HTTP.

```sh
cli/stratumctl --help
```

**Choose the task:**

- [Enroll a device](#connect-a-computer-to-a-classroom) → [view its details and queue](#device-card-and-tasks).
- [Collect inventory and check packages](#inventory-and-package-list) or [assess exact versions across a group](#exact-version-group-assessment-read-only). Checks do not install software.
- [Find a signed module](#search-signed-releases-in-shared-catalog) → [preview](#install-preview-no-state-changes) → [install](#install-signed-module). For your own package, [verify offline](#inspect-portable-package-offline).
- [Manage module versions and execution](#module-lifecycle), [collect a report](#report-with-selected-observations) or [run an authorized script](#bash-and-lua-scripts).
- [Plan package installation](#staged-package-installation-on-alt-linux) — lab only; [check snapshot suitability](#snapshot-suitability-diagnosis).
- [Inspect incomplete operations and fences](#incomplete-operations-and-fences), [collect support report](#anonymized-local-support-report).

## Connect a computer to a classroom

In the example two students use ALT Education classroom computers. Specify server HTTPS address and administrator key on operator machine. For a private CA, configure its certificate path.

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
read -rs -p 'Ключ администратора: ' STRATUM_CORE_TOKEN
printf '\n'
export STRATUM_CORE_TOKEN

cli/stratumctl group-create classroom
cli/stratumctl invite classroom pc-01
cli/stratumctl invite classroom pc-02
```

Send each computer only its own invitation code. Default validity 600 seconds. On the computer with agent installed execute commands and enter the code when requested. Input hidden. Command also accepts code on stdin.

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
export STRATUM_CORE_AGENT_DB="$HOME/.stratum-device.sqlite"
stratumctl enroll
stratum-core agent-run
```

If `stratum-core` is not on PATH, specify its path in `STRATUM_CORE_BIN`. From checkout use `cli/stratumctl` and built binary path. For service installation see [guide](/en/guide/installation). Administrator key needed on operator machine. When done, run `unset STRATUM_CORE_TOKEN`.

## Device card and tasks

```sh
cli/stratumctl groups
cli/stratumctl devices classroom
cli/stratumctl device classroom pc-01
cli/stratumctl tasks classroom
```

Card shows group, last contact, latest successful inventory or external `os_release` information and five latest tasks. Task list prints up to 200 rows. Request next page via `tasks classroom LAST_ID`. Last-seen time indicates server's most recent request/response, not whether computer is on now.

`queued` means task waits for device, `leased` means server issued it to agent, `applied` means completed, `failed` needs report investigation. Reuse prior request ID when retrying one assignment. For a new assignment choose new ID.

## Inventory and package list

Agent collects distro, CPU, RAM and root partition info. Package check returns presence and installed version. Set both permissions in config of each checking agent.

```sh
STRATUM_CORE_INVENTORY_GRANT=inventory.read
STRATUM_CORE_PACKAGE_GRANT=package.read
```

From operator machine assign check to a specific classroom. Group observer key sufficient for viewing. Changing list and assignment requires group operator or administrator key.

```sh
cli/stratumctl inventory classroom info-01
cli/stratumctl package-check classroom pkg-01 bash
cli/stratumctl packages-set classroom bash coreutils
cli/stratumctl packages classroom
cli/stratumctl packages-check classroom pkg-02
cli/stratumctl device classroom pc-02
```

Each group has its own list of up to eight packages. `packages-set classroom` without names clears it. List saved on server; task gets a copy. If list changes between reading and assignment server rejects request. For new list create new assignment. Check installs nothing.

On ALT client, installation requires separate setup. Specify exact allowed comma-separated names and grant `package.install` only to agent on authorized device. Agent must already have system privilege to run package manager. Stratum does not elevate it.

```sh
STRATUM_CORE_PACKAGE_INSTALL_GRANT=package.install
STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST=bash,coreutils
```

Verify list before installing. Command explicitly assigns installation of missing group packages. Existing packages stay in place. Package manager uses configured client repositories and may install needed dependencies.

```sh
cli/stratumctl packages classroom
cli/stratumctl packages-install classroom install-01
cli/stratumctl tasks classroom
```

## First external module

Build and check `os_release` from repository root. Client needs C compiler with static libc, Bubblewrap and permitted user namespaces.

```bash
module_dir=$(mktemp -d)
cp modules/os-release/manifest.json "$module_dir/"
cc -std=c17 -O2 -Wall -Wextra -Werror -static \
  modules/os-release/module.c -o "$module_dir/module"
export STRATUM_CORE_OS_RELEASE_MODULE_DIR="$module_dir"
export STRATUM_CORE_OS_RELEASE_GRANT=os_release.read
export STRATUM_CORE_BIN="$PWD/core/target/debug/stratum-core"
cli/stratumctl module-check
```

Diagnostic runs same module in same isolated environment as agent. Configure same path and grant for agent, then assign `cli/stratumctl os-release classroom os-01` from operator machine. [Persistent module setup](/en/guide/core#external-module).

## Staged package installation on ALT Linux

For three-stage install use `core/rollout.py` (Python 3, Linux, no third-party libraries). Needs server built with `expected_devices` validation. Old server rejects request without creating tasks. Agents need `package.install` and local allowlist. Server's package list for each group must exactly match `versions` keys in plan.

Example `plan.json`. Replace package names, RPM version (EVR) and devices with lab values. Groups/devices must not overlap.

```json
{
  "versions": {"example-package": "1.0-alt1"},
  "test": {"group": "alt-vm-test", "devices": ["alt-vm-01"]},
  "pilot": {"group": "pilot", "devices": ["pilot-01"]},
  "production": {"group": "production", "devices": ["lab-01", "lab-02"]}
}
```

```sh
python3 core/rollout.py --state rollout-state.json init plan.json --server https://stratum.example
python3 core/rollout.py --state rollout-state.json submit test --approve test
python3 core/rollout.py --state rollout-state.json check test
```

Before `submit` and `check` supply operator token via `STRATUM_TOKEN`, do not write to plan. For private CA specify `--ca-cert PATH` at `init`. Like main CLI, script connects directly to configured HTTPS server without environment proxy. After successful `check test`, separately approve `submit pilot --approve pilot`, then `check pilot`. On success similarly `submit production --approve production` and `check production`.

If response lost repeat same `submit` with same state file and token: request ID saved before send. State file contains token fingerprint, not token itself. Do not delete or create new state file until confirming whether first request was accepted.

Progression blocked if agent hasn't contacted for too long, task unfinished, device mismatches plan or report lacks exact version. Prior-stage records rechecked before progression; this reconciles reports, not fresh RPM polling. Immediately before assignment request, rechecks age of all already received timestamps including after saving request key; if expired repeat same `submit`.

Installer takes available version from configured ALT repository and compares with plan after operation. This is **not pre-install version pinning**. Allows installation of new packages without removal/upgrades of existing packages. If version mismatches, rollout stops but changes are not undone. Automatic rollback not configured. Manual recovery on disk ALT p11 QEMU from immutable base through new qcow2 overlay verified. Not integration of external snapshot provider. Stock agent service unprivileged; successful install through it not yet confirmed. Do not elevate entire service to enable package install.

D3 checks of December 22: `tests/alt-p11/rollout/alt-p11-d3-fixture-qemu.sh` builds inert RPM marker and signed index on copy of native ALT p11 build VM; `tests/alt-p11/rollout/alt-p11-d3-gate-qemu.sh` checks actual canary denial and pilot/production blocking on copy of successful D2 guest; `tests/alt-p11/rollout/alt-p11-d3-snapshot-qemu.sh` checks marker-only install in separate overlay and recovery using new branch of immutable disk. Last test does not alter base: SHA-256 checked after both boots. Gating test uses several enrollments in one VM; not separate fleet acceptance. Successful install on separate nodes and automated rollback mechanism are next stage.

API mock checks (no network, no package installation):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s core -p test_rollout.py -v
```

Fresh inventory in `stratumctl device GROUP DEVICE` also shows block devices (name, size, rotational/removable flag), network interfaces and USB. “No data in report” means old agent did not send field; “no devices” means field present with empty list. Control characters from names not sent to terminal. Inventory report bounded to 1024 encoded JSON bytes. With unusually long or escaped descriptions, agent may leave CPU model, then exact OS version `null`, without truncating their values or losing distro ID, protocol capabilities or policy observations. Additional hardware records fit limit too.

### Experimental D3 exact-install mode

`rollout.py --state STATE init PLAN --server ORIGIN --ca-cert CA --exact` enables `package_list_install_exact` with `name`, `version`. Server verifies catalog and registered-device membership. Agent needs `package.install` and local package-name allowlist. Agent contacts fixed Unix socket `/run/stratum-package-helper.sock`, verifies installed RPM version after response. Missing helper fails task, no direct fallback.

Experimental helper `core/tests/package-helper-experiment` excluded from standard archive/RPM. Root component checks UID, local root policy, SHA-256, signature and RPM version; permits only signed synthetic package without scripts. `tests/alt-p11/rollout/alt-p11-d3-helper-qemu.sh` verified positive/negative scenarios in disposable guest. Check `tests/alt-p11/rollout/alt-p11-d3-fleet-qemu.sh` passed December 22 in five separate disk ALT p11 VMs: PostgreSQL server and four stock unprivileged agents including control. Each has separate disk, identity and private Unix-socket NIC. `--exact` installed `stratum-rollout-fixture 1.0-alt1` in test, pilot, production order; subsequent tasks issued only after stage confirmation, control remained without package/file. All five exited 0. Successful additive test package installation, not upgrade of installed software or automated rollback.

Experiment `tests/alt-p11/rollout/alt-p11-d3-update-qemu.sh` also checked test RPM upgrade 1.0 → 2.0. Host lab creates qcow2 overlay, checks backing chain and base disk SHA-256, supplies receipt on separate read-only disk. Helper requires exact initial state, locally approved signed RPM and matching receipt. Without it or mismatch no update. Manual recovery from base returns 1.0. Experimental mechanism; update API connected, production snapshot provider not yet connected.

Experimental single-package update `rollout.py ... init PLAN --server ORIGIN --ca-cert CA --update` requires `versions` (target), `from_versions` (source) and differing `snapshots` for test/pilot/production. Each receipt belongs to one specific device. For multi-device stage, `snapshots` maps device ID → snapshot ID, e.g.:

```json
{
  "versions": {"stratum-rollout-fixture": "2.0-alt1"},
  "from_versions": {"stratum-rollout-fixture": "1.0-alt1"},
  "snapshots": {
    "test": {"pc-a": "11111111111111111111111111111111", "pc-b": "22222222222222222222222222222222"},
    "pilot": {"pc-c": "33333333333333333333333333333333"},
    "production": {"pc-d": "44444444444444444444444444444444"}
  },
  "test": {"group": "tests", "devices": ["pc-a", "pc-b"]},
  "pilot": {"group": "pilot", "devices": ["pc-c"]},
  "production": {"group": "production", "devices": ["pc-d"]}
}
```

IDs illustrative: use trusted provider receipts, not invented values. In one-device stage legacy form with snapshot ID string accepted. Repeated receipt, missing target or changed group roster blocks assignment. Server atomically creates all stage tasks, stores receipt map; agent receives only its own `package_update_exact`. During verification rollout checks each task action against frozen map. Not production provider or automatic task cancellation.

Separate agent permission `package.update` and `STRATUM_CORE_PACKAGE_UPDATE_ALLOWLIST`. No networking or arbitrary paths passed to helper. Verified separate PostgreSQL server and test agent in QEMU: wrong snapshot ID denied, correct `--update` confirmed 2.0, restored offline agent copy was 1.0. Full update-stage transition checked in separate lab; prior successful audit does not equal current state. Automated recovery not yet connected.

In `--update` mode before next stage opens rollout creates fresh read-only check of earlier groups' catalog. While result awaited, `submit` pauses; replay same command uses saved key. Expired result forbids progression. Immediately before assignment checks age of all received prior-group checks and timestamps (after key saved), including when reading another group took a long time. If expired replay same `submit`; assignment key retained, expired read-only checks renewed. This is client preflight, not one server transaction; state changes after observations/submit possible. Actual recovery test: server retains old successful 2.0 result, fresh restored-agent check returns 1.0 and blocks pilot. Before manual recovery freeze local plan:

```sh
python3 core/rollout.py --state rollout-state.json invalidate --reason "восстановление снимка"
```

Command freezes local plan but does not cancel assignments already sent to server. If no task in assignment claimed yet, group operator may separately cancel full batch:

```sh
stratumctl batch-cancel alt-vm-test 12
```

Use `batch_id` from assignment receipt, not individual task ID. Cancellation persisted in server SQLite/PostgreSQL, not reopened by same-key replay, reflected in audit. If any agent already received task server returns 409 with no partial cancellation. Do not consider agent process stopped. Not automatic rollback; after recovery need fresh plan and current-state verification.

Full lab run `tests/alt-p11/rollout/alt-p11-d3-update-fleet-qemu.sh`: five separate ALT p11 VMs without external network access, PostgreSQL and four agents. Three target agents upgraded synthetic RPM to 2.0 with individual receipts; fresh preceding-group checks passed, control got no tasks and remained without RPM. All five VMs exit 0, three base disk hashes unchanged. Not automatic recovery or finished production provider.

Disposable QEMU lab scenarios `STRATUM_ALT_D3_POSTCHECK=fault` and `healthy` in `tests/alt-p11/rollout/alt-p11-d3-update-qemu.sh`. After confirmed update fault corrupts only synthetic marker. Rollback into new overlay after explicit check failure and normal VM shutdown; ambiguous log blocks automated recovery. Faulty overlay retained, base unchanged. Healthy keeps 2.0 without restore-overlay. Lab automation, not real-device snapshot management or automatic server-rollout rollback.

### Exact-version group assessment (read-only)

Agent administrator manually places static module/original `package-assess` manifest into trusted absolute directory. Agent config `STRATUM_MODULE_DIR`, `STRATUM_TRUSTED_MODULES=package-assess` and `STRATUM_CORE_PACKAGE_GRANT=package.read`, then start service. Other agents' local settings not changed automatically.

```sh
stratumctl package-assess classroom assess-01 bash 5.2.15-alt1
stratumctl package-results classroom
```

Report match, mismatch, missing, RPM error or local trust denial; check only, not installation. Lab `tests/alt-p11/modules/alt-p11-b2-group-qemu.sh` confirmed two different same-group agent results, both RPM DBs unchanged, all three VMs exit 0 (`core/target/alt-p11-b2-group.KoxtGN`).

## Snapshot suitability diagnosis

`stratum-core snapshot-preflight` local read-only command, not separate service. Does not change partitions or rights; candidate Btrfs not finished provider. [Verification boundaries](/en/guide/core#snapshot-preflight).

## View server rollouts and recovery (administrator)

Admin with explicit schema v2+ can read plan page and canonical plan; with v3+ state of stopped tasks; v5 saved verified recovery proof. Commands print machine-readable JSON, don't change server or create assignments.

```sh
stratumctl rollouts
stratumctl rollout school-bash
stratumctl rollout-recovery school-bash
stratumctl rollout-proof school-bash 42
```

If list `next` non-null, pass both response fields to `stratumctl rollouts BEFORE_AT BEFORE_ID`. HTTPS, permission or schema error returns nonzero. `receipt.fence_cleared:false` means proof accepted but device still blocked. Commands do not release fence. [API contract](/en/api/#read-stored-proof).

## Attach custom module to catalog

Prepare signed package with [SDK](/en/architecture/modules) and configured server publisher trust. Release directory must contain two regular files `release.json` and `module`. With admin import enabled `STRATUM_CORE_MODULE_IMPORT=1`:

```sh
stratumctl module-import /absolute/staging/probe-1.0.0.stratummod
# Совместимый staging-каталог:
stratumctl module-import /absolute/staging/probe/1.0.0
stratumctl modules
stratumctl module-admissions
# Если на сервере явно включён журнал ошибок:
stratumctl module-admission-errors
stratumctl module-revoked
stratumctl module-trust-history
```

For separately enabled signed external registry:

```sh
stratumctl module-registry-refresh
stratumctl module-registry-list
stratumctl module-registry-search --query "проверка" --publisher lab
stratumctl module-registry-import-preview 12 probe 1.0.0 PACKAGE_SHA256
stratumctl module-registry-import 12 probe 1.0.0 PACKAGE_SHA256
```

Search reads only stored index, no refresh/download. Combine filters `--query`, `--id`, `--version`, `--publisher`; text case-insensitive including Cyrillic. Freshness status and exact SHA-256 retained. Unknown/expired release not trusted by matching search.

Before import, `module-registry-import-preview` compares exact selection with local catalog snapshot and publisher policy. Shows ID/version/artifact conflict, revoked/unknown identity and import settings; no download or publisher signature verification. Even matching local artifact, full package not verified.

Select exact sequence number, ID, version and file SHA-256 from fresh response. Adds package to common catalog, no install assignment. Separate local publisher policy still required; [configuration](/en/modules/catalog#external-signed-registry-experimental-v1).

File format is one signed JSON package; client needs stock `stratum-core` in PATH or `STRATUM_CORE_BIN`. CLI checks shape, size and SHA-256 locally, then sends verified bytes via HTTPS with administrator credentials and CA. Server independently checks signature, publisher and content; local checks do not replace that authorization. Replay returns `already_present`; without explicit import approval server refuses. No group or assignment, module does not run. Read-only `module-admissions` returns successful admission receipts stored with releases; older releases without receipts get no invented date. `module-admission-errors` reads bounded authorized online-import error history if explicitly initialized/enabled; log does not replace successful receipts. For local no-submission plan see [catalog-import](/en/modules/catalog#attach-a-custom-release-to-the-shared-catalog).

## Search signed releases in shared catalog

```sh
stratumctl module-search --query package --publisher lab
stratumctl module-search --schema read_report --capability package.read
stratumctl module-search --id package-assess --version 1.0.0
```

Administrator only, same global API as `modules`. Combine (AND) filters `--query`, `--id`, `--version`, `--publisher`, `--schema`, `--platform`, `--capability`. Returns active signed releases with exact versions/SHA-256. Read-only, no auto selection or installation.

Before explicit local trust modification run [`stratum-core agent-trust-plan`](/en/modules/catalog#local-agent-trust-change-plan) as unprivileged agent. Checks stored signed releases/removal markers, does not apply config.

## Check latest observed module policy

```sh
stratumctl inventory classroom observe-policy-01
# После доставки задания и успешного отчёта:
stratumctl module-trust-status classroom
```

Reads latest successfully accepted reports for group (admin or authorized operator/viewer). Shows `inventory_received_at` (UTC Unix seconds, server receipt time) separately from `last_seen_at` and compares observed file hash with loaded server policy. Old reports, read errors, legacy config and missing server file have separate statuses. Not attestation/execution approval: difference may be intentional; match describes last report only. Agent policies changed locally and explicitly.

## Latest module lifecycle observation

```sh
stratumctl module-observations classroom probe
stratumctl module-update-candidates classroom probe pc-01
stratumctl module-update-overview classroom probe
```

Last two commands require admin HTTPS: compare fresh historical receipts with newer exact local releases, no registry refresh/tasks. Overview shows complete roster up to 64 devices and exact counts; 409 on larger groups without partial data. [Module catalog](/en/modules/catalog).

Read-only HTTPS for admin or own-group operator/observer; no new task. Each device `observation` contains last accepted successful install, replace, removal or `module-status` receipt, server `received_at` and exact version/SHA256 if present. `latest_task` separately shows last assigned task for module. May be queued, issued or failed; previous receipt does not confirm current device state. `null` no observation; `invalid_report` malformed/contradictory receipt. For fresh actual observation administrator explicitly assigns `module-status`, no import/execution.

## Inspect portable package offline

```sh
stratumctl module-package-inspect probe.stratummod
stratumctl module-package-inspect probe.stratummod --publisher lab --public-key "$TRUSTED_PUBLISHER_PUBLIC_KEY"
```

Offline JSON metadata/hashes only, no Base64, signature or key. No signature verification without explicit key; both options needed for expected-publisher verification. Server policy never checked; no import/execution. [Package format and checks](/en/modules/catalog).

## Install preview (no state changes)

```sh
stratumctl module-install-preview classroom probe 1.0.0 "$ARTIFACT_SHA256"
```

Exact pin, current full 1–64 roster and inventory checked server-side with same assignment rules. Admin HTTPS; no tasks, lease, audit entry or local `module.install` grant created. Checks repeated during actual installation.

## Install signed module

Administrator first prepares approved server catalog and separate local agent grant (see [modules](/en/modules/catalog)). Group needs successfully collected compatible inventory.

```sh
stratumctl modules
stratumctl inventory classroom capabilities-01
stratumctl module-install classroom install-01 package-assess 1.0.0
stratumctl module-results classroom 42
```

Install request fetches exact release from catalog and pins current group roster. Final SHA-256 argument optional but if supplied CLI requires exact match. Returns batch_id/task_ids for viewing. Same request ID replay safe with unchanged release/roster. Agent missing grant denies; installed files not auto executed. ID 42 illustrative; use server-issued ID.

## Bash and Lua scripts

Commands use separate catalog, not `module-install`. Copy exact SHA-256 from `stratumctl scripts` and supply `DIGEST`.

```sh
stratumctl scripts
stratumctl script-run classroom probe-01 probe 1.0.0 "$DIGEST"
stratumctl script-assess classroom assess-01 assess 1.0.0 "$DIGEST" bash 5.2.37-alt1
stratumctl script-results classroom 42
```

Use actual response batch ID. RPM assessment script requires separate signed source of `package_assess` schema and `package.read` grant. For local signed ping script there is `stratumctl script-check ID VERSION`. Execution requires separate safe interpreter profile, `script.run` permission, ID list and pinned publisher key. Module and script releases incompatible.

## Module lifecycle

### Verify previous release and pin roster

To avoid confusing version, SHA256 or target devices before update/rollback/removal, first obtain decision on **complete latest receipt** of each group device:

```sh
stratumctl module-transition-plan classroom package-assess installed 2.0.0 "$NEW_SHA"
```

Admin HTTPS request to existing `module-update-overview`, no assignment, polling, queue or catalog changes. `ready_at_receipt_snapshot` means all 1–64 latest nonsuperseded fresh receipts match chosen state, version and SHA256. Separate `stale`, `unobserved`, `invalid_report`, `missing`, `state_mismatch`, `pin_mismatch` reasons visible; mismatch or empty group yields `expected_devices: null` and nonzero exit. 65+ group rejected by original API. For fresh observation explicitly assign `module-status` and wait; historical result not current state.

If precisely `pc-01` and `pc-02` returned, pin them in separate rollback assignment to previously approved release:

```sh
stratumctl module-update classroom rollback-01 package-assess 2.0.0 "$NEW_SHA" 1.0.0 "$OLD_SHA" \
  --expect-device pc-01 --expect-device pc-02
```

For `module-remove` verify `installed`, for `module-restore` verify `removed`, exact prior version/SHA. `--expect-device` options (up to 64, unique) also available on install with explicit SHA256 after `module-install-preview`. They pin **whole** reviewed roster, not a subset: CLI does not fetch a new device list; server atomically rejects changed roster. If assignment outcome unknown repeat exact arguments, roster and request ID; do not substitute new IDs. Without these options prior behavior retained, including consciously queueing exact operation on disconnected device.

`module-transition-plan` checks receipt matching, **not** current state, publisher trust, local grants or target-release compatibility attestation. Separate `catalog_status` shows comparison state; exact removal of revoked release not blocked solely because it cannot be actively used. Prior checks at assignment and agent remain; new operation may appear between read and write.

### Compatible explicit commands

After obtaining SHA from catalog and confirming actual prior state, set `OLD_SHA` and `NEW_SHA`:

```sh
stratumctl module-status classroom status-01 package-assess
stratumctl module-update classroom update-01 package-assess 1.0.0 "$OLD_SHA" 2.0.0 "$NEW_SHA"
stratumctl module-update classroom rollback-01 package-assess 2.0.0 "$NEW_SHA" 1.0.0 "$OLD_SHA"
stratumctl module-remove classroom remove-01 package-assess 1.0.0 "$OLD_SHA"
stratumctl module-restore classroom restore-01 package-assess 1.0.0 "$OLD_SHA" 1.0.0 "$OLD_SHA"
stratumctl module-assess classroom assess-02 package-assess 1.0.0 "$OLD_SHA" bash 5.2.37-alt1
stratumctl module-results classroom 42
```

Use response's correct assignment IDs. `module-invoke` works with `ping`, `module-assess` with `package_assess`. Invocation requires exact version, module trust and separate `module.run`; status needs `module.read`, replace/restore `module.update`, remove `module.remove`. Installed module does not automatically become trusted. Rollback depends on previous signed release availability in catalog, does not start automatically.

### Report with selected observations

```sh
stratumctl module-report classroom report-01 health-report 1.0.0 "$DIGEST" --inventory --package bash
stratumctl module-results classroom 42 --report-summary
stratumctl module-results classroom 42
```

Optional read_report batch summary shows device, module, task state and distinct report evaluation (`ok`, `warning`, `critical`). Completed task (`applied`) with `critical` means successful report collection, not device health. Queued/failed tasks have no evaluation; inconsistent receipts marked `unconfirmed`. Full metrics, labels and receipts remain in ordinary JSON. Summary only reads existing tasks, launches none.

Flags `--inventory`, `--os-release`, up to four `--package NAME` and up to four `--service UNIT.service` select requested observations only. Use digest of actual signed `read_report` release. Agent rejects undeclared or locally ungranted capability even if installed/trusted.

For signed release declaring `service.read`, e.g.:

```sh
stratumctl module-search --schema read_report --capability service.read
stratumctl module-report classroom service-01 health-report 4.0.0 "$DIGEST" --service sshd.service
```

Use SHA-256 of exact installed release. Agent on systemd machine reads requested states itself if separate local grant, passes to isolated module. Does not permit service control. Distributed ALT p11 acceptance of this new contract remains separate.

## Incomplete operations and fences

```sh
stratumctl reconciliation-fences classroom service
stratumctl reconciliation-fences classroom rollout --device pc-01
# Следующая страница: повторить тот же запрос с --after NEXT_AFTER.
```

One command reads two independent fence sources for explicit group: `service` one-shot experimental service operations (v7); `rollout` issued but incomplete tasks in stopped plan (v3–v7). HTTPS, admin or authorized group operator/observer required. Agent key and other group denied.

JSON includes max 50 records, current DB observation time and `next_after`. For `service` cursor operation ID (32 hex), for `rollout` decimal task ID. Old schema returns `supported:false` not false assurance of no fences. `issued_live` receipt awaited; `uncertain_fenced` unconfirmed operation. Service-operation `terminal_at:null` computed status (expired claim, inactive epoch or key), not recorded final receipt. Nonzero time means uncertainty recorded. Page snapshots do not pin state between requests; to refresh start first page.

Keys, internal digests, signed lease, boot/invocation, receipt contents and arbitrary messages not returned. Read does not change DB, activate epoch, repeat issuance or release fences. These two mechanisms do not combine into universal ban of all system actions; list reports their own boundaries.

## Anonymized local support report

```sh
stratumctl support-export classroom /absolute/private-reports/new.json
```

Existing private 0700 directory and HTTPS with explicit CA required. Command creates only local aggregate status summary; does not send file, change DB or include identifiers/keys/raw data. [Format and boundaries](/en/guide/support-export).
