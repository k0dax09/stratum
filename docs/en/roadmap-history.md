---
pageClass: roadmap-page
---

# Stratum roadmap

> Historical verification and task log preserved on 26 December 2026. It reflects individual test checkpoints, not current readiness or priorities. [Current roadmap](roadmap.md).

**Next target: exact native acceptance of the local alpha candidate; D3 production snapshot provider remains open.** Server test/pilot/production rollout with distinct receipts and fresh checks passed on five separate ALT p11 VMs. E1–E3 documentation was updated. The production provider and verified recovery remain separate tasks.

Changes are organized in topical branches and pull requests; `main` receives them after CI checks. [Repository structure](/en/architecture/repository). Packaging verification commands appear in `deploy/rpm/README.md`.

The first pilot is for one scenario: the administrator connects a group of computers, checks packages and sees each machine's result, even if one was switched on later. No installations yet.

## Working now

- [x] **In `main`:** Rust server and agent, PostgreSQL and SQLite, HTTPS, groups, inventory, queue and audit.
- [x] **In `main`:** CLI, group RPM checks, `os_release` and trusted `package-assess`, Rust/Python/Go SDKs.
- [x] **In ALT p11 lab:** signed local distribution, release measurements, exact synthetic RPM rollout and laboratory snapshot restoration.

A checkmark means verification occurred. A working prototype does not complete an entire stage.

## A. First ALT p11 run

- [x] **A1. Verify packages on two agents.**

  Server, CLI and two agents with separate databases passed in one rootless ALT p11 container. Both reports matched RPM: `bash 5.2.15-alt1`; a missing package was not confused with a query error. Second agent moved from `queued` to `applied` after its first poll. Repeating request created no new tasks.

  Binary was built on the host. ALT warned about a weak reference to `GLIBC_2.39`, but the test passed. Native build and testing on individual systems remain in A2.

- [x] **A2. Set up a lab from scratch.**

  - [x] Build Stratum inside ALT p11 (Rust 1.97, 25 tests) and repeat A1 in QEMU with stock ALT kernel `6.12.120-6.12-alt1`. Server, CLI and two agents with separate databases in one isolated VM. Guest shut down normally.
  - [x] Run stock server and two separate agent services through systemd 258.9-alt2 in one ALT VM. Both agents reported OS, CPU, RAM and root partition; second task ran after service start. VM shut down normally. Reproduction commands in `core/MODULES.md`.

- [x] **A3. Measure agent load.**

  - [x] Baseline CPU/RSS on ALT p11: QEMU TCG, 2 vCPU, 2 GiB, debug build, polls about every 3 seconds. Three 60-second windows per mode: idle median 0.30% of one vCPU and RSS 13.46 MiB; six read-only checks/minute 0.45%, RSS 13.46–13.96 MiB at window boundaries.
  - [x] 22 December 2026, pre-alpha build (`87528ade1f18…`): release agent, separate ALT p11 QEMU (PG server and unprivileged agent), 2 vCPU, 1 GiB agent RAM. Six 60-second windows, 18 read-only Bash checks, both VMs exited 0. Idle median 0.10% of one vCPU, RSS 6.78 MiB, lifetime peak 6.97 MiB, 190 B/s RX+TX. Load: 0.15%, RSS 6.78–7.28 MiB, lifetime peak 7.50 MiB, 269 B/s. Process RSS and isolated-interface traffic, not PSS, entire OS or school PC measurements.

  - [x] Local Debian diagnostics: nine 32/64/128-agent runs, 1,344 exact tasks; 128 agents — server RSS 15.2 MiB and 6.42% of one core (medians). Separate heartbeat comparison with 32 agents: write_bytes counter decreased by 76.66%, not SSD wear measurement.
  - [x] Optional compact Cargo profile verified on one source revision and separate paired Debian windows: ELF −48.8%, one-agent RSS −13.8–17.5%, server with 32 agents −22.7%. Ordinary build unchanged; target ALT/PG acceptance of new builds remains open.

## B. Modules and SDK

- [x] **B1. Define external module contract.**

  - [x] On ALT p11 with disk ext4 and standard Bubblewrap, six checks passed: normal response, incorrect content, wrong version, malformed JSON, limit exceeded, timeout.
  - [x] Compatibility rules recorded in architecture: legacy `os_release` without schema, separate ping and package_assess formats, strict manifest selection, no fallback. 27 common vectors passed Rust, Python and Go on ALT p11; legacy roundtrip and cross-schema rejection checked in Rust. Module protocol is distinct from server API.

- [x] **B2. First useful external module.**

  - [x] Local `module-package-assess` compares exact version with RPM observation in sandbox without root. Match, mismatch, missing package and denial without permission confirmed in disk ALT VM. RPM error checked with separate Rust tests.
  - [x] Typed read-only `package_assess` action attached the module to group reports. PostgreSQL server and two separate unprivileged same-group agents in three ALT p11 QEMU: trusted Go module reported match/mismatch/missing, second agent denied all three tasks without local trust. Both RPM states unchanged, all three guests exited 0. CLI and panel show per-device results; module was manually installed in this historical run.

- [ ] **B3. Release SDKs for Rust, Python and Go.**

  - [x] Local Rust/Python/Go SDKs share strict vectors; original 27 and expanded set verified. Static Go module confirmed compatibility with stock Bubblewrap in disk ALT VM.
  - [x] Python module installed via HTTPS on separate ALT p11 QEMU and compared actual RPM in isolated minimal interpreter root.
  - [x] Python SDK packaged as local universal Apache-2.0 wheel without runtime dependencies; offline installation into clean venv and common vectors verified. No registry publication.
  - [x] Rust SDK built as local `.crate` with Rust sources and common vectors; offline unpacking, compilation and tests passed. `publish = false` retained.
  - [x] Go SDK builds reproducible local source archive with license and vectors; unpacked module, `go vet`, example and independent local consumer verified offline. Public Go module path not assigned.
  - [x] Licenses separated: core AGPL-3.0-only, SDK and protocol Apache-2.0, docs CC BY-SA 4.0.
  - [x] Local author generator for Rust/Go/Python modules and separate Bash/Lua scripts. All 13 language/schema combinations built from new projects in offline lab; JSON protocol and signatures verified, no device installation or publication.
  - [x] Local path safety for generator/packager: destination symlinks rejected, existing files and sibling directories untouched; interrupted writes and starter rebuilding checked.
  - [ ] SDK and release artifact publication is a separate step.

- [ ] **B4. Verify distribution package backends.**

  Start with ALT: RPM for checks, apt-rpm for separate installation stage. Select subsequent distributions by demand after pilot. Only actual runs enter compatibility matrix.

- [x] **B5. Basic module lifecycle and read-only capabilities.**
  - [x] First experimental signed catalog, typed API/CLI installation, separate local grant and integrity. Atomic placement and replay do not grant execution.
  - [x] Single portable `.stratummod` (UTF-8 JSON existing HTTPS envelope, not archive, no private key): SDK atomically creates new file, CLI checks exact metadata/Base64/size/SHA-256 and imports through prior HTTPS API. Old staging directory retained. Actual local HTTPS verified signed import, invalid signature rejection and identical replay of both formats.
  - [x] Local author CLI init/pack: interactive and non-interactive arguments, safe local Git origin discovery, two metadata files for existing code without overwrite, one signed package using an existing key outside project; Python explicit build without execution. Rust/Go through prior offline build.
  - [ ] Author signatures for extended title/description/repository need a separate backwards-compatible signed contract; current card is separate and unsigned by publisher. No automatic publication.
  - [x] Three independent ALT p11 QEMU: disconnected agent received actual signed Go module on return, agent without grant denied, installed module checked actual Bash RPM under Bubblewrap; RPM database unchanged. Local Chromium also assigned installation via same API and read exact hash report. Panel not deployed.
  - [x] Author TOML manifests, packaging signed Rust/Go/Python modules, separate Bash/Lua scripts with their own catalog, signature and `script.run` permission. Optional minimal Python/Bash/Lua roots; scripts are not installed modules.
  - [x] Bash/Lua tested in three ALT p11 QEMU via API/CLI: tasks on return of disconnected agent, permission denial, actual RPM response, no temporary files.
  - [x] Exact Go→Python upgrade, execution, explicit rollback, removal with execution blocking and restore passed on three ALT p11 QEMU; wrong previous SHA rejected.
  - [x] Independent trust policies for multiple module/script publishers: ID bound to one key, another key signature rejected. Actual ALT QEMU confirms installation and execution from two keys.
  - [x] Read-only reports with explicit local policy: Python, Go and Rust passed common test messages and execution in three ALT p11 QEMU; undeclared or locally ungranted rights rejected.
  - [x] ALT p11 QEMU verified read-only runtime, denied access to host test file and environment variable, no networking, bounded time, local permission check.

- [ ] **B6. Public catalog and managed trust.**
  - [x] Experimental registry v1: independent signed external HTTPS index, bounded DNS-pinned transport with explicit refresh, atomic cache retaining largest accepted sequence, exact import of `.stratummod` through existing local publisher policy. Actual isolated TLS fixture confirms import/replay, rollback/conflict/substitution and untrusted/revoked publisher denial, unchanged queue.
  - [x] Offline registry-owner static tree builder: explicit publisher key list, native exact validation, Ed25519 publisher verification, separate registry signature, atomic no-replace tree with unchanged packages. SDK-generated index read by actual Rust HTTPS fixture, package substitution rejected, exact import and replay passed.
  - [ ] Public publication/hosting and native ALT p11 VM external registry test.
  - [x] Shared local catalog independent of group: signed release added through server plan/apply or explicitly enabled administrative HTTPS API and CLI without assignment/execution. Actual ALT p11 container checks confirmed import/replay, bad-signature denial and byte retention; separate API test via local browser passed.
  - [x] Server admission receipt atomically stored with new release, available via CLI/API; older releases without receipt get no invented history. ALT p11 container restart test confirmed retained bytes, no duplicate replay, invalid-signature denial and no groups/tasks; browser read receipt through same HTTPS API.
  - [x] Offline candidate trust-policy plan lists affected exact releases; ALT p11 verified new-key conflict, ID binding removal, unsafe-path denial and unchanged catalog bytes. Plan does not change keys.
  - [x] Recheck exact release on claim: untrusted queued/expired claims not sent to agent; transactional denial and audit in SQLite/PG18, independent verification of subsequent ordinary task.
  - [x] Explicit ID binding or publisher revocation in file policy: stored metadata/receipts visible separately; active catalog and other tasks not broken; new claim/import blocked, status check and exact removal remain under separate local rights. Rust/CLI tests and actual isolated cloud Debian HTTPS server verified restart, denial and byte retention. New implementation needs a separate ALT agent run.
  - [x] Key rotation with exact pins of canonical signed metadata and signature: server denies new releases signed by old key; agent store permits only pinned historic versions, replacement/rollback/removal/restore with correct keys. Cloud Debian HTTPS run confirmed key switch, rejection of new old-key signature, replay and restart; actual managed-store fixture passed. Full distributed ALT test open.
  - [x] Explicit local file-policy apply with CAS hash, checked catalog and atomic successful-change history; running server holds lock and replay creates no event. Actual rootless cloud Debian HTTPS run confirmed denial of running server/wrong candidate, two controlled restarts, history chain and preserved receipts.
  - [x] Most recent agent policy hash observation via group read-only API/CLI, report acceptance time and distinct unknown states; no automatic distribution. Actual server, agent and CLI on cloud Debian HTTPS verified old, matching, missing and unavailable policies. Distributed ALT p11/PG acceptance remains open.
  - [x] Read-only search of signed shared local catalog metadata, exact API/CLI filters, active versions without automatic selection; revoked excluded.
  - [x] Plan separately shows apply blocking and active-use blocking; apply requires exact current file and reviewed candidate hashes, rejects substitution after review.
  - [x] Unprivileged local agent trust plan: snapshot installed releases and removal markers under shared lock, candidate compatibility, explicit revocation and damaged/unknown object denial. Actual managed store checked; complete ALT p11 CLI acceptance open.
  - [x] Offline candidate-policy reconciliation for explicit device list: omissions and hash mismatch, unverifiable historical releases, use blocks and exact catalog pins distinct. Rust report from synthetic signed store and Python checks passed; no rights or automatic application.
  - [ ] Public catalog/publication, coordinating agent policy updates and verifiable distributed ALT test with full durable audit including denial/revocation; no automatic ID transfer.
  - [x] Read-only explicit systemd service observations contract: compatible Rust/Go/Python SDKs, local service.read grant, old agent claim gating, CLI and fixed-property broker. SDK/parser/SQLite API verified; new standard agent ALT p11 QEMU scenario added but ALT/PG execution not confirmed.
  - [x] Unified HTTPS boundary on managed routes, common assignment and task claim/report; ordinary local HTTP checks remain functional.
  - [x] Optional durable server authorized HTTPS import error log (latest 128, explicit eviction count, separate uncertainty status, protected file, CLI/API admin). No raw requests, keys or artifacts stored; no indefinite full audit claim.
  - [x] Optional 1–32 signed artifact-delivery buffers: inventory/fresh-claim compatibility, retained lease negotiation, exact repeat authorization and temporary 503 without terminal failure for newer agents. Old mode default. Local Debian and unit tests; separate ALT/PG acceptance open.
  - [x] Read-only projection of last successful module lifecycle receipt by group device: separate latest assigned task, exact pin and server time, no current attestation claim. SQLite/CLI and stock Debian HTTPS lab with signed install/update/remove/status/restore verified; new PostgreSQL/ALT acceptance open.
  - [ ] Expand typed capabilities, test isolation and resilience on other distributions and under load; no arbitrary root shell.

::: details Remaining module decisions
For the first stage, package backend stays inside agent; external SDK describes only messaging. TOML is only an author manifest, signed transport format is strict JSON. Bash/Lua are separate optional scripts, WASM not necessary for pilot.
:::

## C. API, permissions and panel

- [ ] **C1. Define HTTP API.**
  - [x] Separate machine-readable OpenAPI 3.1 draft for signed modules and scripts: 18 routes, DTOs, roles/HTTPS, exact versions and examples; CI checks schema, references and route declarations.
  - [x] [OpenAPI draft](/en/api/) expanded to 16 operations for registry, queue, audit, group package catalog and keys; common assignment schema covers 16 action types. Generator/JSON Schema check, actual local HTTPS for all 16 operations, enrollment/key reissue, idempotency, inventory and cancellation without package installation passed on cloud Debian. Earlier ALT p11 verified original five-operation subset; expanded scenario needs ALT run.
  - [x] Separate machine contract for 13 rollout/recovery operations. Local HTTPS with temporary SQLite verified schema gate and v0→v6 transition, all operations, 202 read-only probe, synthetic signature, stock CLI/agent and unchanged fence. Protocol check with artificially expired lease, not physical recovery.
  - [x] Agent claim/report in main contract (18 operations): exact lease, capability headers, role, conditional TLS, report idempotency. Three drafts together cover 46 distinct router operations; checker rejects omissions/mismatch. Actual local HTTPS verified foreign attempt, invalid/duplicate report, revoked key and audit; synthetic label not executed on host.
  - [x] [API version rules](/en/api/versioning) and local structural OpenAPI diff: classify removed operations/required parameters, roles/TLS/schema changes for review, strict return code. Text-only changes are not contract changes.
  - [x] Actual two-local-binary test on Debian HTTPS/SQLite: prior key, DB and installed module survive upgrade; optional delivery limiter safely denies old agents, new upgrade restores assignment support. Seven tasks with exact audit.
  - [x] Local HTTPS: four matching TLS-key algorithms accepted, mismatched pair rejected before DB open. Agent rejects oversized/corrupted claim before action/report, limit 32 KiB. Local Debian network scenarios, not new ALT acceptance.
  - [x] Single interpretation of sensitive HTTP headers: duplicate authorization (including invitation), idempotency key, agent capability or delivery retry rejected before redemption, assignment/issuance or slot reserve. Local regression and repeated valid request confirmed; separate target ALT p11/PG acceptance open.
  - [ ] Do not declare API stable: verify old/new agents and clients on ALT p11, then define supported version and end-of-support periods.

- [ ] **C2. Verify rights and audit on ALT.**

  - [x] [Pilot trust boundaries](/en/architecture/pilot-trust) documented: enrollment, groups, key revocation, audit and trusted-module launch. API role checks and ALT Bubblewrap verified.
  - [x] Local experimental service-control helper: root-only exact inert-fixture unit policy, separate socket and peer UID, typed pre/post pin, durable intent/receipt and non-replay under uncertainty; start/stop/restart not connected to ordinary queue. Actual ALT p11 QEMU with inert retention target verifies exact start/restart/stop, single InvocationID change, peer/stale/op rejection and absence of repeated transitions; guest exit 0. [Boundaries](/en/architecture/service-control).
  - [x] Internal opt-in V7 service operation storage: separate immutable identity/epoch/credential, single claim and terminal receipt, DB-time expiry, no reissue, durable uncertainty fence per device, atomic audit, SQLite/PG parity. Actual ALT p11 QEMU/PG18.7 verified migration, strict schema gates, no reissue and atomic audit; guest exit 0. Previous Action retained, execution separate.
  - [x] Separate opt-in HTTPS transport v7: random server epoch on explicit activation only, admin exact admission/inspection and stock CLI, one-shot exact agent claim/receipt, transactional epoch pin, no credential digest; actual HTTPS SQLite + ALT p11 QEMU/PG18.7 verified stock CLI, single claim under race, revocation, actual 90-second expiry, durable restart fence, guest exit 0; synthetic receipts without host mutations. Automatic agent dispatch and reconciliation not connected.
  - [x] Stock agent explicit lab-only observe/run: separate grant, saved enrollment, fixed root peer socket, exact assignment scope/epoch/pin, bounded lease, single control frame and exact receipt. Actual ALT p11 QEMU/PG18.7 in one guest: stock enrollment+CLI+agent+helper, exact start/restart/stop/no-op, PID and InvocationID, stale denial, historical replay, dropped TLS receipt after single restart → actual expiry and durable fence; guest exit 0. No ordinary poll, production deployment or fence release.
  - [x] Exact signed lease experiment: separate server profile 2, Ed25519 proof after committed issue, signed grant, root policy key/epoch/device/group/boot + anchored clock, checks before intent/effect and exact journal binding. Host synthetic helper + HTTPS SQLite proof; native ALT p11 signed acceptance and production reconciliation not performed. [ADR](/en/architecture/service-lease).
  - [ ] Standard authenticated transport/agent/activation and recovery epoch lifecycle, manual reconciliation, separate grant and complete target-fleet verification.
  - [ ] Revalidate rights and audit in panel scenario; do not promise managed writes before lab tests.

- [ ] **C3. Prepare public administration panel.**

  In Chromium with isolated ALT p11, operator viewed a device card and checked one package: task moved from queued to completed, UI displayed `bash 5.2.15-alt1`. Other group inaccessible. Build and four tests passed. This is historical verification of a local prototype. Its sources are retained locally; panel not part of public distribution and will be worked on separately.

::: details Remaining panel and security decisions
Consider static SvelteKit with TypeScript by default. Add SSR, UI libraries and client generation if required. For modules use verified OS isolation, not a homemade sandbox. Decide separately which confirmations belong in panel versus on the computer itself.
:::

## D. Storage and packaging

- [x] **D1. Add server PostgreSQL.**

  - [x] Versioned schema tested on PostgreSQL 18.7 within ALT p11.
  - [x] Separate Rust experiment verified PostgreSQL queue: atomic rollback, two concurrent requests without duplication, claim and report, retention of task and audit after PostgreSQL restart.
  - [x] Dedicated PostgreSQL 18.7 HTTPS server delivered task to standard ALT p11 agent. Agent reported actual RPM version `bash 5.2.15-alt1`; PostgreSQL retained result/audit. Replay created no duplicate.
  - [x] Stock ALT p11 agent enrolled by HTTPS invitation on test PostgreSQL server. Unknown, expired and reused invitation with new key rejected. Without package-read right, `failed` result and reason saved to PostgreSQL and audit.
  - [x] Active credential lookup moved into storage layer; unchanged access rules and API responses. 33 tests on ALT p11.
  - [x] Group, device list and card reads moved into storage layer. Ordering, nulls and access constraints verified by ALT p11 API tests (34 tests in full run).
  - [x] Test HTTPS server verified PostgreSQL 18 group/device reads: access restrictions, sorting and last successful report. Synthetic inventory, roles and error formats not fully verified.
  - [x] Comparative HTTPS test: enrollment, task retries/conflicts, other-group denial, successful and failed reports, status/audit retention after restart. ALT p11 (Podman); shared scenario covered, not entire API.
  - [x] Task claim/report moved into stock server storage with transaction and audit retained. 34 tests and repeated comparative ALT p11 run passed.
  - [x] Main Rust code includes PostgreSQL active-key, group and device-card reads. `postgres-storage` build and PostgreSQL 18.7 check passed.
  - [x] Stock Rust PostgreSQL layer claims tasks and accepts reports transactionally. PostgreSQL 18 verified lease-expired retry, stale report rejection, non-duplicate audit and rollback on error.
  - [x] Server PostgreSQL layer queues single/group package checks. Group constraints, roster match, request repeat/conflict, catalog snapshot and audit-error rollback verified. Installation not enabled.
  - [x] PostgreSQL layer verified invitation issue and first enrollment, expiry, same-key replay without duplication and audit-error rollback.
  - [x] PostgreSQL key revocation/reissue: old key cannot claim or report, new key continues queue, audit failure rolls back operation.
  - [x] PostgreSQL layer creates groups, registers devices/operators, reads tasks and audit. Access constraints, filters and pagination verified.
  - [x] PostgreSQL layer verifies catalog reading/replacement and remaining task types. Package installation checked only as queue record, not run on agents.
  - [x] Stock `stratum-core server` with shared routing starts on explicitly selected PostgreSQL. ALT p11 HTTPS run with stock CLI and agent verified enrollment, inventory, RPM and audit after restart. PostgreSQL loss does not substitute SQLite.
  - [x] In clean disk ALT p11 QEMU, archive installation used PostgreSQL 18.7. Stock agent checked RPM and inventory; audit retained after restart. Reinstall retained existing SQLite. Agent and unconfigured binary still use SQLite.
  - [x] PostgreSQL migration tool on ALT p11: empty database gets v1, existing v1 not reinstalled, unexpected/incomplete versions rejected. Test v2 upgrade failure rolls back schema, data and version record. Default working schema remains v1.
  - [x] Trial synthetic SQLite → PostgreSQL ALT p11 migration: groups, package catalog, devices, tasks and audit matched. ID continuation, nonempty target denial and full error rollback checked. Keys, invitations and active leases were not transferred.
  - [x] On synthetic copy, keys, revocations and invitations migrated. Stock agent reused previous key and checked RPM without new enrollment; revoked key refused, audit retained after restart. Migration with live lease explicitly denied.
  - [x] Stock `stratum-core migrate-sqlite` validates a separate SQLite copy without writes by default. `--apply` migrates all data into empty PostgreSQL v1; live-lease, nonempty-target and running-server denial verified on test data.
  - [x] PostgreSQL 18.7 backup restored into separate database in disk ALT p11 QEMU. Old tasks/audit retained; prior agent made new check without enrollment, revoked key rejected. Source DB unchanged.

  - [x] Local SQLite v0–v5 startup and detached copy verification: incompatible/hidden base columns, foreign agent DB and incomplete versioned tables rejected. Old recognizable v0/v1 allow creation of missing base tables; check does not replace full integrity audit and target acceptance.
  - [x] Local agent reuses exact ordinary SQLite-column checks and rejects hidden/generated additions. Agent, server and read-only snapshot reject nonzero `application_id` without rewriting files or marker. Actual local HTTPS/CLI fixtures verify denial and legacy label-only/enrollment-only compatibility; no separate ALT p11 acceptance.

- [x] **D2. Reproducible distribution.**

  - [x] Stock server archive and step-by-step instructions passed clean install in one ALT p11 VM.
  - [x] Two separate ALT p11 QEMU VMs on isolated network passed HTTPS, group constraints and queue: stopped agent performed Bash check and inventory once each after start. Test keys; no packages installed.
  - [x] Stock ALT p11 builder built two RPMs. On separate no-NIC QEMU APT installed `0.1.0-alt1` and updated to `0.1.0-alt2` from local `rpm-dir`. Upgrade retained SQLite, configuration, key and access permissions. Services enabled separately.
  - [x] ALT p11 no-NIC QEMU lab: Stratum RPM copy signed with temporary RSA/SHA-256 key; `rpm -Kv` without key returned NOKEY, with expected key returned OK. Key generated only in guest, original build unchanged.
  - [x] On minimal ALT p11 lab without PostgreSQL/Stratum, APT computed 14 official RPMs (33.7 MB). Downloaded files matched hashes and sizes, their standard RPM signatures verified within separate VM. `genbasedir` signed x86_64 and noarch indexes.
  - [x] Clean separate ALT p11 no-NIC QEMU: APT refused source without key, after explicit expected-key import installed `stratum 0.1.0-alt1` and PostgreSQL 18.7 with dependencies, then updated Stratum to alt2. Stock services operated; HTTPS enrollment and Bash 5.2.15-alt1 check confirmed in audit.

  Signing used a disposable test key inside guest VM. This is reproducible test distribution for the verified minimal image, not a release key or promise of installation on any ALT configuration.

- [ ] **D3. Verify safe installation and updates.**

  - [x] Synthetic `stratum-rollout-fixture 1.0-alt1` built with standard ALT RPM tool by unprivileged user; one marker file, no scripts; RPM and index signed.
  - [x] Actual PostgreSQL server and agent in one disk ALT p11 QEMU: offline preflight did not send tasks; missing `package.install` caused canary failure. Pilot and production blocked, control group untouched, audit includes denial. Six unit tests passed. One guest lab, not separate machine fleet.
  - [x] Manual recovery on disk ALT p11 QEMU: APT installed test RPM in writable qcow2 overlay; booting fresh overlay from unchanged ext4 base confirmed RPM absent and control file restored. Base SHA-256 matched after both runs.
  - [x] Separate experimental Rust helper in ALT p11 QEMU: ordinary agent UID cannot install RPM directly; Unix socket checks UID, exact version, local root policy, signature and hash. Wrong UID, other package/version, arbitrary command and changed RPM rejected; allowed installation replay is idempotent. Helper not yet in stock RPM.
  - [x] New action `package_list_install_exact` carries name and version before operation, retains catalog/idempotency checks and does not fall back to old installer if helper unavailable. `rollout.py init --exact` enables mode. Native ALT checks: 38 Rust, 7 Python, 5 helper contract tests; live PG parity test excluded from common set.
  - [x] Five separate disk ALT p11 QEMU, separate PostgreSQL server and four unprivileged agents; Unix sockets between guests, no external network. Test → pilot → production: exact signed synthetic RPM `1.0-alt1` installed on assigned nodes, later stages received no tasks before confirmation; control node retained absence of RPM/marker. All five VMs exit 0. Helper remains experimental; installed package update separate.
  - [x] Helper experiment: signed update of installed synthetic RPM `1.0-alt1 → 2.0-alt1` with exact original version, root policy and QEMU snapshot receipt. Missing/substituted receipt refused, 1.0 retained. Restoration through new overlay returned 1.0 and original marker; unchanged base hash. Both guest runs 0, eight helper contract tests.
  - [x] Separate `package_update_exact`: source/target versions and snapshot ID, explicit `package.update` right and local list, no fallback. In two separate ALT p11 VMs with PostgreSQL, actual unprivileged agent rejected incorrect ID and via `rollout.py --update` upgraded only test node to 2.0; offline restoration of separate disk returned 1.0. All three boots 0. 41 Rust tests (one live parity excluded), 8 Python, panel 5 tests, no Svelte errors.
  - [x] Before next update stage, rollout queues fresh read-only exact-version check on earlier groups; replay uses saved key, expired check recreated. On separate ALT p11 VMs old 2.0 audit retained, but actually restored agent reported 1.0 and pilot blocked. `invalidate` explicitly freezes local plan; already sent tasks are not canceled. 11 Python tests and actual reconnect run exit 0.
  - [x] Full test → pilot → production update on five separate ALT p11 QEMU: three target unprivileged agents updated synthetic RPM to 2.0 with separate receipts; fresh checks confirmed previous stages. Control node no tasks or RPM, all five codes 0, three base disk SHA-256 matched. Trusted lab receipts are not built-in attestation.
  - [x] Automated recovery on isolated ALT p11 QEMU: after signed update synthetic marker deliberately corrupted. RPM check reported explicit failure (code 42), lab retained corrupted overlay for analysis and booted fresh overlay from unchanged base: restored 1.0 and original marker. With healthy check retained 2.0 without rollback. Base hashes matched; 3 classifier tests (including ambiguous logs) and 11 rollout tests passed.
  - [x] Closed one-snapshot boundary: experimental update requires one explicit device per stage. New Rust regression initially got 201 instead of 400; fix rejects missing/multiple list and changed group, preserving group check/install. Native ALT workspace: 43 tests with PG (one live parity excluded), 43 without PG, 12 Python.
  - [x] Atomic group update with individual receipts: PostgreSQL server, two same-group agents and independent control on four ALT p11 QEMU. Swapped receipts denied by both agents, fresh check confirmed 1.0; correct mapping updated both RPMs to 2.0. Request replay idempotent; later stages and control received no tasks. Four exit 0 and two unchanged SHA-256. 45 Rust workspace tests (live PG parity separate), 15 Python.
  - [x] Atomic cancellation of entire assignment before first claim: SQLite and PG18, 409 denial if any previously claimed; cancellation and audit in one transaction, replay of original key does not reopen tasks. Four separate ALT p11 QEMU: valid update canceled before two target agents connected, cancellation survived server restart, both stayed 1.0; late cancellation denied, separate valid update reached 2.0, control unchanged. Four guest exit 0, both base hashes matched. 46 Rust (live PG18 separately passed), 15 Python.
  - [x] First server registry: immutable three-stage plan and terminal stop, admin-only, explicit schema v2 opt-in. Native SQLite and PG18; on disk ALT p11 QEMU new build retained v1 API, refused migration while server ran; explicit v2 passed, replay idempotent. Plan/stop survived restart, no tasks created.
  - [x] First server test stage (explicit v3): roster, catalog and heartbeat checks, explicit consent, atomic batch/receipt and tasks. SQLite and live PG18: association error rolls back assignment; stop cancels unclaimed tasks, accepts live report, fences expired issuance without retry. Four separate ALT p11 QEMU: server test updated two agents with distinct receipts to 2.0, receipt/stop survived restart, pilot/production no tasks, control unchanged. Four exit 0, both base hashes OK. Native 50 Rust feature/49 default, 15 Python.
  - [x] Durable server rollout executor (explicit v4): test/pilot/production, atomic stage/receipt, separate fresh probes before pilot/production, 120-second validity, 202 waiting, 409 mismatch. Live PG18 refused fresh 1.0 after previous 2.0 success, replaced expired probe, production waited for both predecessors. Five separate ALT p11 QEMU: three target agents updated to 2.0 via server rollout, control no tasks, receipts/stop survived restarts, five exit 0; three original disk SHA-256 OK. Native Rust 52 feature/51 default, live PG18, 15 Python. Already issued operation is not considered interrupted; expired claim in stopped rollout not reissued.
  - [x] Read-only recovery view for stopped rollout: separate issued_live/uncertain_fenced/not_issued/reported status, exact device/snapshot/version schema. SQLite and live PG18, four-guest ALT QEMU after stop/restart returned correct receipts and reported_applied; all exit 0, both base SHA OK. Does not clear fence.
  - [ ] Explicit recovery procedure for uncertain issued update, bind recovery confirmation to server plan and clear device fence only after verified restoration.
  - [x] Read-only provider preflight: root/boot/EFI/usr/etc/var/opt/RPM DB boundaries, backing type and space estimate. Actual ALT p11 QEMU under agent UID (ext4) returned null candidate/verified=false, package unchanged, exit 0. Btrfs @ candidate verified synthetically, not production provider.
  - [x] Isolated Btrfs data-disk trial: ALT p11 kernel created read-only snapshot, verified original-file isolation and exclusion of nested subvolume; separate writable copy restored original file. Root ext4/RPM unchanged, VM exit 0. Not root rollback.
  - [x] Actual ALT p11 Btrfs-root experiment: separate @/@home, direct vendor-kernel guest boot, read-only root-before, signed inert RPM 1→2, offline rescue creates new restored-root (active @ retains 2.0), restored boot confirms RPM 1.0 and retains changed @home. Four exit 0. Bootloader/UEFI and production provider linkage to server separate.
  - [x] Btrfs read-only kernel lineage verifier: FSID, source/snapshot UUID and ID, generation, parent UUID, readonly; restored child must be separate writable subvolume from this snapshot. Actual ALT p11 QEMU verified immutable copy of restored image, wrong lineage/changed receipt denied, exit 0 and SHA OK. Receipt experimental, not pre-update production authorization.
  - [x] Pre-update Btrfs receipt v2 in experimental helper: unprivileged request with actual receipt upgraded RPM 1→2, UUID/generation substitution (even with correct new hash) denied. Restored boot from verified snapshot returned RPM 1.0 and preserved @home. Four ALT p11 QEMU runs exit 0; production fence not cleared.
  - [x] Lab Ed25519 recovery proof contract: booted restored ALT p11 Btrfs root signed actual kernel observations and RPM 1.0 check, pinned key confirmed exact challenge. Incorrect task, version and parent rejected, both QEMU boots exit 0.
  - [x] Explicit additive v5 PostgreSQL/SQLite schema: public keys, short challenges and unique proof record for task/attempt. Replay migration and incomplete/unversioned schema denial verified; existing tasks unchanged. Actual ALT p11 QEMU server rejected online migration, retained stop after explicit v5, exit 0.
  - [x] Admin API enrolls per-device public provider key: active agent, no reuse/replacement, atomic audit. Actual ALT p11 QEMU first registration, denied substitution and replay after restart, exit 0; tasks unchanged.
  - [x] Admin API challenge for exact stopped uncertain task: verified roster/action, registered key, nonce with 300-second deadline, replay and expiry, audit. Actual ALT p11 HTTPS QEMU server rejected live lease, issued challenge after test-only expiry, returned same nonce after restart; fence retained.
  - [x] Signed recovery proof submission by authenticated agent: pinned key, exact nonce/task/attempt/device, Ed25519 verification, one-shot transactional record and audit. Actual ALT p11 HTTPS QEMU server accepted signed synthetic observation, rejected wrong version/device and replay after restart. Fence retained, exit 0.
  - [x] Linked Btrfs experiment: stock unprivileged ALT p11 agent performed actual snapshot-bound update, test server deliberately refused report, stopped plan and issued exact challenge after test lease expiry. Offline rescue and actual Btrfs root boot returned RPM 1.0 and preserved @home; stock HTTPS transport delivered signed observation, server accepted previous identity, rejected replay, retained fence. Seven QEMU boots exit 0.
  - [x] Read-only admin plan list with bounded cursor pagination, exact accepted proof for stopped task with signature recheck. Accepted proof does not authorize a new claim.
  - [x] Separate offline health verifier: new short-lived nonce and signature domain, recheck accepted proof and fresh information bound to restored root. Two actual ALT p11 QEMU boots, repeated kernel/RPM observations, previous signature/wrong version/root/expiry rejected. Server schema and fence unchanged.
  - [x] Experimental additive v6: store health challenge/proof, exact link to prior proof and its time, 120-second limit and one record per nonce. SQLite and actual ALT p11 QEMU with PostgreSQL 18 verified migration, relationships, replay denial and task-state retention. A table record alone does not prove verified signature or fence-release authorization.
  - [x] Experimental authenticated health challenge issue/submission, bound to active enrollment and pinned key, one active nonce and signed proof verification. SQLite HTTP tests and native ALT p11 QEMU PostgreSQL 18 storage fixture: expiry/new nonce, signature, replay, atomic-audit failure, fence retained. Issue CLI verified; standard provider hookup separate.
  - [x] One-shot stock agent HTTPS transport of already signed health proof with separate grant, binding checks and exact bounded receipt. Actual localhost HTTPS SQLite + strict JSON Schema: old/new credential denial on enrollment change, expiry/renewal, replay, unchanged local agent DB on submission and retained fence. Native ALT p11 QEMU with actual PostgreSQL 18 also passed stock server/CLI/agent HTTPS using synthetic explicit token, no agent DB created, exit 0. Provider not launched automatically.
  - [x] End-to-end native ALT p11 QEMU Btrfs recovery + fresh health: actual read-only root-before, exact signed RPM 1.0→2.0, artificial report denial/lease expiry, offline restore and two restored-root boots RPM 1.0 with preserved @home. Stock CLI and unprivileged agent sent original and fresh signed observations over HTTPS; PG18 accepted one health receipt with same root/different boot ID, replay 409, old task leased/uncertain_fenced, new queued/attempt 0. Nine boots exit 0/poweroff. Lab-only trusted provider, no production automatic rollback or fence release.
  - [ ] Separate explicit fence-release approval after verified recovery and fresh safe state; do not rewrite old task result.
  - [ ] Production snapshot provider integration, separate helper distribution and recovery linkage to durable server rollout state. Not ready automated fleet rollback.

## E. Documentation and reproducibility

- [x] **E1. Bilingual entry point.** English README and Russian README.ru with reciprocal links, same capability description, current measurements, build and limits.
- [x] **E2. One current status.** Status page includes PostgreSQL/SQLite, CLI, SDK, native ALT RPM, resource measures and lab recovery boundaries.
- [x] **E3. Synchronize guides and architecture.** Updated storage/leases, installation, API/SDK, module contract, RPM signatures and constraints. Historical results separate from current status. VitePress build and relative README links passed; complete API specification remains E4.
- [ ] **E4. Maintain currency.**
  - [x] Reference contains all 16 current actions; checker compares Rust enum, links and commands of both READMEs. Included in Pages CI.
  - [x] Core CI runs workspace tests with PostgreSQL feature and checks both server templates in release archive; local checks passed. Live ALT p11 PostgreSQL remains separate.
  - [x] Three generated OpenAPI specifications describe all 46 current HTTP operations; routes, DTOs, actual local HTTPS responses and structural changes checked. [Development reference](/en/guide/development) added.
  - [ ] Verify remaining target-platform scenarios and API compatibility as contract stabilizes.

## After first pilot

- [ ] **Next official module.** Choose one: local repository, service, configuration delivery or update audit. Based on administrator needs, not quantity.
- [ ] **Expanded module catalog.** Verifiable multi-publisher publication, versions, compatibility, updates and integrity. Initial local signed catalog and installation already exist (B5).
- [ ] **Recipes and MCP.** YAML for repeatable sequences, no custom DSL. MCP read-only first; writes discussed after stable API, roles and audit.
- [ ] **Ready server image.** Optional VM/ISO based on ALT with Stratum services, not its own distribution.
- [ ] **Server notifications.** After event/role stabilization, design separate server notification channel: infrastructure/task rules, repeat limits, durable delivery, minimal push data. Local channel and integrations independent of client; external delivery only explicitly configured. Not remote-action permission.
- [ ] **Unified cross-platform client after alpha.** Evaluate Dart + Flutter for Linux, Windows, macOS, Android, iOS and Web on common stable API, with performance, accessibility and usability measured for each form factor. Until then retain current web panel and CLI; do not rewrite core around interface.

::: details Licenses and monetization
Separation chosen: core, agents, panel and built-in modules AGPL-3.0-only; SDK, protocol and minimal examples Apache-2.0; text docs CC BY-SA 4.0. Name and logo have a separate use policy. [Exact boundaries](https://github.com/k0dax09/stratum/blob/main/LICENSES.md).

Validate demand first for deployment and maintenance. Paid modules and server image can be discussed after pilot. A separate process alone does not resolve licensing.
:::

Do not build a universal “1C for administration” or attempt to replace all of Ansible.

[Rollout plan](/en/rollout) · [Test record](/en/prototype) · [Current status](/en/guide/status)

<style>
.roadmap-page .vp-doc li:has(> input[type="checkbox"]),
.roadmap-page .vp-doc li:has(> p > input[type="checkbox"]) {
  list-style: none;
}
.roadmap-page .vp-doc li input[type="checkbox"] {
  margin-inline-end: 0.35em;
  accent-color: var(--vp-c-brand-1);
}
</style>

## Local alpha candidate: separate gates

- [x] Local HTTPS/SQLite: signed lease profile2 and root verifier with synthetic callbacks; private separate key/epoch/clock pin; no production helper.
- [x] Local two-agent signed module import/install, queue/reconnect with retained enrollment and exact audit; external execution correctly denied in constrained environment.
- [x] Inactive SQLite v0/v1 staging, isolated restore rehearsal (original DB unchanged), group read-only reconciliation and anonymized support-export.
- [x] Exact commit/artifact pin workflow and synthetic manifest/package/root policy format checks without QEMU launch.
- [x] Offline author `check` without key/write, optional exact unsigned-release pin when signing; previous-receipt CLI plan and explicit complete roster pin for assignment. Two separate standard agents on local Debian/HTTPS/SQLite performed install/update/rollback/remove/restore; after new enrollment exact idempotent replay preserved, new assignments with stale roster denied without writes. Native ALT/PG acceptance remains open.
- [ ] Repeat actual native ALT p11 candidate acceptance: signed single-file module import and sandbox report in three independent VMs.
- [ ] Repeat actual native ALT p11/PG18 acceptance of signed service profile2, no-NIC inert service and receipt loss.
- [ ] Actual school fleet, production rollback/provider and safely considered fence recovery.

[Local build and verification procedure](/en/guide/alpha-candidate). Cloud environment does not prove live PG or positive bubblewrap; do not consider current candidate ready for deployment until both native PASS results.
