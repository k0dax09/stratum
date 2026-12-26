# API

The current HTTP API is intended for local core verification and may change. Server supports HTTPS. HTTP mode is limited to loopback and ordinary demonstration tasks. Signed module/script routes (including catalog and artifacts), and managed-task assignment, claim and report require actual HTTPS. HTTP requests do not receive managed tasks even through common `/v1/tasks` or agent claim; pending task remains queued. Full route list, roles and call examples are in the [core README (Russian)](/guide/core.md#http-api).

In a device card, `last_seen_at` is the persisted heartbeat, not the exact time of every empty poll. Server coalesces idle writes in a 10-second window. Lease issue and accepted reports retain exact server time.

Access is separated into administrator, group operator/observer and individual device key. A task requires an idempotency key. Action/report model is defined in `core/src/contract.rs`.

Headers with unambiguous semantics must appear exactly once: duplicated `Authorization` (even with same value) is rejected with 401, duplicated `Idempotency-Key` with 400 without assignment creation. Agent claim rejects repeated individual capability header with 400 before lease issue and heartbeat. A single capability value `1` still declares support; absence or different single value does not declare it. With artifact transfer limiter enabled, duplicated `X-Stratum-Artifact-Retry` is denied with 403 without reserving a slot. Proxies and clients must not duplicate these fields. Ordinary single requests, idempotent replay and JSON formats are unchanged.

Module stdin/stdout protocol is separate from HTTP API. Local contracts and Rust/Python/Go SDKs have been verified; stable public HTTP API has not yet been declared. [Module contracts](/en/architecture/modules#local-protocol-v1).

## Task types in the current core

All actions are sent in `POST /v1/tasks` inside the `action` field, with `Idempotency-Key` and group. The server checks role and group membership; the agent checks local rights and parameters. This is a current-behavior reference, not a stable public API commitment.

| Type (`type`) | Action parameters | Local restriction / purpose |
| --- | --- | --- |
| `module_install` | `release`: exact signed release | Admin only, trusted catalog, explicit roster, agent capability, local module.install grant, pinned publisher and integrity |
| `module_replace` | `release`: signed target release; `previous`: exact version and SHA; `restore`: restoration | Admin, catalog check, roster, module.update permission, compatibility and exact prior pin |
| `module_remove` | `id`, `previous`: version and SHA | Admin, roster, `module.remove`, atomic removal |
| `module_status` | `id` | Admin, roster, `module.read`, actual per-device status |
| `module_invoke` | `release`, `input`: typed invocation | Admin, roster, `module.run`, exact installed release and explicit trust |
| `script_run` | `script`: signed script; `input`: typed request | Admin only, separate catalog/key, roster, supported engine, local `script.run` |
| `device_label` | `label` | Demonstration local label, not system configuration change |
| `os_release` | none | `os_release.read`, trusted module |
| `inventory` | none | `inventory.read` |
| `package_check` | `package` | `package.read`, presence and version |
| `package_assess` | `package`, `desired_version` | `package.read`, trusted package-assess module |
| `package_list_check` | `packages`: array of names | `package.read`, match group catalog |
| `package_list_install` | `packages`: array of names | `package.install`, local allowlist; missing packages only, ALT |
| `package_list_install_exact` | `packages`: array of name/version objects | Experimental helper, exact version and signed artifact |
| `package_update_exact` | `update`: name/from_version/version/snapshot_id | Experimental helper and package.update right; exactly one explicit expected_devices, group roster check |
| `package_update_group_exact` | `update`: name/from_version/version/targets (device_id/snapshot_id) | Server group assignment with explicit complete expected_devices; each task receives its own `package_update_exact`, without other devices' receipts |

Lists contain up to eight unique packages. Exact installation/update are not standard production rollback. Examples and rules in [CLI (Russian)](/guide/cli); type source [contract.rs](https://github.com/k0dax09/stratum/blob/main/core/src/contract.rs). Agent report is stored as text; client must check format before interpreting results. Overall status and boundaries [here](/en/guide/status).

## Unified module installation

`GET /v1/modules` admin only: `{"items":[Release...]}`, maximum 64 signed releases from explicitly configured local catalog. Unconfigured returns 503. Supports Linux x86_64, static ELF (up to 8 MiB) and Python 3 (up to 1 MiB), protocol 1, schemas `ping`, `package_assess` and `read_report`. Only `read_report` declares typed read-only permissions. Catalog validates metadata and Ed25519/SHA-256; arbitrary URLs and unsigned executables are not accepted.

Optional AND filters `q`, `id`, `version`, `publisher`, `schema`, `platform`, `capability`. `q` is a nonempty substring up to 128 bytes without control characters or leading/trailing spaces (case insensitive) in signed ID, version, publisher, author, license, schema, platform or permissions. Other fields match exactly; `capability` checks permission membership in signed list. Result remains lexicographically sorted by ID/version, does not automatically choose “latest”. Unknown, repeated or invalid filter returns 400. Unfiltered returns the prior list. Active local catalog releases only, no external catalog requests. Separately enabled signed import below.

### Global release attachment {#module-import-api}

`POST /v1/modules/import` is separate admin-only route, disabled by default. Requires HTTPS and server `STRATUM_CORE_MODULE_IMPORT=1` with preconfigured catalog and publisher policy. Body has two fields:

```json
{"signed_release": {"release": {"id": "probe", "version": "1.0.0"}, "signature": "<Ed25519 hex>"}, "artifact_base64": "<base64 артефакта>"}
```

`release` abbreviated for illustration: send complete signed SDK JSON, not arbitrary metadata. Portable `.stratummod` is the same JSON envelope with canonical padded standard Base64; stock CLI sends preverified file bytes to this route. No separate archive upload API. Maximum artifact 8 MiB (Python 1 MiB according to contract), HTTP body limit 12 MiB for base64. Server rejects unknown/disallowed publisher, invalid signature/SHA-256, different release with occupied ID/version and unsafe files. Response 201 `status: imported`; identical replay 200 `status: already_present`. Success means updated shared catalog, not installation. No group, private key or device assignment in request. Disabled import returns 503; read-only catalog works without this mode. Server reserves one import slot after authentication and opt-in check before reading body: second request gets 409 without JSON parse. Slot remains until server write finishes even if client interrupts started write; retry after first finishes. Rejection before parsing is not recorded in admission error log. Long verification/write outside async workers, readers see prior verified snapshot until atomic new publication. Import logged by server; no group tasks/audit. CLI usage: [release registration (Russian)](/modules/catalog).

### External module registry {#module-registry-api}

Separate experimental administrator HTTPS API, disabled by default. [Configuration and signed static format (Russian)](/modules/catalog#внешнии-подписанныи-реестр-экспериментальныи-v1).

- `GET /v1/module-registry/releases` reads stored verified index, no networking. Response `{registry_id,sequence,generated_at,expires_at,status,releases}`. `status` is `empty` (three sequence/time fields null, releases empty), `fresh` or `expired` (visible for diagnostics, import denied). Optional AND filters `q` (case-insensitive search across ID, version, publisher, title, description and link), `id`, `version`, `publisher` retain snapshot metadata and exact pins. Repeated, unknown or invalid filter 400.
- `POST /v1/module-registry/refresh` without body loads and verifies new signed index from one configured origin; same result shape. Saves only verified fresh index, nothing added to local catalog.
- `POST /v1/module-registry/import-preview` accepts same exact selector but **does not** download package, reserve slot or change state. Returns chosen `entry`, index sequence, `local_release` (or null), `catalog_status`: absent / publisher and artifact SHA-256 match / conflict, `publisher_policy`: declared identity allowed / not allowed / revoked. `historical_version_reserved` describes pinned old version, `import_enabled` reflects configuration. `package_verification: not_checked` always: artifact match does not prove signed-package identity. Expired or changed selection 409; check does not guarantee later import.
- `POST /v1/module-registry/import` receives `{sequence,id,version,package_sha256}` of exact fresh-cache entry. Body max 2048 bytes. Also needs separate `STRATUM_CORE_MODULE_IMPORT=1` and local publisher trust. Returns existing import receipt (201 imported / 200 already_present). Signed registry metadata does not install or execute modules.

All routes admin-only; 401/403 authentication/role/HTTPS, 503 disabled/cache unavailable, 409 occupied slot, wrong sequence/selection, expired, future, conflicting or stale index. 502 external HTTPS or cryptographic index/package check failure; 400 incorrect selector or ordinary publisher admission rejection. Freshness determined by local server clock. Refresh failure does not replace previous verified index; on uncertain local-write durability server refuses cache until restart.

`GET /v1/modules/admissions` (admin-only) returns up to 64 existing admission receipts: `{items:[{schema:1,id,version,publisher,sha256,source,admitted_at}]}`, sorted by catalog ID/version. `source` is `local_cli` or `https_admin`; `admitted_at` is UTC Unix seconds from local server clock. Receipt created by server upon atomic release addition, not publisher. Replay does not change it. Older manually placed releases and previously registered without receipts remain available but get no invented timestamp. These are stored successful-addition receipts, **not** all-denial log or cryptographically immutable audit; local admin file deletion, key rotation and revocation not reflected by this collection yet. HTTP import need not be enabled for reading.

`GET /v1/modules/revoked` (admin-only) returns `{items:[...]}` with signed metadata of explicitly file-policy-revoked releases. These entries are absent from active `GET /v1/modules`, cannot be reimported, assigned for install/invoke or downloaded by agents; receipts remain in `/v1/modules/admissions`. Request does not change policy or delete artifacts. Other publishers stay active; corrupted signature remains configuration error even on revoked release.

`GET /v1/modules/trust-history` (admin-only) returns startup-loaded file-policy snapshot: `revision`, `policy_sha256`, `current_file_sha256`, `items` with revision/at/source/reason/from_sha256/to_sha256. No history for single publisher configured via environment (503). Route does not change policy or contain keys. Local application binds current-file hash and canonical reviewed-candidate hash; see [guide (Russian)](/modules/catalog#контролируемое-применение-и-история-фаиловои-политики).

`GET /v1/modules/trust-status?group=GROUP` returns `group`, `server_policy_sha256` (null without file policy) and `items` with device ID, `last_seen_at`, `inventory_received_at`, `status`, `observed_policy_sha256` and `observed_revision`. Admin, same-group operator/viewer; agents and other groups rejected. Ordinary old report without trust field gives `not_reported`, bad format `invalid_report`; matching hash refers to last successfully accepted report, not proof of current policy. [Statuses and limitations (Russian)](/modules/catalog#наблюдение-политики-на-устроиствах).

`GET /v1/modules/update-candidates?group=GROUP&id=MODULE&device=DEVICE` (admin, HTTPS) compares latest fresh exact receipt on selected device to newer verified local releases. `GET /v1/modules/update-overview?group=GROUP&id=MODULE` (admin, HTTPS) uses same check for full group up to 64 devices: exact status counts, `candidate_count` and `highest_candidate` per device. Larger groups 409 before history reads, no partial totals. Both are read-only, do not refresh registry, poll agents or create tasks. [Module catalog (Russian)](/modules/catalog#проверка-доступных-обновлении).

`POST /v1/modules/install-preview` (admin, HTTPS) accepts same exact pin and full roster 1–64 without `Idempotency-Key`. Server checks artifact, current membership and compatibility from last accepted inventory. `checked_at_snapshot` response reserves no action and does not prove local `module.install` right or latest agent header. Actual installation requires separate explicit request.

`POST /v1/modules/install` (admin, HTTPS) accepts `{group,id,version,sha256,expected_devices:[...]}` and `Idempotency-Key`. Exact release and complete roster up to 64 devices frozen in ordinary queue. Agent must previously report `module_install_protocol:1` and x86_64 architecture in inventory. Old agent without `X-Stratum-Module-Install: 1` header does not receive incompatible task. Compatible disconnected agent receives it upon return.

`GET /v1/agent/module-artifacts/{task_id}?attempt=N`: only active agent owning current unexpired exact-install claim. Response application/octet-stream without cache. Foreign agent, attempt, queue before claim, finished task or unavailable release denied. New agent declares `x-stratum-artifact-retry: 1` in claim and download. If network error, interrupted read or temporary HTTP 408/429/502/503/504 occurs before initial install/replace/script execution, agent does not send terminal failed: server leaves active lease and can issue new attempt number after expiry. This may delay retry up to 150 seconds. HTTP 401 terminates continuous process with 77; wrong size or other denials (including 500, also used for catalog-content integrity violations) still fail task. Error after local action begins is not temporary download. Header grants no execution right. If admin enables `STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT`, new assignments requiring download need last compatible report (`artifact_retry_protocol: 1`); claim/download require fresh header. Wait for free slot up to two seconds; saturated limiter returns 503, new agent treats as temporary failure. Admin file check before assignment uses same slots; if it returns 503 repeat same request with original idempotency key. No new batch created on such denial. Ordinary polling and module checks without download are not restricted by this negotiation. Mode disabled by default. Agent separately verifies publisher key, local permission, signature, SHA-256, limit and architecture. Managed module write atomic; exact release replay does not overwrite files. Install does not grant execution.

On claim server additionally checks signed release from each `module_install`, `module_replace` or `module_invoke` against current verified catalog. If missing catalog or exact signature/version no longer present, task moves to `failed` before new claim with reason `module release is no longer trusted by the current server catalog`. Attempt retained without increment, current agent receives 204; subsequent ordinary tasks unblocked. Group audit transactionally records `task.module_not_trusted` with actor `server/catalog`. Denial does not remove admin read/remove commands for installed module. Server does not stop active unexpired claim and accepts correct report; after expiry revoked task not reissued. A failed state after previous claim does not prove agent executed nothing.

`GET /v1/tasks?group=GROUP&batch_id=ID` reads assignment results, up to 200 tasks without truncation to latest five. module_install success includes JSON `{module,version,sha256,installed:true,result}`, where result installed or already_installed. Queue confirmation alone does not mean module installed. Other applied reports are rejected.

## Assignment cancellation before first claim

`POST /v1/batches/{id}/cancel?group=GROUP` (group operator or administrator). Success HTTP 200 and original `batch_id`, `task_ids`. All assignment tasks must remain `queued` with `attempt=0`. Cancellation atomic: state and `batch.cancelled` event recorded in same transaction shared with agent claim. Repeat cancellation returns same receipt; replay of original assignment key creates no new tasks. For v1 schema compatibility canceled unclaimed task has `status=failed`, `attempt=0`, `detail="cancelled before first claim"`. If at least one task has been claimed (even if lease expired or completed), server returns 409 without changes. Other group unavailable. This is not stopping a device process, revoking issued tasks or canceling entire rollout.

## Experimental server rollout registry (schema v2)

Administrator only since one plan covers three groups. Routes require explicit schema upgrade; ordinary v1 returns 503; prior routes continue working.

- `POST /v1/rollouts`: `id` and `plan` with `name`, `from_version`, `version`, stages `test`, `pilot`, `production`. Each stage contains `group` and `targets` (array of `device_id` and `snapshot_id`). Group roster/catalog verified transactionally. Groups/devices/receipts do not overlap stages. Up to 200 devices per stage.
- `GET /v1/rollouts` (admin, v2+): bounded list up to 50 summaries `items` with id, package, from_version, target_version, phase, reason, created_at, stopped_at. Sort by created_at DESC and id ASC. If another page, `next={before_at,before_id}`; pass both fields as query parameters. `next=null` means end. Full device lists not duplicated, use detail API. No writes or task dispatch.
- `GET /v1/rollouts/{id}`: canonical immutable plan, `phase`, `reason`, `created_at`, `stopped_at`. Replay creation with same plan returns 200, changed plan 409.
- `POST /v1/rollouts/{id}/stop`: body `{"reason":"..."}`. Terminal `stopped` state persists in DB; replay does not change reason/time. Enrollment/stop audited in each group.

v2 registry alone assigns no tasks. In explicit separate v3 schema the first server stage is available, in v4 also pilot and production:

- `POST /v1/rollouts/{id}/stages/test/submit`: body `{"approve":"test"}`. Checks plan open, every expected device in group and seen within last 120 seconds, matching catalog. Action built **only** from stored plan. Assignment, tasks, stage linkage and audit created in one transaction. Replay no duplicate tasks.
- `GET /v1/rollouts/{id}/stages/test`: saved `batch_id`, `task_ids`, including after stop/restart.
- Stop v3 cancels unclaimed tasks of this rollout; already issued operations are not considered canceled. Valid report still accepted, expired issued task in stopped plan not reissued and blocks that device queue until explicit recovery. Independent tasks through `POST /v1/tasks`/old rollout are not part of server plan.

Schema v4 exposes analogous `POST /v1/rollouts/{id}/stages/pilot/submit` and `POST /v1/rollouts/{id}/stages/production/submit`, with appropriate `{"approve":"pilot"}` / `{"approve":"production"}`, and GET receipts for each stage. Historical successful update is insufficient: server transaction verifies previous task, action/roster, actual exact version, heartbeat and catalog, then creates new read-only check for every required predecessor.

HTTP 202 `{"state":"awaiting_fresh_checks","probes":[...]}` means next stage not assigned. Repeating same explicit submit verifies stored receipts; each probe includes `prior_stage`, `batch_id`, `task_ids`, `created_at`. Stale (>120 seconds) probe prevents progression; next submit creates new one. Version mismatch or erroneous result is 409; new probe after expiry can confirm corrected state. Production requires fresh confirmation of **both** test and pilot. Server never opens next stage itself. Stop also stops reissue of read-only probes and does not accept their late results; this is not proof of stopping prior issued update.

[Enable v2–v6 (Russian)](/guide/core#rollout-registry-v2).

### Recovery state of stopped rollout

`GET /v1/rollouts/{id}/recovery` (administrator, schema v3–v6) reads stopped plan state. Returns `id`, `phase` and `tasks`: exact package/from_version/version, device, group, stage, snapshot_id, task_id, status, attempt, lease_until and `disposition`. Request verifies stored action and complete receipt makeup. Does not change tasks/plan.

- `not_issued`: canceled before first claim.
- `issued_live`: active claim; operation may continue.
- `uncertain_fenced`: previously claimed task without active lease; reissue blocked until confirmed recovery.
- `reported_applied` / `reported_failed`: historical report, not recovery proof.

No new assignments/fence release through this API.

### Recovery provider public key

`PUT /v1/devices/{id}/recovery-key` administrator only and explicit v5–v6. Body: `{"public_key":"<64 lowercase Ed25519 hex characters>" }` (32 bytes, nonzero key). Response `device`, `public_key`, `registered_at` (Unix seconds). First binding 201; identical replay 200 with original timestamp. Replacement or reuse on another device 409, missing device 404, no active agent key 409, operator/agent 403, before v5 503. Record and `recovery.key_registered` audit in one transaction; secret key not transmitted. Fence release not available. Experimental binding, not production provider.

### Issue one-time challenge

`POST /v1/rollouts/{id}/recovery/challenges` (admin, v5–v6) receives only `{"task_id":42}`. Inside transaction server extracts exact previously issued uncertain task from stopped plan, checks bound key and active agent, returns rollout_id, task_id, attempt, device, package, from_version, target_version, snapshot_id, nonce (64 hex), issued_at and expires_at (Unix seconds, duration 300 seconds). 201 new challenge; 200 exact still-active replay. After expiry new nonce. 409 open plan, active or completed operation, missing key/active agent, or proof already recorded; 404 missing rollout/task, 403 not admin, 503 before v5. `recovery.challenge_issued` audit atomic. Issuing challenge alone does not accept signature or release fence.

### Verify signed recovery proof

`POST /v1/agent/recovery-proofs` (active agent of correct device, v5–v6) accepts JSON via HTTPS only with `challenge`, `observation` and `signature` (Ed25519 128 hex characters). Verify signature over domain `STRATUM-RECOVERY-PROOF-V1\0` and canonical structured-contract JSON array `[challenge, observation]`. Requires exact stored current-challenge nonce, still-uncertain stopped task, unchanged attempt/device/snapshot binding, active agent key and bound provider key. Incorrectly signed and semantically invalid observations rejected. Success 201 returns `nonce`, `task_id`, `attempt`, `accepted_at`, `fence_cleared:false`. Proof replay 409; missing challenge 404, different agent 403, expired challenge 409. `recovery.proof_verified` audit atomic. Proof authorizes no new execution: experimental v6 adds connected-agent fresh check, but actual Btrfs provider still needs standard integration and separate administrator decision.

### Fresh health check after recovery (v6 experiment)

`POST /v1/rollouts/{id}/recovery/health-challenges` administrator only in explicitly enabled v6. Input `{"task_id":42}`. CLI `stratumctl rollout-health-challenge r1 42`. Server rechecks previous accepted signed proof, current uncertain attempt of stopped plan and sole active enrollment; binds current credential opaquely without returning it. New challenge valid 120 seconds by DB clock (201); repeat returns same active challenge (200); issuance forbidden once health proof accepted (409).

`POST /v1/agent/recovery-health-proofs` requires actual HTTPS and active agent of correct device with same enrollment as issue. Body `{"challenge":...,"observation":...,"signature":...}` signed over independent Ed25519 domain `STRATUM-RECOVERY-HEALTH-V1` + NUL + JSON array `[challenge,observation]` in Rust codec field order. Observation matches previous verified restored root and RPM except permissible new boot ID. Replay, binding violations and expiry denied. 201 returns `ProofReceipt` with fresh challenge nonce and `fence_cleared:false`. Standard one-shot submission of presigned JSON: `stratum-core agent-recovery-health-proof-submit` (stdin, separate grant `STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT=recovery.health.proof.submit`, verified HTTPS CA). Agent does not generate signature or observe root; no automatic provider. Experimental API, not automatic rollback or authorization for new tasks.

### Read stored proof

`GET /v1/rollouts/{id}/recovery/proofs/{task_id}` (admin, v5–v6) returns JSON `receipt` with original nonce/task_id/attempt/accepted_at and `fence_cleared:false`, device, package, snapshot_id, restored_version, restored_uuid, boot_id and current disposition. Server rechecks stored signature against key pinned at acceptance and exact stopped task/challenge; corrupted data is not returned as verified. No signature/private key in response. 404 absent task/proof, 403 nonadmin, 503 before v5. Read-only, no fence release.

## Draft panel contract

[OpenAPI 3.1: registry, task queue, audit and key lifecycle](/api/admin-draft.openapi.json).
The draft describes 18 current operations: groups, devices, operator registration, invitations, key revocation/reissue, enrollment, package catalog, assignment/task reads, unclaimed cancellation, event log and agent claim/report. Common assignment contract lists all 16 typed actions including managed modules and scripts. It grants no extra rights: server checks exact group roster, role, TLS, compatibility and local permission. Rollout/recovery in separate draft below. Claim/report contract describes lease/attempt, fresh compatibility headers, conditional HTTPS, exact report replay without duplicate audit and foreign attempt denial. Task result remains string and last inventory an observation, not proof of current state. Stock agent limits claim JSON response to 32 KiB (including whitespace), verifies declared size and actual bytes read before parsing and executing task. Limit exceeded, corrupted JSON, ID/attempt ≤0 or negative lease time rejected before execution and no terminal report; server lease remains active. Agent local clock is not compared to lease time. This is not separate artifact-download limit.
Regenerate JSON with `python3 tools/generate-admin-api.py` after updating module draft. `python3 tools/check-admin-api.py --require-jsonschema` verifies routes, roles, types and examples. Actual local HTTPS scenario checks responses of all 18 operations: real inventory, synthetic claim/report and cancellation without package installation. One Linux host, not new distributed ALT p11 verification.

[OpenAPI 3.1: signed modules and separate automation scripts](/api/modules-draft.openapi.json).
Second draft describes 18 current operations: global catalog/search, receipts/trust, exact release attachment, lifecycle, invocation, separate Bash/Lua scripts, results and artifact delivery to agent. Exact DTOs, filters, roles, HTTPS, idempotency keys and optional service observations. Example schemas use placeholder IDs and hashes, not actual keys/signatures. Regenerate JSON via `python3 tools/generate-module-api.py` after schema changes. Machine check `python3 tools/check-module-api.py --require-jsonschema` verifies routes, DTO fields, references and examples; interface draft, not stability guarantee or substitute for server authorization.

[OpenAPI 3.1: experimental rollout and recovery proof](/api/rollout-draft.openapi.json).
Third draft describes 11 operations: create/list immutable plans, stage approval, fresh observation checks (202), stop, task classification, provider key, challenge and signature verification. v2–v6 constraints and no fence release explicit. Actual local HTTPS scenario uses disposable SQLite only, synthetic reports and artificially expired lease: verifies all 11 routes, Ed25519 signature and retained `fence_cleared: false`. No RPM, Btrfs, actual updates/recovery performed. Proof submission requires actual HTTPS even on local address: server denies plain HTTP before body read and stock agent uses configured trusted CA. Other demo routes remain available on numeric loopback.
Generate `python3 tools/generate-rollout-api.py`; verify `python3 tools/check-rollout-api.py --require-jsonschema`.

## Automation scripts {#script-api}

`GET /v1/scripts` (admin) returns `{ "items": [...] }` with separate signed-source list. `POST /v1/scripts/run` (admin, `Idempotency-Key`) takes `group`, complete explicit `expected_devices` (1–64), `id`, `version`, `sha256` and `input`. Input `{"kind":"ping"}` or `{"kind":"package_assess","package":"bash","desired_version":"5.2.37-alt1"}` according to source schema. Wrong SHA, group roster, incompatible agent or missing catalog rejected. `script_run_protocol:1` and appropriate engine in previous inventory required. Claim only agent declaring `X-Stratum-Script-Run:1`; module installation support is not a substitute. `GET /v1/agent/script-artifacts/{task_id}?attempt=N` sends catalog-signed bytes only to current valid lease owner. Report contains exact `script`, `version`, `sha256` and typed `result`; server rejects mismatched report. Replay uses previous idempotency key. Local scripts not persisted as modules.

## Module lifecycle management {#module-lifecycle-api}

`POST /v1/modules/replace` (admin, `Idempotency-Key`) takes target release `id`, `version`, `sha256`, prior `previous:{version,sha256}`, `restore` (boolean), `group`, `expected_devices`. Ordinary replacement (`restore:false`) requires exact installed prior release; new version cannot duplicate old version with altered content. Rollback is replacement to previously signed release. `restore:true` requires exact removal marker. `POST /v1/modules/remove` accepts only `id`, `previous`, group and roster. Removal leaves signed nonexecutable marker, no fallback to arbitrary local module. Replacement atomic Linux directory exchange, rejected if unsupported. Replacement will not start while shared execution lock exists. Agent reports prior and target pin without automatic rollback.

`POST /v1/modules/status` accepts `id`, group and roster, returns assignment to read actual state `missing`, `installed` or `removed`. `POST /v1/modules/invoke` accepts exact `id`, `version`, `sha256`, group, roster and typed `input` (`ping` or `package_assess`). Target must be installed and separately trusted on agent; no download during invocation. Every operation requires separate local permission. Old agents do not receive these tasks: need `module_lifecycle_protocol:1` in inventory and `X-Stratum-Module-Lifecycle:1` in claim. Read results via ordinary `/v1/tasks?group=...&batch_id=...`.

### Invoke module with permitted observations

`input` for signed `read_report` schema: `{"kind":"read_report","inventory":true,"os_release":false,"packages":["bash"]}`. Optional `services` field: one to four unique simple `.service` names e.g. `["sshd.service"]`; omitted in old requests (explicit empty list/null invalid). At least one observation, maximum four unique packages, every requested right must be in signed release. Services need `service.read`. Server checks `module_read_report_protocol:1` in inventory, agent declares `X-Stratum-Module-Read-Report:1` at claim. For release declaring `service.read`, server additionally requires `module_service_report_protocol:1` and fresh `X-Stratum-Module-Service-Report:1` for install, replace, restore and invoke even if specific invocation only requests old fields. Agent on supported systemd host advertises new capability; old agents do not receive new releases. Local capability policy and separate host rights checked before readings; explicit `STRATUM_CORE_SERVICE_GRANT=service.read` required, no service start/stop permission. `result.kind` equals `read_report`, `result.report` includes ID, protocol/schema, status, summary, metrics and labels. Server checks exact pin, ID and strict bounded report format. Read-only contract, not privileged system action.

Original three drafts cover basic operation groups; additional fourth covers experimental one-shot operations and reconciliation fence index. Common task GET in router appears in two documents with same role and transport condition. `python3 tools/check-api-coverage.py` rejects omitted routes and inconsistent shared operation description. This is route/format coverage, not declaring stable API or all-platform readiness.

[API versions and change check](/en/api/versioning).

### Experimental service control (v7)

Separate opt-in HTTPS transport, not generic Action. `POST /v1/service-operations/epoch` (admin, no body), `POST /v1/service-operations` (admin, exact request), `GET /v1/service-operations/{id}` (admin), `POST /v1/agent/service-operations/{id}/claim` (agent, epoch), `POST /v1/agent/service-operations/receipt` (agent, exact receipt). Claim 200 once, 204 on repeat, uncertainty retained; stock agent does not execute requests automatically; separate explicit lab-only command below.

[OpenAPI 3.1: experimental one-shot service operations](/api/service-operations-draft.openapi.json). Details: [service-control boundary (Russian)](/architecture/service-control).

Claim assignment includes `device` and `group`, pinned by authenticated server for exact request. Strict local check and one-shot transport described in [experiment (Russian)](/architecture/service-control#штатныи-агент-явныи-локальныи-эксперимент).

Signed profile 2 additionally returns `authorization` in single claim: canonical Ed25519 lease with exact scope, clock and immutable V7 issue. [Signed lease boundary](/en/architecture/service-lease). No live native acceptance/production deployment.

### Reconciliation fence index

`GET /v1/reconciliation/fences?group=lab&source=service|rollout` (HTTPS, group-reader, optional `device` and `after`) is common typed read-only interface for two separate mechanisms. DTOs/error codes in [fourth OpenAPI draft](/api/service-operations-draft.openapi.json). Maximum 50 items and last-issued-ID cursor, `supported:false` if corresponding schema version absent. Current contract version covers 60 distinct HTTP operations in four drafts. Source and group required; no automatic activation/fence release, result creation or reissue. See [CLI (Russian)](/guide/cli#незавершенные-операции-и-блокировки).
