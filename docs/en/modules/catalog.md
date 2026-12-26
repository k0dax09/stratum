# Modules and catalog

A module is a separate program with a signed contract and local permissions. The catalog stores releases; adding a file does not install the module on devices.

**Choose the task:**

- **Use existing modules:** [disk capacity](#capacity-report), [services](#service-health), [packages](#package-checklist), [maintenance readiness](#maintenance-readiness), [target platform](#alt-platform-report).
- **Attach your own release:** [sign and import](#attach-a-custom-release-to-the-shared-catalog); [find a GitHub candidate](#find-candidates-on-github) or [configure an external registry](#external-signed-registry-experimental-v1).
- **Install on a group:** [local search](#local-catalog-search) → [assignment preview](#installation-preview-no-assignment) → [installation](#first-working-installation-scenario).
- **Update or remove:** [observations and receipts](#latest-lifecycle-observation), [available versions](#check-available-updates), [verified roster](#verified-roster-for-lifecycle).
- **Change trust:** [candidate plan](#verify-trust-policy-change-without-applying), [revocation](#explicit-module-revocation), [rotation](#rotation-with-exact-historic-pins), [controlled apply](#controlled-application-and-file-policy-history). Never trust a module automatically from a search result.
- **Investigate import failure:** [error journal](#durable-online-import-error-journal).

## Module catalogs

Official and public catalogs plus internal organization catalog are planned. Public catalog is intended for open-source modules. An organization can host its internal modules itself.

Module card should show author, version, license, compatibility and requested permissions. Checking package provenance, updates and maintenance workflow need design. Catalog presence does not waive permission checks and process limits.

Stratum core and built-in modules use [GNU AGPL version 3](https://github.com/k0dax09/stratum/blob/main/LICENSE); SDK and minimal examples in `sdk/` use [Apache-2.0](https://github.com/k0dax09/stratum/blob/main/sdk/LICENSE). Third-party publication rules defined separately. Public marketplace and remote publication not implemented. First locally curated catalog verified with unified CLI/API installation. Replacement, explicit rollback, removal, restoration, actual status and exact-release invocation use same queue and independent permissions; multiple explicitly bound publishers verified separately. Public catalog publication and distributed policy delivery remain later stages; local key rotation supports exact historic pins and explicit transition history.

### Local catalog search

```sh
stratumctl modules
stratumctl module-search --query assess --platform linux-x86_64-static
stratumctl module-search --schema read_report --capability inventory.read
stratumctl module-search --id package-assess --version 1.0.0
```

Search uses same global local catalog through `GET /v1/modules`. Filters combined as AND; free-text search examines signed metadata only; others exact. Revoked releases excluded. Result includes concrete versions and SHA-256, does not auto-select latest or change installations. None of these requests contact external marketplace.

<ArchitectureDiagram kind="modules" />

## First working installation scenario

Administrator places signed static Go/Rust release or Python release for a prepared profile into trusted server catalog. Client sees id, version, publisher, license, compatibility, SHA-256 and permissions. Delivery through ordinary Stratum queue to selected compatible group, with pinned publisher key and local module.install check. Cannot execute until explicitly locally trusted; Bubblewrap verifies already installed module.

```sh
stratumctl modules
stratumctl module-install classroom install-01 package-assess 1.0.0
stratumctl module-results classroom 42
```

Batch ID in last command comes from actual response. Local panel support uses same API, not separate installer. Not published. [API contract](/en/api/#unified-module-installation).

## Disk usage check: capacity-report {#capacity-report}

Separate Rust module `modules/capacity-report/` v0.1.0 in sources. Uses existing `read_report` schema, only `inventory.read`, no filesystem access itself. Returns logical CPU count, total RAM and root filesystem capacity in MiB, available space in MiB and basis points (100 = 1%), and architecture. Not measurement of free RAM, CPU load or every mounted disk.

`critical` available space ≤5%, `warning` >5% but ≤10%, `ok` >10%. Informational only; module removes, installs and changes nothing. Missing inventory fails invocation.

Build and local signing from repository root (existing local Ed25519 publisher key outside project required):

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  -p stratum-capacity-report --release --target x86_64-unknown-linux-gnu
artifact="$PWD/core/target/x86_64-unknown-linux-gnu/release/stratum-capacity-report"
python3 sdk/stratum_module.py check --directory modules/capacity-report --artifact "$artifact"
python3 sdk/stratum_module.py pack --directory modules/capacity-report \
  --artifact "$artifact" --key "$PUBLISHER_KEY" --output /absolute/staging/capacity-report-0.1.0.stratummod
```

Verify SHA-256 and package signature, then explicitly import via admin action. Publisher `stratum-local` in manifest is sample local ID; key not automatically trusted. After trusted installation on test group and explicit `module.install`, `module.run`, `inventory.read` grants and local module policy, invoke:

```sh
stratumctl module-report classroom capacity-01 capacity-report 0.1.0 "$ARTIFACT_SHA256" --inventory
```

Hash from installed verified release, not filename. Existing group assignment and receipt rules apply. Signed release not publicly distributed; real agent suitability verified on target lab. Offline build/signature test: `python3 tests/integration/capacity-module.py --artifact "$artifact"` (built debug stratum-core needed for inspector).

## Service-state check: service-health {#service-health}

Separate Rust module `modules/service-health/` v0.1.0 uses `read_report`, only `service.read`. Receives agent observations of one to four **explicitly selected** systemd services. No own systemctl/D-Bus/network request or service mutation.

| Observation state | Report status |
| --- | --- |
| All active | `ok` |
| Inactive, unknown or read errors present | `warning` |
| Missing or failed services present | `critical` |

Most severe status if simultaneous problems. Seven metrics: requested count and counts of `active`, `inactive`, `failed`, `missing`, `unknown`, `query_error`. Assessment of expected-active services, not their application functionality. For exact individual diagnosis request one service; long names not repeated in 512-byte-bounded response. Request without services or unrelated observations rejected.

Build/sign as for capacity-report:

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  -p stratum-service-health --release --target x86_64-unknown-linux-gnu
artifact="$PWD/core/target/x86_64-unknown-linux-gnu/release/stratum-service-health"
python3 sdk/stratum_module.py check --directory modules/service-health --artifact "$artifact"
python3 sdk/stratum_module.py pack --directory modules/service-health \
  --artifact "$artifact" --key "$PUBLISHER_KEY" --output /absolute/staging/service-health-0.1.0.stratummod
```

After explicit publisher trust, installation and local `module.run`, `service.read` rights and matching ID policy:

```sh
stratumctl module-report classroom services-01 service-health 0.1.0 "$ARTIFACT_SHA256" --service sshd.service
```

Use existing service names of target system. Agent currently supports systemd observation, not runit; unsupported-machine invocation must not be falsely reported successful. No auto restart. Offline contract/signature checked with `python3 tests/integration/service-health-module.py --artifact "$artifact"`. Public release and full ALT p11 acceptance not done.

## Installed software checklist: package-checklist {#package-checklist}

Separate Rust module v0.1.0 uses existing `read_report` contract and only `package.read`. Administrator selects one to four required classroom programs. Module distinguishes found, missing and unchecked-on-error packages; no direct package manager access or installation.

| Result | Status |
| --- | --- |
| All selected packages installed | `ok` |
| None missing but read errors present | `warning` |
| At least one package missing | `critical` |

Four metrics: `requested`, `installed`, `missing`, `query_error`. Labels `package_1`…`package_4` contain each state in task package-list order. Names stay in task, not repeated in 512-byte response. Required-version match not checked: separate package-assess handles that.

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  -p stratum-package-checklist --release --target x86_64-unknown-linux-gnu
artifact="$PWD/core/target/x86_64-unknown-linux-gnu/release/stratum-package-checklist"
python3 sdk/stratum_module.py check --directory modules/package-checklist --artifact "$artifact"
python3 sdk/stratum_module.py pack --directory modules/package-checklist \
  --artifact "$artifact" --key "$PUBLISHER_KEY" --output /absolute/staging/package-checklist-0.1.0.stratummod
```

After signature verification, explicit publisher trust, module installation and local `module.run`, `package.read` grants and ID policy:

```sh
stratumctl module-report classroom packages-01 package-checklist 0.1.0 "$ARTIFACT_SHA256" --package bash --package coreutils
```

Informational result, no automatic installation/update. Offline signed artifact verification `python3 tests/integration/package-checklist-module.py --artifact "$artifact"`. Native ALT p11 acceptance and public release not done.

## Maintenance readiness summary: maintenance-readiness {#maintenance-readiness}

`modules/maintenance-readiness/` v0.1.0 combines three explicitly requested observations in one `read_report`: root filesystem free space, presence of 1–4 named packages and state of 1–4 named systemd services. All three sets required; partial request not success. Agent performs reads; module receives no commands or host access.

- `critical`: free ≤5%, missing package, missing or failed service.
- `warning`: free ≤10%, package check error, service inactive or unconfirmed (if no critical sign).
- `ok`: listed problems absent from requested observations.

Seven metrics: `root_available_bp` (hundredths of percent), `packages_requested`, `packages_missing`, `packages_unknown`, `services_requested`, `services_bad`, `services_uncertain`. Summary within 512 bytes, not verification of required versions, backup, installation transaction or update safety guarantee. No rights or new tasks granted automatically.

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  -p stratum-maintenance-readiness --release --target x86_64-unknown-linux-gnu
artifact="$PWD/core/target/x86_64-unknown-linux-gnu/release/stratum-maintenance-readiness"
python3 sdk/stratum_module.py check --directory modules/maintenance-readiness --artifact "$artifact"
python3 sdk/stratum_module.py pack --directory modules/maintenance-readiness \
  --artifact "$artifact" --key "$PUBLISHER_KEY" --output /absolute/staging/maintenance-readiness-0.1.0.stratummod
```

After explicit signature checking, installation and local grants `module.run`, `inventory.read`, `package.read`, `service.read` and ID policy:

```sh
stratumctl module-report classroom readiness-01 maintenance-readiness 0.1.0 "$ARTIFACT_SHA256" --inventory --package bash --service sshd.service
```

Offline exact signed static artifact check: `python3 tests/integration/maintenance-readiness-module.py --artifact "$artifact"`. Actual ALT p11 sandbox execution and public release not yet verified.

## Target platform check: alt-platform-report {#alt-platform-report}

`modules/alt-platform-report/` v0.1.0 compares **only agent-provided** inventory and `os_release` with baseline ALT 11 x86_64. Both observations required; no packages/services requested.

- `ok`: `ID=altlinux`, architecture `x86_64`, canonical numeric `VERSION_ID` 11, 11.x or 11.x.y.
- `warning`: OS and architecture match but version not confirmed.
- `critical`: OS or architecture diverges from baseline.

Metrics `os_match`, `arch_match`, `version_match`, `baseline_match` 0/1. Labels show observed OS, arch and short version (up to 16 bytes if within bounded report budget). Match **does not confirm p11 branch, repository, support, package actions or native acceptance**.

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  -p stratum-alt-platform-report --release --target x86_64-unknown-linux-gnu
artifact="$PWD/core/target/x86_64-unknown-linux-gnu/release/stratum-alt-platform-report"
python3 sdk/stratum_module.py check --directory modules/alt-platform-report --artifact "$artifact"
python3 sdk/stratum_module.py pack --directory modules/alt-platform-report \
  --artifact "$artifact" --key "$PUBLISHER_KEY" --output /absolute/staging/alt-platform-report-0.1.0.stratummod
```

After explicit publisher trust, installing and local `module.run`, `inventory.read`, `os_release.read` rights and ID policy:

```sh
stratumctl module-report classroom platform-01 alt-platform-report 0.1.0 "$ARTIFACT_SHA256" --inventory --os-release
```

Signing and offline verification: `python3 tests/integration/alt-platform-module.py --artifact "$artifact"`. Module changes nothing; public release and native acceptance not done.

## Planned official modules

- Device management and enrollment screen.
- Software inventory and shared version catalog.
- Software updates with per-device results.
- Availability, CPU, RAM and disk monitoring.
- DNS, firewall and local-group policies.
- File checking, potentially incorporating work from the `antivirus` project.

Official panel and core capabilities are envisaged in the installation kit. Wizard may propose recommended modules with descriptions and selection. Exact MVP composition not approved yet.

## Module concepts {#module-concepts}

Current core has tested external [Linux version collection module](/en/architecture/modules#os-release-contract). Below are proposed applications of shared queue, groups and audit.

| Direction | Example modules and scripts |
| --- | --- |
| Inventory and operation | Hardware/software-version registry, computer availability, disk space warnings, fleet-status report. |
| Updates | Install software from approved repositories, pilot updates, verify launches after installation, rollback if package supports it. |
| Configuration and access | Apply organization DNS/firewall/local-group policies, prepare new workstation. |
| Files and peripherals | Connect network shares with user-group permissions, assign printers by classroom/department, connect internal services. |
| Security | USB inventory/admission rules, verify storage content and selected files, report results. |
| Integrations | Send events to ticket system, connect company account directory, separate organization-specific workflow interface. |

A school organization could combine updates, printers and network shares. For example, a “3D modeling” group receives course tasks and models. Files stay on file server checking user rights. Stratum device groups define where resource attachment is assigned.

Organizations can build internal modules for their workflows. New operations need contract, inputs, permissions and result verification. Official and public module catalogs planned. A concept listed here does not mean module ready.

## Separate automation scripts

Bash and Lua 5.4 are not installable modules. Script author describes seven metadata fields in TOML and signs source artifact with separate `sdk/pack_script.py` packager. Script catalog under `ID/VERSION/{script.json,script}`. Packager does not execute/publish scripts. Server verifies signature, exact SHA-256 and compatibility; agent rechecks, requires `script.run`, local ID list and temporary mode-0700 directory. Source deleted after execution; no module installation. [API contract](/en/api/#script-api).

## Attach a custom release to the shared catalog

Catalog shared by server, not bound to device groups. Managed module/script routes, assignment, claim and reports only via HTTPS including loopback. Publishing a signed release to catalog **creates no task, installs and executes no module**. Group appears only during delivery or invocation of already trusted release.

Author packages module in separate staging directory via [SDK](/en/architecture/modules). Administrator trusts publisher public key and specific module ID beforehand via policy below. Private key not sent to server. Staging structure `ID/VERSION/{release.json,module}`. After catalog/trust setup, use same catalog environment as server:

```sh
stratum-core catalog-import /absolute/staging/catalog/probe/1.0.0
# Только после просмотра плана:
stratum-core catalog-import --apply /absolute/staging/catalog/probe/1.0.0
```

Without `--apply` command verifies signature, size, content and existing catalog, shows plan only. Apply atomically adds new ID/version under configured directory. Identical replay allowed; another signed artifact with same ID/version never overwrites original. Catalog limited to 64 releases. Appropriate local protected-catalog and parent-directory write permissions needed (for staging on same filesystem). Service without write access remains read-only. With CLI attachment running server reloads catalog after controlled restart; CLI status does not prove current running-process state.

Trusted admin HTTPS attachment has separate **disabled-by-default** mode `STRATUM_CORE_MODULE_IMPORT=1`. Requires HTTPS, configured catalog, preapproved trust policy and process write access; do not extend access to arbitrary directories or enable on unprotected server. `POST /v1/modules/import` verifies signed metadata/artifact, atomically publishes release and reloads common catalog. Accepts no group, publisher key or download URL. Server admin only. [API contract](/en/api/#module-import-api). Local UI availability depends on server mode. Remote CLI uses same API:

```sh
stratumctl module-import /absolute/staging/probe-1.0.0.stratummod
# Совместимый вариант:
stratumctl module-import /absolute/staging/catalog/probe/1.0.0
stratumctl modules
```

For new author project interactive SDK CLI `python3 sdk/stratum_module.py init` (from module directory); `init --non-interactive` for scripting/CI, `init --manifest-only` for existing sources. Separate `registry-card.toml` contains title, description and source link; excluded from V1 publisher signature. Before signing `check --artifact build/module` (or explicit `check --build-python`) verifies edited metadata, artifact and separate card without key, write or code execution. Returns exact permissions, artifact SHA-256 and `unsigned_release_sha256` of canonical unsigned V1 bytes. `pack --key /outside/project/key.pem --expected-unsigned-release-sha256 "$REVIEWED_UNSIGNED_RELEASE_SHA256"` can pin this: modified artifact or signing metadata denied before key read. Card outside pin; signature and server admission checked separately. Ordinary `pack` without pin also creates one signed reviewed artifact without sending; `--build-python` explicitly assembles Python SDK and `main.py` in memory without execution. Successful packaging JSON includes exact saved file's `package_sha256` and `package_size`; store pin for independent verification of downloaded file before registry inclusion. Not proof of publication, admission or installation. [SDK](/en/architecture/modules).

Create `.stratummod` through SDK `pack_release.py --package FILE.stratummod`. Same UTF-8 JSON envelope `signed_release` and `artifact_base64`, not archive/path extraction. File limit 12 MiB, artifact 8 MiB (Python 1 MiB). Stock client `stratum-core` (PATH or `STRATUM_CORE_BIN`) checks exact shape, canonical Base64, size and SHA-256; CLI sends only prechecked bytes. Invalid signature rejected by existing server trust; private key not in package. Local offline `catalog-import` still accepts staging directory, not package file.

**Offline check before import:**

```sh
stratumctl module-package-inspect probe.stratummod
stratumctl module-package-inspect probe.stratummod \
  --publisher lab --public-key "$TRUSTED_PUBLISHER_PUBLIC_KEY"
```

First prints readable JSON: `package_size`, exact file `package_sha256`, `release` (ID, version, publisher, license, schema, platform, artifact size/SHA-256 and capability). Verifies shape and artifact hash, **not signature** (`signature_verification: not_checked`); metadata merely claimed by package. Second additionally verifies Ed25519 signature against explicitly selected publisher and 64-character lowerhex public key obtained independently via trusted channel (example variable contains public, not secret key). Success `verified_against_supplied_key`, always `publisher_policy: not_checked`: file verification does not confirm actual server admission policy.

Wrong key, mismatched publisher/signature/hash, malformed format, excessive size or unsafe path return nonzero; metadata not printed on error. No source/binary, Base64, raw signature or key printed. No URL/token, network, import, installation, execution or catalog mutation. `module-package-envelope` stays internal transport helper, not metadata inspector. Legacy staging directory remains for `catalog-import`.

This is explicit addition, not dry run. Administrator permission, explicit import activation and free slot verified before parsing large body. Only one active server import (from body read through completed write); competing request immediately 409 without JSON parse. Readers do not block. Disconnect before write releases slot; begun server write retains slot until completion. HTTPS attachment with configured administrator key/CA. CLI does not pass artifact or authorization key as process arguments. On successful import running server sees release immediately, no restart.

### Find candidates on GitHub

Public repositories with topic `stratum-modules` may be discovered via explicit SDK tool `python3 sdk/discover_github.py --limit 10`. Lists matching `.stratummod` from latest stable GitHub Release within one page. If repository name known, `python3 sdk/discover_github.py --repository alice/probe` checks specifically without search ranking. Private, archived, disabled, fork or missing-topic repository rejected before release read. Result compatible with offline verification and remains `unverified`. All CLI search bounded by 45 seconds: DNS/TLS/response delay stops process without partial output. Results **not verified**: topic, filename and even GitHub SHA-256 do not authenticate publisher. No auto download, import, install or trust-policy change. Separate offline `sdk/review_github_candidate.py` checks manually downloaded file against exact GitHub record (owner/name repository ID, release ID and asset, size/SHA-256) and pretrusted publisher key from `catalog.toml`. If GitHub lacks SHA-256, independently verified hash mandatory. Receipt creates no catalog records and includes signed permissions/platform for manual decision. Package rechecked during final registry build. Transfer `release.package_sha256` from receipt to `package_sha256` in local `catalog.toml` `[[releases]]` entry: builder rejects even another correctly signed package with same ID/version. Old handwritten entries without pin remain compatible. After JSON receipt review, repeat command with `--format catalog-toml`: rechecks package and prints ready `[[releases]]` table with relative path and exact hash. Package must be inside manifest directory; add entry manually. For first entry remove empty `releases = []` if present. Command changes neither manifest, trust nor published catalog.

### External signed registry (experimental v1)

Registry only discovers releases. It **does not** trust publishers instead of local admin, install modules or manage groups. Configure one static HTTPS origin with Ed25519 registry key distinct from all publisher keys. Public hosting and auto publication not implemented.

On stopped server create separate mode-`0700` directory owned by service process, outside module catalog and policy directory. Once as service user:

```sh
stratum-core module-registry-cache-init /absolute/private/registry/index.json
```

Example server configuration (replace key with preverified 64-character lowerhex registry public key, CA locally approved PEM bundle up to 1 MiB):

```ini
STRATUM_CORE_MODULE_REGISTRY=1
STRATUM_CORE_MODULE_REGISTRY_ID=example
STRATUM_CORE_MODULE_REGISTRY_KEY=<registry-public-key-hex>
STRATUM_CORE_MODULE_REGISTRY_ORIGIN=https://registry.example
STRATUM_CORE_MODULE_REGISTRY_CA=/absolute/approved/registry-ca.pem
STRATUM_CORE_MODULE_REGISTRY_CACHE=/absolute/private/registry/index.json
# Отдельное разрешение для добавления в локальный каталог:
STRATUM_CORE_MODULE_IMPORT=1
```

Server loads and rechecks persisted signed index at startup; empty cache initialized by explicit command only. One process holds directory lock. Last accepted index atomically persisted with fsync; sequence rollback and distinct signed payload under same sequence denied. Back up cache with production configuration: manual deletion, substitution by trusted local user or old backup restore may reset rollback protection. Registry-key rotation requires separate new policy deployment; do not silently reinitialize cache.

```sh
stratumctl module-registry-refresh
stratumctl module-registry-list
stratumctl module-registry-search --query "проверка" --publisher lab
stratumctl module-registry-import-preview 12 probe 1.0.0 <package-sha256>
stratumctl module-registry-import 12 probe 1.0.0 <package-sha256>
stratumctl modules
```

First command explicitly refreshes cache (no catalog addition), second reads without network. Search only stored signed index; combined filters retain freshness status, sequence and exact result SHA-256. Preview compares exact selected entry with local catalog and publisher policy without package download. Even matching publisher/artifact SHA-256 does not replace full package verification on import. Import requires fresh exact entry sequence/ID/version/**file** SHA-256; server downloads only `/packages/<package_sha256>.stratummod`, verifies length, file hash and signed metadata ID/version/publisher/artifact hash match. Then applies ordinary publisher policy, atomic admission and catalog receipt. Unknown/foreign/revoked publisher not trusted from registry signature. No tasks.

**Static publication contract (v1):** `GET /index-v1.json` returns UTF-8 JSON with exactly `payload_base64` (canonical padded standard Base64) and `signature` (128 lowerhex Ed25519 chars). Signs ASCII domain `STRATUM-MODULE-REGISTRY-V1`, one NUL byte and exact decoded UTF-8 payload bytes. Strict payload:

```json
{
  "schema": 1,
  "registry_id": "example",
  "sequence": 12,
  "generated_at": 1800000000,
  "expires_at": 1800086400,
  "releases": []
}
```

Response limit 1 MiB, maximum 500 unique ID/version pairs, sequence 1–9007199254740991. UTC Unix seconds, window max seven days; server clock must be correct. Each entry includes `id`, `version`, `publisher`, `package_sha256`, `package_size` (1 byte–12 MiB), `artifact_sha256`; optional `title`, `description`, `source_repo` (HTTPS). Last fields are registry signer attribution, not publisher-signed V1 part. Server does not fetch repository URL. Ordinary `.stratummod` packages immutable at exact file SHA-256.

Transport permits preconfigured HTTPS hostname and optional port only, fixed paths, no redirects, proxies, index URLs or credentials. DNS with non-public addresses denied; verified addresses pinned for request, CA and TLS hostname validated, overall timeout 15 seconds. Separate refresh/import slot for full network/catalog cycle; competing request 409. Expired cache visible diagnostically, import forbidden. [API](/en/api/#module-registry-api).

Registry owner can build static tree locally via `sdk/build_registry.py --manifest catalog.toml --key /outside/registry.pem --output /absolute/staging/new-tree --core-bin /path/to/stratum-core`. Input explicit packages, optional author cards, separate allowed-publisher key list, index sequence and expiry. For reviewed candidates specify receipt SHA-256 in every package entry. Hash mismatch prevents output tree. Builder checks exact packages with stock Rust validator and independently verifies publisher signature, then signs index with registry key. Atomic fresh output contains only `index-v1.json` and `packages/<sha256>.stratummod`; ready for static HTTPS hosting decision, not uploaded automatically. End-to-end isolated TLS test with real generated tree confirmed substituted-package denial, successful exact import and replay without tasks. Public infrastructure and native ALT p11 VM acceptance not done.

On registry import core parses/decodes transport package once, verifies exact SHA-256 and selected-entry metadata and passes checked bytes to common admission. Publisher Ed25519, local policy, index freshness and error log remain mandatory; authorization and API format unchanged.

### Optional simultaneous artifact delivery limit

```ini
STRATUM_CORE_ARTIFACT_MAX_IN_FLIGHT=4
```

Mode off when absent or `0`. Enabled accepts 1–32 concurrent verified-download buffers, each signed artifact bounded by own size (native module up to 8 MiB); not total server/TLS memory limit. Limit one server process, not group of replicas. Use one server instance when switching policy. File verification moved to blocking worker; slot held until bytes freed even on client cancellation. Wait up to two seconds; if saturated, HTTP 503 delays agent transfer until lease expires. Pre-assignment signed-file verification uses same limit and releases slot after check. On 503 before task creation replay with same idempotency key; new batch not created.

Before enabling upgrade agents and collect current inventory. New install/replace/script tasks need explicit observation `artifact_retry_protocol: 1`, fresh claim and GET require header `x-stratum-artifact-retry: 1`. Incompatible queued tasks not issued. Legacy behavior retained when disabled. Server refuses activation with active transfer lease without recorded negotiation; finish leases first. New negotiated lease records `task.artifact_retry_claimed` event with exact device/task/attempt so server can restart with same policy without rejecting negotiated lease. Recorded capability, not attestation. Each fetch rechecks role, lease, signature and exact pin; execution rights unchanged.

HTTP 400 denied input/signature/policy, 409 version conflict or competing import. Server storage failure 503, not 400. If operation reports uncertain publication or failed catalog-view refresh, atomic rename may already have happened: check disk catalog and receipt, don't assume absent release from old view means denied, don't blindly retry import.

On new attachment server atomically writes its own `admission.json` next to signed release/artifact with ID, version, publisher, SHA-256, server-clock time and admission path (local CLI/HTTPS). User package still has **only** `release.json` and `module`, cannot upload own receipt. Replay does not create or alter receipt. View:

```sh
stratumctl module-admissions
```

Records persist with catalog after restart; old releases without receipts receive no fabricated history. Bounded registry of current successful admissions, not complete immutable audit or key rotation/revocation log.

## Verify trust-policy change (without applying)

If removing ID binding, revoking publisher or changing key, first prepare separate root-owned candidate JSON. Do not replace current file and blindly restart: new key may not verify already cataloged releases.

```sh
stratum-core catalog-trust-plan /etc/stratum/module-trust-candidate.json
```

Command uses current catalog config and checks each release under candidate policy. Returns `status: compatible` or `blocked`, counts `checked` and `affected`, exact IDs, versions, publishers, artifact SHA-256, full signed-release `signed_sha256`, `current_revoked`, result/reason. `candidate_publisher_not_trusted` means missing binding or different ID owner; `candidate_explicitly_revoked` explicit ID/publisher revocation; `candidate_key_rejects_signature` current verified release signature not verified by proposed key. Each release also returns `verification_status` (`verified` or `unverifiable`) and `verification_reason`; overall `catalog_verification_compatible` means whole persisted catalog cryptographically verifiable by candidate, `unverifiable` counts unverifiable releases. Explicit revocation allowed for apply if preserved release signature/hash verify; key replacement without required pin may block apply even if release also revoked. Damaged current catalog or unsafe candidate yields error, not compatible plan. No keys in report.

`compatible` means no conflicts for **current** releases only, not trustworthiness of new publisher. Does not apply policy or change catalog, groups, tasks, agents or grants. File config report includes `current_file_sha256`, exact current revision hash for compare-and-swap on explicit apply. On new issue server independently verifies exact signed release remains in trusted catalog. If unavailable, queue records reason and does not deliver action; existing issued tasks not stopped automatically. Exact historic-pin rotation below. Managed delivery of policy to agents and apply without restart remain separate, local apply/history below.

## Multiple-publisher policy

Instead of `PUBLISHER`/`PUBLISHER_KEY`, use root-owned JSON policy: `STRATUM_CORE_MODULE_TRUST_FILE` and `STRATUM_MODULE_TRUST_FILE` for server/agent, separate `STRATUM_CORE_SCRIPT_TRUST_FILE` and `STRATUM_SCRIPT_TRUST_FILE` for scripts. Do not combine single/file config. Example structure, replace `public_key` with actual 64 lowercase hex chars of public key:

```json
{
  "publishers": [
    {"id": "organisation", "public_key": "<ED25519_PUBLIC_KEY>", "ids": ["package-assess"]},
    {"id": "workshop", "public_key": "<DIFFERENT_ED25519_PUBLIC_KEY>", "ids": ["probe"]}
  ]
}
```

One ID bound unambiguously to one publisher. Two publishers cannot own same ID or share same public key. Unknown IDs/fields, duplicate records, empty lists, unsigned/substituted packages rejected. File and ancestors root-owned, not writable by others; file may be 0644 since only public keys. Server reads before startup, agent rereads during each task validation. Other trusted publisher signature cannot replace ID. Key replacement or ID transfer not automatic; prior installed release would stop verifying. Formal key-change process remains separate.

### Explicit module revocation

In file policy for **modules**, not scripts, preserve existing exact publisher/public-key binding to verify old bytes, but exclude ID or entire publisher from active catalog. Add optional fields to same JSON (retain original `publishers` list):

```json
{
  "publishers": [
    {"id": "organisation", "public_key": "<ED25519_PUBLIC_KEY>", "ids": ["package-assess", "probe"]}
  ],
  "revoked_module_ids": ["probe"],
  "revoked_module_publishers": []
}
```

Explicitly revoked releases stay on disk and retain receipts. After controlled start with changed policy, server verifies signatures/hashes but does not show in active list, issue to agents or accept new releases of ID. Other trusted modules continue; revoked count toward catalog's 64-release limit. Revocation does not conceal invalid signature/corrupted artifact: server refuses damaged catalog.

```sh
stratum-core catalog-trust-plan /etc/stratum/module-trust-candidate.json
stratumctl modules
stratumctl module-revoked
stratumctl module-admissions
```

Plan changes nothing. File-policy apply only by administrator outside network API, needs controlled server restart. Agent policy separate, reread on task, must update in coordination; local permissions not extended. After revocation new install/update/run prohibited; status/exact removal only with separate local grant/allowlist and signature verification so admin can inspect/remove existing release. Do not promise revocation stops already issued running task: may finish. No new or repeated issuance of revoked action. Rotation with exact historical pins and local successful-change history below. Agent policy distribution and independent full denial audit still in development.

### Rotation with exact historic pins

When changing active publisher key, retain old key only for **exact known** signed releases. Candidate new-key policy sets `retired_module_keys`. `signed_sha256` pin from `catalog-trust-plan` for existing verified release (not binary SHA-256). Example structure replace public keys/pins with actual 64 lowercase hex characters:

```json
{
  "publishers": [
    {"id": "organisation", "public_key": "<NEW_ED25519_PUBLIC_KEY>", "ids": ["probe"]}
  ],
  "retired_module_keys": [
    {"publisher": "organisation", "public_key": "<OLD_ED25519_PUBLIC_KEY>", "pins": [
      {"id": "probe", "version": "1.0.0", "signed_sha256": "<EXACT_SIGNED_RELEASE_FINGERPRINT>"}
    ]}
  ]
}
```

Fingerprint hashes domain-separated canonical signed metadata and signature; metadata includes ID, version, protocol/schema, platform, author, license, permissions, size and artifact SHA-256. Old key cannot sign altered permissions or other release with same pin. Duplicate ID/version binding, old key simultaneously active, another ID's pin or unknown publisher denied. Pinned historical version not reused even with new-key signature. New release requires new version/current key. Old key cannot authorize absent-release import even with pin; identical already-admitted release may replay without new receipt.

First check candidate policy `stratum-core catalog-trust-plan`. Admin updates server **and individual stock agent** root-owned files in controlled order and restarts server. Missing appropriate local policy causes agent denial. Server and local managed store verify each exact release under corresponding key (old pin on restore, new key on update). Prior local install/update/run/read/remove rights and sandbox constraints unchanged. Explicit ID/publisher revocation takes precedence: new issuance/execution denied; read/exact removal available with distinct rights. Do not auto-apply: plan only checks; controlled apply below. Automatic agent delivery and centralized activation without restart incomplete.

### Controlled application and file-policy history

Changes available **only to local root administrator**; no remote HTTP writes. File config with separate safe candidate JSON:

```sh
stratum-core catalog-trust-plan /etc/stratum/module-trust-candidate.json
# Остановите настроенный сервер штатным способом.
# Передайте current_file_sha256 и candidate_policy_sha256 из проверенного плана.
stratum-core catalog-trust-apply --apply --expect CURRENT_SHA256 --expect-candidate CANDIDATE_SHA256 --reason 'Approved key rotation' /etc/stratum/module-trust-candidate.json
stratum-core catalog-trust-history
```

Separate candidate, explicit `--apply`, verified current-file hash, reviewed canonical-candidate hash and nonempty reason (no secrets, maximum 256 bytes) required. Command rechecks current/candidate catalogs, rejects conflict, stale current-file hash or candidate substitution after review; does not delete releases. Explicit revocation can be compatible with apply even when use blocked: entire preserved catalog must remain cryptographically verifiable. Active server/parallel local import share policy-directory lock; apply refuses occupied file. After successful change controlled startup with new file required; agent policies updated separately.

One atomically replaced regular file contains current policy and bounded successful-change history (up to 128 transitions). At limit further changes rejected; old records not erased. Records include revision number, UTC Unix time, source, reason and old/new policy hashes; identical replay adds no fictitious event. Initial manually created policy revision 0 without invented history. Candidate plain policy JSON; cannot import foreign history as current. After server startup admin can read loaded snapshot via `stratumctl module-trust-history`. Crash-consistent history of successful changes, not immutable against root or audit of all failed attempts.

### Local agent trust-change plan

Before modifying root-owned file agent can check stored releases and removal markers under candidate. Runs **as unprivileged agent user** with exact working directory/policy paths (both files readable but not writable by agent):

```sh
sudo -u stratum-agent env \
  STRATUM_MANAGED_MODULE_DIR=/var/lib/stratum-agent/modules \
  STRATUM_MODULE_TRUST_FILE=/etc/stratum/module-publishers.json \
  stratum-core agent-trust-plan /etc/stratum/module-publishers-candidate.json
```

For legacy config pass existing `STRATUM_MODULE_PUBLISHER` and `STRATUM_MODULE_PUBLISHER_KEY` instead of current file. Arbitrary directories, privileged launch, unknown files, unfinished staging and damaged artifacts/markers denied. Inspected release files and agent markers/lock cannot be hard or symbolic links. Shared lock serializes snapshot with replace/remove/install (empty store may create lock file). Up to 256 managed records checked; no module run, file deletion or policy modification.

Report exact IDs, versions, publishers, artifact SHA-256 and full signed metadata/signature fingerprint, `installed` or `removed` state; file config current and candidate policy hashes. `store_verification_compatible` and `unverifiable` describe stored records, `policy_blocked` and `policy_use_status` candidate constraints. `allowed_by_policy` not execution permission: removed module not installed, local grants/allowlist still required. Snapshot can go stale; not attestation, apply or new rights.

### Offline reconcile plan across devices

Before controlled policy change collect `catalog-trust-plan` output and separate `agent-trust-plan` outputs for **exactly known device roster**. Save catalog JSON `catalog.json`, agent snapshots as `reports/NAME.json` with exact device ID as NAME, consciously pin roster (e.g. `["pc-01","pc-02"]` in `roster.json`). Do not substitute empty reports for unavailable devices. Supply expected canonical reviewed candidate hash, not JSON-file hash:

```sh
python3 tools/trust_review.py \
  --candidate-sha256 "$CANDIDATE_POLICY_SHA256" \
  --roster roster.json --catalog-plan catalog.json \
  --agent-plans-dir reports
```

Python standard library only, reads up to 256 explicitly listed agent plans, each JSON 512 KiB. Checks exact record set, counts, stored-release verifiability and common candidate hash. Missing/incompatible/invalid reports separate; intentional revocation of compatible historic release not signature error. `id/version/publisher/sha256/signed_sha256` comparison shows catalog mismatch (including missing release), does not automatically declare local module untrusted. Current policies may deliberately differ.

stdout deterministic JSON. Exit 0 all listed snapshots consistent, no detected blocks/mismatches; 1 invalid roster/catalog input; 2 incomplete snapshots or unverifiable historical records; 3 all snapshots provided but candidate use blocks or catalog mismatches for manual review. Even 0 **does not authorize apply**. Operator specifies filenames; tool does not authenticate outputs and they may be stale; no agent connection, policy/grant change or module execution. Check origin and freshness before deciding, separately carry out coordinated controlled procedure. Do not publish internal device rosters.

### Durable online import error journal

Optionally enabled HTTPS import/catalog server can retain latest 128 admin request errors. Successful admissions remain confirmed by separate atomic receipts. Explicitly create journal as service user in existing canonical private `0700` directory outside artifact catalog:

```sh
sudo -u stratum-server stratum-core catalog-admission-audit-init /var/lib/stratum-server/module-import-errors.json
```

Set server `STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE=/var/lib/stratum-server/module-import-errors.json` and perform ordinary coordinated restart. Journal mode `0600`; repeated init does not overwrite. Missing, damaged, unsafe configured file does not silently reset history. On write failure server explicitly reports journal unavailability and need to verify result.

`GET /v1/modules/admission-errors` (CLI `stratumctl module-admission-errors`) admin HTTPS only. `sequence` and `dropped` last event number and evicted-old-record count. `claimed` only syntactically valid claimed IDs/version/SHA256, not verified release identity; unsuitable fields null. Artifacts, signatures, keys, arbitrary metadata and request body not stored. Only authorized enabled online-import errors reaching handler with parsed JSON, including uncertain publication. Authorization failures, occupied-slot denial before JSON parse, invalid JSON before handler, local import and successful replays excluded. Bounded history, not complete indefinite audit. File protected by service user rights but not cryptographically immutable or protected against account compromise. Short lock contention handled by bounded retry up to 250 ms; prolonged lock explicit error.

### Policy observations on devices

`GET /v1/modules/trust-status?group=GROUP` (CLI `stratumctl module-trust-status GROUP`) admin or group operator/observer. Ordinary agent inventory adds `module_trust` with canonical policy JSON hash and local revision, or `legacy_single_key`, `not_configured`, `unavailable`. No keys/path/file contents transmitted. Server selects latest successfully accepted report by audit receipt order without trusting agent clocks. Receipt time not file-change time. Response distinguishes `matches_server_policy`, `different_policy`, `server_policy_unavailable`, `not_reported`, `invalid_report` and named local states. Empty group returns empty list. Comparison refers to last inventory, not current state. No automatic policy updates/new rights/trust changes; group may intentionally use different policy.

### Latest lifecycle observation

`GET /v1/modules/observations?group=GROUP&id=MODULE` (CLI `stratumctl module-observations GROUP ID`) reads one exact module ID history on specified group's devices over HTTPS. Successful receipt must match transactional `task.applied` event, group/device/attempt; order by server events. Latest assigned task separate from latest observation: queued/failed operation not misrepresented as confirmed. `installed`, `removed`, `missing` describe receipt, not current real-state attestation; `invalid_report` omits pin, `null` absent observation. No raw signatures, keys, paths or arbitrary report text. Admin and authorized group operator/observer may read; only separate admin `module-status` creates new task.

Both stores use one matching-task selection and independent latest task/event, not repeated full group history scan per old task. For one device SQLite seeks newest exact event by reverse scan over existing group index; for whole group aggregates history in one pass. Receipt format, access constraints and schema versions unchanged; no migration, permanent new index or writes on GET. SQLite uses existing group event index and internal temporary materialized-selection index with ordinary Cargo.lock SQLite planner (3.50.2). PostgreSQL 18 uses comparable selection and own planner. Verification on synthetic copies: `python3 tests/integration/module-observation-query.py` compares exact rows and SQLite VM instruction count; Rust separately tests bundled SQLite. Synthetic 128 devices × 200 tasks, SQLite 3.50.2 one-device check lowered VM instructions from 185,365 to 13,828, for task lacking exact receipt from 35,794,206 to 188,717. Not production load test, response-time guarantee or PostgreSQL measurement.

## Check available updates

```sh
stratumctl module-update-candidates classroom probe pc-01
```

Shared HTTPS API `GET /v1/modules/update-candidates?group=classroom&id=probe&device=pc-01` for CLI and other admin clients. Group/device limit observation, not global catalog. Admin required: full global catalog metadata remains administrative.

Reads last validated lifecycle receipt and compares exact signed release with checked local catalog. Receipt older than 300 seconds by DB clock, from future or superseded by later task considered stale. Request stock `module-status` first and wait for new receipt if needed. Agent does not check updates on schedule. Command does not poll agent, refresh external index, import or assign tasks.

Candidates strictly later canonical stable MAJOR.MINOR.PATCH versions (no prefix, prerelease/build or leading zeros), same publisher, active under currently loaded policy; historic retired pins not target candidates. Response exact ID, version, SHA-256, publisher, schema/platform and declared capability differences (permission_added/removed). Not compatibility verification of specific agent or installation authorization. At most 64 local catalog entries; no results outside selected device, no hidden truncation or external-registry query.

Statuses: unobserved, missing, removed, invalid_report, stale, current_release_unverified, publisher_mismatch, unsupported_version, candidates, no_comparable_later, no_later_local_release. Last two only current local catalog. excluded_uncomparable and excluded_policy explicitly show incompatible version/policy; no candidate does not mean no new upstream releases. To refresh registry and import use separate explicit commands then repeat check. Installation/replacement still requires exact old/new pins, explicit assignment, local permission and current server compatibility check.

### Group overview (up to 64 devices)

```sh
stratumctl module-update-overview classroom probe
```

`GET /v1/modules/update-overview?group=classroom&id=probe` (admin + HTTPS) uses same receipt freshness and verified local-release comparison algorithm. Single transaction group snapshot, one history selection and one loaded-catalog snapshot for all responses. Devices with same exactly confirmed release share one version/permission comparison; freshness of each receipt and exact signed release match checked individually. Comparison exists only within current request. `observed_at` evaluation DB-clock time, not agent poll time. `counts` includes all 11 statuses (including zero counts), sum equals `items` length. Devices sorted by ID; empty group has all zero totals. Each has `candidate_count` and `highest_candidate` (exact metadata of greatest comparable stable version and permission delta or null). For all candidates use `module-update-candidates GROUP ID DEVICE`. Overview does not claim highest candidate is latest upstream release.

Complete group roster limit 64 matches standard module assignment. Group 65+ returns 409 **before** reading history; no partial totals. No background checking, import, agent polling, queue writes or DB writes.

## Installation preview (no assignment)

```sh
stratumctl module-install-preview classroom probe 1.0.0 "$ARTIFACT_SHA256"
```

Admin-only HTTPS `POST /v1/modules/install-preview` takes same exact `{group,id,version,sha256,expected_devices}` as installation, full 1–64 device roster. Checks current trusted catalog/exact artifact, group membership and compatibility by last accepted inventory including required artifact retry protocol for configured server profile. Success `checked_at_snapshot` shows exact release and roster; incompatibility/roster change 409. No idempotency key, tasks or audit writes.

`required_local_grant: module.install` separate agent permission not checked by command (`local_grants: not_checked`). Local allowlist (`STRATUM_CORE_MODULE_INSTALL_ALLOWLIST`), publisher trust and actual agent config checked by agent itself, not preview; current claim headers also unchecked (`claim_capabilities: not_checked`). Preview does not replace checks at actual assignment/claim or guarantee install. Explicit separate `module-install` with exact SHA256 assigns action.

## Verified roster for lifecycle

CLI `module-transition-plan GROUP ID installed|removed VERSION SHA256` uses existing admin HTTPS `module-update-overview`: complete group snapshot, server freshness classification, verified previous-state receipt and exact pin. Does not calculate age from client clock or infer replacement direction from version. On 1–64 matching receipts returns `ready_at_receipt_snapshot` and `expected_devices`; stale/unknown/mismatch/empty group produces unready report, null roster and nonzero exit. Large groups denied by same API. Success only receipt match, not trust, rights, compatibility or execution guarantee. For removal previous installed pin may no longer be active catalog release.

In separate unchanged writer API operation specify exact pins and verified full roster via repeated CLI `--expect-device ID`: install with explicit SHA, update (including rollback), restore, remove. CLI does not refetch roster; server compares transactionally; wrong roster creates no batch/tasks. Same idempotency key replay with same roster retains original assignment. Previous invocation without options remains available including deliberate offline-device queueing. [Lifecycle commands](/en/guide/cli#module-lifecycle).
