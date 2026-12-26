# Modules and isolation

A module provides a distinct function and returns results without its own screen. The signed catalog is shared by the server; assignment and receipts are limited to device groups. CLI and other interfaces use the common HTTP API. A public panel and stable contract are not ready yet.

The `device_label` action is built into the agent. Legacy `os_release` verifies reading Linux ID and version and is installed locally. The managed catalog supports custom signed modules on known schemas, with explicit installation, replacement, invocation and removal. Arbitrary schemas and module screens are outside the current contract.

Within the core, signed metadata and artifact verification, local atomic store and typed receipts are organized separately. When transferring modules and scripts the server bounds repeat file reads by signed size, and the agent verifies exact size and reads at most one excess byte even without Content-Length. Signature and SHA-256 checks are mandatory regardless of size. In the agent's private managed store, readable release files, markers and lock must be distinct regular files owned by the agent, without symbolic or hard links; opening rechecks actual inode and type. This guards against erroneous local links, not compromise of the agent user itself. Runtime profiles, local publisher trust policy and constrained subprocess execution comprise the shared runtime. Scripts have their own contract, catalog and lifecycle without installation into persistent module storage.

Server catalog filesystem traversal is in `core/src/catalog_fs.rs`: common checks of canonical `ID/VERSION` directories, allowed names, limits of 64 IDs and 64 releases per catalog, and regular file reads with size limits. Empty ID directories count too. Opening forbids final symlinks, a substituted FIFO does not block reading, and type, inode, write permissions and size are rechecked on the open descriptor. The catalog must remain under administrator control: these checks do not replace protected parent directories. Module and script catalogs still verify their own signature formats, publisher and artifact separately; scripts do not become installable modules. Any release error stops building a new catalog snapshot.

When building a static catalog snapshot, the filesystem adapter opens a checked descriptor and the module verifier computes SHA-256 sequentially with a 64 KiB buffer and retains only ELF and program header table (no more than 1,024 × 56 bytes). The table is extracted from the same bytes being hashed without rereading or `mmap`. Signature, exact size, absence of PT_INTERP and PT_LOAD boundaries remain mandatory; artifact delivery to an agent still verifies full bytes. In five alternating starts of the local compact server with an 8 MiB signed synthetic ELF, median peak RSS fell from 15,016 to 7,304 KiB. The artifact was not executed; this is not a load test of an actual catalog.

The same streaming verifier is used when reading an installed static module on the agent. Private-store primitives (owner, mode, inode and link-count checks, locking and atomic directory preparation) are separated into a filesystem adapter; signature, manifest and locking are retained. In five alternating runs of a separate read-only verification utility for an installed signed 8 MiB ELF, median peak process RSS fell from 9,380 to 1,192 KiB; for a small artifact it was 1,188 and 1,192 KiB respectively. This is the utility's consumption, not the entire agent's. Installation, replacement, artifact transfer and Python module verification retain their previous paths.

<ArchitectureDiagram kind="modules" />

## Historical observations and update selection

The shared read model is in `core/src/modules/observation.rs`. SQLite and PostgreSQL read a normalized lifecycle receipt row; the layer has no HTTP or storage-specific dependency. The receipt is interpreted using existing exact-version and SHA-256 checks; history is not proof of current device state.

`modules/observation/updates.rs` handles the pure update decision: accepted-receipt freshness, exact latest task, verified local catalog, current publisher and comparable stable versions. One-device and complete group overview use common receipt and release-comparison checks; typed statuses determine JSON and counts. The overview reuses only compact comparison results for each exactly confirmed installed release within one request. Freshness and receipt content are checked separately for every device; cache does not cross requests or catalog snapshots. HTTP layer `api/module_observations.rs` retains authorization, request validation and snapshot/clock acquisition from the selected backend. SQL schema, limits, API and installation command are unchanged.

In SQLite, trust-policy history is also read in one pass of group events with exact matching of task number, agent and attempt. `python3 tests/integration/policy-observation-query.py` compares rows with the previous query including late and invalid receipts, and bounds growth in SQLite virtual instruction count as history grows. PostgreSQL uses a separate SQL file with the same exact matching: one common task set and one selection of latest receipt by event ID without rescanning history for each device. To verify both stores on identical synthetic data, run:

```sh
python3 tests/integration/policy-observation-postgres.py --pg-bin /path/to/postgresql/bin
```

Installed `initdb` and `postgres` and execution as an ordinary user are required. The test creates a temporary DB and uses isolated single-user mode without a network server; it compares all rows and PostgreSQL buffer visits. This does not replace the end-to-end HTTPS test on ALT p11.

## os_release contract {#os-release-contract}

An operator assigns `{"type":"os_release"}` to their group. The action accepts no parameters. The agent looks for `manifest.json` and a static executable `module` in the configured absolute directory. Protocol version and permissions in the manifest must match supported values exactly.

```json
{"id":"os_release","protocol":1,"permissions":["os_release.read"]}
```

The manifest entry requests permission. The administrator grants it separately through `STRATUM_CORE_OS_RELEASE_GRANT=os_release.read` in agent configuration. If the setting is absent or differs, the agent marks the task failed before process launch.

The agent reads `ID` and `VERSION_ID` from the system `os-release` file and passes one JSON line to the module stdin. If version is absent, `version_id` is `null`. The prototype module returns the data on stdout; the agent compares it to the original observation and writes the result to the task report.

Bubblewrap establishes separate mount, process and network namespaces. The module gets its binary in a read-only filesystem and an empty environment. Key, agent database and host files remain outside the process. The agent limits CPU to three seconds, wall time to three seconds (up to ten for Python) and output to 512 bytes; virtual-memory and process-count limits apply. Output is read non-blocking: byte 513 immediately terminates execution, and waiting for EOF is time-limited too. If isolation is unavailable the task fails. Standard isolation and negative checks were confirmed on a disk-based ALT p11 VM, not guaranteed for every Linux configuration. [First-module verification (Russian)](/guide/core#external-module).

## Local protocol 1: compatibility {#local-protocol-v1}

The process contract and server HTTP API are distinct interfaces with unrelated versions. A module is a separate program, not a plugin loaded into a Rust process. Language is irrelevant if the built artifact runs in the current sandbox and exchanges JSON via stdin/stdout. The SDK is convenient but optional.

| Contract | Schema selection | Input → output |
| --- | --- | --- |
| `os_release` (legacy) | Reserved ID, separate absolute directory, `protocol: 1`, `permissions: ["os_release.read"]`, no `schema` | `{"id":"altlinux","version_id":"11"}` → same observation |
| `ping` | Trusted ID, `protocol: 1`, `schema: "ping"`, empty permissions | `{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}` → same envelope with `"pong"` |
| `package_assess` | Trusted ID, `protocol: 1`, `schema: "package_assess"`, empty permissions, separate host grant `package.read` | `{"package":"bash","desired_version":"5.2.15-alt1","observation":{"state":"installed","version":"5.2.15-alt1"}}` → JSON string `"match"` |
| `read_report` | Signed list of read-only capabilities and separate local policy | Host observations → typed report with status, metrics and labels |

The `os_release` examples show allowed values rather than fixed output from a specific OS. The agent reads system and RPM information independently, then verifies that the response matches its observation. Other `package_assess` results are `"mismatch"`, `"missing"` and `"query_error"`.

Compatibility rules:

- JSON is one message until EOF, not JSON-RPC or a stream of commands. Response is bounded to 512 bytes including newline; ordinary request is also 512 bytes, `read_report` up to 4096 bytes. Manifest limited to 16 KiB. Wall time up to three seconds (up to ten for Python).
- Schema selection occurs before launch through a verified manifest. Schemas have independent formats; a shared protocol number does not make them interchangeable. No automatic version negotiation or fallback.
- Existing `os_release` remains compatible with the legacy format: do not add `schema` or the `ping` envelope to its manifest or message. ID is reserved and unavailable to the general `module-check`.
- Contracts are strict: an unknown field or unsupported value fails verification. New fields and changed semantics need a separate supported format, not a silent change to v1.
- A local trusted catalog does not replace package/catalog signature verification. The host, not module, grants action permission. A new SDK alone grants no access to network, files or root.

Rust SDK supports all three original contracts, Python and Go support `ping` and `package_assess`. Common vectors for these two are in `sdk/conformance/vectors.json`. Legacy format is checked separately by Rust SDK and black-box test `core/tests/os-release.sh`. A static Go module and Python module with a separate minimal interpreter root were tested on ALT p11. Rust/Go may ship as static Linux x86-64 binaries; Python requires an explicitly prepared `python3` profile, not built into core. The SDK is optional: implementing the exact JSON protocol is sufficient.

## Optional runtimes and scripts

`deploy/build-module-runtime.py` assembles profile roots from already installed trusted distribution packages. An administrator puts them in an absolute root-owned directory without symlinks or group/other write access; all parent directories are protected too. The profile manifest is read from a single verified descriptor with a 4096-byte limit. File substitution or permission, size or metadata changes during reading are rejected; the file-based publisher policy uses the same mechanism with its own limit. This does not replace secure deployment of the whole runtime tree. Profiles mount read-only. Host `/etc`, `/home`, `/proc`, network and environment variables are not used. Static modules do not depend on Python. Bash and Lua 5.4 are separate automation scripts, not installable modules: separate signature format, catalog, `script.run`, ID list, temporary execution and verifiable result. Only typed `ping` and `package_assess` are supported; scripts receive neither root nor arbitrary system-operation access.

Example explicit preparation of agent directories on test ALT p11 (after installing trusted interpreter packages, without mandatory base profile changes):

```sh
sudo install -d -m0700 -o stratum-agent -g stratum-agent /var/lib/stratum-agent/modules /var/lib/stratum-agent/script-scratch
sudo install -d -m0755 /opt/stratum/runtimes
sudo python3 deploy/build-module-runtime.py python3 /opt/stratum/runtimes/python3
```

For Bash and Lua 5.4, also run the builder with `bash` or `lua54` instead of `python3` and an appropriate new destination. The builder uses already-installed packages only (Bash requires `jq`). Set `STRATUM_MODULE_RUNTIME_ROOT`, private directories, trusted public key and needed local permissions from `deploy/agent.env.example`. The presence of an interpreter does not authorize scripts or modules.

For `package_assess`, the agent itself collects RPM information using `package.read`. Virtual-memory limit is 1 GiB for static binary and 256 MiB for interpreter; this is not an RSS measurement. CPU is limited to 3 seconds, wall time 3 seconds (10 for cold Python startup), and input/output is bounded. No claim of absolute protection against all Linux kernel bugs is made.

## Custom read-only report with explicit capabilities

`read_report` extends the SDK without introducing a programming language. An ordinary module author in Rust, Go, Python (or another language with compatible JSON) declares a signed `permissions` list: `inventory.read`, `os_release.read`, `package.read`, `service.read`, sorted with no duplicates. Declarations alone grant no rights. On invocation the operator selects specific observations. The agent compares those to the signed declarations, separate local policy for the ID, and existing host grants; only then does it collect needed information. The module receives CPU/memory/disk size, selected OS fields, up to four package names and their states or up to four explicitly named systemd services, but no arbitrary files, hardware IDs or right to execute commands. A report with only `inventory.read` uses common typed CPU, RAM and root disk data: it does not read os-release, enumerate hardware or inspect optional runtime-profile trees. Full agent inventory still collects these fields and protocol compatibility separately. Local permissions and the launched module's own runtime checks remain.

The result is a report with status `ok`, `warning` or `critical`, short text, up to eight numeric metrics (signed 64-bit) and up to four text labels. Names are unique, JSON strictly checked, request up to 4096 B and response up to 512 B. This is module data, not instructions to the core or proof of successful system change. New capability is negotiated separately through inventory and claim headers; old agents do not receive incompatible schema. `ping`, `package_assess` and separate Bash/Lua scripts retain old semantics.

Example local root-owned agent policy:

```json
{"modules":[{"id":"health-report","permissions":["inventory.read","package.read"]}]}
```

If a new module release actually requires service state, include `service.read` in its signed list, local policy for that ID and explicit host grant `STRATUM_CORE_SERVICE_GRANT=service.read`. The agent passes optional array `services`, e.g. `[{"name":"sshd.service","state":"active"}]`; without observations, the field is not serialized, preserving the old wire contract. States: `active`, `inactive`, `failed`, `missing`, `unknown`, `query_error`. The broker reads fixed LoadState/ActiveState properties locally through systemctl with a timeout, exposes no D-Bus channel to the module and never starts, stops or enables services. Names are limited to 128 bytes; only simple explicit `.service` names, no paths or command-line parameters. Unsupported service managers do not advertise the new protocol; the agent rechecks support before installing, replacing and invoking the new release. Observation errors remain `query_error`, not misrepresented as `inactive`.

Set `STRATUM_MODULE_CAPABILITY_FILE=/etc/stratum/module-capabilities.json`, file mode 0644, root ownership and protected parent directories. The policy does not itself assign `module.run`, `inventory.read` or `package.read`: these are still provided separately. Signature, publisher catalog and installation permission are also independent. `root.shell` and other unknown capabilities are rejected.

## Group package assessment {#group-assessment}

The first useful module defines only the typed action `{"type":"package_assess","package":"bash","desired_version":"5.2.15-alt1"}`. The agent chooses fixed ID `package-assess`: the server provides no executable name, path, commands or arbitrary module parameters. A local trust list and `package.read` permission are required; the agent reads RPM itself. Report distinguishes exact match, mismatch, absence and query error. An RPM error is failed; other states are observations, not installation confirmation. Untrusted modules do not run. Group operation was verified on three separate ALT p11 VMs (server and two agents of one group); no packages were installed.

## Planned boundaries

Signed metadata describes ID, version, platform, contract and requested capabilities. The server validates them on assignment, while the agent independently verifies local trust, permission, exact signature and hash. The process receives only bounded JSON input and produces output; it is not given independent API, network or host-file access. Standard Linux isolation through Bubblewrap is implemented for supported profiles; administrative capability expansion requires separate verification and is not granted automatically.

Changing DNS, installing packages and other privileged actions require a separate constrained executor. It accepts only authorized typed operations and verifies parameters. A module must not receive a universal command execution interface.

Local Rust, Go and Python SDKs provide strict codecs. Authors may create a new TOML/source project via `sdk/new_project.py`, or implement the wire contract directly. Bash/Lua are separate scripts, not installable modules. The generator does not sign artifacts or assign rights. Legacy `os_release` Rust and C examples remain in `modules/os-release/`. The agent handles data access and permission grants; new contracts are explicitly added. Separate modules [capacity-report (Russian)](/modules/catalog#capacity-report), [service-health (Russian)](/modules/catalog#service-health) and [package-checklist (Russian)](/modules/catalog#package-checklist) use existing read_report without additional capabilities: capacity evaluation, classification of systemd service observations and presence checks for explicitly selected software. [maintenance-readiness (Russian)](/modules/catalog#maintenance-readiness) combines three selected observations into one informational summary without granting update authorization. [alt-platform-report (Russian)](/modules/catalog#alt-platform-report) compares observed OS and architecture to target ALT 11 x86_64 without verifying repository, permissions or actual compatibility.

The separate [experimental service-control boundary (Russian)](/architecture/service-control) is outside module permissions and not attached to agent queues yet.
