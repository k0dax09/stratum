# Current status

The Stratum v0.1.0-alpha series is intended for Linux fleet management testing. Alpha.3 provides the standard distribution and a separate compact agent archive; the standalone agent was verified locally and as a distinct native ALT p11 build with a PostgreSQL server and three disposable QEMU guests. Core scenarios were tested on stock ALT p11 in disk-based QEMU virtual machines. It has not yet been deployed at an actual educational institution.

## Implemented and verified

- **Core and agent.** Groups, devices, roles, HTTPS invitations, key revocation and reissue, queue with reissuance after lease expiration, and transactional audit. Delivery after agent connection was verified on two separate ALT p11 guests.
- **Storage.** Server PostgreSQL 18 and SQLite; new servers use the PostgreSQL profile, existing SQLite installations require explicit migration from a protected copy. Backup restoration was verified in a separate ALT p11 VM. The agent has separate local SQLite. Mutual rejection of server/agent and foreign DBs, retention of existing keys/labels and reissue were verified on local Debian; a dedicated read-only detached SQLite copy check verifies version, integrity, relationships and SHA before/after without importing. Server startup and copy check reject a mismatched set of existing base columns including generated columns; verified old v0/v1 databases with missing tables remain compatible. The shared local agent validation primitive now rejects hidden/generated columns too. Agent, server and detached snapshot do not accept a nonzero `application_id`; the standard format leaves it zero. Legitimate old local databases and private keys are retained; this is not provenance attestation for arbitrary unmarked SQLite.
- **Inventory and packages.** Reading OS, CPU, RAM, disk, RPM presence and version; group assessment of exact version compliance through a locally trusted module. Three ALT p11 VMs verified match/mismatch/missing and rejection on the second agent where the module is not trusted.
- **Interfaces.** CLI and four machine-readable OpenAPI drafts covering 61 current HTTP operations; examples and actual local HTTPS responses are tested. Future version compatibility is not guaranteed. The graphical panel prototype remains a local experiment and is not in the public repository. Separate module programs exchange JSON through stdin/stdout; Rust, Python and Go SDKs pass common test vectors. Python modules use an optional isolated interpreter; Bash/Lua are separate scripts.
- **Packaging.** Native release archives, signed offline RPM/index and installation on a clean ALT p11 VM. Upgrade retained configuration, keys and SQLite. Lab signatures are test keys, not trusted release keys.

- **Signed module lifecycle.** Three independent ALT p11 QEMU guests verified Go installation on an intermittently disconnected agent, replacement with Python, real RPM assessment, rollback, removal with execution denial and explicit restoration. Control agent without grant denied; RPM state was unchanged. Independent multiple-publisher trust policies were verified on ALT p11: different signer keys and distinct IDs, and another owner's signature rejected.
- **SDK read-report.** On three separate ALT p11 QEMU guests, signed Python, Go and Rust `health-report` versions actually received only permitted CPU/RPM observations; OS request without local permission was rejected. Version change, exact invocation and per-device reports passed. All three SDKs are tested against common valid and malformed messages. This is a read-only report, not a system change.
- **Bash/Lua scripts.** Separate catalog and `script.run` permission; execution via API/CLI on three ALT p11 QEMU guests, including execution after power-on and refusal by the second agent. Source is not installed or saved as a module. No mandatory interpreters in the base agent.

- **Update compatibility.** Actual old and new binaries on local Debian/HTTPS/SQLite: old-agent enrollment, signed installation, binary replacement with retained key and SQLite, two module replacements, controlled assignment denial to old agent after enabling optional limiter. All seven tasks have exact audit; the artifact was not executed. [Methodology](/en/api/versioning). Separate mixed-version ALT p11/PostgreSQL verification is still needed.

- **Author projects.** Local generator creates TOML, source and build instructions for a custom module (Rust/Go/Python) or separate script (Bash/Lua). All 13 language/schema combinations built offline, strict JSON responses and signatures verified using test keys. Offline `check` verifies the exact unsigned release and card without a key or writes; `pack` can require a fixed digest of reviewed metadata and artifact. Actual local static Rust build and standard native inspector verified correspondence of reviewed release and signed package. No installation on an actual agent or automatic key/permission creation occurs. Packagers and generator do not follow symlinks along destination paths or overwrite existing projects/releases.

- **Build dependencies.** Offline report from locked Cargo metadata for x86-64 GNU Linux with PostgreSQL: 160 packages in normal/build graph, of which 157 third-party crates; 296 found original notices and SHA-256 values retained. Dev-only edges excluded, build/proc-macro included. This is not an exact linked-code list or license conclusion.

- **Additional local boundaries.** The server rejects a mismatched TLS key before opening DB (RSA/ECDSA P-256/P-384/Ed25519); agent caps claim JSON at 32 KiB, neither executes nor confirms corrupted or oversized responses. Hard links are rejected for release files, marker and lock in the private signed-module store. Actual local binaries/fixtures verified on Debian, not a new ALT sandbox test.
- **Fleet trust reconciliation.** Offline tool compares an explicit roster and catalog/agent plans by one candidate hash, distinguishes omissions, inability to verify old releases, explicit use blocking and pin mismatches. Actual Rust plan serializer verified on synthetic signed instances; no automatic policy distribution, attestation or new rights.

## Resources

**Published releases v0.1.0-alpha.2 → v0.1.0-alpha.3, 26 December 2026, 11:30–11:38 UTC.** Official Linux x86-64 archives, same Debian 13 host, 16 agents, loopback HTTPS/SQLite, three 30-second idle windows per configuration. Runtime values are medians; percentages compare to alpha.2. The standalone agent uses the alpha.3 standard server.

| Metric | alpha.2 | alpha.3 standard | alpha.3 standalone agent |
| --- | ---: | ---: | ---: |
| Agent process RSS | 6.80 MiB | 6.51 MiB (−4.2%) | **4.51 MiB (−33.7%)** |
| Agent process PSS | 1,029 KiB | 1,036 KiB | **768.5 KiB (−25.3%)** |
| Total PSS of 16 agents | 16,829 KiB | 16,677 KiB | 12,396 KiB (−26.3%) |
| Server process RSS | 11.36 MiB | 11.61 MiB | 11.45 MiB (+0.8%) |
| Server CPU (one logical core) | 0.1333% | 0.1000% | 0.0667% |
| First 16 inventory tasks | 3.075 s | 3.055 s | 3.059 s |
| Agent ELF | 17,071,336 B | 17,149,504 B | **5,448,728 B (−68.1%)** |
| Agent distribution archive | 6,193,308 B | 6,199,728 B | **2,468,892 B (−60.1%)** |

All 288 inventory tasks were acknowledged exactly once (96 per configuration). Server RSS increased slightly; latency remained similar. CPU and latency are descriptive medians, not statistically proven speedups. Agent CPU, network traffic and peak RSS were not measured in this series. The native ALT p11 result below is a separate test.

[Method, hashes and raw measurements](https://github.com/k0dax09/stratum/blob/main/tools/measure-agent/README.md#опубликованные-alpha2-и-alpha3-26-декабря-2026). Previous alpha → alpha.2 measurements (agent RSS 7.22 → 6.78 MiB in a different series) remain in the [historical comparison](https://github.com/k0dax09/stratum/blob/main/tools/measure-agent/README.md#сравнение-опубликованных-релизов-26-декабря-2026).

**Historical baseline, 22 December 2026 (pre-alpha build, binary SHA-256 prefix `87528ade1f18`).** Release unprivileged agent on dedicated ALT p11 QEMU: median 0.10% of one vCPU at idle and 0.15% under six Bash checks per minute. RSS 6.78–7.28 MiB at observation-window boundaries, lifetime peak 7.50 MiB. Isolated channel RX+TX: medians 190/269 B/s respectively. All 18 read-only tasks confirmed. [Measurement methodology](https://github.com/k0dax09/stratum/tree/main/tools/measure-agent).

A separate diagnostic on one Linux host (Debian, HTTPS/SQLite) with 32 actual agents compared two optimized servers with the same agent binary. Grouped idle heartbeat writes once every 10 seconds reduced the median `/proc/PID/io:write_bytes` per minute from 5,193,728 to 1,212,416 bytes (−76.66%); SQLite WAL growth from 2,364,880 to 605,640 bytes. Median one-core usage 1.83% → 1.43%, server RSS 11.91 → 11.68 MiB, PSS virtually unchanged. Three pairs of 60-second windows, 384 inventory tasks with exact audit; half the agents were temporarily disconnected. These are OS write metrics, not direct measurements of SSD wear; not ALT p11 or PostgreSQL results.

On the same local lab type, three 60-second runs for each of 32, 64 and 128 standard agents: server CPU 1.38/2.83/6.42% of one core, RSS 11.98/13.32/15.20 MiB. With 128 agents first batch completed in a median 3.53 s; reconnection of half in 0.854 s. All 1,344 tasks have a single audit event. [Methodology and tool](https://github.com/k0dax09/stratum/tree/main/tools/measure-agent). This is not an actual fleet or ALT/PG acceptance.

The optional Cargo `release-compact` profile reduced ELF from 15,671,664 to 8,024,328 bytes (−48.8%) on the same source version, compressed binary −38.3%. Paired local windows: median one-agent RSS 7660 → 6604 KiB at idle, 7684 → 6340 KiB under load; 24 exact tasks. Server with 32 unchanged agents: RSS 12312 → 9516 KiB (−22.7%), 384 exact tasks. CPU and latencies comparable within short windows; no speedup claim. The ordinary default release archive/RPM are unchanged. [Hashes and methodology](https://github.com/k0dax09/stratum/tree/main/tools/measure-agent).

**Optional standalone agent candidate (26 December 2026, source `539ce57`).** Same-source compact builds, 16 agents: RSS 5.69 → **4.57 MiB** (−19.7%), ELF 8,316,840 → 5,456,904 bytes. All 192 inventory tasks completed exactly once. Same-host Debian/HTTPS/SQLite, not published alpha.2 or the separate native ALT/PG acceptance below. [Measurement evidence](https://github.com/k0dax09/stratum/blob/main/tools/measure-agent/README.md#отдельный-компактный-агент-кандидат-26-декабря-2026).

**Native standalone-agent acceptance, 26 December 2026:** three isolated ALT p11 guests with a PostgreSQL server and two native compact agents (Rust 1.97), signed import and tamper rejection, offline delivery, actual Bubblewrap module execution, static/Python update and rollback, removal/restore, scoped read reports and untouched RPM databases. Each guest exited 0; original fixture disk hashes match. Spot native agent RSS was 6.04–6.09 MiB, not the controlled Debian A/B median. [Native evidence](https://github.com/k0dax09/stratum/blob/main/tools/measure-agent/evidence/2026-12-26-standalone-agent/native-alt.md). No production-fleet claim.

## Experimental installation and recovery

Five separate ALT p11 VMs: PostgreSQL server, three target agents and independent control. Exact staged installation and update of a synthetic RPM passed; control unchanged. Helper checks local permission, signature, hash and snapshot receipt. On explicit postcheck failure, the lab booted a new overlay of the previous unchanged base; on healthy check it retained the new version.

Separately, end-to-end Btrfs recovery proof was verified: an actual standard unprivileged ALT p11 agent performed an exact server update; on test report loss the server stopped the plan; restored root booted with original RPM 1.0 and signed the exact challenge. Server accepted proof via standard HTTPS transport, rejected replay, retained identity and subsequent task fence (seven QEMU boots with exit code 0). [Detailed record](/en/guide/core).

This is **not production rollback**. The helper is not shipped by default; recovery automation is tied to an isolated QEMU lab. The subsequent four-ALT-p11-VM lab verified updating two agents in one group using separate snapshots: wrong receipts rejected, correct ones confirmed 2.0; control unchanged. Each device needs its own receipt. Group update is atomically assigned when target list matches exactly; the agent receives only its own receipt, and the rollout checks each device's result.

Server-side cancellation before first claim was verified in SQLite and PostgreSQL. On four ALT p11 QEMU guests, canceled assignment survived server restart; two reconnecting agents remained on 1.0 and later successfully upgraded to 2.0 with a separate assignment. An already issued assignment cannot be canceled by this command (409). Canceling already issued operations and safely releasing a recovery fence after verified recovery remain separate work.

First exact server rollout registry (opt-in schema v2): immutable three-stage plan, admin-only, persistent stop and audit. On actual ALT p11 QEMU a new build worked on v1, upgrade while server running was rejected, explicit v2 and restart passed. v2 registry creates no tasks. In separate v3 schema, first test stage saves receipt atomically with assignment and is blocked after stop. Live PG18 confirmed unclaimed tasks canceled, active report accepted and expired claim not reissued. On four separate ALT p11 QEMU guests, server test actually updated synthetic RPM to 2.0 on two unprivileged agents; receipt and stop persisted after restart. Control unchanged; both bases preserved SHA-256. In explicit v4 schema, pilot/production require fresh server read-only probes; plan stop applies to them. Native PG18 demonstrated that historical 2.0 upgrade does not permit pilot after fresh 1.0 report, expired check is replaced, and production waits for two independent confirmations. On five separate ALT p11 QEMU guests, server test → pilot → production actually updated three synthetic RPMs to 2.0 with separate receipts retained after restarts; control had no task, all five exited 0, three original disk hashes matched. These are laboratory helper tests, not a finished automatic fleet rollback.

## Not yet ready

- Verified installation and pilot on actual computers; support for further distributions.
- Stable public API and SDK, catalog publication, managed publisher-key rotation and expanded permitted system operations.
- Production snapshot provider, safe helper packaging and durable rollback orchestration.
- DNS and firewall policies, services, configuration delivery and expanded infrastructure management.
- MCP for external clients and a ready-to-use server image are later stages, not requirements for the current version.

[Roadmap](/en/roadmap) contains verified stages and remaining work. [Installation](/en/guide/installation) · [CLI](/en/guide/cli) · [Module contracts](/en/architecture/modules) · [Historical tests](/en/prototype).
