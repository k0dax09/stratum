# Stratum

[Русский](README.ru.md) · [Documentation](https://stratum-infra.github.io/core/en/) · [Roadmap](docs/en/roadmap.md)

[![Core CI](https://github.com/stratum-infra/core/actions/workflows/core.yml/badge.svg?branch=main)](https://github.com/stratum-infra/core/actions/workflows/core.yml)

Stratum is an open-source platform for managing Linux computer fleets. An administrator assigns typed tasks to groups of devices, and each agent retrieves its own work when it reconnects. Results are recorded per device, including failures and delayed delivery.

The project is in active development. **ALT Linux p11 is the first tested platform, not a restriction on future Linux support.** The current implementation is a tested laboratory prototype, not a production deployment in a school or enterprise.

## What's available

- Rust server and unprivileged agent, HTTPS, invitation-based enrollment, key revocation and reissue, scoped roles, a durable task queue and audit events.
- PostgreSQL for new server deployments on ALT p11; existing SQLite servers remain supported with explicit migration. Agents retain a separate local SQLite database; incompatible/foreign databases are refused before agent state changes.
- Device and software inventory, read-only package checks, and group assessments of exact RPM versions with a locally trusted module.
- CLI; signed module catalog, read-only exact `module-install-preview` before explicitly requested install, explicit install/update/rollback/remove/restore, external JSON contracts and Rust, Python and Go SDKs. Modules are separately executed. Python uses an optional isolated runtime. Bash and Lua are separate signed automation scripts, not installed modules. An offline author starter creates TOML manifests and local SDK projects without signing or deploying them. The offline author CLI `sdk/stratum_module.py init` supports interactive/noninteractive setup; `check` reviews exact unsigned release metadata and artifact without a key or writes, and `pack` can pin that reviewed unsigned digest before signing. Optional registry card metadata is separate from the V1 publisher signature. Module packers refuse artifacts containing the actual signing key; review other secrets separately. Authors can package the result into one portable `.stratummod` JSON file using the SDK; `stratumctl module-import FILE.stratummod` imports through the existing authenticated HTTPS catalog API (legacy directory staging remains supported). `stratumctl module-package-inspect FILE.stratummod` reads metadata and checks artifact shape/digest offline; optional expected publisher and public key verify the signature, never server admission policy. Historical lifecycle receipts can be read per device through `module-observations`, without dispatching new tasks. Admins can compare one device's recent exact receipt with later verified local releases using `module-update-candidates GROUP ID DEVICE`; permission changes are shown, no automatic refresh or install. `module-update-overview GROUP ID` gives complete status counts and highest eligible local candidate per device for groups up to 64; larger groups are explicitly rejected, not truncated. The CLI `module-transition-plan` reviews exact previous receipts; optional `--expect-device ID` pins the full reviewed roster in the existing lifecycle writers.
- Experimental opt-in signed external registry discovery: cached exact index, independent pinned registry key and explicit package import through existing publisher admission. Offline maintainer builder produces a signed, ready-to-host static directory; no public host or network publication yet.
- Local catalog search by verified signed metadata, explicit publisher/module revocation, pinned historical key rotation, reviewed policy revisions and read-only agent trust preflight/observations. Typed read-only systemd service observations are implemented with explicit local grants and compatibility gates; distributed ALT acceptance for the newer workflows remains pending.
- Four generated draft HTTP API specifications describe all 61 current HTTP operations. The signed catalog is global; assignment and receipts are scoped by group. An offline roster review compares catalog and agent candidate trust plans without applying them. Optional bounded artifact transfers negotiate support; default mode preserves the prior transfer protocol. Two stock binary versions passed a local HTTPS/SQLite upgrade test, not yet target-fleet acceptance.
- Signed offline ALT RPM delivery tested in QEMU. Exact package installation/update and snapshot recovery have been demonstrated using disposable packages and guests. A connected ALT p11 Btrfs QEMU test also verified real snapshot-bound update, restored root and a signed recovery proof through the stock agent; the device fence remains closed. The privileged helper and VM recovery are **experimental**, not a production rollback service.

### Local release-candidate boundary

The current candidate adds a read-only group fence index, privacy-safe local support export, and pinned non-activating SQLite v0/v1 restore staging. The signed-module/offline-queue cloud fixture passed import, installation, reconnection and audit; restricted cloud sandbox execution was correctly refused, and live PostgreSQL was unavailable (AF_UNIX denied). Historical ALT p11 QEMU evidence does not establish native acceptance of this exact candidate. Experimental service-operation profile 2 requires signed leases, separately pinned root policy and no-NIC loopback lab testing; it is not deployed. [Exact local candidate workflow and native acceptance gates](docs/en/guide/alpha-candidate.md).

### Resource measurements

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

[Method, hashes and raw measurements](tools/measure-agent/README.md#опубликованные-alpha2-и-alpha3-26-декабря-2026). Previous alpha → alpha.2 measurements (agent RSS 7.22 → 6.78 MiB in a different series) remain in the [historical comparison](tools/measure-agent/README.md#сравнение-опубликованных-релизов-26-декабря-2026).

**Historical baseline (22 December 2026, pre-alpha release build, binary SHA-256 prefix `87528ade1f18`).** A release agent was measured in two isolated QEMU guests with two vCPUs each. Three 60-second windows per workload; 18 read-only package checks completed.

| | Idle polling | 6 checks/min |
| --- | ---: | ---: |
| CPU (median, one vCPU) | 0.10% | 0.15% |
| RSS (observed endpoints) | 6.78 MiB | 6.78–7.28 MiB |
| Median isolated link RX + TX | 190 B/s | 269 B/s |

Peak lifetime RSS: **7.50 MiB**. These are agent-process measurements in a VM, not whole-system or physical-fleet results. [Method and evidence](tools/measure-agent/README.md).

A separate same-host Debian diagnostic with 32 agents compared three paired 60-second idle windows: coalesced SQLite heartbeats reduced median server `/proc/PID/io:write_bytes` by **76.66%** (5,193,728 → 1,212,416 bytes), with 384 inventory tasks confirmed once each. This is not direct SSD wear, physical-fleet, ALT or PostgreSQL evidence. A separate 128-agent same-host diagnostic used a median 15.2 MiB server RSS and 6.42% of one CPU core; 1,344 inventory tasks passed across nine 32/64/128-agent runs. [Current status](docs/en/guide/status.md).

An optional `release-compact` profile reduced the executable by 48.8% on the measured same-source build. Separate paired Debian measurements found 13.8–17.5% lower median single-agent RSS and 22.7% lower server RSS with 32 agents; the normal deployment profile remains unchanged. [Method and exact binary fingerprints](tools/measure-agent/README.md).

**Optional standalone agent candidate (26 December 2026, source `539ce57`):** same-source compact build, 16-agent Debian/HTTPS/SQLite test. Agent RSS 5.69 → **4.57 MiB** (−19.7%), ELF 8,316,840 → 5,456,904 bytes. 192 inventory tasks completed exactly once; first batch 3.060 → 3.057 s. Not part of published alpha.2. The alpha.3 source also passed native ALT p11/PostgreSQL lifecycle acceptance on three disposable QEMU guests; the native build is distinct from the Debian measurement binaries. [Measurement evidence](tools/measure-agent/README.md#отдельный-компактный-агент-кандидат-26-декабря-2026).

## Build and test

Install a current stable Rust toolchain with Cargo, rustfmt and Clippy, and the native build toolchain appropriate to your Linux distribution. From the repository root:

```sh
cargo fmt --manifest-path core/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path core/Cargo.toml --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path core/Cargo.toml --workspace --all-targets --features postgres-storage -- -D warnings
cargo test --locked --manifest-path core/Cargo.toml --workspace
cargo test --locked --manifest-path core/Cargo.toml --workspace --features postgres-storage
cargo build --locked --release --manifest-path core/Cargo.toml --features postgres-storage
```

The canonical source directories are `core/`, `sdk/`, `modules/`, `cli/`, `deploy/`, and `tests/`. Historical paths under `core/` remain compatibility links. The root Cargo workspace preserves the `core/target/` build output.

For an offline build, populate the Cargo cache first and add `--offline` to Cargo build, test and Clippy commands.

Build the native deployment archive (Python 3.11+ is also required at build time for the dependency inventory):

```sh
bash deploy/build.sh
bash deploy/build.sh --agent-only
```

Use an isolated ALT p11 test system for installation. The archive includes server and agent service files and configuration templates. A fresh PostgreSQL server requires explicit database bootstrap; do not overwrite a working SQLite server configuration.

The [test layout](tests/README.md) groups CLI and ALT p11 laboratory suites by responsibility. With all prerequisites cached, run the local verifier (offline builds, disposable loopback HTTPS, archive staging and documentation). The complete check also builds and signs all 13 SDK starter variants:

```sh
tools/verify-local.sh --live --release --docs-build --sdk-starters
```

## Documentation

- [Current status and limitations](docs/en/guide/status.md)
- [Installation and migration](docs/en/guide/installation.md) · [ALT RPM delivery](deploy/rpm/README.md)
- [CLI and group reports](docs/en/guide/cli.md)
- [Repository structure](docs/en/architecture/repository.md) · [Development and verification guide](docs/en/guide/development.md)
- [Core architecture](docs/en/architecture/core.md) · [Module contracts](docs/en/architecture/modules.md) · [SDK](sdk/README.md)
- [Draft HTTP API](docs/en/api/index.md) · [Roadmap](docs/en/roadmap.md) · [Historical test records](docs/en/prototype.md)

The API and the SDKs are not declared stable yet. Public module publishing, coordinated agent policy deployment, production snapshot integration, real-fleet rollout and additional Linux distributions remain planned.

## License

- Core, agent and CLI: [AGPL-3.0-only](LICENSE).
- Module SDK, protocol and examples: [Apache-2.0](sdk/LICENSE).
- Documentation: [CC BY-SA 4.0](docs/LICENSE).
- [Original branding assets and usage policy](branding/README.md).

See [LICENSES.md](LICENSES.md) for the precise component boundaries and exceptions. Third-party dependencies retain their own licenses.
