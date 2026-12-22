# Stratum

[Русский](README.ru.md) · [Documentation (Russian)](https://k0dax09.github.io/stratum/) · [Roadmap](docs/roadmap.md)

[![Core CI](https://github.com/k0dax09/stratum/actions/workflows/core.yml/badge.svg?branch=main)](https://github.com/k0dax09/stratum/actions/workflows/core.yml)

Stratum is an open-source platform for managing Linux computer fleets. An administrator assigns typed tasks to groups of devices, and each agent retrieves its own work when it reconnects. Results are recorded per device, including failures and delayed delivery.

The project is in active development. **ALT Linux p11 is the first tested platform, not a restriction on future Linux support.** The current implementation is a tested laboratory prototype, not a production deployment in a school or enterprise.

## What's available

- Rust server and unprivileged agent, HTTPS, invitation-based enrollment, key revocation and reissue, scoped roles, a durable task queue and audit events.
- PostgreSQL for new server deployments on ALT p11; existing SQLite servers remain supported with explicit migration. Agents retain local SQLite.
- Device and software inventory, read-only package checks, and group assessments of exact RPM versions with a locally trusted module.
- CLI; signed module catalog, explicit install/update/rollback/remove/restore, external JSON contracts and Rust, Python and Go SDKs. Modules are separately executed. Python uses an optional isolated runtime. Bash and Lua are separate signed automation scripts, not installed modules.
- Local catalog search by verified signed metadata, explicit publisher/module revocation, pinned historical key rotation, reviewed policy revisions and read-only agent trust preflight/observations. Distributed ALT acceptance for the newer policy workflow remains pending.
- Signed offline ALT RPM delivery tested in QEMU. Exact package installation/update and snapshot recovery have been demonstrated using disposable packages and guests. A connected ALT p11 Btrfs QEMU test also verified real snapshot-bound update, restored root and a signed recovery proof through the stock agent; the device fence remains closed. The privileged helper and VM recovery are **experimental**, not a production rollback service.

### Resource measurements (ALT p11)

A release agent was measured in two isolated QEMU guests with two vCPUs each. Three 60-second windows per workload; 18 read-only package checks completed.

| | Idle polling | 6 checks/min |
| --- | ---: | ---: |
| CPU (median, one vCPU) | 0.10% | 0.15% |
| RSS (observed endpoints) | 6.78 MiB | 6.78–7.28 MiB |
| Median isolated link RX + TX | 190 B/s | 269 B/s |

Peak lifetime RSS: **7.50 MiB**. These are agent-process measurements in a VM, not whole-system or physical-fleet results. [Method and evidence](tools/measure-agent/README.md).

## Build and test

Install a current stable Rust toolchain with Cargo, rustfmt and Clippy, and the native build toolchain appropriate to your Linux distribution. From the repository root:

```sh
cargo fmt --manifest-path core/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path core/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --locked --manifest-path core/Cargo.toml --workspace
cargo test --locked --manifest-path core/Cargo.toml --workspace --features postgres-storage
cargo build --locked --release --manifest-path core/Cargo.toml --features postgres-storage
```

The canonical source directories are `core/`, `sdk/`, `modules/`, `cli/`, `deploy/`, and `tests/`. Historical paths under `core/` remain compatibility links. The root Cargo workspace preserves the `core/target/` build output.

The [test layout](tests/README.md) groups CLI and ALT p11 laboratory suites by responsibility.

For an offline build, populate the Cargo cache first and add `--offline` to Cargo build, test and Clippy commands.

Build the native deployment archive:

```sh
bash deploy/build.sh
```

Use an isolated ALT p11 test system for installation. The archive includes server and agent service files and configuration templates. A fresh PostgreSQL server requires explicit database bootstrap; do not overwrite a working SQLite server configuration.

## Documentation

- [Current status and limitations](docs/guide/status.md)
- [Installation and migration](docs/guide/installation.md) · [ALT RPM delivery](deploy/rpm/README.md)
- [CLI and group reports](docs/guide/cli.md)
- [Repository structure](docs/architecture/repository.md)
- [Core architecture](docs/architecture/core.md) · [Module contracts](docs/architecture/modules.md) · [SDK](sdk/README.md)
- [Draft HTTP API](docs/api/index.md) · [Roadmap](docs/roadmap.md) · [Historical test records](docs/prototype.md)

The API and the SDKs are not declared stable yet. Public module publishing, coordinated agent policy deployment, production snapshot integration, real-fleet rollout and additional Linux distributions remain planned.

## License

- Core, agent and CLI: [AGPL-3.0-only](LICENSE).
- Module SDK, protocol and examples: [Apache-2.0](sdk/LICENSE).
- Documentation: [CC BY-SA 4.0](docs/LICENSE).
- [Original branding assets and usage policy](branding/README.md).

See [LICENSES.md](LICENSES.md) for the precise component boundaries and exceptions. Third-party dependencies retain their own licenses.
