# Repository structure

Stratum separates execution, extension interfaces, packaging and testing. The core remains one binary for the server and agent; an external module is a separate process with a restricted JSON contract. The core entry point delegates to `core/src/commands/`, separating server, agent, catalog, local checks and maintenance.

## Source map

```text
stratum/
├── core/        server, agent, host operations and storage
├── sdk/         Rust, Python, Go, compatible wire contracts
├── modules/     standard external modules and manifests
├── cli/         stratumctl client
├── deploy/      archive, services, database schema, ALT RPM
├── tests/       CLI, SDK, local HTTPS and independent ALT p11 lab VMs
├── docs/        documentation
├── branding/    original visual identity
└── tools/       local verifier, API/docs checks and resource measurements
```

- **Core:** [server, agent and responsibilities](/en/architecture/core). The server manages assignment, leases, permissions and audit. An agent fetches and executes only its own typed task.
- **SDK and external modules:** [contracts, signatures and isolation](/en/architecture/modules), [catalog](/en/modules/catalog). The SDK is not a mandatory language runtime on the agent. Bash/Lua are separate restricted scripts, not installed modules.
- **Interfaces:** [CLI](/en/guide/cli) and [HTTP API](/en/api/). Operations use a single core contract rather than separate interface-specific implementations.
- **Packaging:** [installation and migration](/en/guide/installation), [ALT RPM](https://github.com/k0dax09/stratum/tree/main/deploy/rpm). Use a dedicated test environment rather than an operational fleet.

## Build workspace

The root Cargo workspace combines the core, Rust SDK, separate `core/service-lease` library, and standard Rust modules in `modules/`: `os-release`, `capacity-report`, `service-health`, `package-checklist`, `maintenance-readiness`, `alt-platform-report`. The old manifest path `core/Cargo.toml` and canonical root `Cargo.toml` resolve the same packages. Build artifacts are stored in `core/target/`.

```sh
cargo metadata --locked --no-deps --format-version=1
cargo test --locked --workspace
cargo test --locked --workspace --features postgres-storage
```

See the [build guide](/en/guide/core) for detailed verified commands and prerequisites. Old SDK, modules, CLI and deployment paths under `core/` remain compatibility symlinks; new changes belong in the canonical directories.

## Verification

- Rust tests and experimental fixture crates use Cargo conventions in `core/tests/`.
- `tests/cli/` contains command-line contract tests.
- `tests/alt-p11/` is organized into modules, storage, packaging, rollout/recovery and shared test utilities.
- `tools/measure-agent/` provides reproducible agent CPU, RSS and traffic measurements.

See the [detailed test index](https://github.com/k0dax09/stratum/blob/main/tests/README.md). CI verifies compatibility paths, both core configurations and SDK contracts; accepted stages appear on the [roadmap](/en/roadmap). Target acceptance runs use official ALT p11 in actual QEMU guests; a container run does not replace a VM.
