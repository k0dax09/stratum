# Stratum roadmap

Stratum is a free and open-source modular platform for centralized Linux infrastructure management: workstations, servers, and entire device fleets. ALT Linux p11 is the first tested platform, not a project limitation.

<span id="working-now"></span>

## Now — Alpha 3

- [v0.1.0-alpha.3 is released](https://github.com/k0dax09/stratum/releases/tag/v0.1.0-alpha.3): server, agent, CLI, inventory, task queue, audit and signed modules.
- Separate lightweight agent distribution; lifecycle acceptance on isolated ALT p11 VMs with PostgreSQL.
- Alpha is intended for testing. Real-world deployment and complete production recovery are still ahead.

## Next alphas — usability and capabilities

- Web administration panel and first-run wizard: HTTPS, local or VPN access, device, task and module management.
- Useful workstation and server modules; open catalog with verifiable publishing.
- Additional Linux distributions and package systems, validated separately.
- Continued refactoring and optimization with reproducible measurements.

## Beta — reliability and compatibility

- Stable API, protocol and SDK versions; verified upgrades of existing installations without data or functionality loss.
- Safe staged updates, verified recovery and isolation of risky operations.
- First real-world workstation and server pilots; resource, load and reliability measurements.

## 1.0 — everyday operations

- Verified installation, upgrades and recovery on supported platforms.
- Documented compatibility guarantees, security model and operational guidance.
- Reliable module ecosystem and infrastructure management at scale.

## Later

- Cross-platform clients, server notifications and integrations.
- Consider a separate Windows agent after stabilizing Linux; the server remains on Linux.

Progress between stages depends on verified checks, not promised dates. Individual capabilities and priorities may change based on operational feedback.

<span id="a-first-alt-p11-run"></span><span id="b-modules-and-sdk"></span><span id="c-api-permissions-and-panel"></span><span id="d-storage-and-packaging"></span><span id="e-documentation-and-reproducibility"></span><span id="after-first-pilot"></span><span id="local-alpha-candidate-separate-gates"></span>

[Current status and limitations](/en/guide/status) · [Detailed verification and task log](roadmap-history.md) · [Architecture](/en/architecture/core)
