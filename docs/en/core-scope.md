# Stratum core

The core provides a single way for official and third-party components to work with devices, groups, tasks and events.

## Initial scope

The core stores devices and groups, accepts tasks of limited structure, delivers them to agents and saves results. Each separate agent account is associated with a device. Administrator permissions are checked by the server. Repeated requests or reports must not silently create duplicate operations.

The panel, inventory, package updates and file checks use core facilities. A module contract must identify the module, versions, supported operations and required permissions. Compatibility and permission constraints are checked upon attachment.

Agents enroll using one-time invitations over HTTPS. A key can be revoked and reissued without changing the device ID. An agent service is provided for Linux with systemd.

The first external module, `os_release`, receives only the OS ID and version, runs under Bubblewrap and requires an explicitly granted local permission. [Module contract (Russian)](/architecture/modules#os-release-contract).

## Future stages

- API and SDK stabilization; signed module catalog, private and public sources.
- External process resource limits and delivery of a helper for production snapshots.
- Installation wizard, support for other distributions and a pilot on an actual fleet.

ALT p11 module isolation, the Rust/Python/Go SDK, group `package_assess` and signed distribution of Stratum itself have already been tested in the lab. See [current status (Russian)](/guide/status) and [roadmap (Russian)](/roadmap).

Isolation was tested on a supported profile, but is not a guarantee for arbitrary third-party code on all systems. Permission experiments and package updates are carried out on separate test clients. Lab criteria are available in the [prototype plan (Russian)](/prototype).

## Existing prototype

Earlier prototype sources are archived under `legacy/original/`, with an additional copy under `legacy/stratum-prototype/`. Lab data and presentation materials are retained. The build configuration, server, agent, UI, mockup and scripts were copied; build directories and local credentials were excluded.
