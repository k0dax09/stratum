# Stratum vision

Status terminology: **Implemented** means a verified capability of the new core. **Designed/planned** means an architectural direction requiring implementation and testing. **Open question** means a decision that has not been made.

## Purpose and users

Stratum is designed as a modular Linux infrastructure administration platform targeting the Russian market. The server collects device information, delivers tasks and stores results. Organizations choose the functions they need, and developers can build additional modules.

The main user is a system administrator. A school is an example deployment with device groups organized by classroom. ALT Linux p11 is used in one test environment.

If a computer was powered off during assignment, the administrator needs to know when it received the task and how it ended. The hypothesis tests whether administrators must repeat a command once connectivity returns, comparing a group queue with one-off SSH. The comparative run is planned. [Project description](/en/project) · [Methodology](/en/experiment).

## Architecture

The core includes a device and group registry, storage, authorization, task queue, events and API. The agent connects a managed computer to the core. The panel is a separate API client. In addition to the official panel, custom interfaces and console tools are envisaged. A stable third-party API has not yet been published.

A module provides a distinct function. It can operate without its own screen, supplying results to the common log and device detail view. Module screens and dynamic attachment remain planned.

The new core under `core/` supports groups, devices, roles, queues, results and events. Transport supports HTTPS with configured server trust. Local demonstration HTTP is limited to loopback. The agent supports the built-in `device_label` action and external `os_release` module. Verified commands are in the [core guide (Russian)](/guide/core).

## Official components

The installer is intended to include the core and agent. The official web panel is recommended for configuration. The ability to replace it with another client is an architectural goal.

A recommended set may include device management, inventory and software updates. Resource monitoring, DNS, firewall and user group policies, file checks and USB management are considered additional modules. The first functional modules for the MVP have not yet been chosen.

The required package catalog is defined per group. Groups limit policy scope and support pilots. Exact installation/update and rollback of a synthetic RPM were verified on an isolated QEMU lab; automatic updates and actual fleet recovery are not ready. [Current status](/en/guide/status).

## Modules and security

External modules are intended to run as separate processes. The manifest describes version, capabilities and requested permissions. The core and OS enforce permissions. Network, file and resource access is restricted as needed. Privileged operations are intended to use narrow typed requests to the agent, without arbitrary command line execution.

The first module, `os_release`, uses a versioned manifest, locally granted permission and an isolated Bubblewrap process. An early scenario was verified on a separate Linux host, then the contract and Bubblewrap execution were verified in ALT p11 disk-based VMs. Memory and process-count restrictions remain ahead. [Current module contract (Russian)](/architecture/modules#os-release-contract).

A module can communicate with the API as a separate program. The language is not restricted to Rust. Local Rust, Python and Go SDKs have been verified with common vectors. Compatibility rules for current formats are recorded; a stable public SDK and open catalog remain planned.

## Catalogs and licensing

An official catalog, public community catalog and internal organization catalogs are envisaged. Publication in the public catalog is intended to require open-source code. Organizations can host internal modules themselves. Third-party module publication rules are defined separately.

The core, agent and built-in modules are published under GNU AGPL version 3 (`AGPL-3.0-only`). SDK and minimal examples use Apache-2.0; documentation uses CC BY-SA 4.0. For modified versions accessible over a network, section 13 provides for supplying corresponding source code to users of that version. [License text](https://github.com/k0dax09/stratum/blob/main/LICENSE).

A module card should show author, version, compatibility, license and requested permissions. Provenance verification and secure catalog updates are planned. A public marketplace is not implemented.

## Installation and connection

A web wizard is planned for configuring the administrator, server address, recommended modules and instructions. Initial wizard access must be restricted. Availability and verified server trust matter for connecting from an organization network.

The agent verifies the server and enrolls with a one-time invitation over HTTPS. The administrator can revoke or reissue a device key through the API. The web wizard and installation from packages were planned at the vision stage. [Agent enrollment and service (Russian)](/guide/core#защищенное-подключение-агента).

Separate ALT Linux RPM packages for server and agent were envisaged. A project repository could come first, followed by consideration of inclusion in ALT repositories. The agent service was tested in two virtual machines with ALT p11 userspace; package publication and stock ALT kernel tests were further stages in this vision. See [test record (Russian)](/prototype#перевыпуск-ключа-и-служба-systemd-на-alt-p11) and [current status](/en/guide/status) for later progress.

## Site and roadmap

The VitePress site contains the project description, startup guides, API and test record. The project site is published on [GitHub Pages](https://k0dax09.github.io/stratum/).

Work sequence: core and first official modules; isolation and permissions; additional modules; SDK and third-party modules; installation wizard and catalog. Exact dates and ordering of the first functions are not approved. See the [rollout plan](/en/rollout) for the plan of individual functions.

## Open questions

1. Which two functional modules belong in the first release?
2. What licensing and publication rules are required for third-party modules?
3. Exactly how are module permissions and device credentials granted, confirmed and revoked?
4. Which compatibility model between versions is needed for third-party interfaces and modules?
5. Which distributions and architectures will make up the first release matrix?
6. Who maintains the public catalog and reviews module updates?
