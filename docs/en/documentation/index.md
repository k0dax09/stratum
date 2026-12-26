# Stratum documentation

Stratum is a modular platform for centralized Linux infrastructure management, targeting the Russian market. Administrators assign tasks to groups and verify the result for each computer. The core stores devices, groups, tasks and events; each agent receives its own tasks and sends back results.

The current version is a laboratory prototype under development. PostgreSQL and SQLite are supported on the server, the agent runs without privileges, and the CLI shows group results. Packaging and core scenarios have been tested on dedicated ALT p11 virtual machines.

<ArchitectureDiagram kind="core" />

::: warning English documentation in progress
The English edition is incomplete. The links below explicitly marked **(Russian)** open the full Russian documentation. All other pages in this section are in English; the Russian edition remains the source for the current detailed commands and limitations.
:::

## Getting started

- [Installation and agents](/en/guide/installation) – verified lab installation, PostgreSQL and SQLite migration.
- [Current status](/en/guide/status) – implementation, test results and limitations.
- [First run](/en/guide/first-run) – a safe first-run rehearsal.
- [Build and local verification (Russian)](/guide/core) – launch the core and test two devices.
- [Alpha demo acceptance](/en/guide/alpha-demo), [native candidate acceptance](/en/guide/alpha-candidate) and [SQLite recovery rehearsal](/en/guide/sqlite-restore-stage).
- [Support summary](/en/guide/support-export) and [school demonstration](/en/guide/defense-demo).
- [Development and verification](/en/guide/development).
- [Command line (Russian)](/guide/cli) – inventory checks and group reports.

## Architecture

- [Repository structure](/en/architecture/repository) – sources, Cargo workspace, SDK, packaging and tests.
- [Core scope](/en/core-scope) – the scope of the core and future steps.
- [Client transport boundary](/en/architecture/client-transport) and [report decision parity](/en/architecture/report-policy).
- [Pilot trust boundaries](/en/architecture/pilot-trust).
- [API versioning](/en/api/versioning).
- [Core and agents](/en/architecture/core) – roles, tasks and audit.
- [Module isolation](/en/architecture/modules) and [catalog (Russian)](/modules/catalog).
- [HTTP API (Russian)](/api/) – current operations and limitations. The shared machine-readable OpenAPI files are linked there.
- [Service control experiment (Russian)](/architecture/service-control) and [signed service lease](/en/architecture/service-lease) – lab scope only, not production rollout.

## Project and plans

- [Project description](/en/project) – problem, goal and hypothesis.
- [Rollout plan](/en/rollout).
- [Vision](/en/vision) and [roadmap (Russian)](/roadmap).

## History and tests

- [Comparative experiment](/en/experiment) and [test record (Russian)](/prototype).
- [Technical references](/en/references).
