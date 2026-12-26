# Stratum documentation

Stratum centrally manages groups of Linux devices. The server accepts tasks and stores results; the unprivileged agent executes only its own authorized operations. Signed modules extend the core.

Version **v0.1.0-alpha** is a preview release for testing. ALT p11 is the first target platform. Laboratory evidence does not establish readiness for deployment on working computers.

<ArchitectureDiagram kind="core" />

## Quick start

- [Check release capabilities and limits](/en/guide/status) — what is implemented, verified and not yet ready.
- [Get your first inventory report](/en/guide/first-run) — local HTTPS lab without system installation, or a separate ALT VM.
- [Install the server and enroll an agent](/en/guide/installation) — PostgreSQL, TLS, services and SQLite migration.

## Administration

- [Work with groups, devices and tasks](/en/guide/cli) — inventory, package checks and module management.
- [Investigate errors and collect a summary](/en/guide/support-export) — anonymized local JSON.
- [Check pilot permissions and trust](/en/architecture/pilot-trust) — groups, keys, audit and access boundaries.
- [Rehearse SQLite recovery](/en/guide/sqlite-restore-stage) — safe inactive copy.
- [Plan deployment](/en/rollout) — staged verification and separate acceptance criteria.

## Development and architecture

- [Find the relevant code](/en/architecture/repository), [build the core and run tests](/en/guide/core), [verify changes](/en/guide/development).
- [Core scope](/en/core-scope), [core and agents](/en/architecture/core), [modules and isolation](/en/architecture/modules).
- [Client transport](/en/architecture/client-transport), [report decision parity](/en/architecture/report-policy).

## Reference and extensions

- [Prepare, verify and attach a module](/en/modules/catalog) — catalog, signature, permissions and lifecycle.
- [HTTP API](/en/api/) — operations, limitations and shared OpenAPI files. [Compatibility rules](/en/api/versioning).
- [Service-control experiment](/en/architecture/service-control), [signed lease](/en/architecture/service-lease) — laboratory boundaries, not standard management.
- [Technical references](/en/references).

## Project and test evidence

- [Project description](/en/project), [vision](/en/vision), [roadmap](/en/roadmap), [verification history](/en/roadmap-history).
- [Alpha demo acceptance](/en/guide/alpha-demo), [native candidate acceptance](/en/guide/alpha-candidate), [school demonstration](/en/guide/defense-demo).
- [Test record](/en/prototype), [comparative experiment methodology](/en/experiment).
