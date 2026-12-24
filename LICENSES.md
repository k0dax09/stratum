# Licensing of Stratum

Stratum is a multi-license repository. Unless explicitly stated otherwise, first-party software is licensed under **AGPL-3.0-only** (see [LICENSE](LICENSE)). Third-party dependencies and incorporated third-party content retain their own license terms and notices. This document describes the rights granted for the components in this version; it does not revoke permissions previously granted for earlier versions.

| Component | License |
| --- | --- |
| Server, agent, CLI, built-in modules, deployment/test tooling and other first-party software outside the SDK | [AGPL-3.0-only](LICENSE) |
| External module SDKs (Rust, Python, Go), protocol definitions and conformance vectors, authoring/packaging helpers, optional script helpers and SDK examples under `sdk/` | [Apache-2.0](sdk/LICENSE) |
| Machine-readable API specification under `docs/public/api/` | [Apache-2.0](docs/public/api/LICENSE) |
| Original documentation prose under `docs/`, the top-level README files, and `core/README.md` | [CC BY-SA 4.0](docs/LICENSE) |
| Original code snippets in that documentation | [Apache-2.0](sdk/LICENSE), unless another license is expressly stated |
| Official logo and icon assets in `branding/` and corresponding consumer copies | Existing [AGPL-3.0-only](LICENSE) copyright terms; see the separate [brand usage policy](branding/README.md) |

The documentation license does not cover executable code, configuration/build tooling, separately licensed specifications, logos, or third-party material. The Apache-licensed SDK can be used independently in independently licensed modules; use of the SDK does not itself change the license of Stratum's AGPL core or grant rights to unrelated code. Individual module releases declare their own license in their signed manifest. The project grants no trademark rights through its software or documentation licenses.

The native deployment archive includes `THIRD-PARTY/DEPENDENCIES.json` and
upstream notice files discovered in the locked, target-filtered Cargo
normal/build dependency graph. This is a source-based inventory, not an exact
binary linkage map, complete license audit, or approval to redistribute. The
original license texts and declarations are retained; review the inventory
and applicable upstream terms for a particular release.
