# Stratum development

Stratum develops through individually verifiable changes. The goal is predictable Linux fleet management with low resource consumption, not a collection of independent tools with diverging rules.

## Where to change code

Begin with [core architecture](/en/architecture/core), the
[repository map](/en/architecture/repository) and [current status](/en/guide/status).

- The server determines permissions, assignment membership, leases and audit; the agent executes only its own typed tasks with local permissions. Rules are not duplicated in the CLI or future UI.
- SQLite and PostgreSQL implement identical external semantics. Any new transactional operation needs checks for both stores; PostgreSQL feature compilation does not prove operation of a live database.
- External modules use a signed JSON contract and separate process. Rust, Go and Python SDKs are conveniences for authors, not mandatory core languages. Bash/Lua are a separate automation type, not installed modules. A new contract requires synchronization of schemas, SDKs, examples, permissions and negative scenarios.
- System changes and recovery must not bypass explicit assignment, local grants, supported providers or verified stop/fence behavior.

Keep small functions with clear responsibilities. Extract common code where semantics genuinely match, not merely because request formats look similar. Before adding a runtime or recurring service, check whether an existing tool or one on-demand invocation handles the task. Set explicit limits for network/file inputs on size, time, rights and failure consequences.

## Working branches and verification

Work in a separate branch for one roadmap stage or a coherent set of fixes. Check working-tree state before starting and retain other people's unfinished changes.

```sh
git status --short
git diff --stat
# From a verified base, if the working tree is ready:
git switch -c feature/example
```

One logical commit can include code, regression test and documentation updates. Review the full diff and test results before combining large changes. Do not rewrite shared history without an explicit decision or publish intermediate lab data. Generated specifications can be large: distinguish them from new application logic or mechanically moved files.

Minimum local checks:

```sh
cargo fmt --all -- --check
cargo test --locked --workspace
cargo test --locked --workspace --features postgres-storage
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --features postgres-storage --all-targets -- -D warnings
```

With a populated cache, add `--offline`. For the full reproducible suite (with prerequisites installed):

```sh
tools/verify-local.sh --live --release --docs-build --sdk-starters
```

This verifies both Rust configurations, SDKs and 13 starter variants, CLI, generated API specifications, protected local HTTPS, archive and private `DESTDIR`, and documentation. Logs and `summary.tsv` remain under `core/target/verify.*`. [Test index](https://github.com/k0dax09/stratum/blob/main/tests/README.md).
Ordinary tests run unprivileged with synthetic keys and separate directories. Do not point lab tests at an actual fleet, real databases, actual keys or an active module catalog.

## CI check selection

For ordinary changes, CI compares the resulting Git tree with the base
revision rather than only the last commit. README and measurement results
do not rebuild the core; documentation is always validated, and the site
is rebuilt when its content changes. License changes verify the relevant
archives; measurement-tool changes run their Python and shell checks
without compiling Rust. Changes to the five built-in advisory module
programs run workspace, SDK and installed-release tests, but not unrelated
API and agent archive checks. Other core, SDK, manifest and test changes
run together because they share dependencies. Unknown paths, unavailable comparison bases, manual runs
and release tags run the full core verification suite. The final
`build` check accepts only successful selected jobs and intentional skips.

### CI measurements

26 December 2026, after `v0.1.0-alpha.3`. Measured from GitHub Actions
run creation to completion (including runner queue time).

| Scenario | Time | Run |
| --- | ---: | --- |
| Full CI on main (`a5dc14df`) | 3:32 | [51933162172](https://github.com/k0dax09/stratum/actions/runs/51933162172) |
| Full CI on test branch, warm cache (`8e843ee`) | 3:41 | [51937971165](https://github.com/k0dax09/stratum/actions/runs/51937971165) |
| README only | 27 s | [51935865249](https://github.com/k0dax09/stratum/actions/runs/51935865249) |
| Documentation only, site build | 30 s | [51935958493](https://github.com/k0dax09/stratum/actions/runs/51935958493) |
| Measurement tool only | 36 s | [51936191327](https://github.com/k0dax09/stratum/actions/runs/51936191327) |

All selected checks passed. Full-suite time did not become consistently
shorter: it depends on runner load and long integration scenarios.
The warm run restored package and service API dependency caches but
compiled the core afresh. Package release compilation took 38.53 s;
this is one step, not the entire workflow. Release tags do not use
these caches. Small changes save time by selecting affected checks,
not by deleting tests.

## What counts as evidence

- A unit or local HTTPS/SQLite check proves a specific scenario with stated inputs and expected results.
- Native RPM, repository signatures, PostgreSQL and recovery on the first target platform require separate official ALT p11 VM tests. Rootless Podman is useful for a lab, but does not replace an actual QEMU guest.
- A resource measurement specifies binary, hash, platform, workload and observation period. RSS, PSS and file I/O counters are not interchangeable. The method and optional compact profile are described in [agent measurements](https://github.com/k0dax09/stratum/tree/main/tools/measure-agent).
- Do not mark a roadmap item complete based on preliminary research alone. Keep implemented, locally tested, target-tested and awaiting acceptance statuses distinct.

## Contracts, documentation and licenses

When changing HTTP API, update its generator or schema, generate and verify according to [version rules](/en/api/versioning). Update Russian and English README files, documentation and roadmap with behavior, rather than after release. Verify negative cases where relevant: another group, repeated request, wrong version, loss of connectivity and local permission denial.

Follow the [license boundaries](https://github.com/k0dax09/stratum/blob/main/LICENSES.md): AGPL for core/CLI, Apache-2.0 for SDK/protocol, CC BY-SA 4.0 for documentation and separate logo policy. Do not copy third-party files without clear origin and terms. Distribution dependency inventory contains original notices but does not replace applicable license review.

Do not commit actual secrets, private device data, dumps, build artifacts, logs containing keys, local working notes or environment settings. A review needs only the purpose of the change, concise diff, actual commands/PASS/FAIL and explicitly listed remaining limitations.
