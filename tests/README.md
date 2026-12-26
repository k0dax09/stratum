# Test suites

- `cli/`: mock-transport CLI request and output contracts. The portable `.stratummod` test uses the matching stock Rust validator (build `stratum-core` or set `STRATUM_CORE_BIN`) and verifies exact uploaded bytes and no request on malformed input; the real local HTTPS lifecycle fixture tests signed admission, forged signature refusal and compatible legacy replay.
- `deploy/`: private staging containment, repeat-install and deterministic archive regressions. Core CI and local `--live --release` share `deploy/installed-release.sh`, which checks the exact installed optimized binary and CLI against the extracted archive: foundational HTTPS contracts, bounded claim envelopes, retry after lost task receipt and transient artifact failures, signed cached registry search/import preview, and offline signature/protocol checks for all four static report modules. These checks use disposable loopback fixtures, not host service/package installation or native sandbox acceptance. The agent reconnect, artifact retry and registry fixtures accept `--binary PATH` (registry also `--cli PATH`) to repeat the same checks on a candidate without substituting the debug build.
- `sdk/`: offline Python wheel, Rust crate and Go source packaging, installed/extracted codec tests and distribution metadata.
- `integration/`: disposable local HTTPS server/agent scenarios with no host package or service changes. Includes stock-server TLS identity preflight (four matching key types, mismatched keys, wrong certificate order and invalid key; no database creation on refusal). The stock-agent claim envelope test covers exact 32 KiB responses, oversized, malformed and invalid identity/lease metadata responses with both Content-Length and chunked framing, confirming no local execution/report on refusal. The agent SQLite identity scenario checks legacy label/enrollment compatibility, fresh private files, refusal of actual detached server and unrelated databases, incompatible schemas and link/mode violations without changing the supplied file. A pinned HTTPS fixture also verifies competing local key replacements do not overwrite a pending accepted credential, and retry after a lost confirmation uses the exact same key; an optional prior CLI binary exercises fail-closed confirmation against a non-cooperating older command.
- `alt-p11/modules/`: signed modules, SDK invocation, isolation and scripts.
- `alt-p11/storage/`: PostgreSQL installation, pilot and recovery.
- `alt-p11/packaging/`: native RPM and local repository trust.
- `alt-p11/rollout/`: staged rollout, snapshots and recovery proofs.
- `alt-p11/support/`: shared native build/QEMU fixtures and guest helpers.

These are host-side test entrypoints and disposable VM guest fixtures. The Rust integration tests and independent experimental crates still live in `core/tests/`, as Cargo and their build scripts expect. Internal module HTTP scenarios are grouped by catalog, lifecycle, permissions and trust under `core/src/api/tests/modules/`; admission and PostgreSQL agent transaction tests live beside their implementation, without mixing lengthy fixtures into production source. Historical shell entrypoints in that directory link to these canonical files so existing commands keep working. Test artifacts remain under the ignored `core/target/` directory. Do not run guest cases on a real managed device.

For prerequisites and environment variables see [core test documentation](../core/MODULES.md) and the [ALT deployment guide](../deploy/rpm/README.md).

## Connected Btrfs recovery and fresh health lab

Run `tests/alt-p11/rollout/alt-p11-btrfs-connected-qemu.sh` as an
unprivileged host user. Its inputs must be inside ignored `core/target/`:

- `STRATUM_ALT_D3_FLEET`: a disposable prepared ALT p11 fleet directory
  with `test.ext4` (inert RPM 1.0 and helper fixture) and
  `server.ext4` (private PostgreSQL fixture, same test device identity).
- `STRATUM_ALT_QEMU_KERNEL`, `STRATUM_ALT_QEMU_EARLY`,
  `STRATUM_ALT_BTRFS_EARLY`: the corresponding vendor kernel and
  isolated ext4/Btrfs boot initrds.
- `STRATUM_ALT_D3_UPDATE_CORE`: current native ALT p11 server/agent
  binary with PostgreSQL storage enabled.
- `STRATUM_ALT_D3_V2_REPO`: signed inert RPM 2.0 repository fixture
  with public signing key and fingerprint.
- `STRATUM_ALT_BTRFS_HELPER_BIN`, `STRATUM_ALT_BTRFS_ISSUER_BIN`:
  the native experimental exact-update helper and Btrfs receipt/observation
  fixture binaries.

Host prerequisites include QEMU, Btrfs/ext4 image utilities, debugfs,
fakeroot, jq and OpenSSL. The runner uses fresh sparse disposable
images, verifies injected bytes and generates a separate short-lived
test CA/server certificate, removes the temporary host-side private
TLS files after injection, and never changes host trust. Networked
pairs use only Unix-stream point-to-point Ethernet, exactly one
private NIC and no default route; snapshot preparation/rescue and
provider observation/signing are offline. A complete run requires
nine guest exit-zero/poweroff markers and explicit proof/health/fence
assertions; the per-boot serial logs stay in the printed work directory.

No real managed host, production provider key, bootloader or fleet
configuration is used. The fixture intentionally rejects a report
transaction and expires its lease in the test database; the signed
proofs do not grant any new task or clear the fence.

## Local verification

From the repository root, with installed Rust, Python 3.11+, Go, Lua 5.4, jq,
OpenSSL and the build/check tooling from `sdk/python/build-requirements.txt`
and `tools/doc-requirements.txt`:

```sh
tools/verify-local.sh
# Optional: disposable localhost HTTPS, exact staged release acceptance and preinstalled docs build
tools/verify-local.sh --live --release --docs-build
# Optional: all 13 freshly generated starter builds and offline signatures
tools/verify-local.sh --sdk-starters
```

The local `module-transition-plan.py` fixture enrolls two independent stock
agents, uses actual signed static module installation, update, rollback,
removal and restore over pinned HTTPS, and verifies exact read-only receipt
plans. After a third registration the original explicit-roster idempotent
replay remains the same batch; new pinned lifecycle requests fail 409 with
no new tasks or audit. No module is invoked and no host package or service
is changed.

The optional live suite also verifies detached synthetic SQLite v0–v6 snapshots
with the real stock read-only CLI; malformed, mismatched and unrelated backups
are refused without changing source bytes.

Experimental v6 recovery health checks use the SQLite HTTP router fixture and
the isolated ALT p11 PostgreSQL 18 read-storage fixture documented in
[the PostgreSQL deployment guide](../deploy/postgres/README.md).
They verify challenge expiry/renewal, exact signed observation, replay and
audit rollback while retaining the original uncertain task fence.
The CLI fixture verifies the challenge request and exact 64-bit JSON ID.
The strict localhost HTTPS rollout fixture now covers all 13 generated operations,
including the stock health transport with saved enrollment and byte-identical
agent DB on submission. The native ALT p11 PostgreSQL 18 transport mode
uses explicit synthetic tokens and real server/CLI/agent over HTTPS; see
[the isolated PG fixture runner](../core/tests/postgres-experiment/README.md).

The command never installs dependencies, publishes artifacts, or uses inherited
Stratum device credentials. Cargo and SDK packaging are offline. Each stage
records its exit status and log under `core/target/verify.*`; the command stops
at the first failure. The optional live tests use only synthetic credentials
and private agent stores, exercising observation receipts, agent recovery
after an outage, the foundational administrative API, and rollout/recovery
request/response schemas. The latter uses synthetic reports, an explicitly
expired disposable lease and a synthetic signed proof, not physical recovery. A separate pinned HTTPS protocol fixture tests transient artifact retrieval errors using the actual agent and private signed module store; it never invokes the artifact. The optional mixed-version fixture takes two explicit local binaries; see [API versioning](../docs/api/versioning.md), with no downloaded releases. Release staging uses a private `DESTDIR`. These
checks do not replace official ALT p11 VM/PostgreSQL acceptance.

The optional `--sdk-starters` test uses disposable generated projects:
Rust/Go/Python modules for three schemas and Bash/Lua scripts for two.
It builds each offline, exercises the strict wire with synthetic
observations, signs in a temporary staging directory and checks signatures.
It does not run the Stratum sandbox, install a module on any device, or
publish an SDK. Supply a cached Rust toolchain with static x86-64 build
support and the usual SDK interpreters.

## Source dependency inventory

The deployment archive includes original upstream notice files and a deterministic
manifest for the locked host build's normal/build Cargo graph. Inspect separately:

```sh
python3 tools/dependency_inventory.py --offline --output /path/to/new-inventory
python3 tools/dependency_inventory.py --verify /path/to/new-inventory
```

Requires Python 3.11+ and the same cached Cargo graph. Dev-only edges are excluded;
build dependencies and proc macros are included. The manifest records declarations
and discovered notice bytes, not exact linked code or a legal-compliance result.

The optional offline module trust review (`tools/test_trust_review.py`)
tests missing and malformed roster reports, candidate digest mismatch,
historical verification versus policy-use blocks and exact catalog pins.
The local verifier and Core CI additionally feed actual serialized Rust
catalog/agent planner output for a synthetic signed installed/removed
fixture, with the canonical candidate digest set in memory. No root-owned
policy file is read or applied, and no module is executed.

## Exact native candidate preflight

[Candidate workflow](../docs/guide/alpha-candidate.md) records exact clean
HEAD and fixed local artifact pins, verifies without launching a VM by
default, and requires an explicit disposable QEMU run switch. The new signed
module and signed service profile2 native fixtures are not yet run on the
exact candidate. Host-only script and pure wire/package tests:

```sh
python3 -m unittest discover -s tests/alt-p11/support -p 'test_candidate*.py' -v
```

These tests never boot QEMU or execute a module/systemd command.
