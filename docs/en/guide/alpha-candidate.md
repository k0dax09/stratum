# Local alpha candidate: build and native acceptance

This guide connects the **exact source revision, build bytes and disposable test environments**. It does not publish a release or package, install Stratum on an operational computer or confirm actual fleet readiness. Do not install a new candidate on school computers.

## Boundary matrix

| Variant | Status and boundary |
| --- | --- |
| SQLite / agent | Standard local functions; an agent always stores a separate local SQLite DB. |
| PostgreSQL 18 | Separate Cargo feature postgres-storage; explicit bootstrap or migration of a stopped server. PostgreSQL recommended for new ALT servers. Historical ALT p11 QEMU checks exist; the current exact candidate needs repeated acceptance. |
| Signed modules | One .stratummod through shared HTTPS catalog; separate publisher and capability policy. Local two-agent test confirmed import, corrupted signature rejection, queue, reconnection and audit. External execution denied in cloud: bubblewrap cannot create NETLINK_ROUTE socket; positive sandbox run required. |
| SQLite recovery | Inactive staging strictly v0/v1, known SHA beforehand, completed tasks only. Local restored copy worked; no automated activation of actual server. |
| Rollout/recovery | Explicit schemas v2–v6 and earlier Btrfs/QEMU tests. Recovery/health proofs do not release fences. No production provider or automated fleet rollback. |
| Service control | v7 and experiment 1 (old unsigned fixture) had actual separate ALT p11/PG18 inert-service acceptance. Profile 2 requires root policy and separate signature, only loopback HTTPS in disposable no-NIC VM. Contract/root verifier verified on local HTTPS/SQLite with synthetic callbacks; new native profile 2 not run yet. Helper not shipped by default. |
| Observability | HTTPS group-scoped reconciliation, local support-export without raw data. Do not release fences or change state. |
| Native alpha | Live PG socket also unavailable in the cloud (AF_UNIX EPERM). Compiling PG feature does not prove live PG acceptance. New RC scenarios below were verified syntactically and on synthetic inputs; both real native checks still required. |

## 1. Build in a preparation ALT p11 VM

In a clean separate official ALT p11 x86-64 VM, from exact candidate checkout, with prepared verified toolchain and Cargo cache:

```sh
cargo test --locked --offline --workspace
cargo test --locked --offline --workspace --features postgres-storage
cargo build --locked --offline --release -p stratum-core --features postgres-storage
bash deploy/build.sh --offline
```

Standard archive appears in `core/target/dist`; SHA-256 is verified separately. The archive does not contain or activate the experimental service helper. For separate laboratory helper check:

```sh
cargo build --locked --offline --release \
  --manifest-path core/tests/service-helper-experiment/Cargo.toml \
  --target-dir "$PWD/core/target/rc-helper-build"
```

Module scenario uses native SDK examples:
`sdk/go/cmd/package-assess`, `sdk/go/cmd/read-report`, Rust
`sdk/examples/probe.rs`, `sdk/examples/read_report.rs`.

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  --release -p stratum-module-sdk --target x86_64-unknown-linux-gnu \
  --example probe --example read_report
# From sdk/go: CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build
# -trimpath -buildvcs=false -o /absolute/private/path ./cmd/package-assess
# Repeat for ./cmd/read-report. Optional Python runtime:
# python3 deploy/build-module-runtime.py python3 /absolute/private/runtime/python3
```

Transfer only binaries, runtime and prepared lab images into a separate clean checkout on the QEMU host, preserving exact SHA from the preparation VM. Do not transfer production keys, actual devices or secrets from working systems. SHA records the bytes but does not prove binary provenance: record ALT version, compiler, HEAD and build method. Do not substitute a Debian-host binary for an ALT-native build.

## 2. Pin inputs and verify without running VMs

Create private directory `core/target/rc-inputs` (0700) inside a separate checkout. Place distinct regular files in it: `stratum-core`, `service-helper`, `vmlinuz`, `early.gz`, `pg-seed.ext4`; for module lab, three disks from one prepared isolated fleet seed `fleet/{server,test,control}.ext4`, `package-assess`, `rust-probe`, `go-report`, `rust-report`, `runtime/python3`. For large images, a separate sparse/reflink copy is acceptable, not a link to an operational image. Use known disposable ALT seeds from existing scenarios, not an arbitrary disk with an installed system. Kernel/initrd must match each other and the images; matching pins do not prove this until actual boot.

Record a profile manifest **without launching QEMU**:

```sh
base=core/target/rc-inputs
python3 tests/alt-p11/support/candidate-preflight.py \
  --record-pins --profile service-lease-v2 \
  --manifest "$PWD/$base/service.json" \
  --artifact core="$base/stratum-core" \
  --artifact helper="$base/service-helper" \
  --artifact service_seed="$base/pg-seed.ext4" \
  --artifact kernel="$base/vmlinuz" --artifact early="$base/early.gz"

python3 tests/alt-p11/support/candidate-preflight.py \
  --record-pins --profile signed-module \
  --manifest "$PWD/$base/modules.json" \
  --artifact core="$base/stratum-core" \
  --artifact seed_server="$base/fleet/server.ext4" \
  --artifact seed_test="$base/fleet/test.ext4" \
  --artifact seed_control="$base/fleet/control.ext4" \
  --artifact kernel="$base/vmlinuz" --artifact early="$base/early.gz" \
  --artifact package_assess="$base/package-assess" \
  --artifact rust_probe="$base/rust-probe" \
  --artifact go_report="$base/go-report" \
  --artifact rust_report="$base/rust-report" \
  --artifact runtime="$base/runtime/python3"
```

Each manifest contains schema 1, exact clean Git HEAD, fixed profile and list of local files with sizes and SHA-256. The runtime tree is hashed by canonically ordered names, types, permissions, sizes and file contents (up to 20,000 entries / 256 MiB). Record mode only pins chosen bytes; it does not certify origin or passed tests. It does not replace separate verification. Existing manifests are not overwritten.

```sh
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/service.json"
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/modules.json"
```

Status `preflight_only` / `native_acceptance:false` means verification of manifest/HEAD/formats/hashes only. Modified bytes, wrong size, different HEAD, uncommitted changes, missing inputs, extra roles, symbolic/hard links, paths outside `core/target` and unsuitable formats are rejected. The four module ELFs use the same static x86-64 build check (absence of PT_INTERP) as the signed release packager; ELF magic alone is insufficient. Recording pins also refuses to create a manifest when input inode is duplicated, core/helper is not executable or three seed disk names are incorrect. This is format verification, not proof of provenance or execution. Verification does not invoke QEMU, systemd or host installation. Checkout path must not contain spaces/quotes due to the existing lab scenario debugfs parser.

## 3. Explicit native acceptance

Only on QEMU host with required tools installed, without root, with enough free disk and RAM (5 GiB for three module guests, 3 GiB for one service VM). Do not launch other manual Stratum VMs in parallel. Wrapper locks its own launches, uses fixed checked-in runners and cleans the environment. QEMU timeouts do not create separate process groups: on Ctrl-C during waiting or overall timeout, wrapper terminates its entire group (TERM then KILL if necessary), even if the shell runner has already exited. This applies only to fixed disposable VMs; no operational server address or user command is involved.

```sh
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/modules.json" --run-disposable-qemu
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/service.json" --run-disposable-qemu
```

The module scenario creates three fresh ext4 copies of known seeds. Guest networking is only point-to-point Unix-stream Ethernet, no default route, NAT or fleet access. A separate test publisher key is issued. Stock CLI imports one actual .stratummod, rejects corrupted signature and verifies exact admission record. The existing scenario then verifies signed installation after test-agent disconnection, denial by control agent without local authorization, real sandbox/report, Rust/Go/Python SDKs, version replacement/rollback, removal and restoration. **Historic fleet seed uses separate synthetic tokens**; saved enrollment is verified by a separate local alpha scenario, not this VM preparation.

Service profile 2 launches one no-NIC ALT p11 guest with PG18 and only the inert systemd unit stratum-service-control-fixture.service. The socket is not enabled before root-owned policy with pinned public key, fresh server epoch, exact device/group, boot and local clock anchors is created. A separate stock agent uses saved enrollment and explicit signed grant. Actual start/noop/restart/stop, unsigned downgrade, corrupted signature, replay without second operation, stale observation, foreign UID and root scope are checked. For the special receipt-loss test, root explicitly stops/drains helper and pins another synthetic identity within the same guest; this is a lab step, not remote rotation or unlocking the old fence. Losing a TLS receipt after actual restart, actual 90-second lease expiry and rejection of expired signed frame must not cause a second execution or release a fence.

Each runner requires a zero guest exit marker, poweroff and its own exact PASS markers. Original seeds are neither booted nor modified; wrapper rechecks all input pins after execution. Only actual native_runner_passed with separate serial.log proves that candidate's specific profile passed. Stop at the first denial; do not weaken checks.

## 4. First launch of the package in a separate VM

Before native execution one can separately check the exact optimized distribution on Linux x86-64 (without installing onto the host):

```sh
tools/verify-local.sh --live --release
```

The shared Core CI scenario compares bytes of binary and CLI installed into private DESTDIR to the archive, then runs local HTTPS checks including claim errors, receipt loss, temporary module-fetch failures, catalog and five signed read-only modules. CLI summary is checked on synthetic receipts via HTTPS; actual agent denial and retained summary after recovery rehearsal are checked by separate alpha-demo. Logs are saved in separate stages `release-staging`, `release-module-build` and `release-live`. This verifies packaging, not native ALT acceptance or actual isolated module invocation; it does not replace steps 1–3.

Separately verify archives against exact pins: sha256sum -c for the retained pair, extract the locally built trusted archive into a new private directory. For a safe installation rehearsal from that extracted directory, use only a **new empty DESTDIR**:

```sh
stage=$(mktemp -d)
test -n "$stage" && test -d "$stage" && test "$stage" != /
DESTDIR="$stage" bash ./install.sh server
DESTDIR="$stage" bash ./install.sh agent
```

This stages files, not systemd installation on the host. Do not remove DESTDIR or use sudo for this step. Then, in separate disposable ALT VM after positive native acceptance, follow the [installation guide](/en/guide/installation): create test CA/keys, initial PostgreSQL DB and roles, check enrollment of two test agents and read-only tasks. SQLite copy or running server are not replaced automatically; do not transfer an old V7 epoch to a restored server.

## Upgrade and rollback compatibility {#upgrade-rehearsal}

Before a new release, check two independently verified executables: the previous published release and the local candidate. From the repository root, as an ordinary user:

```sh
python3 tests/integration/alpha-upgrade.py --previous-binary /absolute/previous/stratum-core --candidate-binary /absolute/candidate/stratum-core
```

Expect four `PASS` records: previous enrollment and queue, upgrading both roles, rollback, and reupgrade. The test retains disposable SQLite databases, agent identity, schema and signed module; it verifies exact tasks and audits without invoking the external module. This is a local HTTPS fixture, not a native RPM upgrade, PostgreSQL or a production fleet test.

Actual PCs, school network, public registry, publication/release, installation of access policies, production service control and automated recovery are not part of this rehearsal.
