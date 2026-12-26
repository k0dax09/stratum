# Experiment: signed service lease

## Design and version boundary

V7 server retains a one-shot claim, exact enrolled device/group, immutable command and immutable database-time issue/deadline. The previous step verified agent/helper only in one no-NIC ALT p11 guest. But the agent is an unprivileged intermediary and its clocks/checks cannot authorize root. A new dedicated lab mode signs the **exact issued assignment**; root helper verifies Ed25519 and locally pinned scope independently of the agent. This is not production policy or general-purpose systemd control.

- A separate server Ed25519 key, not TLS key, enrollment or module publisher. Never include the private key in assignment, journal or package.
- Root policy preconfigures exact peer UID, literal inert unit, allowed verbs, specific device/group, current unique epoch and public key. The agent cannot change these. Never trust the first observed signed epoch.
- Canonical ASCII fields: operation ID, epoch, device/group, literal unit, verb, before boot/state/invocation/changed, issued_at/deadline. One fixed domain separation and version. No alternate encoding, whitespace, extra fields or unknown units/verbs.
- Root verifies pinned key/scope/epoch, signature, clocks, 90-second interval, current boot and observation before journal; rechecks immediately before the system effect. Does not issue success for an invalid/uncertain postcondition. Intent before effect and global op ID remain mandatory. Exact replay does not repeat effects; differing payload under same ID conflicts.
- A signed lease does not instantly tell root about credential revocation or server restart. On epoch changes the operator stops/drains the helper and explicitly replaces root policy before resuming claims. Limited time and trusted local clocks bound the guarantee. Do not restore old root journal or signing keys without a separate procedure. No automatic reconciliation.

Previous unsigned protocol is only allowed by the earlier explicitly selected isolated test profile; the signed profile never accepts unsigned control. No LAN, packaged installation of privileged service, automatic polling or fence release. Available host checks do not imply renewed ALT p11 acceptance.

## Wire contract

```text
control-signed-v1<TAB>id<TAB>epoch<TAB>device<TAB>group<TAB>unit<TAB>verb<TAB>boot<TAB>state<TAB>invocation<TAB>changed<TAB>issued_at<TAB>deadline<TAB>signature<LF>
```

`id`, `epoch`, `boot` and active invocation are 32 lowercase hex, nonzero; inactive invocation is such an ID or `-`. Device/group use 1–64 ASCII letters/digits/underscore/hyphen. Numbers use canonical decimal notation only; `changed > 0`. Unit only `stratum-service-control-fixture.service`, `start|stop|restart`, `active|inactive`; restart requires active. Duration exactly 90 seconds. Signature is 128 lowercase hex Ed25519. Signed bytes: ASCII `STRATUM-SERVICE-LEASE-V1` + NUL + all fields from id to deadline separated by TAB with LF (no wire prefix or signature). Frame up to 768 bytes. Exact proof is stored in the existing durable journal; global ID remains its key.

## Explicit mode 2 (closed lab)

Server experiment 1 is the old unsigned fixture; mode 2 requires loopback HTTPS and a separate private 32-byte raw seed (`0600`, owned by server process, independent regular inode, protected directories, no symlink/hardlink).

```sh
# Only for disposable lab; seed outside repository, root policy and logs.
# Create key manually in a separate owner-private directory (umask 077).
export STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=2
export STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE=/absolute/private/lease.seed
stratum-core service-lease-public-key /absolute/private/lease.seed
# Only public key printed. Private seed is not in package/assignment.
# Activate epoch separately via stock stratumctl service-operation-epoch.
```

The signed agent declares `"authorization_profile":"signed-v1"` in claim. Missing or wrong profile is rejected **before** durable issue; legacy server accepts only absence of the field. After confirmed V7 single-issue transaction the server signs the exact assignment and adds `authorization`. If proof cannot be constructed, issued record is not rolled back or reissued. Unsigned profile does not return `authorization`. Signed mode requires distinct explicit agent `STRATUM_CORE_SERVICE_OPERATION_GRANT=service.control.experiment.signed`; legacy grant rejects signed proof, signed grant rejects missing or contradictory assignment proof. It transfers exactly the original signed frame; root, not agent, ensures signature trust.

Root policy schema 2 has **nine** lines (TAB, final LF), with actual preverified values; the following are category names, not literal values:

```text
schema  2
uid     CLIENT_UID
unit    stratum-service-control-fixture.service   start,stop,restart
key     SERVER_PUBLIC_KEY_LOWER_HEX
epoch   ACTIVE_EPOCH
device  EXACT_DEVICE
group   EXACT_GROUP
boot    CURRENT_BOOT_LOWER_HEX
anchor  REALTIME_SECONDS        BOOTTIME_SECONDS
```

Anchor is a root-trusted same-boot pair of integer CLOCK_REALTIME and CLOCK_BOOTTIME seconds, observed when explicitly configuring the profile. On epoch/boot/key change or clock drift, stop issuance and stop/drain helper, then consciously repin policy. Unprivileged agent cannot choose anchor/key/epoch; root verifies mode/ownership by the previous path. Tolerance between projected realtime and direct realtime is 2 seconds; strict no future issuance by direct clock; expiry conservatively uses larger clock + 2 seconds. Before intent and invocation, verify a remaining 20-second reserve for bounded systemctl; if time is lost after intent, mark UNCERTAIN. Replay after deadline gives no historical control receipt even with exact journal match. Old schema 1 does not accept signed frame; schema 2 does not accept unsigned. Journal remains blocking per global operation ID across both versions.

Root verification immediately before invocation reduces TOCTOU from unprivileged agent suspension. Trusted root, correct clock anchors and absence of concurrent external control remain preconditions; this is not an atomic guarantee against suspension of the root process itself, clock jumps with substitution of root policy, or immediate server revocation. No repeated issuance, arbitrary unit, automatic fence clearing or production installation.

## Reproducible verification

```sh
cargo test --locked --offline -p stratum-service-lease
cargo test --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline
cargo build --locked --offline -p stratum-core --features postgres-storage
python tests/integration/service-lease-api.py
```

Host scenario tests actual pinned TLS/SQLite V7, distinct private seed + public-key command, exact committed one-shot claim, independent OpenSSL verification of signature and exact packet in the same root helper parser/journal with synthetic callbacks without systemctl. The host lacks a designated ALT VM; attempting to run the standard root helper executable must fail. This tests contract/server signing/executor state machine, not native acceptance of signed mode on ALT p11 or production PostgreSQL.

## Prepared renewed native acceptance

[Exact local candidate acceptance (Russian)](/guide/alpha-candidate) chooses the explicit separate service-lease-v2 profile. The extended existing no-NIC QEMU runner prepares root policy schema 2 only after a dedicated signer and fresh epoch. Default old unsigned profile is unchanged. The new scenario requires actual ALT p11/PG18 and inert systemd checks, including negative signed frames and receipt loss. Syntax and pure wire fixtures were verified; native execution of the new profile remains mandatory, and its success is not claimed.
