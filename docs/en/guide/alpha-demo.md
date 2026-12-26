# Laboratory alpha demo acceptance

This is a disposable isolated lab scenario, not an installer for a real fleet. It uses standard binaries, CLI and HTTPS, a temporary Ed25519 publisher and database, not API mocks.

## Scenario

1. Enroll two unprivileged agents using invitations, collect real inventory and stop the second process.
2. Build the static Rust SDK `health-report` module, sign and import one `.stratummod`. Repeated import creates no new record; a corrupted signature on another version is rejected, leaving a rejection audit record.
3. Assign installation to both devices: the first confirms installation; the second stays `queued` at attempt zero.
4. Restart the server, repeat the request with the same ID, reconnect the second agent with its old local database, and verify the exact SHA-256 of each installed artifact.
5. Request a read-only report and check CPU count. Verify single batch-creation and terminal-result events for all six tasks, including initial inventory.

## Verify on one Linux host

Do not run as root. Requirements: stable Rust, cached Cargo dependencies (for offline example builds), static libc and binutils, Python 3.11+, OpenSSL, curl, jq, Bash and stock bubblewrap at `/usr/bin/bwrap`. Test keys stay in a temporary directory; public catalog, actual devices and active services are untouched.

```bash
cargo build --locked -p stratum-core --features postgres-storage
python3 tests/integration/alpha-demo.py --expect-blocked
```

This mode **deliberately provides an unprivileged permissions file** and verifies that both real agents refuse to execute the external module. Signed artifact installation, queue, reconnection, actual built-in inventory and audit remain fully tested. If bubblewrap is prohibited by environment constraints, its separate preflight displays the actual error; denial is not counted as successful module execution.

On a separate test Linux VM, the lab administrator must first create a real policy file (all ancestors root-owned, not writable by group or others):

```json
{"modules":[{"id":"health-report","permissions":["inventory.read"]}]}
```

Run as an unprivileged user:

```bash
python3 tests/integration/alpha-demo.py \
  --capability-policy /etc/stratum-lab/module-capabilities.json
```

This positive mode requires actual isolated execution and results from both modules. It does not substitute for the sandbox, create the policy itself, or count denial as a successful report.

For a separate PostgreSQL 18.x check, add `--pg-bindir /usr/lib/postgresql/18/bin`. The script creates only its own private temporary database in a private Unix socket directory, applies standard v1 schema with a dedicated unprivileged role and restarts that database together with the server. If the environment disallows Unix sockets, the scenario does not secretly switch to SQLite. Single-user execution is not proof of client-server verification.

## Before ALT p11 acceptance

The single-host scenario does not prove network or separate-machine behavior. Repeat with the exact release candidate on dedicated disposable ALT p11 QEMU guests: one PostgreSQL 18 server, two agents, actual trusted lab keys and independent local permission policies. The second agent must be physically powered off until the first installation confirmation. Record binary/artifact hashes, OS and database version, batch/task IDs, confirmed reports, bad-signature rejection audit and post-restart result. Until that end-to-end run is complete, do not consider the current candidate ready for an actual fleet.
