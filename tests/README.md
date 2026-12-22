# Test suites

- `cli/`: mock-transport CLI request and output contracts.
- `alt-p11/modules/`: signed modules, SDK invocation, isolation and scripts.
- `alt-p11/storage/`: PostgreSQL installation, pilot and recovery.
- `alt-p11/packaging/`: native RPM and local repository trust.
- `alt-p11/rollout/`: staged rollout, snapshots and recovery proofs.
- `alt-p11/support/`: shared native build/QEMU fixtures and guest helpers.

These are host-side test entrypoints and disposable VM guest fixtures. The Rust integration tests and independent experimental crates still live in `core/tests/`, as Cargo and their build scripts expect. Historical shell entrypoints in that directory link to these canonical files so existing commands keep working. Test artifacts remain under the ignored `core/target/` directory. Do not run guest cases on a real managed device.

For prerequisites and environment variables see [core test documentation](../core/MODULES.md) and the [ALT deployment guide](../core/deploy/rpm/README.md).
