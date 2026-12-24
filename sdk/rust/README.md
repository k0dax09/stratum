# Stratum Rust module SDK

Apache-2.0 codecs for the local JSON/stdin/stdout module contract. The SDK
neither registers agents nor connects to the server; the host supplies
observations through the declared request schema. Errors are not successful
module verdicts. Keep diagnostics on stderr.

Use as a local path dependency while the SDK is not published:

```toml
[dependencies]
stratum-module-sdk = { path = "/absolute/path/to/stratum/sdk" }
```

Examples include `probe`, `package_assess`, and `read_report`. Run `cargo test`
against the crate to verify the included shared conformance vectors. A local
crate archive can be prepared with `cargo package --offline` when dependencies
are cached. This is a development artifact, not a signed module release. The
module itself requires the separate signed-release tooling and compatible
agent runtime. The crate deliberately retains `publish = false`.
