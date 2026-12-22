# Stratum local module SDK for Go

Standard library only. This prototype covers the local protocol 1 `ping`
and `package_assess` contracts. It does not query package databases,
dispatch jobs, change permissions, or expose a remote API.

From this directory, with an existing Go toolchain:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build -o /path/to/trusted/probe/module ./cmd/probe
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build -o /path/to/trusted/package-assess/module ./cmd/package-assess
```

Place the corresponding repository manifest next to the executable and
follow the trusted-directory and local-grant instructions in
[`core/MODULES.md`](../../core/MODULES.md). Do not install the examples into a
directory writable by untrusted users. Exact field names, the 512-byte
wire frame and typed verdicts are exercised by the shared conformance
vectors. Stratum, not the module, is responsible for validating verdicts
against the observed RPM data.

Legacy OS metadata uses `ReadOsRelease` and `OsRelease.Write`.
See the [shared SDK guide](../README.md) for offline signed catalog release
creation; packaging and trust configuration are independent from the SDK.
