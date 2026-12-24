# Stratum local module SDK for Go

Standard library only. The local protocol covers `ping`, `package_assess`
and `read_report` contracts. It does not query package databases,
dispatch jobs, change permissions, or expose a remote API.

From this directory, with an existing Go toolchain:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build -o /path/to/trusted/probe/module ./cmd/probe
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build -o /path/to/trusted/package-assess/module ./cmd/package-assess
```

## Local source distribution

The module path remains `stratum.local/module-sdk`; this is intentionally a
local development SDK, not a published Go proxy module. From the SDK
repository, create an existing private output directory and run:

```sh
SOURCE_DATE_EPOCH=1700000000 bash ../package-go.sh /absolute/private/output
```

The versioned source archive includes only the Go module, Apache-2.0 license
and shared conformance vectors (as a sibling of `go/`). Verify its SHA-256,
extract, and enter `go/`. Tests and examples work with the network disabled:
`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS=-buildvcs=false go test ./...`.
Consumers can use `require stratum.local/module-sdk v0.0.0` with a local
`replace stratum.local/module-sdk => /absolute/extracted/go` in their own
`go.mod`. The source bundle is not a signed module and does not install or run
anything on a managed device.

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
