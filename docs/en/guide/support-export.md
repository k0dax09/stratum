# Anonymized support summary

A small local JSON report helps distinguish connectivity, module trust and incomplete-operation problems without transferring a database. The standard client of the same version creates it; no separate server endpoint, telemetry, automatic submission or background process is needed.

## Create a report

As an unprivileged user:

```sh
mkdir -m 700 /absolute/private-reports
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/absolute/trusted/ca.pem
# STRATUM_CORE_TOKEN — already issued group operator/observer key.
stratumctl support-export classroom /absolute/private-reports/support.json
```

HTTPS, an explicitly configured trusted CA and the named group's operator/observer key or an administrator key are required. Another group, agent keys, unknown TLS trust and HTTP are rejected. The client does not use proxies, redirects or implicit system CA trust. The finished report stays on the local machine; the command does not send it anywhere.

The path must be absolute with a `.json` extension. The parent directory must already exist, be owned by the current user and have mode 0700; its ancestors must be real directories and not writable by other users (not shared `/tmp`). Symlinks and overwriting any existing name are rejected. The report is published only after complete response verification with mode 0600. If writing is uncertain, inspect any remaining file and choose a new name instead of overwriting it.

## Contents

| Field | Meaning |
| --- | --- |
| `schema` | Report format version, currently 1 |
| `database_schema_version` | Server schema version 0–7, obtained only through the API |
| `observed_at` | Server observation time, UTC Unix seconds |
| `devices` | Registered devices: never connected, seen within 300 seconds, older observations or timestamp in the future |
| `trust` | Whether a server file policy is configured, whether device lists match across the two observed snapshots, counts by known trust statuses |
| `fences.service`, `fences.rollout` | Source support, first-page entries (max. 50), truncation flag, counts by state and known reasons; saved uncertain receipt count for services only |

The report aggregates four **fixed read-only HTTPS GETs**:
`/v1/devices`, `/v1/modules/trust-status` and two requests to
`/v1/reconciliation/fences`. No assignment or task issuance is created. Each
response is limited to 512 KiB, devices to 2048 and final JSON to 16 KiB;
requests have individual bounded timeouts. An incompatible, oversized,
malformed or unexpected response schema aborts export without a partial
report. Schema version changes or backward server clock jumps between
observations are also rejected.

Observations are not one transaction across all four requests. Devices and
statuses can change between reads; the report records historical observations,
not current OS state. `supported:false` means an unavailable fence source
in an older schema, not confirmation of absence of risk. `truncated:true`
means the counts concern the first page rather than the whole fleet.
For exact group analysis, use the
[read-only fence index (Russian)](/guide/cli#незавершенные-операции-и-блокировки).

## What is excluded

Group, device, task, rollout, operation or epoch names/IDs; server address
or filesystem paths; keys, digests, policy fingerprints, signatures, receipt
contents and raw inventory; tasks, arguments and details; environment values;
catalog, database, configuration or log files. The client does not read these
for export except the explicitly configured CA for ordinary TLS verification
and necessary connection environment variables.

Even aggregate counts and timestamps can characterize fleet size and
activity. Before sharing a report with a third party, the operator decides
separately whether sharing is acceptable. This diagnostic tool grants no
additional rights, restores no server and releases no fences.

## Verify

```bash
cargo build --locked -p stratum-core --features postgres-storage
python3 tests/integration/support-export.py
```

The local HTTPS test environment verifies actual group permissions, older
and v7 SQLite schemas, truncated selection, overwrite and symlink denial,
absence of raw reports or IDs, unchanged logical database state, rejection
of malformed/oversized HTTPS responses, implicit redirects and wrong CA.
This is not a test of a real fleet or live PostgreSQL on this machine.
