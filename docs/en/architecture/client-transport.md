# Client transport boundary

Status: internal architecture with bounded TLS PEM loading.

## Context

The fixed Stratum server origin/CA client was implemented inside the agent,
but is also used by enrollment, explicit recovery/health proof and service
operation submission, and the operator's support export. Importing an agent
entrypoint from an operator diagnostic creates an unnecessary dependency.
Each protocol path also implemented its own bounded Read with the same
limit+1 technique, risking inconsistent oversize handling.

## Decision

Place the blocking **configured Stratum server client** in transport::client.
Keep origin validation and TLS configuration together: explicit PEM roots,
TLS 1.2+, no proxy/redirect, timeout, and the existing numeric-loopback
developer HTTP exception. Callers still determine whether HTTPS is mandatory,
what identity/token can be used, how to construct the request, which statuses
are accepted, JSON shape, cryptographic binding and whether mutation is
permitted. Public registry transport is a separate network policy and is not
changed. Configured server certificates, private key and client CA now
share a file reader that accepts regular files (including configured
symlinks to them), rejects special files and oversized material before
parsing, and reads at most 1 MiB + 1 byte from a descriptor. It also checks
the opened identity to reject replacements between stat and open. The
existing TLS key/leaf validation still runs before opening the server DB.

A pure transport::body bounded reader consumes at most the caller's limit
plus one byte, distinguishes oversize from I/O errors, returns exact bytes,
and does not assume a JSON contract. Every caller keeps its own current
ceiling, parsing semantics and error messages. No unbounded retry, no
credential logging, no automatic fence release or policy changes.

## Acceptance

Compare locked default and postgres-storage workspace tests before/after;
run strict Clippy for both features. Cover zero/at/over-limit, short chunk,
EOF, I/O failure, and exact reader consumption. Cover forbidden origin forms,
numeric-loopback semantics, missing/invalid CA, and actual TLS tests.
Oversized valid PEM and FIFO paths must fail before DB creation or agent
connection; a configured symlink to a PEM at the exact limit works.
Exercise existing agent enrollment, reconnect, large assignment denial,
recovery/health, service-lease, support export entrypoints with disposable
localhost fixtures.

No HTTP/API/CLI contract changes, schema/migration changes, registry changes,
new dependencies or native platform claims. OpenAPI generated files and
coverage must stay unchanged. PostgreSQL compilation/tests are not proof of
live PostgreSQL; actual ALT native acceptance is separate.
