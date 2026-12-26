# Report decision parity

The SQLite and PostgreSQL adapters acquire their existing write transaction,
recheck the active credential and exact task/device/group, and obtain an
authoritative lease observation from their own database clock. Neither the
clock nor SQL transaction is moved into a common layer.

Both then use one pure report decision in `core/src/tasks/report.rs`.
It consumes a `ReportSnapshot` and produces either a replay/commit decision
or a typed `ReportRejection`. The storage adapters map the rejection to
their existing task error; the pure layer has no SQL, credentials, HTTP,
or clock dependency.

| Observation | Result |
| --- | --- |
| Managed action over insecure transport | Reject, even if replay |
| Exact terminal outcome, attempt and detail | Replay; no mutation/audit |
| Current leased attempt, deadline strictly in future | Validate receipt; commit once |
| Queued, old/new attempt, mismatched terminal detail/outcome, expired/missing deadline | Lease conflict |

Payload validation occurs after live lease checks for new successful
receipts; exact replay preserves existing behavior. Audit event follows the
typed outcome. Adapter-specific rollback, heartbeat, time snapshot and
atomic SQL update remain unchanged. No schema, HTTP or CLI change.

Tests cover the cross-product of statuses, attempts, details, outcomes and
live/expired/missing leases, managed transport precedence, and actual
concurrent HTTPS duplicate receipt. Existing native PG tests remain
separate; compiling the PG feature does not prove native runtime parity.
