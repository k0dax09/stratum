# HTTP API versioning and changes

Stratum remains a laboratory prototype. The `/v1` URL and draft OpenAPI describe implemented formats but **do not declare a stable API version**. Product release, local SDK version, signed wire-contract version and data storage version are different things. A database schema number must not imply a new HTTP interface version or product release.

## Contract change rules

- Preserve existing action names, role semantics, exact receipts, idempotency keys and lease state. If a change requires different old-client behavior, identify it explicitly; do not silently reinterpret an existing field.
- Negotiate new capabilities according to compatibility. For example, the agent sends claim capability headers; the server does not issue a managed action with an unsupported wire contract. Even an optional field can be incompatible with an older strict JSON schema.
- A trust change or signed metadata formation change requires an explicit format and old exact pin checks. Do not silently grant new permissions. Security tightening can deliberately require a client change, such as prohibiting plain HTTP when submitting a recovery proof.
- Duplicated sensitive HTTP headers are no longer accepted: single `Authorization`, `Idempotency-Key` and negotiated capability headers retain previous semantics. Invalid repeated requests are rejected instead of selecting the first value. This is explicit security tightening without changing valid wire formats.
- Server database migration is separate: explicit schema version, stopped service, verified backup and verification of previously created tasks and audit readability. A UI change is not justification for changing immutable tasks or deleting history.

Before declaring stable interfaces, confirm compatibility scenarios for old and new agents/client, deprecation rules, separate migration of breaking changes and repeatable ALT p11 target tests. New capabilities now receive portable verification, which is not yet a guarantee of updating an actual fleet.

## Local schema change checks

Generate the current three drafts in dependency order and verify route coverage:

```sh
python3 tools/generate-module-api.py
python3 tools/generate-admin-api.py
python3 tools/generate-rollout-api.py
python3 tools/check-api-coverage.py
```

Compare schema changes to a previously reviewed **local** Git revision without network access or storing a second schema copy in the repository:

```sh
# REVIEWED_REF — previously reviewed local commit or branch.
baseline=$(mktemp -d)
git archive "$REVIEWED_REF" docs/public/api | tar -x -C "$baseline"
python3 tools/api_diff.py "$baseline/docs/public/api" docs/public/api --strict
```

The JSON report classifies changes as:

- `breaking`: for example, an operation or response status was removed, a required parameter replaced an optional one, or an operation name for a client generator changed.
- `needs_review`: changed request/response format, schema reference, role, transport condition, authorization scheme or other changes requiring backwards-compatibility analysis.
- `additive`: independent new operation, new schema or optional parameter. Even this classification does not prove compatibility of a specific implementation.

Comparison resolves local references and ignores examples and text annotations, not actual JSON field names. It normalizes unordered schema element order. Arbitrary JSON Schema recursion and semantic-equivalence proofs are outside the tool's purpose. Incompatible references or invalid inputs explicitly fail.

Normal mode prints a report and returns 0 for a valid comparison. `--strict` returns 1 for `breaking` or `needs_review` and 2 for input-document error. The comparison is a review signal, not an automatic prohibition on security fixes. Routes, DTOs, JSON Schema, negative scenarios and live isolated HTTPS tests remain mandatory.

```sh
tools/verify-local.sh --live --docs-build
```

## Mixed-version verification

For two prebuilt local binaries (does not download releases):

```sh
python3 tests/integration/mixed-version.py \
  --legacy-binary /path/to/previous/stratum-core \
  --current-binary /path/to/candidate/stratum-core
```

The test creates a temporary HTTPS/SQLite lab under `core/target`, enrolls through the old agent and installs a signed test version, then replaces the binary without key reissue and updates the module. When the transfer limiter is enabled, it checks ordinary inventory through the old agent, denial of a new assignment and restored compatibility after returning the new agent. The artifact is not executed and system packages do not change. Local Go SDK build tools, Python JSON Schema and OpenSSL are required; root is not.

Two actual optimized binaries from consecutive development revisions were verified on one Debian host: seven tasks with single audit events, retained enrollment, same agent database file, signed installation and two replacements. This is not verification of every historical version or a mixed-version ALT p11/PostgreSQL test.

[Return to the current API (Russian)](/api/).
