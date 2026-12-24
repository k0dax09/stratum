# D1: Rust + PostgreSQL experiment

This standalone crate is **not** connected to `stratum-core server`.
Its own lock file pins the established `postgres` driver, and does not
change the production workspace or introduce backend selection, data
migration, or fallback. Device SQLite is unaffected.

The fixture writes one synthetic group/device, accepts only a single
read-only `package_check`, and creates no real RPM operations. The
acknowledgement is synthetic report data. All writes made by this
experiment use one transaction-scoped advisory lock. This is a prototype
serialization rule, not a production throughput result. The experiment
checks current lease attempt/expiry, scopes actions to the synthetic
database identities, and retains write history. This section describes the standalone queue test; the HTTPS fixture is below. Enrollment, real HTTP/TLS
authentication, multi-device dispatch, real agent transport, retention,
backup, and database migration are deliberately not implemented here.

## Run on disposable ALT p11 only

You need existing project-local official ALT-derived images
`localhost/stratum-a2-build` (native Rust) and
`localhost/stratum-d1-pg-p11` (PostgreSQL 18 and OpenSSL), from the
previous ALT fixtures. From the Stratum repository root:

```sh
d="$PWD/core/tests/postgres-experiment"
p="$PWD/core/target/a1-podman"
mkdir -p "$d/.cache/"{cargo,native,tmp}
CARGO_HOME="$d/.cache/cargo" TMPDIR="$d/.cache/tmp" \
  cargo fetch --locked --manifest-path "$d/Cargo.toml"

export TMPDIR="$p/tmp" XDG_RUNTIME_DIR="$p/xdg" XDG_CONFIG_HOME="$p/cfg"
pod() { podman --root "$p/root" --runroot "$p/run" --storage-driver=vfs "$@"; }
opts=(--rm --pull=never --network=none --userns=keep-id --user "$(id -u):$(id -g)" --cap-drop=all --security-opt=no-new-privileges)
pod run "${opts[@]}" -v "$PWD:/src:ro" -v "$d/.cache:/build:rw" \
  -w /src/core/tests/postgres-experiment -e CARGO_HOME=/build/cargo \
  -e CARGO_TARGET_DIR=/build/native -e HOME=/build -e TMPDIR=/build/tmp \
  localhost/stratum-a2-build cargo test --locked --offline --no-run
# Use the exact executable name just printed by Cargo:
testbin="$d/.cache/native/debug/deps/stratum_postgres_experiment-REPLACE_ME"
work=$(mktemp -d "$d/.cache/pg-run.XXXXXX")
pod run "${opts[@]}" -v "$d/run-alt.sh:/opt/run-alt.sh:ro" \
  -v "$testbin:/opt/experiment:ro" -v "$work:/work:rw" \
  localhost/stratum-d1-pg-p11 bash /opt/run-alt.sh /opt/experiment
```

Only the explicit Cargo dependency fetch needs Internet access. The test
creates a fresh PostgreSQL 18 cluster in the private scratch mount,
authenticates with a generated test-only SCRAM password, listens only on
its own Unix socket, checks failure of a wrong password, and cleans up.
The test will not connect to an ordinary UNIX socket or TCP server. To
rerun, start a new disposable fixture; never use a live cluster.

## Narrow HTTPS / native-agent fixture

This separately built binary is still **test-only**. It has no invitation issuance, key reissue or administration endpoints;
there is no SQLite fallback, migration, or generic dispatch. It accepts
one scoped preseeded invitation and one read-only action
(`package_check`), including the corresponding claim and both stock
report outcomes. The history endpoint remains only a fixture subset.

Use the same two prepared offline containers and private mount as above.
In the ALT Rust build container, run:

```bash
cargo test --locked --offline
cargo build --locked --offline --bin postgres-http-fixture
```

From the repository root (after defining `d`, `pod` and `opts` above):

```bash
agent="$PWD/core/target/ALT_NATIVE_BUILD/target/debug/stratum-core"
work=$(mktemp -d "$d/.cache/pg-http.XXXXXX")
pod run "${opts[@]}" \
  -v "$d/run-alt.sh:/opt/run-alt.sh:ro" \
  -v "$d/http-smoke.sh:/opt/http-smoke.sh:ro" \
  -v "$PWD/deploy/postgres/0001_server.sql:/opt/schema.sql:ro" \
  -v "$d/.cache/native/debug/postgres-http-fixture:/opt/http-fixture:ro" \
  -v "$agent:/opt/agent:ro" -v "$work:/work:rw" \
  localhost/stratum-d1-pg-p11 \
  bash /opt/run-alt.sh /opt/http-fixture --http /opt/agent
```

The runner seeds a scoped operator and one-time invitation; the unchanged
agent generates and persists its own credential. The runner creates
a temporary CA/server certificate, and leaves all networking disabled
except container-local loopback HTTPS. PostgreSQL remains socket-only
with SCRAM. A stock ALT agent reads real RPM, reports over HTTPS, and
the fixture compares stored version, no-grant failure and audit events.
Unknown and expired invitations are rejected, as is replay with a fresh
key. An identical active key may safely retry within TTL (HTTP 200) with
no duplicate enrollment. The dedicated native test can be invoked with
`bash /opt/run-alt.sh /opt/experiment --invitation`. This does not
enable a PostgreSQL backend in the normal `stratum-core server`.

## Scoped read verification

The HTTPS smoke command above also checks three existing wire shapes against
PostgreSQL: `GET /v1/groups`, `GET /v1/devices?group=lab`, and
`GET /v1/devices/{id}?group=lab`. The test-only identity table supports scoped
operators and viewers for these reads; global admin, group administration and
production error-body/extractor parity are not implemented. Device lists are
sorted by ID using the schema's C collation. Device cards keep null fields and
select the latest applied inventory by task ID for the same device and group.
A missing or invalid latest inventory becomes null; older inventory does not
substitute for it.

The smoke uses the stock ALT agent for the existing RPM workflow. The read-test
inventory and OS rows are synthetic because this fixture does not dispatch
inventory or OS actions. The test checks out-of-scope access, an agent read
denial, missing devices, invalid IDs, sort, null and latest-inventory behavior.
A fresh scratch directory and the `--http` mode shown above run both the RPM and
read assertions in the same isolated PostgreSQL 18 fixture.

## Differential SQLite / PostgreSQL 18 HTTPS smoke

Use the same offline Podman command and mounts as in the HTTPS example,
replacing its final line with:

```bash
bash /opt/run-alt.sh /opt/http-fixture --parity /opt/agent
```

Both runs use the same driver scenario, actual ALT agent binary and RPM
database, private TLS, and distinct test databases. The SQLite run provisions
its synthetic groups, operator and invitations via the normal admin API; the
PostgreSQL fixture seeds them directly. The runner checks enrollment (including
unknown, expired and redeemed invitation with a different key), scoped
denials, task creation, idempotent replay and changed-action rejection, an
applied Bash check and a failed check without the local grant. It restarts
each HTTP server and verifies persisted task states and ordered shared audit
event names (SQLite via API, PostgreSQL via private socket). It diffs only
these asserted observations; credentials, timestamps, and backend-local
identifiers are not compared across runs. Within each run replay must retain
exactly the same IDs.

This is not exact wire parity: error bodies, fixture-specific role/route
coverage, admin provisioning events, audit payloads, inventory and concurrent
lease behavior are outside the comparison. Neither server binds outside
loopback; no RPM packages are installed. The normal runtime still uses SQLite.

For the ordinary core binary (not this fixture's HTTPS server), the
`--core-parity` run is documented in `deploy/postgres/README.md`.

### Experimental v6 health transport

In the existing isolated ALT p11 PostgreSQL 18 guest, place the native
PostgreSQL-feature binary at `/opt/stratum-core`, stock CLI at
`/opt/stratumctl`, this runner at `/opt/run-alt.sh`, and the repository
migration SQL, API JSON drafts and `tests/integration/{rollout-api.py,api_fixture.py}`
under `/src`. Run as the fixture's non-root user:

```sh
bash /opt/run-alt.sh /opt/stratum-core --rollout-health
```

The fixture starts a new private SCRAM PostgreSQL 18 socket database,
applies the stopped-server migrations v1–v6 and runs the actual HTTPS
server, stock CLI and stock health proof transport on synthetic data.
The minimal ALT Python environment does not need sqlite3 or jsonschema:
the explicit native mode uses synthetic agent tokens, checks transport,
expiry, revocation, replay and retained fence, and leaves agent DB absent.
The ordinary host fixture validates all JSON Schemas and additionally
tests the saved local agent credential, stock reissue and DB byte invariance.
No real provider private key, RPM update or root restore is involved.
