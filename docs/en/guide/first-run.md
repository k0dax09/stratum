# First run: safe rehearsal

You do not need a working school computer, Docker or Compose for an introduction. Prepare a separate local test checkout or an official disposable ALT p11 VM. A new server installed from the archive uses PostgreSQL 18, and an agent always has its own SQLite database. The server-side SQLite below is only an explicitly selected HTTPS laboratory profile.

<ArchitectureDiagram kind="first-run" />

## 1. Verify without installing

Build the candidate and verify its checksum using the [acceptance instructions (Russian)](/guide/alpha-candidate). Use only trusted sources/an archive with an independently known SHA-256. Extract into a new private directory. From the extracted archive:

```sh
stage=$(mktemp -d)
DESTDIR="$stage" bash ./install.sh server
DESTDIR="$stage" bash ./install.sh agent
python3 ./first-run-check.py "$stage/etc/stratum/server.env"
```

The last command **must fail**: the administrator token and PG password are still empty. Staging does not create system users, start systemd or create a database. Do not remove DESTDIR from these commands.

## 2. Initial ALT p11 server

Only after native candidate verification, in a dedicated clean ALT VM with official PostgreSQL 18 and an empty dedicated cluster, perform the [exact bootstrap in the installation guide](/en/guide/installation). After bootstrap but before launching Stratum, run the check using the trusted script from that same verified archive:

```sh
sudo python3 ./first-run-check.py /etc/stratum/server.env
```

The file must be regular, independent, mode 0600, owned by root or the checking user, not linked and no larger than 16 KiB. The check accepts only unambiguous literal KEY=value and comments, the exact loopback bind, standard TLS paths, the dedicated Unix socket and stratum_app user, and two distinct 64-character hex credentials (issued by bootstrap). It does not read certificates/databases, print token/password values, execute configuration or change files. With RPM packaging the script is installed at `/usr/share/stratum/first-run-check.py`. Python 3 is required only for this optional static check; server and agent do not require Python for normal operation.

```sh
sudo python3 /usr/share/stratum/first-run-check.py /etc/stratum/server.env
```

The result configuration_only, runtime_verified:false does not prove PG is running, certificates match or the service is ready: it only verifies the initial configuration shape. Optional flags, custom paths, more complex systemd syntax and migration are outside this narrow contract.

In the same disposable ALT VM, you may continue normal installation and verify HTTPS with the trusted CA, create a demonstration group and enroll test devices as described in [enrollment (Russian)](/guide/core#регистрация-отзыв-и-перевыпуск). Native verification does not authorize use on an operational fleet.

Before the first enrollment in each separate test VM, replace `stratum.example` with the actual HTTPS server name or IP (the certificate must contain that name/IP), specify the absolute CA path in the private `/etc/stratum/agent.env` (0600) and leave the other permissions commented out:

```sh
sudo python3 ./first-run-check.py /etc/stratum/agent.env --profile agent-enroll
```

For RPM use `/usr/share/stratum/first-run-check.py` instead of `./first-run-check.py`.

The `agent-enroll` check accepts only a literal HTTPS origin and CA path; it rejects placeholders, HTTP, duplicates, saved tokens and other active settings. It does not read the CA, check DNS, certificate, connectivity, enrollment or agent permissions. The service uses a separate local database path from the systemd unit; the invitation is passed through the standard `agent-enroll`, not a configuration file. After the check, continue enrollment in the lab and grant permissions in a separate explicit step.

## 3. Explicit SQLite HTTPS lab without system installation

For contract checks on a machine with a built Rust binary in core/target/debug/stratum-core, use the standard isolated scenario in the source tree:

```sh
python3 tests/integration/alpha-demo.py --expect-blocked --restore-rehearsal
```

It creates a temporary localhost HTTPS/SQLite test environment, uses fresh single-use invitations and two retained agent identities, and verifies a signed module, a queue for a disconnected device, reconnection, duplicate protection, audit and a separate recovery rehearsal. It requires the build/SDK/CLI dependencies specified in the script sources. The expect-blocked mode verifies **denial** of external execution in a constrained environment; positive native sandbox acceptance is still required.

If you deliberately use a manual SQLite template in a separate test VM, select exactly sqlite, a fresh 64-character hex administrator credential, uncomment both standard TLS paths, do not add other settings and check the private file:

```sh
python3 tools/first-run-check.py /absolute/private/server.env --profile sqlite-lab
```

This is not migration or backend switching on an existing server. Prepare the TLS file separately and securely and verify the certificate in the client; no configuration check replaces actual launch/API/acceptance.

## 4. Success criteria

- [ ] Archive layout, SHA-256, exact HEAD and profile verified.
- [ ] Staging creates expected files and rejects an unfilled profile.
- [ ] After bootstrap the initial profile passes static verification.
- [ ] Native ALT/PG, actual sandbox, retained enrollment, disconnected agent, signature and audit verified in an isolated lab.
- [ ] Before working on actual PCs, separate checks of policy, backup/recovery and operations are complete.

A constrained cloud environment is not proof of live PostgreSQL or a native ALT VM. Separate historical native tests cannot replace exact acceptance of the current candidate.
