# Installing Stratum

For a first look, follow the [safe first-run rehearsal](/en/guide/first-run).

The current candidate first goes through [local preparation and exact native acceptance](/en/guide/alpha-candidate). Until then, use staging or disposable dedicated ALT VMs, not a working system. Do not activate the experimental service helper or transfer keys/epoch from another or restored database.

## Build from source

Linux requires Rust and Cargo, a C compiler, GNU tar, gzip and coreutils. Run from the repository root:

```sh
bash deploy/build.sh
```

The script checks `Cargo.lock`, builds the core in release mode and creates `core/target/dist/stratum-linux-<architecture>.tar.gz` and its SHA-256 checksum. To build from a populated Cargo cache, add `--offline`. The binary is `core/target/release/stratum-core`. The build requires Python 3.11+ for `THIRD-PARTY/DEPENDENCIES.json` and upstream notices; this is a list of the locked normal/build graph, not an exact list of linked libraries or a licensing conclusion.

Given identical input bytes, the archive is reproducible: paths are sorted, ownership and timestamps normalized, and the gzip header omits packaging time. The default epoch is zero; `SOURCE_DATE_EPOCH` explicitly specifies a source Unix timestamp. This is a packaging guarantee for identical bytes, not a claim of byte-identical compilation across systems. Artifacts and SHA-256 are first prepared alongside the previous archive; tar, gzip or hashing failures do not damage the previous pair. Symlinks in output names and the dist directory are rejected. The final two renames are not atomic together: verify SHA-256 before use.

For checks without installation, use the [local lab](/en/guide/core#local-verification) or [two QEMU VMs](/en/guide/core#two-virtual-machine-test).

### Separate compact agent

The opt-in candidate binary uses the same agent commands, HTTPS,
credentials and SQLite but rejects server and administrative commands.
Build a separate checksummed archive without the server PostgreSQL feature:

```sh
bash deploy/build.sh --agent-only
```

The archive `core/target/dist/stratum-agent-linux-<architecture>.tar.gz` and its SHA-256 do not replace the standard distribution. Alternatively build only the executable:

```sh
cargo build --locked --profile release-compact -p stratum-core --features agent-binary --bin stratum-agent
```

First verify installation in an isolated staging directory from the repository root:

```sh
stage=$(mktemp -d)
DESTDIR="$stage" STRATUM_INSTALL_BINARY="$PWD/core/target/release-compact/stratum-agent" bash deploy/install.sh agent --standalone-agent
```

The option installs `stratum-agent` separately from `stratum-core`, changes
only the agent service executable path, and retains existing configuration,
database and service hardening; the server and CLI are not replaced.
It is not part of the published standard alpha.2 archive. Before real
migration, complete native acceptance on the target OS, back up state
and stop the agent service; normal `install.sh agent` from the standard
archive restores the former service command without migrating the agent
database. Do not switch a production service before verification.

## Release archive

GitHub Actions builds a Linux x86-64 archive and attaches it to successful runs. Pushing a `v*` tag publishes the archive and checksum to GitHub Releases. The build uses system Linux glibc. For other distributions or architectures, build from source on the appropriate system if necessary. [GitHub Actions builds](https://github.com/k0dax09/stratum/actions/workflows/core.yml) · [Releases](https://github.com/k0dax09/stratum/releases).

After downloading, put the archive and checksum file in the same directory. For x86-64:

```sh
sha256sum -c stratum-linux-x86_64.tar.gz.sha256
tar -xzf stratum-linux-x86_64.tar.gz
cd stratum-linux-x86_64
```

## RPM from a local ALT p11 repository

On `main`, the server, agent and CLI are in the `stratum` package for ALT p11 x86_64. Native builds, a local `rpm-dir` source, signed indexed APT repository and offline install in a clean QEMU VM have been tested separately. See `deploy/rpm/README.md` for commands. Test keys are disposable, not release keys.

After installing the RPM, prepare the desired role with `sudo /usr/sbin/stratum-prepare server` or `sudo /usr/sbin/stratum-prepare agent`. For a clean local server, run the bootstrap in the next section using `/usr/share/stratum/postgres/bootstrap-alt.sh`. When enrolling an agent, use `/usr/bin/stratum-core`. Configuration and databases occupy the same directories as an archive installation.

## New local server on ALT p11

The archive includes PostgreSQL support. A **clean dedicated** ALT p11 server needs official PostgreSQL 18 (`postgresql18-server`) installed with the standard `postgresql.service` and an empty `/var/lib/pgsql/data` directory. Do not apply this profile to an existing cluster or Stratum server with data. From the extracted archive:

```sh
sudo bash install.sh server
sudo bash postgres/bootstrap-alt.sh --fresh-local-alt-p11
sudo systemctl enable --now stratum-server
sudo systemctl status postgresql stratum-server
```

Bootstrap starts PostgreSQL without a TCP listener and applies schema versions 1–7. Stratum connects over the Unix socket `/run/stratum-pg` using a dedicated `stratum_app` role without database ownership or schema modification privileges. The password and administrator key are written to `/etc/stratum/server.env` with mode `0600` and are not printed to the terminal. Only root and the service group can access the TLS key. Bootstrap refuses to overwrite a non-empty cluster, existing configuration or Stratum state.

For a **new dedicated cluster** only, explicitly select the experimental compact profile: `sudo bash postgres/bootstrap-alt.sh --fresh-local-alt-p11 --pg-profile=compact`. For RPM use the same flag with `/usr/share/stratum/postgres/bootstrap-alt.sh`. This sets 32 MiB shared buffers, 20 database connections, 2 MiB work and 32 MiB maintenance memory without changing write durability or autovacuum. It is not a memory cap or a recommendation for large workloads. Omitting the flag preserves vendor PostgreSQL settings; upgrades and existing databases are not retuned. Rollback requires a backup, stopping your dedicated instance and explicitly replacing the protected `/etc/stratum/postgres-compact.conf`; see `deploy/postgres/README.md` for the procedure.

This profile listens **only** on `https://127.0.0.1:8092`. `/etc/stratum/ca.pem` is a local CA for the CLI and agent on that machine; the initial certificates are suitable for local testing, not a networked fleet. Do not send `server.env` to an agent or print its contents in logs. For example, after supplying the CLI key through a protected environment:

```sh
export STRATUM_CORE_URL=https://127.0.0.1:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
stratumctl groups
```

### Existing SQLite server

Reinstalling preserves `/etc/stratum/server.env` and the existing SQLite database. Starting the binary without a backend selection still uses SQLite; agents always retain SQLite. If SQLite is deliberately needed on a **new** machine, before bootstrap manually use the archive's `server.sqlite.env.example` instead of the new template and configure the token and TLS. To migrate existing data, first make a backup, stop the server and use the separate planning, migration and recovery procedure from `deploy/postgres/README.md` in **this source tree**; no automatic backend switch occurs.

## Installing the agent service

```sh
sudo bash install.sh agent
sudoedit /etc/stratum/agent.env
```

Set the HTTPS server address and trusted CA path. The CA file must be readable by the `stratum-agent` system user. The server issues a one-time invitation for the device and group. Run in Bash, substituting your server address and path:

```bash
read -rs -p 'Код приглашения: ' stratum_invitation
printf '\n'
printf '%s\n' "$stratum_invitation" | sudo -u stratum-agent env \
  STRATUM_CORE_URL=https://stratum.example:8092 \
  STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem \
  STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite \
  /usr/local/bin/stratum-core agent-enroll
unset stratum_invitation
sudo systemctl enable --now stratum-agent
sudo systemctl status stratum-agent
```

Agent data stays in `/var/lib/stratum-agent`. Invitations, revocation and key reissue are covered in the [core guide](/en/guide/core#enrollment-revocation-and-reissue).

## Reinstalling

The script replaces the binary and service for the selected role, retaining configuration and databases. For each role (server and agent), missing configuration combined with an existing service or a non-empty/inaccessible state directory blocks installation before writing files. This is not a new instance: first recover the previous configuration or explicitly prepare migration. Restart installed Stratum services after an update. To verify layout without system changes, set `DESTDIR` to the canonical absolute path of an existing private temporary directory (`realpath -e`). The script checks directories and final files before writing, refusing symlinks and incorrect file types. In this mode it skips system-user creation and systemd daemon reload. Do not use a shared directory with concurrent writers or mount points: preflight checks are not a filesystem sandbox.

Packaging status is documented in the [roadmap](/en/roadmap).
