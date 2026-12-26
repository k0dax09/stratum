# Standalone Stratum agent

This optional Linux archive contains the compact agent, not a server.
The standard Stratum archive is unchanged. The agent uses the same HTTPS
protocol, private SQLite and grants as the combined executable.

## Verify and stage

Check the downloaded archive with its adjacent `.sha256` file **before**
extracting. From the extracted agent archive:

```sh
stage=$(mktemp -d)
DESTDIR="$stage" bash install.sh agent --standalone-agent
```

Staging does not start the service. It installs a separate
`/usr/local/bin/stratum-agent`; server executable and CLI are untouched.
For deployment, use the installation guide and first-run checker for your
target OS: https://k0dax09.github.io/stratum/en/guide/installation.html .

Before changing an existing machine, verify the build on that OS, back up
the private agent configuration and database, and stop the agent service.
`install.sh agent --standalone-agent` preserves existing identity/configuration.
The standard archive's `install.sh agent` restores the previous service
command without a database migration. No automatic restart is performed.
Do not install this archive as a server or substitute it for `stratum-core`.

Native acceptance and scope are documented with the release. The dependency
inventory describes the locked Cargo graph, not exact binary linkage.
