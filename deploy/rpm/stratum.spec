Name: stratum
Version: 0.1.0
Release: %{?stratum_release}%{!?stratum_release:alt1}
Summary: Stratum Linux infrastructure administration prototype
License: AGPL-3.0-only AND Apache-2.0 AND CC-BY-SA-4.0
Group: System/Servers
URL: https://github.com/k0dax09/stratum
Source0: stratum-linux-x86_64.tar.gz
Source1: stratum-prepare.sh
Source2: stratum.sysusers
ExclusiveArch: x86_64
# The payload was linked on ALT p11; dependencies are explicit to avoid
# inferring sonames or script interpreter providers from the packaging host.
AutoReqProv: no
Requires: bash, coreutils, glibc-core, libgcc1, systemd, curl, jq, openssl, util-linux
%global __spec_install_post %{nil}
%global debug_package %{nil}

%description
Rust server, agent and CLI for administering an authorized Linux test fleet.
This package installs only programs, service definitions and explicit
provisioning tools. It does not start a service, initialize a database or
write a Stratum configuration. PostgreSQL is an explicit fresh profile on
ALT p11; existing SQLite installations remain unchanged.

%prep
%setup -q -n stratum-linux-x86_64

%build
# Source0 contains the separately tested native ALT release.

%install
install -D -m 0755 stratum-core %{buildroot}%{_bindir}/stratum-core
install -D -m 0755 stratumctl %{buildroot}%{_bindir}/stratumctl
install -D -m 0755 %{SOURCE1} %{buildroot}%{_sbindir}/stratum-prepare
install -D -m 0644 %{SOURCE2} %{buildroot}%{_prefix}/lib/sysusers.d/stratum.conf
for role in agent server; do
    unit="%{buildroot}%{_prefix}/lib/systemd/system/stratum-${role}.service"
    install -D -m 0644 "stratum-${role}.service" "$unit"
    sed -i 's@/usr/local/bin/stratum-core@%{_bindir}/stratum-core@' "$unit"
done
install -d -m 0755 %{buildroot}%{_datadir}/stratum/postgres
install -m 0644 *.env.example %{buildroot}%{_datadir}/stratum/
# Optional read-only operator preflight; run explicitly with Python 3.
install -m 0644 first-run-check.py %{buildroot}%{_datadir}/stratum/
install -m 0644 postgres/*.sql %{buildroot}%{_datadir}/stratum/postgres/
install -m 0644 postgres/compact-profile.conf %{buildroot}%{_datadir}/stratum/postgres/
install -m 0755 postgres/bootstrap-alt.sh %{buildroot}%{_datadir}/stratum/postgres/

%files
%doc LICENSE LICENSE-SDK-APACHE-2.0 LICENSE-DOCS-CC-BY-SA-4.0 LICENSES.md README.md THIRD-PARTY
%{_bindir}/stratum-core
%{_bindir}/stratumctl
%{_sbindir}/stratum-prepare
%{_prefix}/lib/sysusers.d/stratum.conf
%{_prefix}/lib/systemd/system/stratum-agent.service
%{_prefix}/lib/systemd/system/stratum-server.service
%{_datadir}/stratum

%changelog
* Mon Dec 21 2026 Stratum maintainers <maintainers@example.invalid> 0.1.0-alt1
- Local, offline ALT p11 packaging candidate.
