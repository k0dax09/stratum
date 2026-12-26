# Test record

Sections before “New core and local verification” describe the early prototype in `legacy/original/`. Subsequent sections concern current code under `core/`. Comparative timing is planned using a [separate methodology](/en/experiment). These are historical records, not a current status summary: later ALT p11, PostgreSQL, RPM and resource checks are listed in the [roadmap (Russian)](/roadmap) and [current status](/en/guide/status).

## Test environment

A lab can be assembled on a single Debian computer. The first stage runs a server and clients A and B in three Debian containers on one host. The commands and artifacts for this lab belong to the previous prototype. For the current core use the [guide (Russian)](/guide/core). A VM may be used separately, for example to test client reboot. Each must have its own package database, local user and independently changeable network settings. Use test names, accounts and packages. Physical printers and school computers are not required.

On Debian one can check registration, task delivery, installation of a test DEB and version report. To confirm ALT Linux support, separately check installation from an ALT repository and agent service operation on that target.

## First-stage result

In a lab using three Debian trixie containers, the server enrolled `agent-a` and `agent-b`. At check time each had 78 installed packages including `dpkg` version `1.22.22`. All API names and versions matched both clients' dpkg databases. Repeated reports and restart of agent A were tested: device count remained two. After stopping both agents and restarting the server, both records remained in the registry. These values are specific to the tested image; rebuilding may alter the Debian package set.

## Implementation sequence

1. **Device registry.** Start with one end-to-end scenario. Agent enrolls with local server and sends control-app version. Connect a second agent. Verification: server distinguishes A/B and reads package version and last report time for each client. Reconnecting retains device identity.
2. **Shared catalog and group profile.** Assign one app version to both clients. Include test DNS server and local user-group membership in a separate profile for A. Agent reconciles state, applies required changes and reports per operation.
3. **Web panel and audit.** Run the same scenario from the administrator panel. For each device show assignment, last report and task state. Disconnected client remains queued. Task claim and result acknowledgment are separate events.
4. **Update rollout.** Verify new version startup in the test environment. Success permits assignment to pilot group A. After pilot confirmation, an update can progress. Verification failure prevents moving to the next stage. Test, pilot and other devices are logical rollout stages for which one host is sufficient.

## Acceptance

| Scenario | Check |
| --- | --- |
| Shared version and different settings | Start with previous app version on A. After applying on A/B, verify installed version via OS tools. On A confirm test-name resolution and membership of assigned user group. On B compare DNS and groups to initial state. Compare results with panel reports. |
| Disconnection and replay | Stop agent before assignment. Verify queued state, restore connection and wait for confirmation after reconciliation. Repeat task delivery. Ensure user permissions are retained and result corresponds to current policy version. |
| Successful and failed release | Prepare two test packages. One passes startup check, the other fails. Start each run from clean state. For the first verify transition to pilot; for the second verify logged reason and no new pilot task. |
| Comparison with manual configuration | Run one scenario manually and through Stratum three times each, alternating order and restoring initial state. For each run record administrator active time, waiting, errors and final state. Compare median active time given identical results. |
| Agent resources | Measure idle RSS and CPU time in the lab, record conditions and observation duration. RSS target up to 5 MiB. |

Record component versions, initial A/B states, assigned policy, client observations and corresponding audit entries. Conclusions of such a test concern two clients on a single host. School-network load, peripheral and graphical-session tests need separate trials.

## Management check on 16 December 2026

Four Debian trixie containers were launched on a separate Linux host. Server, test machine bench and workstations agent-a/agent-b used separate credentials. Eight assignments were made through the working panel at port 8090. SQLite retained 24 assignment, agent claim and result events. Management uses a local key. Scenario restricted to fixed targets and test DEB packages.

| Panel check | Observation |
| --- | --- |
| Profile with B stopped | A moved from 0.9 to 1.0. B stayed at 0.9 until launch, then confirmed 1.0. |
| Repeated assignment | On A, agent resolved lesson.test to 192.0.2.42 and verified student membership in classroom. Copies of A files showed test DNS address and one student entry in classroom. B retained Docker DNS 127.0.0.11; classroom group stayed empty. |
| Negative test | App 2.1 on bench returned code 42. Clients retained 1.0. |
| Positive test | After bench test of 2.0 and pilot, A confirmed 2.0 while B remained 1.0. After broad assignment both confirmed 2.0. |
| Restart | Docker restored original resolv.conf. After correcting this, agent A reapplied confirmed profile at startup. Package version, group and audit remained. |
| Access and stage control | Wrong key returned HTTP 403, attempted mass assignment without a new pilot returned HTTP 409. Queue unchanged. |

For each of three agents, 79 installed packages were compared against copies of dpkg databases, control-app contents, resolv.conf and classroom group. Browser verification passed in Chromium at widths of 1440 and 375 pixels. These measurements do not confirm time savings, RSS target, systemd/RPM operation on ALT Linux or readiness in a school network.

## School catalog and ALT p11 inventory

In school mode the administrator approves a shared catalog in the panel. The server stores revisions in SQLite. A repeat save after another user's change produces a conflict and offers to load the latest revision.

On a separate Linux host two isolated agent instances with separate test RPM databases were verified. In Chromium the administrator changed target version 1.0-alt1 to 2.0-alt1 by choosing the version from the second client's report. Before the change the first client matched, after the change the second matched. Actual versions were compared with RPM queries against both databases. An observer could read the catalog; the server returned HTTP 403 for attempted writes. On concurrent editing server returned HTTP 409, and the panel loaded the newer revision before reapproval.

In two ALT p11 containers each agent submitted 111 entries. SQLite entries matched RPM output from each container. On restart the first agent's ID persisted and last-report time was updated. Systemd service startup and package installation on target ALT p11 were still to be checked.

## New core and local verification

After separating the new core under `core/`, a local HTTP scenario was run according to commands from `core/README.md`. An operator assigned the action to class-a twice with the same idempotency key. The server returned the same task ID. Agent pc-a stored its label in local SQLite and confirmed the result. Agent pc-b from a different group received no task and created no local database. The operator's request to class-b returned HTTP 403. Assignment, claim and confirmation events were compared through the API.

This run covered the core and demonstration action on a separate Linux host. The preceding sections concern the legacy prototype from `legacy/original/`.

## Secure connection of the new core

On a separate Linux host, the server ran over HTTPS. Two independent QEMU guests booted Linux 6.18.68-2-lts and ran actual agent binaries. Each rejected connections with an untrusted CA and mismatched server name, then connected with the correct CA. An operator assigned a label to the first agent's group via HTTPS. The guest SQLite result matched its API report. The guest outside the group received no task and created no local database. Commands and requirements are in the [core guide (Russian)](/guide/core#испытание-в-двух-виртуальных-машинах).

The test verified secure connection using preissued keys. Results of subsequent stages follow.

## Invitations and key revocation in the new core

On a separate Linux host, `python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts --enrollment` was run. Two QEMU guests with Linux 6.18 LTS received invitations for their respective groups, generated keys independently and enrolled over HTTPS. Reusing invitations with other keys was rejected. Agent A confirmed the test label, while guest B outside the target group received no task. After A's key was revoked, its next claim returned HTTP 401. B received and applied its own task. Guest SQLite label values matched API reports.

Five Cargo tests passed in this run, including enrollment without TLS rejection and post-revocation report rejection.

## Key reissue and systemd service on ALT p11

Two separate QEMU machines booted ALT p11 userspace with systemd `258.9-alt2` and host Linux kernel `6.18.68-2-lts`. Both received individual invitations via HTTPS. After enrollment the service was enabled with `systemctl enable --now stratum-agent` on each machine.

| Check | Observed result |
| --- | --- |
| Task for group A | `room-a` wrote label `pilot`; `room-b` outside group did not receive it. |
| A key revocation | Agent exited with status `77`. Repeated old-key request received HTTP 401. |
| Reissue and restart | Agent `room-a` received a new key, kept the previous ID and wrote label `restored`. Both device tasks remained in the API. |
| Second machine operation | `room-b` service remained active. Agent wrote label `after-revocation`. |

Guest SQLite label values were compared to API results. Six Cargo tests passed including history retention and rejected stale-attempt report after reissue. Stock ALT kernel, RPM installation and physical clients still had to be verified. [QEMU reproduction (Russian)](/guide/core#испытание-в-двух-виртуальных-машинах).

## External module os_release {#os-release-test}

On a separate Linux host, a server and two local test agents were launched. Action `os_release` was assigned via API to group A. Agent A returned an error without explicit permission and with unsupported manifest version. After granting permission the external module ran under Bubblewrap. Its API report matched system `os-release` ID and version. Agent B outside the target group received no task.

A test process with the same manifest could not read `/etc/os-release` directly, obtain the agent key via environment or connect to the local lab HTTP server. Verification ran on a separate Linux host. Module startup within the ALT p11 service, memory and process-count limits still required separate checks. [Verification command (Russian)](/guide/core#external-module).

## One assignment with different connection times

In a separate local run an operator assigned OS-version collection through `stratumctl` to a group of two test devices. The first agent returned a result. The second task stayed queued. After starting the second agent, that same task completed although the operator did not assign it again. A third agent from an adjacent group did not receive this operation. A request for its tasks with the first group operator's key was rejected.

This run demonstrates deferred delivery in Stratum. Comparative runs with one-off SSH commands remain planned. [Comparison methodology](/en/experiment).

## Installation from a local ALT p11 RPM repository

On ALT p11 x86_64, standard `rpm-build 4.0.4.212-alt1` built `stratum-0.1.0-alt1` and `stratum-0.1.0-alt2` from one native release archive. Both packages passed `rpm -K`. In a separate QEMU VM with ALT kernel `6.12.120-6.12-alt1` and no network adapter, APT installed `alt1` and upgraded to `alt2` by package name from local source `rpm-dir`. SQLite, configuration, key and permissions were unchanged during upgrade. The test read previous data through API after upgrade.

From a clean profile the operator explicitly configured PostgreSQL and enabled standard RPM services. Agent enrolled via HTTPS and performed a queued Bash check. Report version `5.2.15-alt1` matched RPM query in VM, and audit recorded enrollment and task result. Commands are in `deploy/rpm/README.md` of branch `local/modules-v1`. The tested catalog contained unsigned Stratum RPMs; system dependencies were already available in the VM image.
