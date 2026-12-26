# Stratum demonstration on ALT Education

This is a separate lab scenario, not an installation guide for school computers. The lab requires two agents from the same group and a control agent in a different group. Use isolated VMs and test databases; do not run installation commands in a working classroom.

## Main demo: installs nothing

On the operator machine in an already configured lab:

```bash
ctl=cli/stratumctl
"$ctl" devices classroom
"$ctl" inventory classroom defense-inventory-01
"$ctl" packages-set classroom bash coreutils
"$ctl" packages-check classroom defense-packages-01
"$ctl" package-results classroom
"$ctl" device classroom pc-01
"$ctl" tasks other
```

Use fresh request IDs for a new demonstration. `packages-set` changes the group's list on the server; use a test group only. The agents must have explicit `inventory.read` and `package.read` permissions; see the [CLI guide (Russian)](/guide/cli).

1. The first agent fetches its tasks. The second is still disconnected: its status is `queued`, not “package missing”.
2. After the second agent reconnects, refresh `package-results` **without** resending `packages-check`. Compare task ID and result. The agent in the other group has no new tasks.
3. Show the first device's details. Inventory is built into the agent. The external `os_release` module is a separate extension demo.

## Package installation: separate experiment

The code already supports installing missing packages on ALT. This is not a whole-OS update or automatic rollback. Test only in a VM with a snapshot. Begin by verifying permissions and the allowed package list, then check status and installed version before and after on one test device. Separately ensure an agent without permission returns an error and package state is unchanged. Without a full run, record the status as “implemented, not verified in the target lab”.

## Architecture comparison

| System | Basic architecture | What to compare |
| --- | --- | --- |
| Stratum | A Rust agent fetches assignments; the server stores state and results in SQLite | One classroom request, per-device status, late connections. Prototype, not a replacement for general-purpose platforms. |
| [Ansible](https://docs.ansible.com/projects/ansible/latest/intro_installation.html) | Control node, typically SSH to Linux; no persistent Ansible agent is required on clients | One-off invocation and a separate measurement of control-node resources. Comparing only client RSS against an agentless design is incorrect. |
| [Salt](https://docs.saltproject.io/en/latest/topics/salt_system_architecture.html) | Master assigns jobs to registered minions, which return results | Groups, agent and task result; measure with comparable observation intervals. |
| [Puppet](https://help.puppet.com/core/9/Content/PuppetCore/architecture.htm) | Agent reports facts and receives/applies a desired-state catalog | A different problem: maintaining state rather than independent classroom assignments. |

Architectural comparison does not prove memory or CPU advantages. Measure agent RSS and CPU at idle and with one task on the same lab:

```bash
python3 tools/measure-agent/measure_agent.py PID --seconds 30
```

Record hardware, OS, duration, agent polling interval and task type. RSS here is measured at the start and end of the interval, not the peak. Details: [measurement methodology](https://github.com/k0dax09/stratum/blob/main/tools/measure-agent/README.md).

## Readable CLI verification

```bash
bash tests/cli/cli-package-results.sh
(cd tools/measure-agent && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v)
```

The first test uses fixed API responses. It does not confirm installation on ALT. Do not display keys, invitations or actual computer identifiers on slides.
