# Comparative experiment

The experiment tests whether a pending task executes after connectivity returns without a repeated administrator command. The comparison uses a one-off SSH run without an external queue or automatic retries. Comparative runs are planned. [Technical test results (Russian)](/prototype).

## Test setup and control action

Computers A and B are in the target group; computer C is outside it. The control action sets a local label through `device_label`. A is accessible during the first assignment, while B is disconnected. In both methods B returns to the network after the same predefined interval.

## Procedure and criterion

1. Prepare identical initial labels and reset the test environment before every run.
2. Attempt the action on A and B over SSH. After B reconnects, repeat the command manually if B still has its old label.
3. Assign the same action once to the group through Stratum. After reconnecting, wait for the agent to poll and report. Use the same predefined observation window after reconnection.
4. Verify actual values. A and B must have the new label; C must retain its old label. For Stratum, also compare API results to device state.
5. Perform three runs with each method, alternating their order. Count the administrator's repeated commands after B reconnects. Record waiting time and errors separately.

| Metric | Expected result |
| --- | --- |
| One-off SSH without a queue | One manual retry on B after reconnection |
| Stratum | Zero repeated assignments after reconnection |
| Final state | A and B have the new label and C retains the old one in both scenarios |

The hypothesis would be supported under the tested conditions if Stratum completes the task on B within the observation window without reassignment, while the one-off SSH method requires a manual retry and both reach the same final state. The values above are expected criteria, not measured results.

The comparison concerns the chosen control action and one-off SSH without retries. Comparison with an existing orchestration tool or actual software updates needs a separate scenario.

## Reproduction materials

- [Core startup commands and assignment example (Russian)](/guide/core#локальная-проверка).
- [Test record (Russian)](/prototype) with environments and observations.
- [First external module contract (Russian)](/architecture/modules#os-release-contract).
