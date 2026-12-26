# Stratum — centralized Linux infrastructure management

Stratum is a modular platform for centralized Linux infrastructure management targeting the Russian market. It is intended for schools, companies and organizations with Linux computers. Administrators assign tasks to groups and see each device's result. Packages, policies, storage and other features are connected through modules. A school computer lab is an example deployment, and ALT Linux is one of the target test systems.

## Problem

When a command is issued once over SSH, computers that are unavailable at that moment miss the assignment. To perform the same change after a computer returns to the network, the administrator has to repeat the command or configure deferred delivery in advance. Without per-device results, it is difficult to determine which changes have been confirmed.

## Relevance

Computers in one group operate on different schedules. For example, some classroom devices may be powered off during maintenance. Administrators need to finish an operation across the group, receive per-device reports and intervene when exceptions occur.

## Goal

Develop a prototype that retains tasks for temporarily unavailable devices, delivers them after connectivity returns and records the result in a common log.

## Hypothesis

If a computer is unavailable at the time of a group assignment, Stratum will execute its pending task after connectivity returns without a repeated administrator command. With a one-off SSH command and no queue, the administrator will have to run the command again. Both methods must bring the target computers to the same state and leave the control machine unchanged. The measurement is the number of repeated commands after connectivity returns. [Comparison methodology](/en/experiment).

## Objectives

1. Define how devices are registered and staff access is restricted to their groups.
2. Implement per-device queues and record results in a log.
3. Verify an external module with explicit permission and process isolation.
4. Prepare a comparative run with a temporarily disconnected computer.

The project studies centralized administration of Linux computers. The comparison concerns delivery of one operation after connectivity returns and the number of repeated commands required.

## Administrator workflow

1. Register agents and assign devices to groups.
2. Assign a task to a selected group. The server records its device membership at assignment time.
3. Each agent fetches its own task when connected and returns a result.
4. The administrator checks the log for confirmed devices and devices requiring intervention.

A **task** is a single assignment with a concrete operation and result. A **policy** is a planned persistent requirement, such as a required package version. Policies should trigger reconciliation after a device reconnects. Automatic remediation and rollback require implementation and testing in the relevant modules. [Core architecture (Russian)](/architecture/core).

## Engineering result

The Rust core stores the registry, permissions, tasks and events in PostgreSQL or SQLite. Agents use local SQLite. An agent connects over HTTPS, enrolls using an invitation and uses an individual key. The first external module, `os_release`, collects the Linux version. It runs under Bubblewrap with an explicitly granted permission. Lab verification covered group delivery, agent service startup on two ALT Linux VMs, and key reissue that retains the device ID. [Test record (Russian)](/prototype).

The work demonstrates how to connect an individual operation to the shared queue and restrict process access. New operations need their own interfaces, permissions and tests. Example applications include inventory, pilot updates and connecting network storage folders. [Module concepts (Russian)](/modules/catalog#module-concepts).
