# Stratum rollout plan for ALT p11

The plan describes deployment using a school Linux fleet as an example. Administrators assign changes to groups, check actual machine state and handle exceptions. Groups define future policy scope and help run pilots.

<ArchitectureDiagram kind="rollout" />

| Stage | Scope | Acceptance |
| --- | --- | --- |
| 1. Availability and RPM | Last contact, CPU, RAM, disk. Agent version, thresholds and notifications. Compare RPMs to catalog, validate packages and dependencies, install and update, pilot and controlled release. | Check loss and recovery of connectivity, pilot update and failure on two ALT p11 guests. Verify versions with the RPM database. A failure prevents further release. |
| 2. Policies | Versions of group DNS, firewall and local user-group profiles. Preview, application plan and separate operation results. | Verify name resolution, server availability and permissions on the target computer. Verify the original state on a machine outside the group. For network rules, test local restoration of the previous configuration on connection loss. |
| 3. USB and file checks | Device admission rules separate from content checks. Scan storage on attachment, on-access scanning in selected directories, scheduled scans outside lessons. The panel shows time, result and database freshness. | On ALT p11, test a normal USB drive, safe test file, unplugging during scanning, error and outdated databases. Measure time and load. Enable blocking after a pilot. |
| 4. Operations | Roles, audit log, SQLite backup and recovery, service deployment and certificate replacement procedure. | Restore catalog, groups and audit log on a dedicated lab. Verify the observer role and restart, then run a school-network pilot. |

Antivirus scanning takes place on the client; the server audit receives the result. For signature and on-access scanning, ClamAV will first be evaluated on the target build. The analyzer from the local `legacy/antivirus/` archive can serve as a separate anomaly-event source. Blocking based on such a score needs separate quality validation. “Not scanned”, “scan interrupted”, “finding” and “scanned without findings” must remain distinct.

Remote assistance, peripherals and network storage are separate proposed extensions. Current implementations and measurements are recorded in the [prototype test record (Russian)](/prototype).
