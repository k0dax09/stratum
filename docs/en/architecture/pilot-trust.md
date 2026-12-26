# Trust boundaries for the first Stratum pilot

This checklist describes prototype capabilities, not guarantees for deployment across an entire school. Start with a separate ALT lab and a group of test devices. The first useful scenario is viewing inventory and checking for one package **without installation**.

## Server, group and agent

- **Enrollment.** The administrator issues a single-use, time-limited invitation for a preselected group and device ID. Agents enroll over HTTPS with configured certificate trust; deliver invitations separately to devices, not through logs or screenshots. The agent database holds its credentials: grant access only to the dedicated service and protect backups.
- **Roles.** Administrators manage groups and credentials. Operators read data and assign tasks only in their own groups. Observers only read their own group data. An agent key grants no operator access; agents receive their own tasks and return results under the current task lease. SQLite and PostgreSQL recheck key, role, device and group within claim/report transactions and repeated enrollment. Claims select only tasks of the same group; an inconsistent persisted association grants no right to another task. A server role does not replace agent permission for an operation.
- **Secrets.** Set the administrator token in the server environment (`STRATUM_CORE_ADMIN_TOKEN`), or private configuration when running as a service. Do not include it, TLS private key, databases or invitations in repositories, a static UI, screenshots or logs. Restrict access to configuration, SQLite and backups.
- **Revocation and replacement.** Revoking a device key stops access to tasks and submission of reports; it does not undo completed actions. Key reissue through a separate invitation retains ID, group and history. This is not administrator token rotation: change that in server configuration and restart for it to take effect. Update copies used by authorized administrators separately; the device reissue route does not change the administrator token.

Details: [service installation](/en/guide/installation) and [core guide (Russian)](/guide/core).

## Network, future UI and audit

- Plain HTTP is limited to loopback. In a user's browser `127.0.0.1` refers to their device, not Stratum on another PC. Network access requires HTTPS and an appropriate certificate.
- Design the future UI using the same API origin (scheme, host and port) or a separate trusted server-side intermediary. The current API has no ready-made CORS layer or browser sessions. Do not weaken certificate verification or expose the server externally for the UI. Use observer credentials for viewing; never embed an administrator token in the interface.
- The [draft APIs (Russian)](/api/) describe current HTTP operations. Checking one package does not install software, but the general assignment route accepts other actions. OpenAPI does not grant permissions. The server verifies typed receipts for managed modules; an arbitrary inventory report is not verified against a full JSON schema and is not proof of current device state.
- The server database (PostgreSQL or SQLite) records main events: enrollment, revocation, task assignment and result. During a pilot compare group, device and task status to expected values. The prototype log is not independent immutable storage or proof of physical machine state.

## Modules and test boundaries

Install only trusted local executable modules from a controlled catalog. A manifest declares supported contract and requested permissions; permission is granted separately. RPM checking requires `package.read`: the host reads RPM and the external module receives only a typed observation. Standard Bubblewrap isolates the process, makes only its executable available to read and denies access to networking or the RPM database. This is not a guarantee for arbitrary untrusted modules. [Module contracts (Russian)](/architecture/modules).

Native build, delivery and package scenarios were tested on an isolated ALT p11 lab. Lab results do not verify a school PC fleet, network operation, panel availability or automatic recovery after installation. Version checks, task status and key revocation do not constitute rollback. For a new pilot, first verify actual group membership, agent availability and read results; if an error, missing device or unfinished task occurs, stop and analyze the result before expanding the group.
