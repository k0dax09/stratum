# Standalone agent — native ALT p11 acceptance (2026-12-26)

Source commit: `e6cc822b41a6fef187adc12814bb004489671552`.
Native ALT Linux 11/p11 userspace, Rust/Cargo 1.97.0, locked offline builds.
Stock PostgreSQL-enabled server and separate `release-compact` agent,
three disposable disk-based QEMU guests with isolated internal channels
(server, authorized test agent, control agent). Both agents installed using
the standalone installer and executed as unprivileged systemd services.
Existing combined executable and agent configuration were preserved.

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| Native server | 16 837 584 | `b29109131bd7bbdddbd80c9e03210aeff3e3d151d02aa6f2b10218cb5c657bdf` |
| Native agent | 5 425 280 | `c168549cae517380ac0db692aa7e0f95b523dc820f5e6d931e641ef38df6092d` |

Verified: signed single-file admission and tamper refusal; offline queue
and reconnect, local authorization refusal; real stock module execution
inside Bubblewrap for RPM query; signed Rust SDK probe; static→Python
update and rollback; removal, denial after removal and restoration; Python,
Go and Rust read reports with explicit grants; read-only service
observation; authorized agent exact artifact and control agent unchanged;
non-root local trust plan without writes; unchanged RPM databases.

All guests exited 0 and powered down. Original seed disk SHA-256 values
matched before and after. Source-native binaries are distinct from the
GitHub Linux release archives and the Debian compact A/B builds.
Spot RSS after native service startup: 6188 and 6236 KiB (6.04–6.09 MiB);
these are not workload medians and do not replace the Debian 4.57 MiB
result. This is lab acceptance, not a guarantee for physical fleets.

Serial evidence SHA-256 (raw private test logs retained separately):
- server: `be78b07b9750efcce62d84d8debc6081c6fad699bbc0fa6baddb10dc9f160ad0`
- test: `0868cd60851a44964d142df4d7ff871fbf2ee13163ce44539fe1e1ab86af05da`
- control: `326c7aea5a04974d0c85a6f647b57b0b537555cfa240cc9bb05759ded4eace67`
