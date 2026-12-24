# План локальных модулей
1. Проверить явный локальный список доверия и строгий манифест.
2. Передать ID и версию через SDK, проверить ответ в существующем bwrap.
3. Сверить Rust и Python, отдельно проверить групповые задания пакетов.

## Запуск из core на Linux x86_64

Нужны обычный пользователь, bwrap с доступными user namespaces и статическая сборка.

```bash
cargo build --locked
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --target x86_64-unknown-linux-gnu -p stratum-module-sdk --example probe
bash tests/probe.sh
STRATUM_CORE_BIN="$PWD/target/debug/stratum-core" STRATUM_MODULE_DIR="$PWD/target/trusted" STRATUM_TRUSTED_MODULES=probe bin/stratumctl module-check probe
TMPDIR="$PWD/target" bash tests/cli.sh --packages-read-only
```

В доверенном каталоге с ограниченной записью разместите ID/module и
ID/manifest.json по образцу modules/probe. Перечислите разрешённые ID
через запятую без пробелов. Доверие распространяется на содержимое каталога,
подписи файлов не проверяются. ID содержит 1–64 символа ASCII из A-Z, a-z,
0-9, дефиса и подчёркивания. os_release зарезервирован для module-check без ID.

Для protocol 1 поддерживается только schema ping с пустыми permissions.
Запрос {"id":"probe","protocol":1,"schema":"ping","payload":"ping"} передаётся
через stdin до EOF. Ответ меняет только payload на pong. Лимит каждого
сообщения 512 байт, манифеста 16 КиБ, выполнения 3 секунды. bwrap получает
только статический файл и очищенное окружение. Скрипт tests/probe.sh отдельно
сверяет ответ с Python вне bwrap. Новая схема потребует поддержки ядра.

Последняя команда поднимает временный HTTPS-сервер и два локальных агента.
Она задаёт список в тестовой базе и выполняет с правом package.read
следующие команды оператора. Пакетные задания остаются встроенными в Rust.

```bash
bin/stratumctl packages-set classroom bash coreutils
bin/stratumctl packages-check classroom packages-01
# После опроса сервера агентами
bin/stratumctl package-results classroom
```

### A1: read-only package verification on ALT p11

Run inside an existing ALT p11 guest/container as a regular user. Supply a
Stratum binary built for that guest; the test needs Bash, RPM, Python 3 (only
to select a loopback port), OpenSSL, curl and jq. It never installs packages
or changes the RPM database. It uses a temporary loopback server and separate
agent databases, verifies the exact RPM version and genuine package absence,
and repeats the dispatch key after the offline agent reconnects.

```bash
# From core/, after building stratum-core in this guest:
TMPDIR="$PWD/target" bash tests/cli.sh --alt-p11-packages
```

Exit 77 means this is not an ALT p11 environment, not that ALT passed.

### A2: native ALT build and an ALT-kernel QEMU guest

Prepare these layers in the project-local Podman store. Start from the
official `docker.io/library/alt:p11`, then use `apt-get update` and
`apt-get install -y` only while preparing disposable layers:

| Layer | Base | Added packages |
| --- | --- | --- |
| `localhost/stratum-a1-p11` | `docker.io/library/alt:p11` | `python3 openssl curl jq` |
| `localhost/stratum-a2-build` | A1 | `rust-cargo rustc gcc make` |
| `localhost/stratum-a2-kernel` | A1 | `kernel-image-6.12 util-linux iproute2` |

From the project root:

```bash
export STRATUM_ALT_PODMAN_STORE="$PWD/core/target/a1-podman"
bash tests/alt-p11/support/alt-p11-native.sh /path/to/project-local/cargo-cache
bash tests/alt-p11/support/alt-p11-qemu.sh core/target/alt-p11-native.RUN/target/debug/stratum-core
```

Use the executable path printed by the first command. QEMU boots the
packaged ALT kernel with a test initramfs. Server, CLI and both agents run
unprivileged inside one VM with no virtual network interface. The agents
have distinct databases. The serial log must contain
`STRATUM_ALT_VM_EXIT=0`. This is not a two-VM or systemd service test.

For the separate systemd service and inventory acceptance, prepare
`localhost/stratum-a2-systemd` from `localhost/stratum-a2-kernel` by
installing `systemd` in that layer only. Run the same VM command with
`--systemd` after the native binary path. The guest boots real systemd as
PID 1 and starts the repository's server and agent units. A second agent
unit differs only in environment and state paths. Both enroll into the
same group and report inventory; the second remains queued until its
service starts. There is still only one VM, and no package install is
requested through Stratum.

### B1: black-box checks of the local probe

The existing probe expects an exact `pong` with the request's ID, version
and schema. The six static fixtures under `core/tests` verify success,
wrong payload, wrong protocol, malformed JSON, a 513-byte reply and the
3-second timeout. The flood case must be rejected as oversized output rather than waiting for a full pipe to drain. The shared launcher permits the existing read_report request limit (4096 bytes), with the smaller schema-specific limits enforced by codecs; responses remain limited to 512 bytes. They do not test a new action or extend permissions.

With `localhost/stratum-b1-bwrap-systemd` prepared from
`localhost/stratum-a2-systemd` with ALT's `bubblewrap` package, build
the reply fixtures into a project-local directory using `rustc` with
`-C target-feature=+crt-static`. Set `STRATUM_REPLY_CASE` at compile
time for each of `ok wrong-payload wrong-protocol malformed oversized flood slow`
and name each output after that case. Run:

```bash
bash tests/alt-p11/support/alt-p11-qemu.sh PATH_TO_ALT_NATIVE_BINARY --module-contract PATH_TO_REPLY_FIXTURES
```

The VM boots systemd, which loads the ALT package’s stock user-namespace
policy only in that disposable guest. No host setting or sandbox flag is
changed. The test peer is unprivileged.
A failure to start even the positive control is an environment failure,
not evidence that negative replies were rejected.

Some kernels cannot `pivot_root` from an initramfs root. To test the
unchanged sandbox on a **disk-backed** ALT root without downloading an
OS image, prepare the same stock fixture without booting it, then use
its printed seed directory:

```bash
STRATUM_ALT_VM_PREPARE_ONLY=1 bash tests/alt-p11/support/alt-p11-qemu.sh PATH_TO_ALT_NATIVE_BINARY --module-contract PATH_TO_REPLY_FIXTURES
bash tests/alt-p11/modules/alt-p11-module-disk.sh PATH_TO_PRINTED_SEED
```

The disk runner makes a private ext4 copy, boots the official ALT kernel
with matching VirtIO drivers and switches to `/dev/vda` before running
stock systemd. It requires both `STRATUM_DISK_ROOT=/dev/vda:ext4` and
`STRATUM_ALT_VM_EXIT=0` in the serial log. No host config or guest
sysctl override is required.

### B2: local read-only assessment of one ALT RPM package

Build the SDK's `package_assess` example as a static binary, and install
it as `package-assess/module` beside
`modules/package-assess/manifest.json` in the operator’s trusted
directory. As a non-root user on ALT Linux:

```bash
export STRATUM_MODULE_DIR=/absolute/path/to/trusted-modules
export STRATUM_TRUSTED_MODULES=package-assess
export STRATUM_CORE_PACKAGE_GRANT=package.read
cli/stratumctl module-package-assess package-assess bash 5.2.15-alt1
```

The manifest fixes protocol 1, schema `package_assess` and an empty
permissions list. The built-in RPM query sends the package name, exact
desired version and typed observation (`installed` with version,
`missing`, or `query_error`). The only possible JSON responses are
`"match"`, `"mismatch"`, `"missing"` or `"query_error"`. Stratum rejects a
verdict that contradicts the observation. Versions are exact ASCII
identifiers up to 128 bytes; ambiguous multi-version observations are
reported as `query_error`, never as missing. The module does not see RPM
error text or get host filesystem or network access. The existing 512-byte
message limit, sandbox and permission checks still apply.

For the isolated ALT integration check, place the static example under
a project-local fixture directory as `package_assess`. Prepare a VM seed
as in B1 but pass `--package-assess` and that fixture directory, then run
`alt-p11-module-disk.sh` on the printed seed. B2 is a local CLI prototype,
not a new fleet action, installer, or plugin registration API.

Код выхода 0 означает, что протокольный обмен завершился корректно. Для совпадения проверяйте значение `verdict = match`: `mismatch`, `missing` и `query_error` тоже могут возвращаться с кодом 0. Лимит 512 байт относится к сообщениям модуля, не к выводу RPM.

## Managed modules (laboratory v1)

The curated server catalog is configured by the three module-catalog
environment settings in `deploy/server.env.example`. A release directory
is `ROOT/ID/VERSION/{release.json,module}`. Files and parent directories
must not be group/world writable or symbolic links. The signed manifest
contains an exact payload SHA-256, size, ID, version, schema/protocol,
platform, publisher, author, license and declared permissions. Catalog
publication and signature creation are offline administrative steps;
no signing key is sent to a server or agent.

On an agent, create a dedicated 0700 private managed directory under its
state directory owned by the existing non-root agent account. Configure
the local publisher ID/public key, installation grant and ID allowlist
using `deploy/agent.env.example`. Existing manual trusted modules remain
supported. Do not add execution trust or package.read simply by installing.

Only the group's explicitly authorized, compatible agents may receive
the pinned release via their normal HTTPS task queue. See the CLI guide
and the three-VM scenario `tests/alt-p11-module-install-qemu.sh` for
actual lab receipt and offline reconnect evidence. No OS packages are
installed by module installation. This initial slice refuses replacing
an existing release with different content; updates, removal and other
runtime profiles are not claimed yet.
