# Stratum Module SDK

Локальная библиотека Rust для протокола модулей 1: прежний `os_release::Observation`, диагностический `Envelope` (ping) и типизированный `package_assess`. Форматы независимы и выбираются манифестом, без согласования версий. См. [правила совместимости](../../docs/architecture/modules.md#local-protocol-v1). Общие векторы ping/assessment проверяются Rust, [Python](python/README.md) и [Go](go/README.md).

Добавьте `stratum-module-sdk` как зависимость с `path` до этого каталога в вашей копии Stratum. Пример программы находится в [modules/os-release](../modules/os-release/src/main.rs):

```rust
use std::io;
use stratum_module_sdk::os_release::{read_observation, write_observation};

fn main() -> io::Result<()> {
    let observation = read_observation(io::stdin().lock())?;
    write_observation(io::stdout().lock(), &observation)
}
```

Для текущей изоляции нужен статический исполняемый файл. Пример сборки на Linux x86-64 из корня репозитория:

```sh
cargo rustc --locked --offline --manifest-path core/Cargo.toml \
  -p stratum-os-release --target x86_64-unknown-linux-gnu -- -C target-feature=+crt-static
cargo build --locked --offline --manifest-path core/Cargo.toml
STRATUM_CORE_TEST_MODULE="$PWD/core/target/x86_64-unknown-linux-gnu/debug/stratum-os-release" \
  bash core/tests/os-release.sh
```

Скопируйте готовый файл под именем `module` рядом с `manifest.json` при ручной установке. Право `os_release.read` по-прежнему выдаётся в конфигурации агента. Через SDK модуль обменивается данными с агентом. Агент получает задание от ядра и возвращает ему отчёт.
