# Stratum

Stratum — модульная платформа централизованного управления Linux-инфраструктурой для российского рынка. Новый компонент [Stratum Core](core/README.md) хранит группы, устройства, задания и события в SQLite. Сервер проверяет права оператора и удостоверение устройства. API доступен по HTTPS. Локальный демонстрационный HTTP ограничен loopback.

## Сборка и проверка

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
cargo test --locked --offline --manifest-path core/Cargo.toml
cargo clippy --locked --offline --manifest-path core/Cargo.toml --all-targets -- -D warnings
```

Соберите архив для ручной установки командой `bash core/deploy/build.sh`. Инструкции для служб сервера и агента приведены в [руководстве по установке](docs/guide/installation.md).

Для работы из терминала используйте `core/bin/stratumctl`. CLI создаёт группы, выпускает приглашения, показывает карточки и назначает инвентаризацию. Стендовая команда `bash core/tests/cli.sh` проверяет регистрацию по HTTPS и доставку задания после подключения. [Пример команд](docs/guide/cli.md).

Команды локального запуска, перевыпуска ключа и проверки агента через systemd на двух виртуальных машинах ALT p11 приведены в [core/README.md](core/README.md). Для офлайн-сборки зависимости должны быть заранее доступны в кеше Cargo.

Для ALT p11 x86_64 команды сборки RPM, установки по APT из локального каталога и проверки в QEMU приведены в [руководстве поставки RPM](core/deploy/rpm/README.md).

[Границы ядра и план модулей](docs/core-scope.md) · [План стенда и протокол испытаний](docs/prototype.md)

[Видение продукта и открытые вопросы](docs/vision.md)

[Сайт документации](https://k0dax09.github.io/stratum/) · [Оглавление в репозитории](docs/index.md) · [Описание проекта](docs/project.md) · [Методика сравнительного эксперимента](docs/experiment.md)

## Лицензия

Исходный код Stratum распространяется по [GNU AGPL версии 3](LICENSE) (`AGPL-3.0-only`). Сторонние зависимости сохраняют свои лицензии.
