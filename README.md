# Stratum

Stratum — модульная платформа централизованного управления Linux-инфраструктурой для российского рынка. Новый компонент [Stratum Core](core/README.md) хранит группы, устройства, задания и события в SQLite. Сервер проверяет права оператора и удостоверение устройства. API доступен по HTTPS. Локальный демонстрационный HTTP ограничен loopback.

Прежний прототип сохранён локально в `legacy/original/` и исключён из Git. Его панель можно использовать как основу будущего интерфейса. В новом ядре проверяется первый внешний модуль `os_release` с локально выдаваемым правом и изоляцией Bubblewrap.

## Сборка и проверка

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
cargo test --locked --offline --manifest-path core/Cargo.toml
cargo clippy --locked --offline --manifest-path core/Cargo.toml --all-targets -- -D warnings
```

Команды локального запуска, перевыпуска ключа и проверки агента через systemd на двух виртуальных машинах ALT p11 приведены в [core/README.md](core/README.md). Для офлайн-сборки зависимости должны быть заранее доступны в кеше Cargo.

[Границы ядра и план модулей](docs/core-scope.md) · [План стенда и протокол испытаний](docs/prototype.md)

[Видение продукта и открытые вопросы](docs/vision.md)

[Сайт документации](https://k0dax09.github.io/stratum/) · [Оглавление в репозитории](docs/index.md) · [Описание проекта](docs/project.md) · [Методика сравнительного эксперимента](docs/experiment.md)
