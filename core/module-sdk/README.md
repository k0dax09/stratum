# Stratum Module SDK

SDK — набор локальных библиотек и инструментов автора модуля. Никакой
привязки ядра к языку: транспорт — один JSON-запрос по stdin, одна JSON-строка
в stdout, после входа EOF. Диагностика только в stderr. Лимит каждого
кадра — 512 байт с пробелами и завершающим переводом строки. Версия 1
не согласовывается во время выполнения: формат заранее задан схемой.

| Схема | Вход | Выход |
|---|---|---|
| `ping` | `{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}` | то же, но `"payload":"pong"` |
| `package_assess` | имя RPM, требуемая версия, наблюдение от агента | JSON-строка `match`, `mismatch`, `missing` или `query_error` |
| `os_release` | `{"id":"altlinux","version_id":"11"}` | те же данные; `version_id` может быть null |

`os_release` — старый встроенный контракт с отдельным разрешением
`os_release.read`, а не устанавливаемый модуль из каталога. `package_assess`
никогда сам не запускает RPM и не устанавливает пакет. Агент передаёт
наблюдение, ядро проверяет отчёт. Ошибка протокола — ненулевой выход, а не
нормальный verdict. Не выводите отладочные сообщения в stdout.

## Языки и сборка

- Rust: crate `stratum-module-sdk` через локальную path dependency.
  [Ping](examples/probe.rs), [package_assess](examples/package_assess.rs).
- [Go](go/README.md): стандартная библиотека, статический исполняемый файл.
- [Python](python/README.md): стандартная библиотека, скрипт с включённым SDK.


Примеры сборки из каталога `core/module-sdk`:

```sh
RUSTFLAGS="-C target-feature=+crt-static" cargo build --locked --offline \
  --manifest-path ../Cargo.toml -p stratum-module-sdk --examples --release \
  --target x86_64-unknown-linux-gnu
(cd go && CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
  go build -trimpath -o ../probe-go ./cmd/probe)
python3 build_script.py --language python3 --source examples/scripts/probe.py --output probe-python
```

`build_script.py` включает Python SDK в единый исходный файл. Тело Python
вызывает функции SDK напрямую. Вместо включённого SDK можно применять
собственный код: подписанный релиз содержит только один артефакт.
Python-скрипт не является static ELF. Для его выполнения агенту нужна
разрешённая среда Python. Успешная локальная проверка протокола
**не доказывает** доступность интерпретатора в sandbox конкретного агента.

### Лёгкие сценарии автоматизации

Bash и Lua — **не полноценные модули каталога**. Для авторов сценариев
предусмотрены независимые адаптеры к JSON-протоколу:
[Bash + jq](bash/sdk.sh), [Lua 5.4](lua/sdk.lua).
Их можно проверить локально или объединить с телом сценария в один файл:

```sh
python3 build_script.py --language bash --source examples/scripts/probe.sh --output probe-bash
python3 build_script.py --language lua54 --source examples/scripts/probe.lua --output probe-lua
```

Это вспомогательная сборка и проверка формата, а не пакет установки модуля.
Подготовка подписанного сценария выполняется отдельным инструментом
`pack_script.py` и отдельным TOML-манифестом. См. [пояснения](examples/scripts/README.md).
Не передавайте Bash/Lua в `pack_release.py`.

## Подписанный релиз

Общий упаковщик для всех языков работает офлайн, использует Python 3
(для TOML — 3.11+) и OpenSSL с Ed25519. Он ничего не регистрирует на сервере,
не загружает в сеть и не инициирует установку.

1. Один раз создайте отдельную пару ключей издателя. Секретный ключ остаётся
   у издателя; никогда не помещайте его в репозиторий, релиз или каталог.
2. Подготовьте файл TOML с шестью строками: ID модуля, версия,
   schema, издатель, автор, лицензия. При необходимости укажите platform.
   См. [probe.toml](examples/manifests/probe.toml) и
   [package-assess.toml](examples/manifests/package-assess.toml).
3. Соберите один исполняемый файл или один self-contained скрипт и упакуйте:

```sh
# Запустить отдельно в приватном каталоге издателя:
umask 077
openssl genpkey -algorithm Ed25519 -out /absolute/private/publisher.pem

# Из core/module-sdk, новый staging-каталог, не живой каталог сервера:
python3 pack_release.py --manifest examples/manifests/probe.toml \
  --artifact probe-go --key /absolute/private/publisher.pem \
  --output /absolute/staging/catalog
```

Можно заменить TOML флагами `--id`, `--version`, `--schema`, `--publisher`,
`--author`, `--license`. Допустимые platform:

- `linux-x86_64-static` (по умолчанию): статический ELF64 Linux x86-64,
  64 байта – 8 МиБ, без PT_INTERP.
- `linux-x86_64-python3`: один непустой UTF-8 Python скрипт до 1 МиБ, без NUL;
  Python runtime должен быть разрешён агентом. Например `--platform linux-x86_64-python3`
  либо `platform = "linux-x86_64-python3"` в TOML. Bash/Lua платформами
  полноценного модуля не являются и отвергаются упаковщиком.

Файлы в staging:

```text
catalog/
  probe/
    1.0.0/
      module
      release.json
```

Упаковщик печатает идентификатор издателя, путь и открытый Ed25519 ключ
(64 шестнадцатеричных символа). Передайте администратору открытый ключ
доверенным способом, отдельно от непроверенного артефакта. Не подменяйте
ключ в существующем доверенном каталоге. Каталог сервера проверяет имена
ID/version, ровно указанный файл, размер, SHA-256 и подпись с заранее доверенным
ключом. Подпись относится к байтам
`STRATUM-MODULE-RELEASE-V1\0` + компактному UTF-8 JSON поля release в порядке
`id,version,protocol,schema,platform,publisher,author,license,permissions,size,sha256`.
TOML — только удобный авторский ввод; он не подписывается и не нужен агенту.
Управляемые модули сейчас не запрашивают разрешений. Упаковщик отказывается
перезаписывать существующий id/version. Новые байты требуют новой версии;
старую подпись повторно использовать нельзя.

## Проверки

Из каталога SDK:

```sh
cargo test --locked --offline -p stratum-module-sdk --manifest-path ../Cargo.toml
(cd python && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v)
(cd go && GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_pack_release test_script_sdk test_pack_script
```

Общие векторы [conformance/vectors.json](conformance/vectors.json)
проверяют старый os_release, ping и типизированное наблюдение
пакета; скриптовые примеры проверяются также как самостоятельные файлы.
Отдельные тесты упаковки проверяют Ed25519 и отказ от перезаписи.
Протокольная совместимость не заменяет интеграционные тесты изоляции,
установки и исполнения на целевой ОС.

## Read-only отчёты (`read_report`)

Модуль может получать явно запрошенные и разрешённые сведения без доступа к хосту. Автор описывает `permissions` в TOML; пример `examples/manifests/health-report.toml` объявляет три допустимых read-only возможности. Новые помощники SDK: Rust `read_report::{Request, Report}`, Python `read_report_request`, `write_report`, Go `ReadReportRequest`, `NewReport`/`Report.Write`. Примеры: `examples/read_report.rs`, `examples/scripts/read-report.py`, `go/cmd/read-report/main.go`. Общие проверочные сообщения находятся в `conformance/read-report-vectors.json`. Пакет `read_report` не относится к Bash/Lua сценариям. Никакая подписанная возможность не выдаёт локальные права автоматически.

## Лицензия SDK

SDK, его протоколы, проверочные векторы, вспомогательные сборщики и примеры в этой директории лицензированы под [Apache-2.0](LICENSE). Сторонние авторы могут выбирать лицензию собственных независимых модулей. Ядро и официальные встроенные модули Stratum сохраняют AGPL-3.0-only; точные границы — в [LICENSES.md](../../LICENSES.md).
