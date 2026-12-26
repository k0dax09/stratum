# Локальный alpha-кандидат: сборка и нативная приёмка

Эта инструкция связывает **точную версию исходников, байты сборки и
одноразовые стенды**. Она не выпускает релиз, не публикует пакет,
не устанавливает Stratum на рабочий компьютер и не подтверждает готовность
реального парка. Не устанавливайте новый кандидат на школьные машины.

## Матрица границ

| Вариант | Статус и граница |
| --- | --- |
| SQLite / агент | Штатные локальные функции; агент всегда хранит отдельную локальную SQLite БД. |
| PostgreSQL 18 | Отдельный Cargo feature postgres-storage; явный bootstrap или миграция остановленного сервера. Для новых серверов ALT рекомендован PostgreSQL. Исторические ALT p11 QEMU проверки существуют, текущий точный кандидат требует повторной приёмки. |
| Подписанные модули | Один .stratummod через общий HTTPS каталог; отдельные издатель и capability policy. Локальный двухагентный тест подтвердил импорт, отказ повреждённой подписи, очередь, подключение и аудит. В облаке внешнее выполнение отказано: bubblewrap не может создать NETLINK_ROUTE socket; положительный sandbox прогон обязателен. |
| Восстановление SQLite | Неактивный staging строго v0/v1, заранее известный SHA, только завершённые задачи. Локальная восстановленная копия отработала; автоматической активации реального сервера нет. |
| Rollout/recovery | Явные схемы v2–v6 и прежние Btrfs/QEMU испытания. Recovery/health доказательства не снимают fence. Production-провайдера и автоматического отката парка нет. |
| Управление службами | v7 и эксперимент 1 (старый unsigned fixture) имели отдельную реальную ALT p11/PG18 приёмку инертной службы. Профиль 2 требует root policy и отдельной подписи, только loopback HTTPS в одноразовой no-NIC VM. Контракт/root verifier проверены на локальном HTTPS/SQLite с синтетическими callbacks; новый нативный профиль 2 ещё не запускался. Helper не входит в штатную поставку. |
| Наблюдаемость | HTTPS group-scoped reconciliation, локальный support-export без сырых данных. Не снимают блокировки и не меняют состояние. |
| Нативная альфа | В облаке также недоступен живой PG-сокет (AF_UNIX EPERM). Компиляция feature PG не доказывает живую PG-приёмку. Новые RC сценарии ниже проверены синтаксически и на синтетических входах; обе реальные нативные проверки ещё нужны. |

## 1. Сборка в подготовительной ALT p11 ВМ

В отдельной чистой официальной ALT p11 x86-64 ВМ, из точного checkout
кандидата, с заранее подготовленным проверенным toolchain и кешем Cargo:

```sh
cargo test --locked --offline --workspace
cargo test --locked --offline --workspace --features postgres-storage
cargo build --locked --offline --release -p stratum-core --features postgres-storage
bash deploy/build.sh --offline
```

Штатный архив появляется в `core/target/dist`; SHA-256
проверяется отдельно. Архив не содержит экспериментальный service helper
и не активирует его. Для отдельной лабораторной проверки helper:

```sh
cargo build --locked --offline --release \
  --manifest-path core/tests/service-helper-experiment/Cargo.toml \
  --target-dir "$PWD/core/target/rc-helper-build"
```

Модульный сценарий использует native SDK-примеры:
`sdk/go/cmd/package-assess`, `sdk/go/cmd/read-report`, Rust
`sdk/examples/probe.rs`, `sdk/examples/read_report.rs`.

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline \
  --release -p stratum-module-sdk --target x86_64-unknown-linux-gnu \
  --example probe --example read_report
# Из sdk/go: CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build
# -trimpath -buildvcs=false -o /absolute/private/path ./cmd/package-assess
# Повторить для ./cmd/read-report. Optional Python runtime:
# python3 deploy/build-module-runtime.py python3 /absolute/private/runtime/python3
```

Перенесите только бинарники, runtime и подготовленные лабораторные
образы в отдельный чистый checkout на QEMU-хосте, сохраняя exact SHA
из подготовительной ВМ. Не переносите production ключи, реальные
устройства и секреты из рабочих систем. SHA фиксирует байты,
но не доказывает происхождение бинарника: отметьте версию ALT,
компилятор, HEAD и способ сборки. Не используйте бинарник Debian-хоста
вместо ALT-нативной сборки.

## 2. Зафиксировать входы и проверить без запуска ВМ

Создайте приватный каталог `core/target/rc-inputs` (0700) внутри
отдельного checkout. Поместите в него обычные независимые файлы:
`stratum-core`, `service-helper`, `vmlinuz`, `early.gz`,
`pg-seed.ext4`; для модульного стенда — три диска одного подготовленного
изолированного fleet seed `fleet/{server,test,control}.ext4`,
`package-assess`, `rust-probe`, `go-report`, `rust-report`,
`runtime/python3`. Для крупных образов допустима отдельная sparse/reflink
копия, но не ссылка на рабочий образ. Используйте именно известные
одноразовые ALT seed-ы из существующих сценариев, а не произвольный диск
с установленной системой. Kernel/initrd должны соответствовать друг
другу и образам; совпадение пинов не доказывает это до реальной загрузки.

Запишите manifest одного профиля **без запуска QEMU**:

```sh
base=core/target/rc-inputs
python3 tests/alt-p11/support/candidate-preflight.py \
  --record-pins --profile service-lease-v2 \
  --manifest "$PWD/$base/service.json" \
  --artifact core="$base/stratum-core" \
  --artifact helper="$base/service-helper" \
  --artifact service_seed="$base/pg-seed.ext4" \
  --artifact kernel="$base/vmlinuz" --artifact early="$base/early.gz"

python3 tests/alt-p11/support/candidate-preflight.py \
  --record-pins --profile signed-module \
  --manifest "$PWD/$base/modules.json" \
  --artifact core="$base/stratum-core" \
  --artifact seed_server="$base/fleet/server.ext4" \
  --artifact seed_test="$base/fleet/test.ext4" \
  --artifact seed_control="$base/fleet/control.ext4" \
  --artifact kernel="$base/vmlinuz" --artifact early="$base/early.gz" \
  --artifact package_assess="$base/package-assess" \
  --artifact rust_probe="$base/rust-probe" \
  --artifact go_report="$base/go-report" \
  --artifact rust_report="$base/rust-report" \
  --artifact runtime="$base/runtime/python3"
```

Каждый manifest содержит schema 1, точный чистый Git HEAD, фиксированный
профиль и список локальных файлов с размером и SHA-256. Runtime tree
хешируется по канонически упорядоченным именам, типам, правам,
размерам и содержимому файлов (до 20 000 записей / 256 МиБ).
Режим записи только фиксирует выбранные байты, не удостоверяет
официальность или прохождение теста. Он не заменяет отдельную проверку.
Предыдущий manifest не перезаписывается.

```sh
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/service.json"
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/modules.json"
```

Статус `preflight_only` / `native_acceptance:false` означает только
проверку manifest/HEAD/форматов/хешей. Изменённые байты, неверный размер,
другой HEAD, незакоммиченные изменения, пропущенные входы, лишние роли,
символические/жёсткие ссылки, выход из `core/target` и неподходящие
форматы отвергаются. Для четырёх модульных ELF используется та же
проверка статической сборки x86-64 (без PT_INTERP), что и в упаковщике
подписанного релиза; одной сигнатуры ELF недостаточно. Запись пинов
тоже отказывается создавать manifest при дублировании входного inode,
неисполняемом core/helper или неверных именах трёх seed-дисков.
Это проверка формата, а не доказательство происхождения или исполнения.
Проверка не вызывает QEMU, systemd или host install.
Путь checkout не должен содержать пробелы/кавычки из-за parser debugfs
существующих лабораторных сценариев.

## 3. Явный запуск нативной приёмки

Только на QEMU-хосте с установленными инструментами, без root, с
достаточным свободным местом и RAM (5 ГиБ для трёх модульных гостей,
3 ГиБ для одной service ВМ). Не запускайте параллельно другие вручную
запущенные Stratum VM. Wrapper использует блокировку для своих запусков,
фиксированные checked-in runners и очищенное окружение. Тайм-ауты QEMU
не создают отдельные группы процессов: при Ctrl-C во время ожидания или
общем тайм-ауте
wrapper завершает всю свою группу (TERM, затем KILL при необходимости),
даже если shell runner уже завершился. Это относится только к
фиксированным одноразовым ВМ; нет ни адреса
рабочего сервера, ни команды пользователя.

```sh
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/modules.json" --run-disposable-qemu
python3 tests/alt-p11/support/candidate-preflight.py \
  --manifest "$PWD/$base/service.json" --run-disposable-qemu
```

Модульный сценарий делает три свежие ext4 копии известных seed-ов.
Сеть гостей — только point-to-point Unix-stream Ethernet, без default
route, NAT или доступа к парку. Выдаётся отдельный тестовый ключ
издателя. Stock CLI импортирует один настоящий .stratummod,
повреждённая подпись отклоняется, точная admission-запись проверяется.
Далее существующий сценарий проверяет подписанную установку после
отключения тестового агента, отказ контрольного агента без локального
разрешения, реальный sandbox/report, SDK Rust/Go/Python, смену/откат
версии, удаление и восстановление. **Исторический fleet seed использует
отдельные синтетические токены**; сохранённую регистрацию проверяет
отдельный локальный alpha-сценарий, а не этот способ подготовки VM.

Service профиль 2 запускает один no-NIC ALT p11 guest с PG18 и только
инертным systemd unit stratum-service-control-fixture.service.
Socket не включается до создания root-owned policy с pinned public
key, fresh server epoch, точным устройством/группой, boot и локальными
clock anchors. Отдельный stock agent использует saved enrollment и
явный signed grant. Проверяются реальные start/noop/restart/stop,
unsigned downgrade, повреждённая подпись, повтор без второй операции,
устаревшее наблюдение, чужой UID и root scope. Для специального
receipt-loss теста root явно останавливает/drain helper и закрепляет
другую синтетическую идентичность того же гостя; это лабораторный
шаг, не удалённая ротация и не освобождение старого fence. Потеря TLS
квитанции после реального restart, реальное истечение 90-секундной
аренды и отказ просроченного signed frame не должны создать второе
выполнение или снять блокировку.

Каждый runner требует нулевой exit-маркер гостя, poweroff и собственные
точные PASS маркеры. Оригинальные seed-ы не загружаются и не
модифицируются; wrapper повторно проверяет все входные пины после
прогона. Только фактический native_runner_passed с отдельными
serial.log означает прохождение конкретного профиля этого кандидата.
При первом отказе остановиться, не ослаблять проверку.

## 4. Первый запуск поставки в отдельной ВМ

До нативного прогона можно отдельно проверить точную оптимизированную
поставку на Linux x86-64 (без установки на хост):

```sh
tools/verify-local.sh --live --release
```

Общий с Core CI сценарий сверяет байты установленного в приватный
DESTDIR бинарника и CLI с архивом, затем запускает локальные HTTPS
проверки, в том числе ошибки получения задания, потерю квитанции,
временные сбои получения модуля, каталог и пять подписанных
read-only модуля. Сводка CLI проверяется на синтетических квитанциях
по HTTPS; реальный отказ агента и сохранение сводки после репетиции
восстановления проверяет отдельный alpha-demo. Логи сохраняются отдельными этапами
`release-staging`, `release-module-build` и `release-live`.
Это проверка поставки, а не нативная приёмка ALT или реальный
изолированный вызов модулей; она не заменяет шаги 1–3.

Отдельно проверьте архив с точными пинами: sha256sum -c для
сохранённой пары, распакуйте локально собранный доверенный архив
в новый приватный каталог. Для безопасной репетиции установки из
этой распакованной папки используйте только **новый пустой DESTDIR**:

```sh
stage=$(mktemp -d)
test -n "$stage" && test -d "$stage" && test "$stage" != /
DESTDIR="$stage" bash ./install.sh server
DESTDIR="$stage" bash ./install.sh agent
```

Это staging файлов, не установка systemd на хост. Не убирайте
DESTDIR, не используйте sudo для этого шага. Затем в отдельной
одноразовой ALT ВМ, после положительной нативной приёмки, следуйте
[руководству установки](./installation.md): создайте тестовую
CA/ключи, первоначальную БД PostgreSQL и роли, проверьте
регистрацию двух тестовых агентов и read-only задания. SQLite
копия или работающий сервер не заменяются автоматически; не
переносите старую V7 эпоху на восстановленный сервер.

## Совместимость обновления и обратного перехода {#upgrade-rehearsal}

Перед новым выпуском проверьте два независимо верифицированных бинарника: предыдущий опубликованный релиз и локальный кандидат. Из корня репозитория, обычным пользователем:

```sh
python3 tests/integration/alpha-upgrade.py --previous-binary /absolute/previous/stratum-core --candidate-binary /absolute/candidate/stratum-core
```

Ожидайте четыре записи `PASS`: прежняя регистрация и очередь, обновление обеих сторон, обратный переход и повторное обновление. Тест сохраняет тестовые SQLite-базы, ключ агента, схему и подписанный модуль; сверяет задачи и аудит без вызова внешнего модуля. Это локальный HTTPS-стенд, не нативное обновление RPM, PostgreSQL или рабочий парк.

Реальные ПК, сеть школы, публичный registry, публикации/релиз,
установка политик доступа, production service control и
автоматическое восстановление не входят в эту репетицию.
