# Stratum Core

Ядро на Rust и Axum с серверными SQLite и PostgreSQL; локальный агент хранит SQLite. Новый серверный профиль ALT p11 использует PostgreSQL, а показанная ниже локальная демонстрация — SQLite. Администратор регистрирует группы, устройства и сотрудников. Оператор назначает задания только своей группе. Наблюдатель читает её реестр, задания и журнал. Устройство получает и подтверждает только свои задания по отдельному ключу. Регистрация задаёт постоянную принадлежность устройства к группе для этого прототипа.

Модуль `device_label` устанавливает метку в локальной SQLite каждого демонстрационного агента. Контракт действия и отчёта задан типами Rust в файле `core/src/contract.rs`. Действие `device_label` выполняется внутри агента. Отдельный модуль `os_release` запускается под Bubblewrap. Агент также выполняет встроенные операции инвентаризации и проверки пакетов. Установка недостающих пакетов требует отдельного назначения и разрешения клиента. DNS и системные группы остаются направлениями развития. Режимы `server` и `agent-once` поддерживают HTTPS и локальный тестовый HTTP на loopback. По HTTPS агент может зарегистрироваться по одноразовому приглашению. Администратор может отозвать ключ и выдать приглашение на его перевыпуск для того же устройства.

## Сборка и тесты

Команды выполняются из корня репозитория.

```bash
cargo build --locked --manifest-path core/Cargo.toml
cargo test --locked --manifest-path core/Cargo.toml --workspace
cargo test --locked --manifest-path core/Cargo.toml --workspace --features postgres-storage
```

При заполненном кеше Cargo можно добавить `--offline`.

## Локальная проверка

Запустите блок в Bash из корня репозитория. Нужны `curl`, `jq`, `openssl` и `sqlite3`. Пример использует порт 8092, временные базы и отдельный случайный ключ для каждого участника.

```bash
set -euo pipefail
umask 077
demo=$(mktemp -d)
bin=core/target/debug/stratum-core
url=http://127.0.0.1:8092
admin=$(openssl rand -hex 32)
operator=$(openssl rand -hex 32)
device_a=$(openssl rand -hex 32)
device_b=$(openssl rand -hex 32)

STRATUM_CORE_ADMIN_TOKEN="$admin" STRATUM_CORE_DB="$demo/server.sqlite" "$bin" server &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; rm -rf "$demo"' EXIT

api() {
  token=$1
  path=$2
  shift 2
  curl --noproxy '*' -fsS -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' "$url/v1/$path" "$@"
}
for _ in {1..50}; do
  if api "$admin" groups >/dev/null 2>&1; then break; fi
  sleep 0.1
done

api "$admin" groups -d '{"id":"class-a"}'
api "$admin" groups -d '{"id":"class-b"}'
api "$admin" devices -d "$(jq -nc --arg token "$device_a" \
  '{id:"pc-a", group:"class-a", token:$token}')"
api "$admin" devices -d "$(jq -nc --arg token "$device_b" \
  '{id:"pc-b", group:"class-b", token:$token}')"
api "$admin" operators -d "$(jq -nc --arg token "$operator" \
  '{id:"operator-a", group:"class-a", role:"operator", token:$token}')"

assignment='{"group":"class-a","action":{"type":"device_label","label":"Class A"}}'
api "$operator" tasks -H 'Idempotency-Key: demo-1' -d "$assignment" | jq -e '.task_ids == [1]'
api "$operator" tasks -H 'Idempotency-Key: demo-1' -d "$assignment" | jq -e '.task_ids == [1]'

STRATUM_CORE_URL="$url" STRATUM_CORE_AGENT_TOKEN="$device_a" \
  STRATUM_CORE_AGENT_DB="$demo/pc-a.sqlite" "$bin" agent-once
STRATUM_CORE_URL="$url" STRATUM_CORE_AGENT_TOKEN="$device_b" \
  STRATUM_CORE_AGENT_DB="$demo/pc-b.sqlite" "$bin" agent-once

api "$operator" 'tasks?group=class-a' | jq -e \
  'length == 1 and (.[0] | .status == "applied" and .device == "pc-a" and .detail == "Class A")'
api "$operator" 'events?group=class-a' | jq -e \
  'map(.event) | .[-3:] == ["batch.dispatched", "task.leased", "task.applied"]'
test "$(sqlite3 "$demo/pc-a.sqlite" 'SELECT label FROM device_label')" = "Class A"
test ! -e "$demo/pc-b.sqlite"
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer $operator" "$url/v1/tasks?group=class-b")" = 403
```

## Защищённое подключение агента

Сервер принимает PEM-цепочку сертификатов в `STRATUM_CORE_TLS_CERT` и один незашифрованный PEM-ключ в `STRATUM_CORE_TLS_KEY`. Укажите оба пути. Сертификат должен содержать DNS-имя или IP-адрес, используемый агентом. При доступе по сети задайте в `STRATUM_CORE_BIND` адрес интерфейса и порт. На адресе вне loopback обязательна полная конфигурация TLS.

При ручной регистрации агенту передайте HTTPS-адрес в `STRATUM_CORE_URL`, доверенный PEM-сертификат центра или набор сертификатов в `STRATUM_CORE_CA_CERT` и индивидуальный ключ устройства в `STRATUM_CORE_AGENT_TOKEN`. Передайте сертификат доверенным способом до первого подключения. Агент проверяет цепочку и имя сервера. Сервер определяет устройство по его ключу и выдаёт только его задания. Ключ устройства передаётся внутри TLS.

Без настройки TLS сервер запускает демонстрационный HTTP на loopback. Для HTTPS агенту нужен настроенный доверенный сертификат. HTTP разрешён агенту только для числового адреса loopback без настройки CA.

### Регистрация, отзыв и перевыпуск

Администратор создаёт приглашение через `POST /v1/invitations`. В запросе указываются идентификатор будущего устройства, существующая группа и срок действия в секундах.

```json
{"device":"room-demo","group":"group-a","ttl_seconds":600}
```

Ответ `201` содержит ключ приглашения в поле `token`. Передайте его нужному оператору по доверенному каналу. Агент получает код со стандартного ввода по HTTPS. Он сам генерирует индивидуальный ключ и сохраняет его в приватной SQLite. Заранее укажите адрес сервера, доверенный CA и путь к этой базе. Команды для Bash:

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/path/to/stratum-ca.pem
export STRATUM_CORE_AGENT_DB=/path/to/private/device.sqlite
read -rs -p 'Код приглашения: ' stratum_invitation
printf '\n'
printf '%s\n' "$stratum_invitation" | core/target/debug/stratum-core agent-enroll
unset stratum_invitation
core/target/debug/stratum-core agent-once
```

Местный файл для новой регистрации создаётся с правами `0600`. Укажите адрес, который присутствует в сертификате сервера. Для уже зарегистрированного агента сохранённый ключ используется автоматически при отсутствии `STRATUM_CORE_AGENT_TOKEN`. Если ответ на регистрацию потерялся, повторите её тем же приглашением и с той же базой до истечения срока. Сервер примет повтор только с тем же ключом устройства.

Для отзыва администратор вызывает `DELETE /v1/devices/{id}/key`. Устройство и журнал остаются в реестре. Старый ключ перестаёт открывать доступ к заданиям и приёмке результатов. Отменить уже выполненное на клиенте действие отзыв не может. Для перевыпуска администратор вызывает `POST /v1/devices/{id}/key/reissue` с телом `{"ttl_seconds":600}`. Сервер выдаёт одноразовое приглашение для отозванного устройства. На устройстве повторите команды с приглашением, заменив `agent-enroll` на `agent-reissue` и указав ту же базу. Если ответ потерялся, повторите операцию с той же базой и приглашением до истечения его срока. После перевыпуска сохраняются ID, группа, задания и журнал.

### Служба systemd

Установите бинарник как `/usr/local/bin/stratum-core` и скопируйте `core/deploy/stratum-agent.service` в `/etc/systemd/system/`. Создайте системного пользователя и группу `stratum-agent`. До регистрации подготовьте каталог `/var/lib/stratum-agent` с владельцем `stratum-agent:stratum-agent` и правами `0700`. Укажите адрес и путь к доверенному CA в `/etc/stratum/agent.env`.

```ini
STRATUM_CORE_URL=https://stratum.example:8092
STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
```

Команды `agent-enroll` и `agent-reissue` запускайте от имени `stratum-agent` с этими же настройками и `STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite`. Для первого запуска после регистрации выполните `sudo systemctl daemon-reload` и `sudo systemctl enable --now stratum-agent`. После перевыпуска выполните `sudo systemctl restart stratum-agent`. Проверьте состояние через `systemctl status stratum-agent` и журнал через `sudo journalctl -u stratum-agent`. При отзыве ключа агент завершает работу со статусом 77, и systemd ждёт ручного перезапуска после перевыпуска.

### Испытание в двух виртуальных машинах

На хосте нужны Python 3, QEMU с пользовательской сетью, OpenSSL, cpio, iproute2, kmod, sqlite3 и zstd. Тест собирает два временных initramfs с системными утилитами хоста и загружает ядро из `/usr/lib/modules/<версия>/vmlinuz`. Он рассчитан на Linux x86-64 с доступными драйверами virtio PCI и virtio net. Сервер находится на хосте, а каждый клиент — в отдельной виртуальной машине.

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts --enrollment
```

Укажите версию установленного ядра. Для каждой машины тест проверяет неверный CA, неверное имя сервера и подключение с правильным сертификатом. Затем сверяет метку целевого устройства и проверяет, что агент вне группы не получил задания. Режим `--enrollment` также регистрирует обе машины по приглашениям, проверяет отказ при повторном использовании чужим ключом и подтверждает, что отзыв одной машины не мешает второй получать задания.

Для проверки службы нужны также `fakeroot`, `mkfs.ext4` и tar-архив корневой системы ALT p11 с пакетами `systemd`, `iproute2` и `sqlite3`. Например, установите эти пакеты из ветки p11 в образ на базе `alt:p11`, затем экспортируйте его с помощью Docker.

```sh
container=$(docker create stratum-alt-p11-systemd-test)
docker export "$container" -o /tmp/stratum-alt-p11-systemd.tar
docker rm "$container"
python core/tests/tls-vm.py --kernel-release 6.18.68-2-lts \
  --alt-rootfs /tmp/stratum-alt-p11-systemd.tar
```

Этот режим поднимает две независимые VM с ALT p11 и systemd. Первая VM останавливает службу после отзыва, регистрирует новый ключ, перезапускает службу и выполняет задание с тем же ID устройства. Вторая VM продолжает принимать задания. Тест сверяет результаты на обеих машинах с записями сервера. Для этого режима нужны ext4 и virtio-blk, встроенные в загружаемое ядро, а также драйверы virtio net и virtio rng. На стенде использовались systemd `258.9-alt2` из ветки p11 и ядро хоста `6.18.68-2-lts`. Проверка штатного ядра ALT и физических клиентов остаётся отдельной задачей.

## Первый внешний модуль {#external-module}

`os_release` выполняет безопасное действие чтения версии Linux. Для прогона на Linux нужны Bubblewrap в `/usr/bin/bwrap` с поддержкой `--disable-userns`, разрешённые пользовательские пространства имён, компилятор C со статической libc, Bash, Python 3, OpenSSL, curl и jq. Из корня репозитория выполните:

```sh
cargo build --locked --offline --manifest-path core/Cargo.toml
bash core/tests/os-release.sh
```

Сценарий собирает модуль и запускает временный сервер с двумя тестовыми устройствами. Он проверяет отказ без разрешения, проверку версии манифеста, область действия группы, совпадение отчёта с `os-release` и границы изоляции процесса.

Для ручной установки соберите отдельный статический бинарник и поместите его под именем `module` рядом с `manifest.json`.

```sh
module_dir=$(mktemp -d)
cp core/modules/os-release/manifest.json "$module_dir/"
cc -std=c17 -O2 -Wall -Wextra -Werror -static \
  core/modules/os-release/module.c -o "$module_dir/module"
export STRATUM_CORE_OS_RELEASE_MODULE_DIR="$module_dir"
export STRATUM_CORE_OS_RELEASE_GRANT=os_release.read
```

Для службы systemd установите файлы в каталог, читаемый агентом и доступный на запись только администратору. Добавьте обе переменные с абсолютным путём к этому каталогу в `/etc/stratum/agent.env` и перезапустите службу. Удаление переменной с правом и повторный перезапуск отключают выполнение действия.

Оператор назначает своей группе `POST /v1/tasks` с заголовком `Idempotency-Key` и телом, например:

```json
{"group":"class-a","action":{"type":"os_release"}}
```

Результат виден в `GET /v1/tasks?group=class-a`. Ранний сценарий проверен на CachyOS; на штатном ALT p11 отдельно проверены внешние модули в Bubblewrap и групповая сверка пакета. Обзор актуальных результатов — в странице состояния.

Для Rust-модулей доступен локальный SDK в `core/module-sdk`. Он содержит тип наблюдения и функции чтения и записи JSON. Пример на Rust лежит рядом с примером на C. Оба используют один манифест и один протокол. Подробности в [контракт os_release](/architecture/modules#os-release-contract).

## HTTP API

| Метод и путь | Доступ |
| --- | --- |
| `POST /v1/groups`, `POST /v1/devices`, `POST /v1/operators` | Администратор |
| `POST /v1/invitations`, `DELETE /v1/devices/{id}/key`, `POST /v1/devices/{id}/key/reissue` | Администратор |
| `POST /v1/agent/enroll` | Действующее приглашение и HTTPS |
| `GET /v1/groups` | Администратор видит все группы, сотрудники видят свою группу |
| `GET /v1/devices?group=…`, `GET /v1/tasks?group=…`, `GET /v1/events?group=…` | Администратор, сотрудник целевой группы |
| `GET /v1/devices/{id}?group=…`, `GET /v1/packages?group=…` | Администратор, сотрудник целевой группы |
| `PUT /v1/packages?group=…` | Администратор, оператор целевой группы |
| `POST /v1/tasks` | Администратор, оператор целевой группы. Обязателен заголовок `Idempotency-Key` |
| `POST /v1/agent/claim`, `POST /v1/agent/tasks/{id}/report` | Агент устройства |

Метки времени выражены в секундах Unix. Списки заданий и событий возвращают до 200 записей в порядке ID. Следующую страницу можно получить с параметром `after`, равным последнему ID. Время последней связи обновляется при запросе задания и при подтверждении результата.

Назначение сохраняет список устройств на момент отправки. Повтор того же запроса с тем же ключом от того же оператора возвращает исходный пакет и список заданий. Переиспользование ключа с другим действием или группой даёт HTTP 409. Агент получает первое незавершённое задание. Обычная аренда действует 30 секунд, сверка списка пакетов получает 150 секунд, установка списка — до 30 минут. После истечения аренды ядро выдаёт тот же ID задания с новым номером попытки. Потеря связи после применения метки безопасна для этого модуля: при повторной доставке агент сверяет сохранённый ID и метку. Ядро принимает отчёт только для текущей аренды своего устройства и повторно подтверждает идентичный уже записанный отчёт. Результаты `applied` и `failed` завершают задание. Для ручного повторения после `failed` оператор назначает действие с новым ключом.

Регистрация, назначение, доставка и подтверждение записываются в журнал в той же транзакции, что и изменение состояния. Ключи сотрудников и устройств хранятся в серверной базе в виде хешей. Не передавайте ключи в журнал приложения и в SQLite-демонстрации запускайте сервер и агента с отдельными файлами. При повторном запуске используйте те же файлы и ключи; для PostgreSQL сохраняйте настройки подключения и используйте отдельную процедуру миграции.


## Экспериментальные схемы rollout v2, v3 и v4 {#rollout-registry-v2}

По умолчанию остаётся ранее проверенная схема v1. Обновление до v2
содержит только отдельную таблицу планов и не меняет контракт агента
или существующие задания. Это не включение production-раскатки.

После резервной копии и остановки Stratum примените **явно** подходящий
SQL из release-архива к выделенной БД сервера (не к БД агента):

- PostgreSQL: владелец базы вызывает `psql -X -f postgres/rollout-schema-apply.sql`
  с уже настроенным приватным соединением к выделенной Stratum DB.
  Скрипт откажет при работающем `stratum-core`, проверяет ledger и
  выдаёт runtime-роли `stratum_app` права только на чтение/вставку/обновление
  новой таблицы. Он не меняет настройки подключения или пароль.
- SQLite: после остановки сервера и проверки собственной резервной копии
  `sqlite3 -bail /absolute/path/to/server.sqlite < rollout-schema-sqlite.sql`.
  Скрипт проверяет исходную версию и таблицы, создаёт новую таблицу
  транзакционно и отмечает `user_version=2`.

Для серверного первого этапа после успешной v2 миграции отдельно
остановите сервер и примените следующий SQL из архива:
`postgres/rollout-stage-schema-apply.sql` (PostgreSQL) или
`rollout-stage-schema-sqlite.sql` (SQLite через `sqlite3 -bail`).
Это явная схема v3 со связью стадии и назначения. Убедитесь в резервной
копии и не применяйте к БД агента. После v3 такой же явной миграцией `postgres/rollout-probe-schema-apply.sql`
или `rollout-probe-schema-sqlite.sql` включается v4 (история свежих
проверок для pilot и production). Версии v2–v4 не включаются
автоматически при установке или запуске.

Повторное применение той же миграции к её целевой версии не изменяет
записи. Старые v1 серверы остаются работоспособны с новым ядром, но
реестр возвращает HTTP 503 до v2; серверное назначение первого этапа
возвращает 503 до v3. Не запускайте старый бинарник на новой схеме:
он не знает о серверном stop и не обладает соответствующей защитой
повторной выдачи.
Существующая команда `migrate-sqlite` пока поддерживает только старый
v1 снимок с пустым v1 PostgreSQL-приёмником; v2–v4 источник/приёмник
отклоняется до переноса (планы не теряются молча). Для миграции v2–v4 между
СУБД потребуется отдельная проверенная процедура.

[Маршруты реестра rollout](/api/).


## Предварительная проверка провайдера снимков {#snapshot-preflight}

Одноразовая диагностика (можно от пользователя агента, не требует
постоянного процесса или root):

```sh
stratum-core snapshot-preflight
```

Она читает таблицу монтирования, тип корневой ФС, вид backing device
(block / lvm / crypt / unknown), фактический RPM DB path и оценку
доступного места. Проверяются `/boot`, `/boot/efi` при наличии,
`/usr`, `/etc`, `/var`, `/opt`, RPM DB; отдельные/неизвестные
критические монтирования блокируют кандидата. Выводит JSON с
`uncovered_critical`, `missing_critical`, `available_bytes_estimate`.

Обычный ext4 (включая возможный LVM) не получает разрешения на
локальный снимок. Btrfs с root subvolume `@`, доступной оценкой
места и видимым общим монтированием критических путей может
получить `candidate="btrfs_root_at"`, но **всегда** `verified=false`.
Это только предварительный сигнал для дальнейшего исследования.
Не проверяются вложенные subvolume без отдельного монтирования,
реальное резервирование data/metadata, все побочные эффекты RPM
и восстановление загрузки/ESP. Ни снимок, ни запись на диск,
ни разрешение на rollout команда не создаёт. Поддержка конкретного
провайдера требует отдельного теста создания, проверки и восстановления.


Проверено в отдельной ALT p11 QEMU: непривилегированный пользователь
увидел ext4 и оценку свободного места, все критические пути покрыты
корневым монтированием, но `candidate=null`, `verified=false`.
Установленный синтетический RPM не изменился, гостевая машина завершила
работу с кодом 0. Макет `@/@home` проверен синтетическими тестами,
не реальной Btrfs раскаткой. Источники: [ALT Education 11.3: подготовка
раздела BtrFS](https://docs.altlinux.org/ru-RU/alt-education/11.3/html-single/alt-education/index.html),
[Btrfs: вложенные подтома не включаются рекурсивно](https://btrfs.readthedocs.io/en/stable/btrfs-subvolume.html),
[Btrfs: оценка свободного пространства](https://btrfs.readthedocs.io/en/stable/btrfs-filesystem.html).


### Испытание Btrfs на отдельном диске

В изолированной ALT p11 QEMU добавлен новый 512 МиБ Btrfs-диск (не root).
Через документированный Linux UAPI ядро создало read-only снимок
тестового подтома. Изменение исходного файла не изменило снимок;
запись в снимок отказана. В другой writable копии восстановлено
первоначальное содержимое. Вложенный подтом намеренно не попал в
снимок; исходная вложенная область осталась без изменений. RPM на
корневом ext4-диске не изменился. Гость завершился с кодом 0.

Это проверка примитива на отдельном диске, не восстановление root,
загрузки, RPM DB или парка. Не использовать лабораторный скрипт
как системный инструмент.


### Испытание реального Btrfs root гостя

В новом отдельном 4 ГиБ Btrfs-образе построен ALT p11 root с подтомами
`@` и `@home`. Гость загрузился с `@` настоящим ядром ALT через
прямую загрузку ядра. Перед проверенным подписанным инертным RPM
1.0→2.0 создан read-only `root-before`. Из отдельной offline rescue VM
сделан writable `restored-root` из неизменного снимка без удаления
активного `@`. Загрузка `restored-root` вернула RPM 1.0 и исходный
маркер, изменения в отдельно подключённом `@home` сохранились.
Активный `@` сохранил 2.0, все четыре загрузки завершились с кодом 0.

Эта проверка подтверждает восстановление корневого RPM-состояния
**в лабораторной VM с прямой загрузкой ядра**. Установка загрузчика,
UEFI/ESP, LUKS, другие layout/пакеты и автоматический запуск восстановления
на реальных компьютерах пока не проверены. Системный snapshot ещё
не передаётся существующему helper в качестве production receipt.
