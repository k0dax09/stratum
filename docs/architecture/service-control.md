# Экспериментальная граница управления службами

Наблюдение `service.read` и управление службами — принципиально разные
возможности. Модуль не получает D-Bus, системную учётную запись или право
вызывать `systemctl`. Отдельное будущее право `service.control` должно
принадлежать локальному привилегированному посреднику и явно
авторизованному административному действию, а не модулю.

## Что реализовано

Изолированный лабораторный executable
`core/tests/service-helper-experiment`. Он не входит в основной Cargo
workspace и production поставку; штатный агент обращается к нему только
через отдельные явно выданные лабораторные команды (см. ниже). Запускается
только в явно помеченной ALT p11 QEMU с ext4 root на `/dev/vda`, без NIC,
как root socket-activated helper на один Unix-сокет. Действие на физическом
хосте не предусмотрено. Обычный read-only `service.read` не даёт доступа
к нему.

Локальная root-owned политика (`0600`, отдельная директория `0700`)
задаёт точный ненулевой UID и список допустимых операций для **единственной
инертной тестовой службы** `stratum-service-control-fixture.service`.
Проверка `SO_PEERCRED` предшествует чтению bounded frame, одного запроса
до 512 байт для прежнего профиля (768 для отдельного signed lease) и с абсолютным двухсекундным deadline. Нет wildcard, alias,
шаблонов, параметров юнита, shell, изменения юнитов, перезагрузки
systemd или управления сетевыми/SSH-службами и Stratum. Файл юнита должен
быть защищённым root-owned regular file с точным заранее заданным
содержанием `/usr/bin/sleep infinity`; systemd Id, Names, FragmentPath
совпадают точно, drop-in пуст, daemon reload не требуется и нет
подтверждённого ожидающего job. Неоднозначное состояние отклоняется.

В systemd неактивный unit без ссылок может быть выгружен GC. При
повторной загрузке его монотонная метка равна нулю: это потеря
наблюдения, а не доказательство остановки текущего экземпляра.
На первоначальном нативном стенде helper действительно вернул
`UNCERTAIN` после остановки с таким сбросом. В исправленном лабораторном
стенде root-owned inert target
`stratum-service-control-fixture-retain.target` удерживает только
точный fixture unit через `Wants` (setup включает target и один раз
останавливает fixture до теста). Helper проверяет точные байты файла
target, canonical Id/Names, active состояние, отсутствие jobs/drop-ins
и точный Wants до и после чтения свойства службы. Нулевая метка
отвергается; порог строгого post-state не ослабляется. Это не рекомендация
создавать подобные target для рабочих служб.

Все OS-запросы имеют фиксированные абсолютные пути и argv:
`systemctl --system show` с ограниченным набором свойств,
либо один из `start`, `stop`, `restart` с `--no-ask-password`,
`--job-mode=fail` и одним точным юнитом после `--`. Нет переданных
пользователем команд, окружения или stdin. Вызов ограничен timeout;
вывод читается ограниченно, не передаётся как результат команды.
Общий менеджер systemd остаётся доверенной частью ОС.

## Протокол и повтор

Лабораторные сообщения (TSV, один frame до EOF):

```text
observe<TAB>stratum-service-control-fixture.service<LF>
control<TAB>ACTION_ID<TAB>OP<TAB>UNIT<TAB>BOOT_ID<TAB>STATE<TAB>INVOCATION_ID<TAB>STATE_CHANGE_MONOTONIC<LF>
```

- Наблюдение возвращает `OK` и точный boot ID, состояние
  `active/running` или `inactive/dead`, InvocationID (или `-` у
  неактивного юнита) и монотонную метку смены состояния.
- Control передаёт тот же наблюдённый pin и отдельный уникальный
  ненулевой 128-битный action ID; op — `start`, `stop` либо
  `restart`. Точный UID и op должны быть разрешены локально.
- Совпадение precondition проверяется непосредственно до создания
  durable intent и ещё раз сразу после него. `start` уже active
  и `stop` уже inactive с точным pin — зафиксированный noop.
  Restart возможен только при точном текущем active InvocationID.
  Успех фактического start/restart требует новый InvocationID
  и более позднюю метку смены состояния того же boot; stop требует
  inactive и более позднюю метку. Иначе результат `UNCERTAIN`.
- Root-only journal под блокировкой отдельной директории, один файл
  на action ID. Intent `pending` записан и fsync файла + директории
  выполнены **до** вызова systemctl. Квитанция атомарно заменяет
  intent и отдельно синхронизируется. Если процесс умер после записи
  intent, повтор возвращает `UNCERTAIN`, не выполняет действие.
  Точно совпадающий ID и запрос с финальной квитанцией возвращает
  исторический результат без повторного наблюдения или изменения,
  даже если состояние позже изменилось. Другой payload с уже
  принятым action ID отклоняется.
- Если команда не завершилась успешно, истёк timeout, пропал manager,
  pin изменился между intent и вызовом, не подтверждён post-state
  или долговечность финальной записи сомнительна, возвращается
  `UNCERTAIN`. Никакого автоматического повтора, отката или
  удаления intent. Отказы до принятия intent ничего не выполняют;
  новую попытку оператор должен осознанно сформировать с новым ID.
- Journal хранит не более 1024 записей, никогда не вытесняет старые ID.
  Неизвестный временный файл после сбоя блокирует новые операции до
  ручного исследования; повреждённый record не трактуется как новый.
  Журнал не защищает от привилегированного root, подмены всей системы
  или восстановления старого диска.

## Отдельное экспериментальное серверное хранилище V7

Есть внутренняя библиотека одноразовых операций и отдельный opt-in HTTPS
transport, **не подключённые** к обычному claim/report, автоматическому agent dispatch или production startup.
Миграция выполняется только явно для остановленного сервера с v6 и
проверенной резервной копией. Предыдущие схемы v1–v6 остаются поддержаны;
v7 сохраняет семантику прежних rollout/recovery API. PostgreSQL и SQLite
используют один типизированный переходный автомат и отдельные транзакционные
адаптеры. В т.ч. `Action` с обычным повтором не расширен.

```text
service_operation_epochs         уникальная активная эпоха и история
service_operations               неизменяемый ID / устройство / группа /
                                 fingerprint enrolment / эпоха / точный pin
service_operation_issues         PK operation_id, ровно одна выдача,
                                 issued_at + deadline от часов БД
service_operation_results        PK operation_id, финальный outcome /
                                 typed report или fence reason
```

Состояние вычисляется из записей:
`queued` (нет выдачи и результата), `issued` (есть единственная выдача),
`applied`, `denied`, `uncertain` (есть единственный terminal record).
PostgreSQL разрешает приложению только SELECT/INSERT этих записей и
закрытие эпохи; SQLite защищает их ключами/связями и общей транзакционной
дисциплиной. Никакого обновления статуса до `queued`, сброса попытки,
удаления истории или новой выдачи с тем же ID. Служба по-прежнему строго
одна лабораторная, pin содержит boot ID, состояние, InvocationID и
ненулевую монотонную метку. Fingerprint не является ключом доступа и
наружу не выдаётся.

Принятие и выдача резервируют не больше одной незавершённой
операции на устройство. Совпадающий ID и точные прежние входные данные
дают историческую запись; изменённый ID reuse отклоняется. Одноразовая
выдача сохраняется до ответа (фиксированная аренда 90 секунд от времени
БД; верхняя граница схемы 120). Повтор issue никогда не возвращает
assignment. После истечения выдачи, потери текущего enrolment,
замены эпохи или регресса времени получаем `uncertain` для уже выданной
операции, `denied` для ещё не выданной. При следующем обращении к
операции/устройству либо при ротации эпохи эта запись фиксируется
транзакционно, а поздний результат отклоняется. Нет фоновой выдачи
или автоматического retry.

При `uncertain` **всё устройство остаётся заблокированным** для новых
service-control ID, включая после смены ключа или эпохи.
Никакого endpoint снятия fence не добавлено. Изменение этой политики
потребует явной reconciliation. Допускается новый ID после отказа
до выдачи или подтверждённого финального результата без неопределённости;
право на это в будущем будет проверяться отдельно. Report связывается
с текущим authenticated device/group/credential, точным ID/epoch
и обеими временными метками выдачи; приложенный post pin проверяется
по typed start/stop/restart семантике. Сравниваются канонические
receipt, финальный совпадающий повтор в пределах аренды не создаёт
дубликат. Поздние, отозванные или сменившие эпоху receipts не принимаются,
даже если похожи на корректные.

Переходы и сопутствующие `service.queued`, `service.issued`,
`service.applied`, `service.denied`, `service.uncertain` события
атомарны. Все writers PostgreSQL используют тот же advisory gate,
SQLite — `BEGIN IMMEDIATE`. При ошибке записи аудита вся транзакция
откатывается; обнаруженный fence сохраняется даже при отклонении
запроса выдачи/receipt. Ошибки хранения не трактуются как успех.

Эпоха активируется явным admin HTTPS запросом (см. ниже).
На старте сервера она **не** создаётся автоматически. Процесс не использует
старую эпоху после перезапуска; повтор активации в рамках процесса возвращает
тот же случайный ID. После восстановления backup обязательно остановите все
старые процессы, проверьте backup и откройте новый процесс с новой активацией,
до выдачи операций. Восстановление БД на лету недопустимо. Старый backup
вместе со старой эпохой сам по себе не защищает от повторного выполнения
за пределами БД; независимый helper journal нельзя откатывать вместе с ним.
Пока нет полноценного production lifecycle, не используйте на рабочем парке.
Миграция не открывает сокет, не вызывает systemctl и не создаёт
в БД ни одной активной эпохи/операции.

```sh
# Только на остановленном сервере, после проверенного backup v6.
sqlite3 -bail /absolute/private/server.sqlite < deploy/service-operations-schema-sqlite.sql
# PostgreSQL 18, schema owner, явно настроенный изолированный DB:
psql -X -f deploy/postgres/service-operations-schema-apply.sql
```

Отдельная нативная ALT p11 QEMU (PostgreSQL 18.7, отдельный Unix
socket без NIC) подтвердила реальную миграцию v6→v7, отказ при
активном серверном соединении и незаверсионированных таблицах,
проверку readonly schema gate и сохранённые v6 данные.
Тот же гостевой стенд подтвердил одноразовую выдачу, точный
повтор receipt, отказ истёкшей операции, постоянный device fence,
замену enrolment/epoch, откат транзакции при отказе аудита и
неизменность обычной очереди. Гость завершён с кодом 0.
Миграция и проверки не предназначены для подключения к рабочему парку.
## Экспериментальный HTTPS transport v7

Только явно настроенный HTTPS и `STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=1`
на сервере со схемой v7. Без флага или активации ответ 503, HTTP — 403
независимо от заголовков прокси. Доступны только лабораторные операции
с единственной literal unit `stratum-service-control-fixture.service`.
CLI не выполняет команду и не запускает helper, а отправляет точную заявку.

```sh
# В изолированном стенде, с настроенным STRATUM_CORE_URL, CA и admin token.
stratumctl service-operation-epoch --lab-only
# Подготовить request.json по схеме: фиксированный уникальный 32 hex ID,
# полученная epoch, точные device/group, команда и фактический before pin.
stratumctl service-operation-submit request.json --lab-only
stratumctl service-operation-inspect 1234567890abcdef1234567890abcdef
```

Вход `request.json` (иллюстрация, не фактическое наблюдение):

```json
{
  "id":"1234567890abcdef1234567890abcdef",
  "epoch":"11111111111111111111111111111111",
  "device":"pc-lab",
  "group":"lab",
  "command":{
    "unit":"stratum-service-control-fixture.service",
    "verb":"restart",
    "before":{
      "boot":"22222222222222222222222222222222",
      "state":"active",
      "invocation":"33333333333333333333333333333333",
      "changed":42
    }
  }
}
```

Новый ID генерируйте локально `openssl rand -hex 16`, для повторной
отправки той же заявки сохраняйте исходный ID и JSON. Не подменяйте
фактический pin значениями из примера.

Admin admission/inspect отвечают текущей записью (200), включая точный
issue и terminal, без digest. Claim доступен только авторизованному
агенту собственного устройства с указанной epoch и уже известным ID
(нет автоматического polling/discovery). Claim возвращает назначение
ровно один раз (200), далее 204 или отказ. Receipt должен совпасть с
ID, epoch, created issue interval; deadline 90 секунд по часам БД.
Точный действующий повтор receipt возвращает текущую запись; поздний
receipt — 409, чужая/отозванная identity — 403/401. Epoch проверяется
в каждой транзакции, поэтому даже смена другим экземпляром блокирует
выдачу старого экземпляра; повтор активации того же процесса не может
перевыдать старую эпоху. Для следующей эпохи нужен перезапуск и
явная активация. Не выдавайте экспериментальные операции в рабочем парке.

Утерянный ответ claim означает неопределённость: сервер никогда
повторно не отдаёт назначение, пока истечение срока или смена эпохи
не создаст permanent uncertainty fence. Штатный агент не опрашивает этот endpoint в обычном цикле и не вызывает
root helper автоматически. Только явные команды стенда ниже могут вызвать
helper. Подтверждение синтетического результата в тесте не равно реальному
переходу службы.

[OpenAPI draft](/api/service-operations-draft.openapi.json) описывает
схемы и роли. Полная проверка: `python tests/integration/service-operations-api.py`
с локальным debug build и jsonschema.

Подтверждено на локальном SQLite через реальный pinned HTTPS и stock CLI
с проверкой JSON Schema: отказ v6/disabled/чужой роли/чужого устройства,
четыре конкурирующих claim дали ровно одно назначение, точный receipt
повторяется без новой записи, revoked/reenrolled credential отказан,
реальный 90-секундный deadline истёк без изменения часов или lease в БД,
после перезапуска новый epoch зафиксировал неопределённость ранее выданной
операции. Обычная очередь осталась пустой.

Та же проверка прошла в отдельной реальной ALT p11 QEMU PostgreSQL 18.7
на новой БД, после отдельных проверок миграции и V7 storage. Использован
native server и stock CLI; синтетические receipts, реальный wait 90 секунд,
гость завершился с кодом 0 и poweroff. JSON Schema проверена в host fixture;
native гостевой сценарий проверяет transport, статусы и конкретные поля,
не устанавливает jsonschema. Для повтора у runner
`tests/alt-p11/rollout/alt-p11-service-operations-pg-qemu.sh` дополнительно
задайте `STRATUM_ALT_SERVICE_PG_TRANSPORT_BINARY` с нативным debug server.
Не подключайте реальный helper/рабочие службы к этому transport.

## Штатный агент: явный локальный эксперимент

Только внутри того же отмеченного ALT p11 QEMU гостя без NIC, как и helper.
Никакого production service, capability advertisement или автоматического
polling нет. Агент требует отдельный grant, а read-only `service.read`
модулей не даёт права на управление. Запуск от root запрещён.

```sh
export STRATUM_CORE_SERVICE_OPERATION_GRANT=service.control.experiment
# Выполняется обычным UID, которому root fixture разрешил helper.
stratum-core agent-service-operation-observe
# Observation JSON копируется в command.before точной заявки администратора.

# Для run требуется реальная ранее сохранённая enrollment identity:
export STRATUM_CORE_SERVICE_OPERATION_DEVICE=pc-lab
export STRATUM_CORE_SERVICE_OPERATION_GROUP=lab
# STRATUM_CORE_URL=https://127.0.0.1:PORT
# STRATUM_CORE_CA_CERT и STRATUM_CORE_AGENT_DB — проверенная CA и private DB.
# Не устанавливать STRATUM_CORE_AGENT_TOKEN, override запрещён.
stratum-core agent-service-operation-run OP_ID EPOCH
```

Перед claim агент проверяет fixed socket `/run/stratum-service-helper-experiment.sock`:
корневые защищённые каталоги, root ownership и mode 0660, отсутствие ссылки,
тот же inode, root peer по SO_PEERCRED. Не обращается к серверу, если
проверенное фактическое read-only наблюдение невозможно получить. Соединение
неблокирующее на этапе connect, ограниченные кадры и дедлайн I/O.
Дальше только numeric loopback HTTPS с явно заданной CA, без redirects/proxy,
из подтверждённой записанной identity. Credential lock защищает от
параллельного локального key reissue, а БД сервера повторно проверяет active key.

Claim один, точный ID/epoch, server assignment содержит также device/group,
command и обе временные метки. Они должны совпасть с ожидаемыми; неверная
scope может оставить issued lease, но **не вызывает control frame**.
Срок в 90 секунд, local skew не более 5 секунд, bounded claim 8 секунд,
проверка wall clock относительно monotonic (допуск 2 секунды), до control
остаётся минимум 65 секунд, helper I/O до 55 секунд. Преждевременная,
истёкшая или сомнительная аренда не даёт права выполнять команду.
Старый before pin — definite denial, helper повторно проверяет настоящий pin.
Прежний unsigned lab protocol не передаёт helper криптографически
проверяемую аренду. Отдельный [эксперимент signed lease](/architecture/service-lease)
добавляет root-side pinned key/scope/epoch, anchored clock и проверку
подписанного назначения перед effect; он пока не прошёл native ALT p11 QA.
Оба остаются только лабораторными, без production policy.
Проверенный результат передаётся не более чем одним receipt через тот же HTTPS;
если срок или часы уже сомнительны, receipt не отправляется.
Ни claim, ни control frame, ни receipt не повторяются; неопределённость
или утерянный ответ требуют admin inspect, а не автоматического retry.
При потере связи серверный срок/смена эпохи сохраняет permanent fence.

Вывод успешной передачи receipt — строгий JSON record. `applied` означает
проверенный after; для start уже active и stop уже inactive это no-op с
тем же before/after. `denied` означает безопасный отказ до эффекта;
успех транспорта не означает успех операции (смотрите phase). `uncertain`
возвращает record, если receipt принят, и ненулевой exit; при потере receipt
печатается только ошибка, admin inspect показывает текущую запись. Нет
requeue, unfence, иных unit, shell или root capability.

Нативная связанная проверка `tests/alt-p11/rollout/alt-p11-service-operations-e2e-qemu.sh`
в одном no-NIC ALT p11 QEMU госте с PostgreSQL 18.7 и реальным PID1:
stock CLI → сохранённый enrollment → stock agent → root-owned socket
→ actual inert unit → exact server receipt. Старт, restart, stop подтверждены
наблюдением состояния и PID/InvocationID; исторический повтор helper receipt
и повтор stock claim не меняют PID/InvocationID, stale pin отказан.
Неверные UID/grant/token override/epoch оставили queued состояние, неверная
expected scope оставила issued без helper journal; обычных задач 0.
Дополнительный guest-only relay с тем же pinned HTTPS endpoint,
строго фиксированными маршрутами не передал серверу ровно один receipt после
реального restart. Агент вернул ошибку receipt unconfirmed; повторный
claim ответил 204 без нового PID/InvocationID. Без изменения часов или БД
истёк фактический 90-секундный срок, admin inspect получил uncertain
с причиной lease_expired, новый ID для того же enrolment отклонён 409.
Unsafe socket mode вызвал отказ до claim, exact start уже active дал no-op
при неизменном PID. Обычная очередь осталась пустой.
Гость завершён с exit 0 и shutdown. Это один гостевой стенд, не распределённое
испытание на физических ПК.

## Ограничения перед полноценным продуктом

У `systemctl` нет атомарного compare-and-swap между проверкой свойств
и запуском job. Проверки и `--job-mode=fail` уменьшают риск, но не
гарантируют отсутствие внешнего конкурирующего оператора. Допустимость
root-approved unit включает его dependency graph, drop-ins и
исполняемый код, а не только имена. Поэтому текущая реализация
намеренно разрешает один известный inert unit в закрытом госте;
не расширяйте список для рабочих устройств.

Существующий `Action` и обе SQLite/PostgreSQL очереди предполагают
обычный повтор истёкшей аренды. **Restart нельзя добавлять туда
как очередной repeatable Action.** Внутреннее V7 хранилище выше реализует отдельную идентичность и
запрет повторной выдачи и отдельный HTTPS эксперимент, но ещё не имеет
производственного epoch lifecycle и reconciliation. Следующие этапы — полноценный production lifecycle, отдельный
production grant/policy, учёт зависимостей service manager,
reconciliation, совместимые capabilities и native distributed tests.
Использование одного QEMU гостя не доказывает работу между физическими устройствами.
Никаких изменений production deployment до проверки. Нативная лаборатория не означает
готовность на школьном парке.

## Проверка

```sh
cargo test --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline
cargo clippy --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline --all-targets -- -D warnings
```

Отдельный QEMU runner `tests/alt-p11/rollout/alt-p11-service-helper-qemu.sh`
требует подготовленные тестовые ALT p11 raw disk, соответствующие kernel
и initrd и native-выполненный helper binary; все должны быть
в проектном каталоге тестовых сборок. Runner создаёт отдельную
копию root disk, добавляет только лабораторные файлы и запускает
гостевую машину без NIC. Не запускайте guest case на хосте.

Переменные запуска runner (абсолютные пути в тестовых сборках проекта):

```sh
STRATUM_ALT_SERVICE_HELPER_SEED=/absolute/test/agent.ext4 \
STRATUM_ALT_SERVICE_HELPER_BINARY=/absolute/test/stratum-service-helper-experiment \
STRATUM_ALT_QEMU_KERNEL=/absolute/test/vmlinuz \
STRATUM_ALT_QEMU_EARLY=/absolute/test/early.gz \
bash tests/alt-p11/rollout/alt-p11-service-helper-qemu.sh
```

Подтверждён полный нативный сценарий ALT p11, kernel 6.12.120, ext4,
без NIC: чужой UID не получил управление; отказ чужого unit, verb и
устаревшего pin; pending intent после условного сбоя не переисполнен;
start, restart и stop дали точные наблюдения, restart сменил
InvocationID ровно один раз, повтор и исторические квитанции не изменили
состояние. Гость завершён с кодом 0 и poweroff. Ранее отдельный прогон
подтвердил безопасный `UNCERTAIN` при потере метки после GC. Это
лабораторная проверка, не разрешение управлять рабочими службами.

## Групповой read-only индекс неопределённых операций

`GET /v1/reconciliation/fences?group=lab&source=service` остаётся
доступным для просмотра истории v7 после перезапуска или отключения
экспериментальной выдачи. Аутентифицированный оператор и наблюдатель
видят только собственную группу; администратор обязан выбрать группу.
В отличие от точного `service-operations/{id}`, этот индекс не вызывает
settle и не создаёт конечную запись. Он сравнивает текущую активную
эпоху процесса и БД, текущую учётную запись устройства и срок выдачи
с самими сохранёнными значениями. Если условия больше не соблюдаются,
отображается неопределённость с `terminal_at:null`; уже записанная
неопределённость сохраняет своё время и причину. Строки ещё не выданных,
успешных и достоверно отклонённых операций не входят в список.

Источник `rollout` отражает только выданные незавершённые задачи
остановленного плана, которые уже блокирует очередь. Это компактный
индекс ссылок на задачу и план, не повторная криптографическая
проверка recovery proof и не гарантия завершения физической операции.
Даже принятая recovery/health квитанция сама по себе не снимает fence.
Никакое новое право управления службой или rollout не появляется.
