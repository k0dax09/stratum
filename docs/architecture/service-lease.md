# Эксперимент: подписанная аренда службы

## Решение и граница версии

Сервер V7 сохраняет одноразовый claim, точный enrolled device/group,
immutable command и immutable DB-time issue/deadline. Предыдущий этап
проверил agent/helper лишь в одном no-NIC ALT p11 госте. Но агент является
непривилегированным посредником и его часы/проверка не авторизуют root.
Новый отдельный lab режим подписывает **точно выданное назначение**;
root helper проверяет Ed25519 и локально закреплённую область независимо
от агента. Это не production policy и не универсальное управление systemd.

- Отдельный Ed25519 key сервера; не TLS key, не enrollment, не модульный
  издатель. Запрещено включать private key в назначение, журнал или пакет.
- Root policy заранее задаёт точный peer UID, literal inert unit,
  разрешённые verbs, конкретные device/group, текущую неповторяемую epoch
  и public key. Agent не может менять эти поля. Нельзя доверять первой
  увиденной подписанной эпохе.
- Canonical ASCII поля: ID операции, epoch, device/group, literal unit,
  verb, before boot/state/invocation/changed, issued_at/deadline. Одна
  фиксированная domain separation и версия. Не допускаются альтернативная
  кодировка, whitespace, дополнительные поля, неизвестный unit/verb.
- Root проверяет зафиксированные key/scope/epoch, подпись, часы,
  период 90 секунд, current boot и observation до журнала; ещё раз
  непосредственно перед системным эффектом. Не выдаёт успех при
  невалидном или неопределённом postcondition. Запись intent до эффекта
  и глобальный op ID остаются обязательными. Совпадающий повтор не
  повторяет эффект; новый payload с тем же ID конфликтует.
- Подписанная аренда не сообщает root мгновенно об отзыве credentials
  или рестарте сервера. На смене epoch оператор останавливает/drains
  helper и явно заменяет root policy прежде чем возобновлять выдачу.
  Ограниченное время и доверенные локальные часы — предел гарантии.
  Не восстанавливайте старый root journal или подписывающий ключ без
  отдельной процедуры. Автоматической reconciliation нет.

Предыдущий unsigned протокол допустим только для прежнего явно выбранного
изолированного тестового профиля; профиль signed никогда не принимает
unsigned control. Никакой LAN, установки privileged service в package,
автоматического poll или снятия fence. Доступные здесь хостовые проверки
не означают повторную ALT p11 приёмку.

## Wire contract

```text
control-signed-v1<TAB>id<TAB>epoch<TAB>device<TAB>group<TAB>unit<TAB>verb<TAB>boot<TAB>state<TAB>invocation<TAB>changed<TAB>issued_at<TAB>deadline<TAB>signature<LF>
```

`id`, `epoch`, `boot` и active invocation — 32 lowercase hex, не нули;
inactive invocation либо такой ID, либо `-`. Device/group —
1–64 ASCII букв/цифр/underscore/hyphen. Числа — только каноническая десятичная
запись; `changed > 0`. Unit только
`stratum-service-control-fixture.service`, `start|stop|restart`,
`active|inactive`; restart требует active. Срок ровно 90 секунд.
Подпись — 128 lowercase hex Ed25519. Подписываемые bytes: ASCII
`STRATUM-SERVICE-LEASE-V1` + NUL + все поля от id до deadline с TAB
и LF (без wire prefix и signature). Кадр до 768 байт. Exact proof хранится
в существующем durable journal, а глобальный ID остаётся ключом.

## Явный режим 2 (закрытый стенд)

Серверный эксперимент 1 — старый unsigned fixture; режим 2 —
обязательное loopback HTTPS и отдельный private 32-byte raw seed
(`0600`, владелец серверного процесса, независимый regular inode,
защищённые каталоги, no symlink/hardlink).

```sh
# Только для disposable стенда; seed вне repository, root policy и logs.
# Создать ключ в отдельном owner-private каталоге (umask 077) вручную.
export STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT=2
export STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE=/absolute/private/lease.seed
stratum-core service-lease-public-key /absolute/private/lease.seed
# Выводится только public key. Private seed не входит в пакет/assignment.
# Отдельно activate epoch через stock stratumctl service-operation-epoch.
```

Signed agent заявляет `"authorization_profile":"signed-v1"` в claim.
Отсутствующий или неверный профиль отклоняется **до** durable issue,
legacy server принимает только отсутствие поля. После подтверждённой
V7 транзакции single issue сервер подписывает exact assignment и добавляет поле `authorization`. Если доказательство не может
быть сформировано, issued запись не откатывается и не перевыдаётся.
Unsigned профиль не возвращает `authorization`. Агент требует отдельное
явное `STRATUM_CORE_SERVICE_OPERATION_GRANT=service.control.experiment.signed`
для signed режима; legacy grant отвергает signed proof, signed grant —
отсутствующий или противоречащий assignment proof. Он переносит ровно
исходный подписанный frame; доверие к подписи обеспечивает root, а не agent.

Root policy schema 2 имеет **девять** строк (TAB, окончательная LF),
с реальными заранее проверенными значениями; ниже имена категорий, не
используемые literal значения:

```text
schema  2
uid     CLIENT_UID
unit    stratum-service-control-fixture.service   start,stop,restart
key     SERVER_PUBLIC_KEY_LOWER_HEX
epoch   ACTIVE_EPOCH
device  EXACT_DEVICE
group   EXACT_GROUP
boot    CURRENT_BOOT_LOWER_HEX
anchor  REALTIME_SECONDS        BOOTTIME_SECONDS
```

Anchor — root-trusted same-boot пара целых секунд CLOCK_REALTIME и
CLOCK_BOOTTIME, снятая в момент явной настройки профиля. При смене
epoch/boot/ключа или clock drift прекратите выдачу и остановите/drain
helper, затем осознанно заново закрепите policy. Непривилегированный
агент не может выбирать anchor/key/epoch; root проверяет mode/ownership
прежним путём. Допуск между projected realtime и direct realtime — 2
секунды; strict no future issuance по direct clock, expiry
консервативно по большему clock + 2 секунды. Перед intent и перед invoke
проверка оставшегося резерва 20 секунд для bounded systemctl; при потере
времени после intent — UNCERTAIN. Повтор после deadline вообще не даёт
историческую control-квитанцию (даже если совпадает journal). Прежний
schema 1 не принимает signed frame, schema 2 не принимает unsigned.
Журнал остаётся блокирующим по одному global operation ID на обе версии.

Root verification непосредственно перед вызовом уменьшает TOCTOU от
приостановки unprivileged agent. Доверенный root, корректные clock anchors
и отсутствие конкурентного внешнего управления остаются предпосылками;
это не атомарная гарантия против приостановки самого root процесса,
скачков часов с подменой root policy или немедленного отзыва на сервере.
Не разрешена повторная выдача, no arbitrary unit, автоматический clear
fence или production installation.

## Воспроизводимая проверка

```sh
cargo test --locked --offline -p stratum-service-lease
cargo test --manifest-path core/tests/service-helper-experiment/Cargo.toml --locked --offline
cargo build --locked --offline -p stratum-core --features postgres-storage
python tests/integration/service-lease-api.py
```

Host сценарий тестирует реальный pinned TLS/SQLite V7, отдельный private
seed + public-key command, exact committed одноразовый claim, независимую
OpenSSL проверку подписи и exact packet в том же root helper parser/journal
с синтетическими callbacks без systemctl. Host не имеет отмеченной
ALT VM; попытка штатного root helper executable должна отказаться.
Это тест контракта/серверного подписания/исполнительного автомата, не
нативная проверка signed mode на ALT p11 или production PostgreSQL.

## Подготовленная нативная повторная приёмка

[Точная локальная приёмка кандидата](/guide/alpha-candidate) выбирает отдельный
явный профиль service-lease-v2. Расширенный существующий no-NIC QEMU
runner подготавливает root policy schema 2 только после выделенного signer
и свежей эпохи. Старый unsigned профиль по умолчанию не изменён.
Новый сценарий требует действительных ALT p11/PG18 и inert systemd
проверок, включая отрицательные signed frames и receipt loss. Скрипт
проверен синтаксически и на чистых wire fixtures; нативный прогон нового
профиля остаётся обязательным, его успешность не заявляется.
