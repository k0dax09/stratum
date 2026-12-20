# Командная строка

`stratumctl` работает с API ядра. Для работы нужны Bash, curl, jq и column. Справка открывается без подключения.

```sh
core/bin/stratumctl --help
```

## Подключить компьютер к кабинету

В примере оба ученика работают за компьютерами кабинета с «Альт Образование». На машине оператора укажите HTTPS-адрес сервера и ключ администратора. Для частного центра сертификации задайте путь к его сертификату.

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
read -rs -p 'Ключ администратора: ' STRATUM_CORE_TOKEN
printf '\n'
export STRATUM_CORE_TOKEN

core/bin/stratumctl group-create classroom
core/bin/stratumctl invite classroom pc-01
core/bin/stratumctl invite classroom pc-02
```

Передайте каждому компьютеру только его код приглашения. По умолчанию код действует 600 секунд. На компьютере с установленным агентом выполните команды и вставьте код по запросу. Ввод скрыт. Команда также принимает код через стандартный ввод.

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
export STRATUM_CORE_AGENT_DB="$HOME/.stratum-device.sqlite"
stratumctl enroll
stratum-core agent-run
```

Если `stratum-core` отсутствует в PATH, укажите путь к нему в `STRATUM_CORE_BIN`. При запуске из рабочей копии используйте `core/bin/stratumctl` и путь к собранному бинарнику. Для установки как службы используйте [руководство](/guide/installation). Ключ администратора требуется на машине оператора. После работы выполните `unset STRATUM_CORE_TOKEN`.

## Карточка и задания

```sh
core/bin/stratumctl groups
core/bin/stratumctl devices classroom
core/bin/stratumctl device classroom pc-01
core/bin/stratumctl tasks classroom
```

Карточка показывает группу, время последней связи, последнюю успешную инвентаризацию либо сведения из внешнего модуля `os_release`, и пять последних заданий. Список заданий выводит до 200 строк. Следующую страницу можно запросить командой `tasks classroom ПОСЛЕДНИЙ_ID`. Время последней связи помогает понять, когда сервер получил запрос или ответ. Оно не показывает, включён ли компьютер сейчас.

Статус `queued` означает, что задание ждёт устройства. `leased` означает, что сервер уже выдал его агенту. `applied` означает выполнение, а `failed` требует проверки отчёта. При повторной отправке одного назначения используйте прежний ID запроса. Для нового назначения выберите новый ID.

## Инвентаризация и пакетный список

Агент собирает сведения о дистрибутиве, процессоре, памяти и корневом разделе. Проверка пакета возвращает наличие и установленную версию. Встройте оба разрешения в конфигурацию каждого агента, который будет выполнять проверку.

```sh
STRATUM_CORE_INVENTORY_GRANT=inventory.read
STRATUM_CORE_PACKAGE_GRANT=package.read
```

На машине оператора назначьте проверку конкретному кабинету. Для просмотра подойдёт ключ наблюдателя группы. Для изменения списка и назначения нужен ключ оператора группы или администратора.

```sh
core/bin/stratumctl inventory classroom info-01
core/bin/stratumctl package-check classroom pkg-01 bash
core/bin/stratumctl packages-set classroom bash coreutils
core/bin/stratumctl packages classroom
core/bin/stratumctl packages-check classroom pkg-02
core/bin/stratumctl device classroom pc-02
```

У каждой группы свой список из не более чем восьми пакетов. `packages-set classroom` без имён очищает его. Список сохраняется на сервере, а задание получает его копию. Если между чтением и назначением список изменился, сервер отклоняет запрос. Для нового списка создайте новое назначение. Проверка не устанавливает пакеты.

На клиенте с ALT установка требует отдельной настройки. Укажите точные разрешённые имена через запятую и разрешите действие `package.install` только агенту на устройстве, где это допустимо. У агента уже должны быть системные права для запуска пакетного менеджера. Сам Stratum их не повышает.

```sh
STRATUM_CORE_PACKAGE_INSTALL_GRANT=package.install
STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST=bash,coreutils
```

Проверьте список перед установкой. Команда ниже явно назначает установку недостающих пакетов из списка группы. Уже установленные пакеты остаются на месте. Пакетный менеджер использует настроенные на клиенте репозитории и может установить требуемые зависимости.

```sh
core/bin/stratumctl packages classroom
core/bin/stratumctl packages-install classroom install-01
core/bin/stratumctl tasks classroom
```

## Первый внешний модуль

`os_release` можно собрать и проверить из корня репозитория. На клиенте нужны C-компилятор со статической libc, Bubblewrap и разрешённые пользовательские пространства имён.

```bash
module_dir=$(mktemp -d)
cp core/modules/os-release/manifest.json "$module_dir/"
cc -std=c17 -O2 -Wall -Wextra -Werror -static \
  core/modules/os-release/module.c -o "$module_dir/module"
export STRATUM_CORE_OS_RELEASE_MODULE_DIR="$module_dir"
export STRATUM_CORE_OS_RELEASE_GRANT=os_release.read
export STRATUM_CORE_BIN="$PWD/core/target/debug/stratum-core"
core/bin/stratumctl module-check
```

Диагностика запускает тот же модуль в той же изолированной среде, что и агент. Для агента укажите тот же путь и право, а затем назначьте `core/bin/stratumctl os-release classroom os-01` с машины оператора. [Настройка постоянной установки модуля](/guide/core#external-module).

## Поэтапная установка пакета на ALT Linux

Для установки в три этапа используйте `core/rollout.py` (Python 3, Linux,
без сторонних библиотек). Нужен сервер, собранный с проверкой
`expected_devices`. Старый сервер отклонит запрос, не создавая задания.
На агентах должны быть настроены разрешение `package.install` и локальный
список разрешённых пакетов. На сервере список пакетов каждой группы
должен точно совпасть с ключами `versions` в плане.

Пример `plan.json`. Замените имена пакета, версию RPM (EVR) и устройства
на значения вашего стенда. Группы и устройства не должны пересекаться.

```json
{
  "versions": {"example-package": "1.0-alt1"},
  "test": {"group": "alt-vm-test", "devices": ["alt-vm-01"]},
  "pilot": {"group": "pilot", "devices": ["pilot-01"]},
  "production": {"group": "production", "devices": ["lab-01", "lab-02"]}
}
```

```sh
python3 core/rollout.py --state rollout-state.json init plan.json --server https://stratum.example
python3 core/rollout.py --state rollout-state.json submit test --approve test
python3 core/rollout.py --state rollout-state.json check test
```

Перед `submit` и `check` передайте токен оператора через переменную
`STRATUM_TOKEN`; не записывайте его в план. Для своего центра сертификации
укажите `--ca-cert PATH` при `init`. После успешного `check test`
отдельно подтвердите `submit pilot --approve pilot`, затем выполните
`check pilot`. После его успеха аналогично выполните
`submit production --approve production` и `check production`.

При потере ответа повторите тот же `submit` с тем же файлом состояния
и токеном: идентификатор запроса сохранён до отправки. Файл состояния
содержит отпечаток токена, но не сам токен. Не удаляйте файл состояния
и не создавайте новый для повторной попытки, пока не проверите, не принял
ли сервер первый запрос.

Переход блокируется, если агент давно не выходил на связь, задание не
выполнено, устройство не совпадает с планом или отчёт не подтверждает
точную версию. Возвращённые записи о прошлых этапах проверяются повторно
перед переходом; это сверка отчётов, а не новый опрос RPM.

Установщик берёт доступную версию из настроенного репозитория ALT и после
операции сверяет её с планом. Это **не фиксация версии до установки**.
Допускается установка новых пакетов без удаления или обновления уже
установленных. Если версия не совпала, раскатка останавливается, но
установленные изменения не отменяются. Автоматический откат не
настроен: он требует проверенного внешнего провайдера снимков.

Проверки с имитацией API (без сети и без установки пакетов):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s core -p test_rollout.py -v
```

В карточке `stratumctl device ГРУППА УСТРОЙСТВО` свежий отчёт
инвентаризации дополнительно показывает блочные устройства (имя,
размер, признак вращения и съёмности), сетевые интерфейсы и USB.
«Нет данных в отчёте» означает, что старый агент не прислал поле;
«нет устройств» означает, что поле пришло, но список пуст.
Управляющие символы из названий не передаются в терминал.
