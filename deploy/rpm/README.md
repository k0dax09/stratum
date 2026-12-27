# RPM и локальный репозиторий ALT p11

Пакет `stratum` для x86_64 содержит сервер, агент, CLI и штатные службы
systemd. Установщик RPM размещает бинарники в `/usr/bin`, службы в
`/usr/lib/systemd/system`, шаблоны и точную копию read-only
`first-run-check.py` в `/usr/share/stratum`. Скрипт запускается
администратором через Python 3 для необязательной статической проверки
начального профиля, не устанавливает и не запускает службы. Настройка
ролей и запуск служб выполняются отдельно. Конфигурация в `/etc/stratum`
и данные в `/var/lib/stratum-*` создаются вне RPM-транзакции.

## Сборка на ALT p11

Нужны штатный пакет `rpm-build`, Rust, Cargo и компилятор C. Команды
выполняются от обычного пользователя из корня рабочей копии на ALT p11 x86_64.

```sh
bash deploy/build.sh --offline
bash deploy/rpm/build.sh core/target/dist/stratum-linux-x86_64.tar.gz alt1
```

Для `--offline` зависимости Rust должны быть в кеше Cargo. Альтернативно
поместите под `core/target` архив и файл `.sha256` из предыдущей сборки
**на ALT p11**. Путь к RPM печатается в конце сборки. Для проверки
обновления соберите второй пакет с `alt2` из того же архива.

## Установка из локального источника

Задайте `rpm_alt1` и `rpm_alt2` как абсолютные пути к RPM, напечатанные
при сборке.

```sh
bash deploy/rpm/repo.sh core/target/stratum-repo "$rpm_alt1" "$rpm_alt2"
```

Перенесите каталог целиком на тестовую ALT p11 машину, например в
`/opt/stratum-repo`. Доверие к источнику каталога устанавливается при
передаче. `SHA256SUMS` служит для сверки целостности после копирования.
Каталог содержит неподписанные пакеты Stratum для стенда. Для изолированной
установки системные зависимости пакета и PostgreSQL должны быть заранее
установлены из официального p11.

```sh
(cd /opt/stratum-repo && sha256sum -c SHA256SUMS)
printf '%s\n' 'rpm-dir file:///opt/stratum-repo x86_64 classic' |
  sudo tee /etc/apt/sources.list.d/stratum-local.list
sudo apt-get -o Dir::Etc::SourceList=/etc/apt/sources.list.d/stratum-local.list \
  -o Dir::Etc::SourceParts=- update
sudo apt-get -o Dir::Etc::SourceList=/etc/apt/sources.list.d/stratum-local.list \
  -o Dir::Etc::SourceParts=- --no-remove install stratum=0.1.0-alt1
rpm -q stratum
```

APT читает каталог `x86_64/RPMS.classic` по формату `rpm-dir`.
Для обновления укажите `stratum=0.1.0-alt2`.
[Практикум платформы ALT p11, раздел о локальных репозиториях](https://docs.altlinux.org/ru-RU/platform/11.0/html-single/alt-platform-practic/index.html).

Для чистого выделенного сервера с официальным PostgreSQL 18 выполните:

```sh
sudo /usr/sbin/stratum-prepare server
sudo bash /usr/share/stratum/postgres/bootstrap-alt.sh --fresh-local-alt-p11
sudo systemctl enable --now stratum-server
```

For a new dedicated PostgreSQL instance only, optionally append the explicit
`--pg-profile=compact` flag. Vendor configuration remains the default. This
experimental memory profile is not applied to existing databases; consult
`deploy/postgres/README.md` for limits and deliberate operator rollback.


Для агента выполните `sudo /usr/sbin/stratum-prepare agent`, настройте
HTTPS и зарегистрируйте устройство через `/usr/bin/stratum-core agent-enroll`
перед запуском службы. Инструкции по регистрации и настройке есть в
[руководстве установки](../../docs/guide/installation.md).
При переходе с архива проверьте `systemctl cat stratum-server`
или `systemctl cat stratum-agent`. Ранее установленный unit из
`/etc/systemd/system` имеет приоритет над unit из RPM.

## Приёмка в QEMU

Используйте штатное ядро ALT и соответствующий ранний initramfs из
[проверки восстановления PostgreSQL](../postgres/README.md).
Укажите под `core/target` следующие пути:

```sh
export STRATUM_ALT_QEMU_KERNEL="$PWD/core/target/ALT_VM_SEED/vmlinuz"
export STRATUM_ALT_QEMU_EARLY="$PWD/core/target/ALT_DISK_SEED/early.gz"
export STRATUM_ALT_RPM_REPO="$PWD/core/target/stratum-repo"
export STRATUM_ALT_PODMAN_STORE="$PWD/core/target/a1-podman"
bash tests/alt-p11/packaging/alt-p11-stratum-rpm-qemu.sh
```

Вместо Podman можно указать `STRATUM_ALT_ROOTFS` как путь под
`core/target` к доверенному tar-экспорту чистого образа
`localhost/stratum-d1-pg-p11`. ВМ загружается с ext4 без сетевого
адаптера. APT в ней использует только локальный источник. Проверка
сравнивает конфигурацию, ключ и SQLite до и после обновления и затем
запускает штатные службы в чистом профиле PostgreSQL. CLI ставит в очередь
проверку Bash, а версия в API сверяется с запросом RPM в госте.

## Проверка подписей RPM на стенде

Используйте те же переменные окружения, что для RPM QEMU выше, затем
`bash tests/alt-p11/packaging/alt-p11-rpm-signing-qemu.sh`. Проверка создаёт одноразовый
ключ исключительно внутри гостя, подписывает копию RPM и сравнивает
результаты `rpm -Kv` в двух изолированных базах RPM: без ключа и с
импортированным ожидаемым открытым ключом. Исходные RPM не меняются.
В ALT p11 получены `NOKEY`, затем `OK` (RSA/SHA256), выход ВМ 0.
Это отдельный тест подписи пакета. `rpm-dir` остаётся только стендовым режимом. Для проверенной подписанной автономной поставки используйте следующий сценарий.

## Подписанная автономная поставка (стенд)

Для теста Д2 использованы раздельные ALT p11 QEMU-гости без NIC: планировщик
зависимостей, сборщик индекса и потребитель. Минимальная база — экспорт
официального ALT p11 с systemd, bash, curl, jq и openssl, **без** PostgreSQL
и Stratum. Укажите реальный каталог этого подготовленного снимка в
`STRATUM_ALT_MIN_ROOT`, а каталог проверенных индексов официального p11 —
в `STRATUM_ALT_APT_LISTS`. Все пути должны быть под `core/target`.

1. `bash tests/alt-p11/packaging/alt-p11-offline-plan-qemu.sh` — в минимальном госте APT
   печатает URI, размер и хеш нужных пакетов из сохранённого официального
   снимка индексов. Убедитесь в `STRATUM_OFFLINE_PLAN_EXIT=0`.
2. `python3 deploy/rpm/offline-fetch.py PATH_TO_SERIAL_LOG core/target/alt-p11-offline-deps`
   — загрузка только официальных URI p11 через HTTPS, проверка размера и хеша.
   Для использованного базового образа — 14 RPM, 33 676 541 байт.
   Unit-тесты: `python3 core/tests/offline_fetch_test.py`.
3. Задайте `STRATUM_ALT_OFFLINE_DEPS` на каталог загрузки, а
   `STRATUM_ALT_ROOTFS`, `STRATUM_ALT_RPM_REPO`, `STRATUM_ALT_QEMU_KERNEL`,
   `STRATUM_ALT_QEMU_EARLY` — как в RPM QEMU выше. Запустите
   `bash tests/alt-p11/packaging/alt-p11-signed-repo-qemu.sh`. В госте проверяются
   штатные подписи официальных RPM, временным тестовым ключом подписываются
   копии Stratum и создаются индексы `x86_64` и `noarch`. Экспортируется
   только публичная часть репозитория. `debugfs rdump` может сообщить, что
   не может сохранить владельца файлов: это не требует root на хосте.
4. Задайте `STRATUM_ALT_SIGNED_REPO` на экспортированный каталог и
   `STRATUM_ALT_SIGNED_FINGERPRINT` на ожидаемый отпечаток непосредственно
   из журнала сборщика, не на значение из непроверенного репозитория.
   Вместе с `STRATUM_ALT_MIN_ROOT` и путями к ядру/initramfs запустите
   `bash tests/alt-p11/packaging/alt-p11-signed-consumer-qemu.sh`. ВМ проверяет отказ
   без ключа на пустом кеше, импортирует только ожидаемый открытый ключ в
   отдельную связку APT, устанавливает Stratum и PostgreSQL, обновляет
   Stratum, затем выполняет штатную HTTPS-регистрацию и проверку Bash.

Подтверждено 22 декабря 2026: `STRATUM_SIGNED_CONSUMER_EXIT=0`;
`postgresql18-server-18.7-alt1`, `stratum-0.1.0-alt1` → `alt2`,
Bash `5.2.15-alt1`, запись результата в аудит. APT показал предупреждение о
нескольких публичных GPG-ключах в RPM DB; проверка подписей не отключалась.
Тестовая подпись имеет срок один день и не предназначена для распространения.
Для реального выпуска нужен отдельный управляемый ключ и подтверждение
его отпечатка у администратора; ключи хоста и рабочие машины не использовались.

The current native archive additionally contains `THIRD-PARTY/` with a
source-based dependency inventory and upstream notices. The RPM spec includes
that directory as documentation; the refreshed package must still be verified
with the native ALT acceptance procedure. This inventory does not assert legal
clearance or exact binary linkage.
