# Установка Stratum

## Сборка из исходников

На Linux понадобятся Rust и Cargo, компилятор C, GNU tar и coreutils. Из корня репозитория выполните:

```sh
bash core/deploy/build.sh
```

Скрипт проверяет `Cargo.lock`, собирает ядро в режиме release и создаёт архив `core/target/dist/stratum-linux-<архитектура>.tar.gz` с контрольной суммой SHA-256. Для сборки из ранее заполненного кеша Cargo добавьте `--offline`. Готовый бинарник находится в `core/target/release/stratum-core`.

Для проверки без установки используйте [локальный стенд](/guide/core#локальная-проверка) или [две виртуальные машины QEMU](/guide/core#испытание-в-двух-виртуальных-машинах).

## Готовый архив

GitHub Actions собирает Linux x86-64 архив и прикладывает его к успешному запуску. При отправке тега `v*` workflow публикует архив и контрольную сумму в GitHub Releases. Сборка использует системную glibc Linux. Для другого дистрибутива или архитектуры при необходимости соберите архив из исходников на соответствующей системе. [Сборки GitHub Actions](https://github.com/k0dax09/stratum/actions/workflows/core.yml) · [Выпуски](https://github.com/k0dax09/stratum/releases).

После скачивания разместите архив и файл контрольной суммы в одном каталоге. Для x86-64:

```sh
sha256sum -c stratum-linux-x86_64.tar.gz.sha256
tar -xzf stratum-linux-x86_64.tar.gz
cd stratum-linux-x86_64
```

## RPM из локального репозитория ALT p11

В `main` сервер, агент и CLI входят в пакет `stratum` для ALT p11 x86_64. Нативная сборка, локальный источник `rpm-dir`, подписанный индексированный APT-репозиторий и автономная установка на чистой QEMU ВМ проверены отдельно. Команды в `core/deploy/rpm/README.md`. Ключи этих испытаний одноразовые, не релизные.

После установки RPM подготовьте нужную роль командой
`sudo /usr/sbin/stratum-prepare server` или
`sudo /usr/sbin/stratum-prepare agent`. Для чистого локального сервера
выполните бутстрап из следующего раздела по пути
`/usr/share/stratum/postgres/bootstrap-alt.sh`. При регистрации агента
используйте `/usr/bin/stratum-core`. Конфигурация и базы располагаются
в тех же каталогах, что и при установке из архива.

## Новый локальный сервер на ALT p11

Архив уже включает поддержку PostgreSQL. Для **чистого выделенного** сервера
ALT p11 нужен установленный официальный PostgreSQL 18 (`postgresql18-server`)
со штатной службой `postgresql.service` и пустым каталогом
`/var/lib/pgsql/data`. Не применяйте этот профиль к существующему кластеру или
серверу Stratum с данными. Из распакованного архива:

```sh
sudo bash install.sh server
sudo bash postgres/bootstrap-alt.sh --fresh-local-alt-p11
sudo systemctl enable --now stratum-server
sudo systemctl status postgresql stratum-server
```

Бутстрап запускает штатную службу PostgreSQL без TCP-слушателя и применяет
схему v1. Сервер Stratum подключается через Unix-сокет
`/run/stratum-pg` отдельной ролью `stratum_app` без владения базой и без права
изменять схему. Пароль и ключ администратора записываются в
`/etc/stratum/server.env` с правами `0600` и не выводятся в терминал.
TLS-ключ доступен только root и группе службы. Бутстрап отказывается
переписывать непустой кластер, готовую конфигурацию или состояние Stratum.

Этот профиль слушает **только** `https://127.0.0.1:8092`.
`/etc/stratum/ca.pem` — локальный CA для CLI и агента на этой машине;
начальные сертификаты годятся для локальной проверки, не для сетевого парка.
Не передавайте файл `server.env` агенту и не выводите его содержимое в журнал.
Для примера после предоставления ключа CLI через защищённое окружение:

```sh
export STRATUM_CORE_URL=https://127.0.0.1:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
stratumctl groups
```

### Существующий сервер SQLite

Переустановка не меняет `/etc/stratum/server.env` и ранее существующую SQLite.
Запуск бинарника без указания бэкенда по-прежнему выбирает SQLite; у агента
SQLite сохраняется всегда. Если на **новой** машине сознательно нужен SQLite,
до бутстрапа можно вручную использовать архивный
`server.sqlite.env.example` вместо нового шаблона и заполнить токен и TLS.
Для переноса существующих данных сначала сделайте резервную копию, остановите
сервер и используйте отдельную процедуру
планирования, миграции и восстановления из
`core/deploy/postgres/README.md` **этих исходников**; автоматического переключения нет.

## Установка службы агента

```sh
sudo bash install.sh agent
sudoedit /etc/stratum/agent.env
```

Укажите HTTPS-адрес сервера и путь к доверенному CA. Файл CA должен быть читаем системным пользователем `stratum-agent`. Сервер выдаёт одноразовое приглашение для устройства и группы. В Bash, подставив свой адрес и путь, выполните:

```bash
read -rs -p 'Код приглашения: ' stratum_invitation
printf '\n'
printf '%s\n' "$stratum_invitation" | sudo -u stratum-agent env \
  STRATUM_CORE_URL=https://stratum.example:8092 \
  STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem \
  STRATUM_CORE_AGENT_DB=/var/lib/stratum-agent/device.sqlite \
  /usr/local/bin/stratum-core agent-enroll
unset stratum_invitation
sudo systemctl enable --now stratum-agent
sudo systemctl status stratum-agent
```

Данные агента остаются в `/var/lib/stratum-agent`. Управление приглашениями, отзывом и перевыпуском описано в [руководстве ядра](/guide/core#регистрация-отзыв-и-перевыпуск).

## Повторная установка

Скрипт заменяет бинарник и службу выбранной роли, сохраняет существующие файлы конфигурации и базы. После обновления перезапустите установленные службы Stratum. Для проверки раскладки без системных изменений задайте `DESTDIR` равным существующему временному каталогу. При таком запуске скрипт копирует файлы и пропускает создание системных пользователей и перезагрузку конфигурации systemd.

Состояние поставки описано в [дорожной карте](/roadmap).
