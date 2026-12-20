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

## Установка службы сервера

```sh
sudo bash install.sh server
sudoedit /etc/stratum/server.env
sudo systemctl enable --now stratum-server
sudo systemctl status stratum-server
```

До включения службы задайте в `server.env` значение `STRATUM_CORE_ADMIN_TOKEN` из 64 шестнадцатеричных символов. Его можно сгенерировать командой `openssl rand -hex 32`. Конфигурация по умолчанию слушает только `127.0.0.1:8092`. Для сетевого доступа укажите адрес в `STRATUM_CORE_BIND`, сертификат в `STRATUM_CORE_TLS_CERT` и закрытый ключ в `STRATUM_CORE_TLS_KEY`. Дайте системному пользователю `stratum-server` доступ на чтение этих файлов. База сервера хранится в `/var/lib/stratum-server/server.sqlite`. [Настройка HTTPS](/guide/core#защищенное-подключение-агента).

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

Архив предназначен для ручного развёртывания прототипа. Установка из RPM и веб-мастер описаны в [дорожной карте](/roadmap).
