# Командная строка

`stratumctl` работает с API ядра. Нужны Bash, curl, jq и column. Для просмотра подойдёт ключ наблюдателя или оператора группы. Для назначения задания используйте ключ оператора этой группы или администратора.

Из корня репозитория задайте адрес сервера и ключ:

```bash
export STRATUM_CORE_URL=https://stratum.example:8092
export STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
read -rs -p 'Ключ оператора: ' STRATUM_CORE_TOKEN
printf '\n'
export STRATUM_CORE_TOKEN
```

Переменная CA нужна для частного центра сертификации. Сетевой доступ работает через HTTPS. Для [локального стенда](/guide/core#локальная-проверка) можно указать `http://127.0.0.1:8092` и использовать его тестовый ключ.

```sh
core/bin/stratumctl devices pilot
core/bin/stratumctl os-release pilot demo-01
core/bin/stratumctl tasks pilot
```

В примере `pilot` — уже существующая группа. Для выполнения задания на её агентах должны быть установлен модуль `os_release` и выдано право `os_release.read`. До отчёта агента задание видно в очереди. При повторе того же назначения с тем же идентификатором `demo-01` ядро возвращает исходное задание. Для следующего назначения используйте другой идентификатор. [Настройка модуля](/guide/core#external-module).

После работы выполните `unset STRATUM_CORE_TOKEN`.
