# Самостоятельные примеры

- Python: тело полноценного модуля; собирается с Python SDK, затем отдельно
  подписывается упаковщиком `pack_release.py` как `linux-x86_64-python3`.
- Bash и Lua: лёгкие сценарии автоматизации с JSON-адаптерами. Они **не**
  устанавливаются как полноценные модули каталога. Примеры проверяют
  локальный ввод/вывод, а не серверную регистрацию.

## Офлайн-подготовка сценария

Из каталога `core/module-sdk`:

```sh
python3 build_script.py --language bash --source examples/scripts/probe.sh --output probe-bash
python3 pack_script.py --manifest examples/scripts/probe-bash.toml \
  --artifact probe-bash --key /absolute/private/publisher.pem --output /absolute/staging/scripts
```

Для Lua используйте `--language lua54`, `examples/scripts/probe.lua`, и
`examples/scripts/probe-lua.toml`. Примеры имеют один id/version, поэтому
помещайте их в разные staging roots или задайте разные ID.

Упаковщик принимает либо TOML, либо все семь флагов `--id --version --engine
--schema --publisher --author --license`. Допустимы engine `bash` или
`lua54`, schema `ping` или `package_assess`. Артефакт — один непустой
UTF-8 файл до 1 МиБ, без NUL. Bash-помощник использует jq; наличие разрешённой
среды проверяется агентом отдельно. Упаковщик не запускает скрипт.

Формат каталога сценариев:

```text
scripts/
  probe/
    1.0.0/
      script
      script.json
```

Подпись Ed25519 по байтам `STRATUM-SCRIPT-RELEASE-V1\0` + компактный UTF-8 JSON
с полями `id,version,engine,schema,publisher,author,license,permissions,size,sha256`
в этом порядке. `permissions` — пустой массив. Внешняя оболочка
`{"script":{...},"signature":"..."}`. Это другой domain и другие файлы,
поэтому подпись модуля не подходит сценарию, и наоборот.

Используйте доверенный ключ издателя (см. [общий SDK guide](../../README.md)).
Секретный ключ нельзя помещать в staging. Упаковка не перезаписывает версию,
не отправляет и не запускает артефакт. Загрузку каталога, выдачу разрешений
и запуск на агенте осуществляет отдельно серверный API; локальный тест
не подтверждает работоспособность изолированного runtime.
