# Stratum branding

[Русский README проекта](../README.ru.md) · [English project README](../README.md)

![Stratum](stratum.svg)

`stratum.svg` is the single original master logo. The transparent PNG and ICO files preserve its geometry and colors.

- `stratum.svg` — scalable master artwork.
- `png/stratum-{16,32,48,64,128,256,512}.png` — square icons for common display sizes.
- `stratum.ico` — 16, 32, 48 and 64 pixel favicon/Windows icon.
- `sync.sh` — updates and verifies derivative files and existing consumer copies in the repository. Generation requires librsvg and ImageMagick; using the existing icons does not.

The documentation uses `docs/public/stratum.svg`. A panel consumer of the same master can use `panel/src/brand.svg` when present. The sync script does not create a new panel or deploy anything.

```sh
bash branding/sync.sh --check
bash branding/sync.sh
```

## Name and logo usage

- Use the unchanged official name and logo to accurately refer to Stratum, link to the upstream project, or identify an original distribution.
- Keep the aspect ratio and original colors; do not distort the logo.
- Identify modified builds and forks clearly. Do not imply they are official, endorsed, or maintained by the upstream project when they are not.
- These brand assets retain the existing [AGPL-3.0-only](../LICENSE) copyright terms. The separate identity policy does not revoke permissions previously granted under that license. Software/documentation licenses do not grant rights to use the name or logo in a misleading way. See [LICENSES.md](../LICENSES.md).

## По-русски

Оригинальный знак Stratum хранится в `stratum.svg`; PNG и ICO создаются из этого файла без искажения геометрии и смены цветов. Используйте его для корректного указания на проект, не выдавайте форк или изменённую сборку за официальную и не подразумевайте одобрение проекта. Авторско-правовые условия существующих изображений сохранены: [AGPL-3.0-only](../LICENSE). Общая лицензия документации не распространяется на знак и название. Панель и её развёртывание не зависят от публикации этой папки.
