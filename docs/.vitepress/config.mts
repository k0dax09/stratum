import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'Stratum',
  description: 'Документация Stratum',
  lang: 'ru-RU',
  base: process.env.DOCS_BASE || '/',
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: `${process.env.DOCS_BASE || '/'}stratum.svg` }]],
  srcExclude: ["private/**"],
  markdown: {
    config(md) {
      md.core.ruler.after('inline', 'task-checkboxes', ({ tokens, Token }) => {
        for (let i = 2; i < tokens.length; i++) {
          const inline = tokens[i]
          if (tokens[i - 2].type !== 'list_item_open' ||
              tokens[i - 1].type !== 'paragraph_open' || inline.type !== 'inline') continue
          const first = inline.children?.[0]
          if (!first || first.type !== 'text') continue
          const marker = /^\[([ xX])\] /.exec(first.content)
          if (!marker) continue
          const box = new Token('html_inline', '', 0)
          const checked = marker[1] !== ' '
          box.content = checked
            ? '<input type="checkbox" aria-label="Готово" checked disabled> '
            : '<input type="checkbox" aria-label="Не готово" disabled> '
          first.content = first.content.slice(marker[0].length)
          inline.children?.unshift(box)
        }
      })
    },
  },
  themeConfig: {
    logo: '/stratum.svg',
    logoLink: process.env.DOCS_BASE || '/',
    nav: [
      { text: 'Документация', link: '/documentation/' },
      { text: 'Дорожная карта', link: '/roadmap' },
      { text: 'GitHub', link: 'https://github.com/k0dax09/stratum' },
    ],
    search: { provider: 'local', options: { translations: {
      button: { buttonText: 'Поиск', buttonAriaLabel: 'Поиск по документации' },
      modal: {
        noResultsText: 'Ничего не найдено',
        resetButtonTitle: 'Сбросить поиск',
        footer: { selectText: 'выбрать', navigateText: 'перемещение', closeText: 'закрыть' }
      }
    } } },
    outline: { label: 'На этой странице', level: [2, 3] },
    sidebar: [
      { text: 'Начало работы', items: [
        { text: 'Обзор', link: '/documentation/' },
        { text: 'Текущее состояние', link: '/guide/status' },
        { text: 'Первый запуск', link: '/guide/first-run' },
        { text: 'Установка и агенты', link: '/guide/installation' },
        { text: 'Приёмка alpha-показа', link: '/guide/alpha-demo' },
        { text: 'Нативная приёмка кандидата', link: '/guide/alpha-candidate' },
        { text: 'Репетиция восстановления SQLite', link: '/guide/sqlite-restore-stage' },
        { text: 'Сборка и проверка', link: '/guide/core' },
        { text: 'Разработка и проверки', link: '/guide/development' },
        { text: 'Командная строка', link: '/guide/cli' },
        { text: 'Сводка для диагностики', link: '/guide/support-export' },
      ] },
      { text: 'Архитектура', items: [
        { text: 'Структура репозитория', link: '/architecture/repository' },
        { text: 'Ядро и агенты', link: '/architecture/core' },
        { text: 'Модули и изоляция', link: '/architecture/modules' },
        { text: 'Границы доверия пилота', link: '/architecture/pilot-trust' },
        { text: 'Эксперимент управления службами', link: '/architecture/service-control' },
        { text: 'Подписанная аренда службы', link: '/architecture/service-lease' },
      ] },
      { text: 'Расширения и API', items: [
        { text: 'Модули и каталог', link: '/modules/catalog' },
        { text: 'HTTP API (черновик)', link: '/api/' },
        { text: 'Версии и совместимость API', link: '/api/versioning' },
      ] },
      { text: 'Проект и планы', items: [
        { text: 'Описание проекта', link: '/project' },
        { text: 'Видение', link: '/vision' },
        { text: 'Дорожная карта', link: '/roadmap' },
        { text: 'План внедрения', link: '/rollout' },
      ] },
      { text: 'История и испытания', items: [
        { text: 'Протокол испытаний', link: '/prototype' },
        { text: 'Методика эксперимента', link: '/experiment' },
      ] },
    ],
    docFooter: { prev: 'Предыдущая', next: 'Следующая' },
    darkModeSwitchLabel: 'Тема',
    lightModeSwitchTitle: 'Светлая тема',
    darkModeSwitchTitle: 'Тёмная тема',
    sidebarMenuLabel: 'Разделы',
    returnToTopLabel: 'Наверх',
  },
})
