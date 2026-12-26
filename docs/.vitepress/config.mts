import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'Stratum',
  description: 'Документация Stratum',
  lang: 'ru-RU',
  base: process.env.DOCS_BASE || '/',
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: `${process.env.DOCS_BASE || '/'}stratum.svg` }]],
  srcExclude: ["private/**", "tests/**"],
  locales: {
    root: { label: 'Русский', lang: 'ru-RU' },
    en: {
      label: 'English', lang: 'en-US', description: 'Stratum documentation',
      themeConfig: {
        i18nRouting: false,
        logoLink: `${process.env.DOCS_BASE || '/'}en/`,
        nav: [
          { text: 'Documentation', link: '/en/documentation/' },
          { text: 'Roadmap', link: '/en/roadmap' },
          { text: 'GitHub', link: 'https://github.com/k0dax09/stratum' },
        ],
        sidebar: [
          { text: 'Getting started', items: [
            { text: 'Overview', link: '/en/documentation/' },
            { text: 'Current status', link: '/en/guide/status' },
            { text: 'First run', link: '/en/guide/first-run' },
            { text: 'Installation and agents', link: '/en/guide/installation' },
            { text: 'Alpha demo acceptance', link: '/en/guide/alpha-demo' },
            { text: 'Native candidate acceptance', link: '/en/guide/alpha-candidate' },
            { text: 'Build and verification', link: '/en/guide/core' },
            { text: 'Command line', link: '/en/guide/cli' },
            { text: 'SQLite recovery rehearsal', link: '/en/guide/sqlite-restore-stage' },
            { text: 'Support summary', link: '/en/guide/support-export' },
            { text: 'School demonstration', link: '/en/guide/defense-demo' },
            { text: 'Development', link: '/en/guide/development' },
          ] },
          { text: 'Architecture', items: [
            { text: 'Repository structure', link: '/en/architecture/repository' },
            { text: 'Core scope', link: '/en/core-scope' },
            { text: 'Core and agents', link: '/en/architecture/core' },
            { text: 'Modules and isolation', link: '/en/architecture/modules' },
            { text: 'Modules and catalog', link: '/en/modules/catalog' },
            { text: 'Experimental service control', link: '/en/architecture/service-control' },
            { text: 'Signed service lease', link: '/en/architecture/service-lease' },
            { text: 'Client transport boundary', link: '/en/architecture/client-transport' },
            { text: 'Report decision parity', link: '/en/architecture/report-policy' },
            { text: 'Pilot trust boundaries', link: '/en/architecture/pilot-trust' },
            { text: 'HTTP API (draft)', link: '/en/api/' },
            { text: 'API versioning', link: '/en/api/versioning' },
          ] },
          { text: 'Project and plans', items: [
            { text: 'Project', link: '/en/project' },
            { text: 'Vision', link: '/en/vision' },
            { text: 'Roadmap', link: '/en/roadmap' },
            { text: 'Rollout plan', link: '/en/rollout' },
            { text: 'Test record', link: '/en/prototype' },
            { text: 'Comparative experiment', link: '/en/experiment' },
            { text: 'Technical references', link: '/en/references' },
          ] },
        ],
        outline: { label: 'On this page', level: [2, 3] },
        docFooter: { prev: 'Previous', next: 'Next' },
        darkModeSwitchLabel: 'Theme',
        lightModeSwitchTitle: 'Light theme',
        darkModeSwitchTitle: 'Dark theme',
        sidebarMenuLabel: 'Menu',
        returnToTopLabel: 'Back to top',
      },
    },
  },
  markdown: {
    config(md) {
      md.core.ruler.after('inline', 'task-checkboxes', ({ tokens, Token, env }) => {
        const english = env.relativePath?.startsWith('en/') || env.localeIndex === 'en'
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
            ? `<input type="checkbox" aria-label="${english ? 'Complete' : 'Готово'}" checked disabled> `
            : `<input type="checkbox" aria-label="${english ? 'Not complete' : 'Не готово'}" disabled> `
          first.content = first.content.slice(marker[0].length)
          inline.children?.unshift(box)
        }
      })
    },
  },
  themeConfig: {
    i18nRouting: false,
    logo: '/stratum.svg',
    logoLink: `${process.env.DOCS_BASE || '/'}?lang=ru`,
    nav: [
      { text: 'Документация', link: '/documentation/' },
      { text: 'Дорожная карта', link: '/roadmap' },
      { text: 'GitHub', link: 'https://github.com/k0dax09/stratum' },
    ],
    search: { provider: 'local', options: { locales: { en: { translations: { button: { buttonText: 'Search', buttonAriaLabel: 'Search documentation' }, modal: { noResultsText: 'No results found', resetButtonTitle: 'Reset search', footer: { selectText: 'select', navigateText: 'navigate', closeText: 'close' } } } } }, translations: {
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
