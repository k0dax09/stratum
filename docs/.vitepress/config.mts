import { defineConfig } from 'vitepress'
import { sidebarFor } from './navigation.mjs'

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
        sidebar: sidebarFor('en'),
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
    sidebar: sidebarFor('ru'),
    docFooter: { prev: 'Предыдущая', next: 'Следующая' },
    darkModeSwitchLabel: 'Тема',
    lightModeSwitchTitle: 'Светлая тема',
    darkModeSwitchTitle: 'Тёмная тема',
    sidebarMenuLabel: 'Разделы',
    returnToTopLabel: 'Наверх',
  },
})
