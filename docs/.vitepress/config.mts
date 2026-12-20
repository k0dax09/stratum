import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'Stratum',
  description: 'Документация Stratum',
  lang: 'ru-RU',
  base: process.env.DOCS_BASE || '/',
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: `${process.env.DOCS_BASE || '/'}stratum.svg` }]],
  themeConfig: {
    logo: '/stratum.svg',
    nav: [
      { text: 'Документация', link: '/guide/status' },
      { text: 'Дорожная карта', link: '/roadmap' },
      { text: 'GitHub', link: 'https://github.com/k0dax09/stratum' },
    ],
    search: { provider: 'local' },
    outline: { label: 'На этой странице', level: [2, 3] },
    sidebar: [
      { text: 'Начало работы', items: [
        { text: 'Обзор', link: '/' },
        { text: 'Текущее состояние', link: '/guide/status' },
        { text: 'Сборка и проверка', link: '/guide/core' },
        { text: 'Установка и агенты', link: '/guide/installation' },
        { text: 'Командная строка', link: '/guide/cli' },
      ] },
      { text: 'Архитектура', items: [
        { text: 'Ядро и агенты', link: '/architecture/core' },
        { text: 'Модули и изоляция', link: '/architecture/modules' },
        { text: 'Модули и каталог', link: '/modules/catalog' },
        { text: 'API', link: '/api/' },
      ] },
      { text: 'Проект', items: [
        { text: 'Описание проекта', link: '/project' },
        { text: 'Видение', link: '/vision' },
        { text: 'Дорожная карта', link: '/roadmap' },
        { text: 'План внедрения', link: '/rollout' },
        { text: 'Протокол испытаний', link: '/prototype' },
        { text: 'Методика эксперимента', link: '/experiment' },
      ] },
    ],
    docFooter: { prev: 'Предыдущая', next: 'Следующая' },
    darkModeSwitchLabel: 'Тема',
    sidebarMenuLabel: 'Разделы',
    returnToTopLabel: 'Наверх',
  },
})
