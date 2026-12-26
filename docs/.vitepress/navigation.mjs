// A single source of truth for both languages: identical routes and order.
const groups = [
  ['Быстрый старт', 'Quick start', [
    ['/documentation/', 'Обзор', 'Overview'],
    ['/guide/status', 'Релиз и ограничения', 'Release and limitations'],
    ['/guide/first-run', 'Первый запуск', 'First run'],
    ['/guide/installation', 'Установка и подключение', 'Installation and enrollment'],
  ]],
  ['Администрирование', 'Administration', [
    ['/guide/cli', 'Командная строка', 'Command line'],
    ['/guide/support-export', 'Диагностика и отчёт', 'Diagnostics and support report'],
    ['/architecture/pilot-trust', 'Права и доверие пилота', 'Pilot permissions and trust'],
    ['/guide/sqlite-restore-stage', 'Репетиция восстановления SQLite', 'SQLite recovery rehearsal'],
    ['/rollout', 'План внедрения', 'Rollout plan'],
  ]],
  ['Разработка и архитектура', 'Development and architecture', [
    ['/architecture/repository', 'Структура репозитория', 'Repository structure'],
    ['/guide/core', 'Сборка и проверка', 'Build and verification'],
    ['/guide/development', 'Разработка и тестирование', 'Development and testing'],
    ['/core-scope', 'Границы ядра', 'Core scope'],
    ['/architecture/core', 'Ядро и агенты', 'Core and agents'],
    ['/architecture/modules', 'Модули и изоляция', 'Modules and isolation'],
    ['/architecture/client-transport', 'Клиентский транспорт', 'Client transport'],
    ['/architecture/report-policy', 'Политика обработки отчётов', 'Report decision parity'],
  ]],
  ['Справочник и расширения', 'Reference and extensions', [
    ['/modules/catalog', 'Модули и каталог', 'Modules and catalog'],
    ['/api/', 'HTTP API (черновик)', 'HTTP API (draft)'],
    ['/api/versioning', 'Версии и совместимость API', 'API versioning'],
    ['/architecture/service-control', 'Эксперимент управления службами', 'Experimental service control'],
    ['/architecture/service-lease', 'Подписанная аренда службы', 'Signed service lease'],
    ['/references', 'Технические источники', 'Technical references'],
  ]],
  ['Проект и испытания', 'Project and test evidence', [
    ['/project', 'Описание проекта', 'Project description'],
    ['/vision', 'Видение', 'Vision'],
    ['/roadmap', 'Дорожная карта', 'Roadmap'],
    ['/roadmap-history', 'История испытаний', 'Verification history'],
    ['/guide/alpha-demo', 'Приёмка alpha-показа', 'Alpha demo acceptance'],
    ['/guide/alpha-candidate', 'Нативная приёмка кандидата', 'Native candidate acceptance'],
    ['/guide/defense-demo', 'Демонстрация для защиты', 'School demonstration'],
    ['/prototype', 'Протокол испытаний', 'Test record'],
    ['/experiment', 'Методика эксперимента', 'Comparative experiment'],
  ]],
]

export function sidebarFor(language) {
  const english = language === 'en'
  const prefix = english ? '/en' : ''
  return groups.map(([ru, en, entries]) => ({
    text: english ? en : ru,
    items: entries.map(([route, ruText, enText]) => ({
      text: english ? enText : ruText,
      link: prefix + route,
    })),
  }))
}
