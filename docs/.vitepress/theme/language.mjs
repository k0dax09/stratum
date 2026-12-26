// Only real English pages belong here. Untranslated pages are not mirrored.
export const englishPages = [
  '/',
  '/api/',
  '/api/versioning.html',
  '/architecture/client-transport.html',
  '/architecture/core.html',
  '/architecture/modules.html',
  '/architecture/pilot-trust.html',
  '/architecture/report-policy.html',
  '/architecture/repository.html',
  '/architecture/service-control.html',
  '/architecture/service-lease.html',
  '/core-scope.html',
  '/documentation/',
  '/experiment.html',
  '/guide/alpha-candidate.html',
  '/guide/alpha-demo.html',
  '/guide/cli.html',
  '/guide/core.html',
  '/guide/defense-demo.html',
  '/guide/development.html',
  '/guide/first-run.html',
  '/guide/installation.html',
  '/guide/sqlite-restore-stage.html',
  '/guide/status.html',
  '/guide/support-export.html',
  '/modules/catalog.html',
  '/project.html',
  '/prototype.html',
  '/references.html',
  '/roadmap-history.html',
  '/roadmap.html',
  '/rollout.html',
  '/vision.html',
]
export const languageKey = 'stratum-docs-language'

export function initialDestination(path, search, hash, base, preference, languages) {
  if (path !== base || search || hash) return null
  if (preference === 'ru') return null
  const available = languages.filter(value => typeof value === 'string' && value.trim())
  const supported = available.find(value => /^(en|ru)(?:-|$)/i.test(value))
  const english = preference === 'en' || (supported ? /^en(?:-|$)/i.test(supported) : available.length > 0)
  return english ? base + 'en/' : null
}

export function localeHref(path, language) {
  const ru = path === '/en/' ? '/' : path.replace(/^\/en(?=\/)/, '')
  if (language === 'ru') return ru === '/' ? '/?lang=ru' : ru
  if (englishPages.includes(ru)) return '/en' + ru
  return '/en/documentation/'
}

export function rememberLanguage(storage, language) {
  try { storage.setItem(languageKey, language) } catch {}
}
