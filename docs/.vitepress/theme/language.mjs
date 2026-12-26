// Only real English pages belong here. Untranslated pages are not mirrored.
export const englishPages = [
  '/', '/documentation/', '/project.html', '/experiment.html',
  '/core-scope.html', '/references.html', '/rollout.html',
  '/architecture/client-transport.html', '/architecture/report-policy.html',
  '/architecture/repository.html', '/guide/installation.html', '/guide/first-run.html', '/guide/support-export.html',
  '/guide/defense-demo.html', '/guide/alpha-demo.html', '/guide/sqlite-restore-stage.html', '/architecture/pilot-trust.html',
  '/guide/development.html', '/api/versioning.html', '/guide/status.html', '/vision.html', '/architecture/core.html', '/architecture/modules.html', '/architecture/service-lease.html', '/guide/alpha-candidate.html', '/prototype.html', '/roadmap.html', '/api/', '/architecture/service-control.html', '/guide/core.html', '/guide/cli.html',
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
