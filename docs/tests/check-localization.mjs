import { readdirSync, readFileSync, existsSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { englishPages } from '../.vitepress/theme/language.mjs'

const docs = fileURLToPath(new URL('../', import.meta.url))
const dist = join(docs, '.vitepress/dist')
const base = process.env.DOCS_BASE || '/stratum/'
function files(directory, excluded = new Set()) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    if (excluded.has(entry.name)) return []
    const path = join(directory, entry.name)
    return entry.isDirectory() ? files(path, excluded) : [path]
  })
}
const route = file => '/' + file.replace(/index\.md$/, '').replace(/\.md$/, '.html')
const original = files(docs, new Set(['en', 'private', '.vitepress', 'node_modules', 'public', 'tests']))
  .filter(p => p.endsWith('.md')).map(p => route(relative(docs, p))).sort()
const translated = files(join(docs, 'en')).filter(p => p.endsWith('.md'))
  .map(p => route(relative(join(docs, 'en'), p))).sort()
function assert(condition, message) {
  if (!condition) throw new Error(message)
}
assert(JSON.stringify(translated) === JSON.stringify([...englishPages].sort()), 'English route registry does not match translated sources')
assert(translated.every(path => original.includes(path)), 'English route lacks existing Russian counterpart')
const missing = original.filter(path => !translated.includes(path))
console.log(`English translations: ${translated.length}/${original.length}. Remaining: ${missing.length}`)
if (missing.length) console.log(missing.join('\n'))
if (process.argv.includes('--require-full')) assert(!missing.length, 'English localization is incomplete')
function disk(path) {
  return join(dist, path.endsWith('/') ? path + 'index.html' : path)
}
for (const path of original) assert(existsSync(disk(path)), 'Missing original route: ' + path)
const builtEnglish = files(join(dist, 'en')).filter(p => p.endsWith('.html'))
for (const path of translated) {
  const content = readFileSync(disk('/en' + path), 'utf8')
  assert(content.includes('lang="en-US"'), 'Missing English HTML language: ' + path)
  assert(/class="language-control(?: |")/.test(content), 'Missing navbar language control: ' + path)
}
for (const path of files(dist).filter(p => p.endsWith('.html'))) {
  const content = readFileSync(path, 'utf8')
  for (const match of content.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const link = match[1].split(/[?#]/)[0]
    if (link.startsWith('/') && !link.startsWith('//'))
      assert(link.startsWith(base), relative(dist, path) + ': link escapes deployment base: ' + link)
    if (!link.startsWith(base) || link === base) continue
    const target = link.slice(base.length)
    assert(existsSync(disk('/' + target)) || existsSync(join(dist, target + '.html')),
      relative(dist, path) + ': broken built link: ' + link)
  }
}
for (const path of builtEnglish) {
  const content = readFileSync(path, 'utf8')
  for (const match of content.matchAll(/href="([^"]+)"/g)) {
    const link = match[1]
    const [route, fragment] = link.split('#')
    if (!fragment || (route && !route.startsWith(base))) continue
    const target = route ? disk('/' + route.slice(base.length)) : path
    if (!target.endsWith('.html') || !existsSync(target)) continue
    const id = decodeURIComponent(fragment)
    assert(readFileSync(target, 'utf8').includes(`id="${id}"`),
      relative(dist, path) + ': invalid heading link: ' + link)
  }
}
if (!missing.length) {
  // Check rendered navigation, not just the existence of translated pages.
  const sidebarGroups = (path, prefix) => {
    const html = readFileSync(disk(path), 'utf8')
    const nav = html.match(/<nav[^>]*id="VPSidebarNav"[^>]*>[\s\S]*?<\/nav>/)?.[0]
    assert(nav, 'Missing rendered sidebar: ' + path)
    return [...nav.matchAll(/<section class="VPSidebarItem level-0[^>]*>[\s\S]*?<\/section>/g)]
      .map(group => [...group[0].matchAll(/href="([^"]+)"/g)].map(link => {
        assert(link[1].startsWith(prefix), 'Sidebar link uses the wrong language: ' + link[1])
        return '/' + link[1].slice(prefix.length)
      }))
  }
  const russianGroups = sidebarGroups('/documentation/', base)
  const englishGroups = sidebarGroups('/en/documentation/', base + 'en/')
  assert(russianGroups.length === 5 && englishGroups.length === 5, 'Sidebar must expose the same five sections in both languages')
  assert(JSON.stringify(russianGroups) === JSON.stringify(englishGroups), 'Sidebar routes/order differ between RU and EN')
  assert(JSON.stringify(russianGroups.flat().sort()) === JSON.stringify(original.filter(path => path !== '/').sort()), 'Sidebar must list every documentation page exactly once')
  const overviewGroups = language => {
    const prefix = language === 'en' ? '/en' : ''
    const markdown = readFileSync(join(docs, language === 'en' ? 'en/documentation/index.md' : 'documentation/index.md'), 'utf8')
    return markdown.split(/^## /m).slice(1).map(section =>
      [...section.matchAll(/\]\((\/[^)]+)\)/g)].map(match => {
        assert(!prefix || match[1].startsWith(prefix + '/'), 'Overview link uses the wrong language: ' + match[1])
        const link = match[1].slice(prefix.length)
        return link.endsWith('/') ? link : link + '.html'
      }))
  }
  const expectedOverview = russianGroups.map(group => group.filter(path => path !== '/documentation/'))
  assert(JSON.stringify(overviewGroups('ru')) === JSON.stringify(expectedOverview), 'Russian overview must mirror sidebar task order')
  assert(JSON.stringify(overviewGroups('en')) === JSON.stringify(expectedOverview), 'English overview must mirror sidebar task order')
  const checklist = value => [...value.matchAll(/^\s*- \[([ x])\]/gm)].map(match => match[1])
  assert(JSON.stringify(checklist(readFileSync(join(docs,'roadmap.md'),'utf8'))) ===
         JSON.stringify(checklist(readFileSync(join(docs,'en/roadmap.md'),'utf8'))),
    'Roadmap checklist state changed in translation')
  for (const path of ['guide/first-run.md', 'guide/core.md', 'guide/cli.md', 'modules/catalog.md']) {
    const fenced = value => [...value.matchAll(/^```[^\n]*\n[\s\S]*?^```[ \t]*$/gm)].map(match => match[0])
    assert(JSON.stringify(fenced(readFileSync(join(docs,path),'utf8'))) ===
           JSON.stringify(fenced(readFileSync(join(docs,'en',path),'utf8'))),
      'Command/example blocks changed in translation: ' + path)
  }
  assert(!readFileSync(join(docs,'en/documentation/index.md'),'utf8').includes('English edition is incomplete'), 'Staging warning not removed after parity')
}
console.log('PASS: Original and translated routes, page languages, selectors, built links, English heading targets and content parity sentinels')
