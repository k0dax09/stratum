import { readdirSync, readFileSync, existsSync } from 'node:fs'
import { join, relative } from 'node:path'
import { englishPages } from '../.vitepress/theme/language.mjs'

const docs = new URL('../', import.meta.url).pathname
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
  const checklist = value => [...value.matchAll(/^\s*- \[([ x])\]/gm)].map(match => match[1])
  assert(JSON.stringify(checklist(readFileSync(join(docs,'roadmap.md'),'utf8'))) ===
         JSON.stringify(checklist(readFileSync(join(docs,'en/roadmap.md'),'utf8'))),
    'Roadmap checklist state changed in translation')
  for (const path of ['guide/core.md', 'guide/cli.md', 'modules/catalog.md']) {
    const fenced = value => [...value.matchAll(/^```[^\n]*\n[\s\S]*?^```[ \t]*$/gm)].map(match => match[0])
    assert(JSON.stringify(fenced(readFileSync(join(docs,path),'utf8'))) ===
           JSON.stringify(fenced(readFileSync(join(docs,'en',path),'utf8'))),
      'Command/example blocks changed in translation: ' + path)
  }
  assert(!readFileSync(join(docs,'en/documentation/index.md'),'utf8').includes('English edition is incomplete'), 'Staging warning not removed after parity')
}
console.log('PASS: Original and translated routes, page languages, selectors, built links, English heading targets and content parity sentinels')
