import { test } from 'node:test'
import assert from 'node:assert/strict'
import { initialDestination, localeHref, rememberLanguage } from '../.vitepress/theme/language.mjs'

test('bare initial home chooses English for an English browser', () => {
  assert.equal(initialDestination('/stratum/', '', '', '/stratum/', null, ['en-GB']), '/stratum/en/')
})
test('manual preference takes priority over browser language', () => {
  assert.equal(initialDestination('/stratum/', '', '', '/stratum/', 'ru', ['en-US']), null)
  assert.equal(initialDestination('/stratum/', '', '', '/stratum/', 'en', ['ru-RU']), '/stratum/en/')
})
test('explicit English home, Russian query, and deep links stay untouched', () => {
  for (const [path, search, hash] of [
    ['/stratum/en/', '', ''], ['/stratum/', '?lang=ru', ''],
    ['/stratum/', '', '#top'], ['/stratum/guide/status.html', '', ''],
    ['/stratum/en/project.html', '', ''],
  ]) assert.equal(initialDestination(path, search, hash, '/stratum/', 'en', ['en']), null)
})
test('first supported language wins, unsupported languages select English, no language keeps root', () => {
  for (const languages of [['ru-RU','en'], ['de-DE','ru-RU','en'], []])
    assert.equal(initialDestination('/', '', '', '/', null, languages), null)
  for (const languages of [['en'], ['de-DE'], ['fr-FR','en-GB','ru']])
    assert.equal(initialDestination('/', '', '', '/', null, languages), '/en/')
})
test('locale links map available counterparts and explicitly use Russian root', () => {
  assert.equal(localeHref('/project.html', 'en'), '/en/project.html')
  assert.equal(localeHref('/en/project.html', 'ru'), '/project.html')
  assert.equal(localeHref('/en/', 'ru'), '/?lang=ru')
  assert.equal(localeHref('/guide/cli.html', 'en'), '/en/guide/cli.html')
  assert.equal(localeHref('/future-page.html', 'en'), '/en/documentation/')
})
test('storage denied cannot block language change', () => {
  assert.doesNotThrow(() => rememberLanguage({setItem(){throw Error('denied')}}, 'ru'))
  let result
  rememberLanguage({setItem(k,v){result=[k,v]}}, 'en')
  assert.deepEqual(result, ['stratum-docs-language','en'])
})
