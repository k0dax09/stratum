<script setup lang="ts">
import { computed } from 'vue'
import { useData, withBase } from 'vitepress'
import { localeHref, rememberLanguage } from './language.mjs'

const { lang, page } = useData()
const english = computed(() => lang.value.startsWith('en'))
const path = computed(() => '/' + page.value.relativePath.replace(/index\.md$/, '').replace(/\.md$/, '.html'))
function choose(language: 'ru' | 'en') {
  try { rememberLanguage(window.localStorage, language) } catch {}
}
</script>

<template>
  <nav class="language-control" :aria-label="english ? 'Language' : 'Язык'">
    <a :href="withBase(localeHref(path, 'ru'))" lang="ru" hreflang="ru" :aria-current="!english ? 'page' : undefined" @click="choose('ru')">RU</a>
    <span aria-hidden="true">/</span>
    <a :href="withBase(localeHref(path, 'en'))" lang="en" hreflang="en" :aria-current="english ? 'page' : undefined" @click="choose('en')">EN</a>
  </nav>
</template>

<style scoped>
.language-control { display:inline-flex; align-items:center; gap:.5rem; white-space:nowrap; font-size:13px; }
.language-control a { color:inherit; text-decoration:none; padding:6px 4px; }
.language-control a[aria-current] { font-weight:700; text-decoration:underline; text-underline-offset:4px; }
.language-control a:focus-visible { outline:2px solid var(--vp-c-brand-1); outline-offset:2px; }
</style>
