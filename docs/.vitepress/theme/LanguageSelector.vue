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
  <div class="language-control" role="group" :aria-label="english ? 'Language' : 'Язык'">
    <svg class="globe" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.7 2.5 4 5.5 4 9s-1.3 6.5-4 9c-2.7-2.5-4-5.5-4-9s1.3-6.5 4-9Z" />
    </svg>
    <a :href="withBase(localeHref(path, 'ru'))" lang="ru" hreflang="ru" :aria-current="!english ? 'page' : undefined" title="Русский" @click="choose('ru')">RU</a>
    <a :href="withBase(localeHref(path, 'en'))" lang="en" hreflang="en" :aria-current="english ? 'page' : undefined" title="English" @click="choose('en')">EN</a>
  </div>
</template>

<style scoped>
.language-control {
  display:inline-flex; align-items:center; margin:0; padding:2px;
  gap:2px; border:1px solid var(--vp-c-border); border-radius:6px;
  color:var(--vp-c-text-2); flex-shrink:0; min-width:0;
  white-space:nowrap; font-size:12px; line-height:1;
}
.globe {
  width:17px; height:17px; margin:0 5px; stroke:currentColor;
  stroke-width:1.5; stroke-linecap:round; stroke-linejoin:round;
}
.language-control a {
  display:grid; place-items:center; min-width:30px; height:29px;
  color:var(--vp-c-text-2); text-decoration:none; border-radius:3px;
  font-weight:600;
}
.language-control a:hover {
  color:var(--vp-c-text-1);
  background:color-mix(in srgb,var(--vp-c-text-1) 6%,transparent);
}
.language-control a[aria-current] {
  font-weight:700; color:var(--vp-c-text-1);
  background:color-mix(in srgb,var(--vp-c-text-1) 11%,transparent);
}
.language-control a:focus-visible { outline:2px solid var(--vp-c-brand-1); outline-offset:1px; }
@media(max-width:380px) {
  .globe { margin:0 2px; width:15px; }
  .language-control a { min-width:28px; }
}
</style>
