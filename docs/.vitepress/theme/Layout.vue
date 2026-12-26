<script setup lang="ts">
import { onMounted } from 'vue'
import { useData, withBase } from 'vitepress'
import DefaultTheme from 'vitepress/theme'
import LandingPage from './LandingPage.vue'
import ThemeSelector from './ThemeSelector.vue'
import LanguageSelector from './LanguageSelector.vue'
import { initialDestination, languageKey } from './language.mjs'

const { frontmatter, lang } = useData()
onMounted(() => {
  let preference = null
  try { preference = window.localStorage.getItem(languageKey) } catch {}
  const { pathname, search, hash } = window.location
  const destination = initialDestination(pathname, search, hash, withBase('/'), preference, navigator.languages || [navigator.language])
  if (destination) window.location.replace(destination)
})
</script>

<template>
  <LandingPage v-if="frontmatter.stratumLanding" />
  <DefaultTheme.Layout v-else>
    <template #nav-bar-content-after>
      <ThemeSelector id-prefix="docs-desktop" class="docs-theme-control" />
      <LanguageSelector class="docs-language-control" />
    </template>
    <template #nav-screen-content-after>
      <div class="docs-mobile-theme">
        <span>{{ lang.startsWith('en') ? 'Theme' : 'Тема' }}</span>
        <ThemeSelector id-prefix="docs-mobile" />
      </div>
    </template>
  </DefaultTheme.Layout>
</template>
