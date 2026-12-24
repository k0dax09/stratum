<script setup lang="ts">
import { useData } from 'vitepress'
import DefaultTheme from 'vitepress/theme'
import LandingPage from './LandingPage.vue'
import ThemeSelector from './ThemeSelector.vue'

const { frontmatter } = useData()
</script>

<template>
  <LandingPage v-if="frontmatter.stratumLanding" />
  <DefaultTheme.Layout v-else>
    <template #nav-bar-content-after>
      <ThemeSelector id-prefix="docs-desktop" class="docs-theme-control" />
    </template>
    <template #nav-screen-content-after>
      <div class="docs-mobile-theme">
        <span>Тема</span>
        <ThemeSelector id-prefix="docs-mobile" />
      </div>
    </template>
  </DefaultTheme.Layout>
</template>
