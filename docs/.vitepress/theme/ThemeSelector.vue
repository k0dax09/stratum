<script setup lang="ts">
import { useData } from 'vitepress'
import { computed, onMounted } from 'vue'
import { useColorMode } from '@vueuse/core'

defineProps<{ idPrefix: string }>()
const { lang } = useData()
const en = computed(() => lang.value.startsWith('en'))

// Both layouts share VitePress' stored preference; its app controls the root class.
const mode = useColorMode({
  storageKey: 'vitepress-theme-appearance',
  initialValue: 'auto',
  emitAuto: true,
  onChanged: () => {},
})
onMounted(() => {
  if (!['auto', 'light', 'dark'].includes(mode.value)) mode.value = 'auto'
})
</script>

<template>
  <fieldset class="theme-control" :aria-label="en ? 'Color theme' : 'Цветовая тема'">
    <legend class="sr-only">{{ en ? "Color theme" : "Цветовая тема" }}</legend>
    <input :id="idPrefix + '-auto'" :name="idPrefix + '-theme-mode'" type="radio" value="auto" v-model="mode">
    <label :for="idPrefix + '-auto'" :title="en ? 'System' : 'Системная'">
      <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M12 17v4m-4 0h8"/></svg>
      <span class="sr-only">{{ en ? "System" : "Системная" }}</span>
    </label>
    <input :id="idPrefix + '-light'" :name="idPrefix + '-theme-mode'" type="radio" value="light" v-model="mode">
    <label :for="idPrefix + '-light'" :title="en ? 'Light' : 'Светлая'">
      <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M4.9 4.9 7 7m10 10 2.1 2.1m0-14.2L17 7M7 17l-2.1 2.1"/></svg>
      <span class="sr-only">{{ en ? "Light" : "Светлая" }}</span>
    </label>
    <input :id="idPrefix + '-dark'" :name="idPrefix + '-theme-mode'" type="radio" value="dark" v-model="mode">
    <label :for="idPrefix + '-dark'" :title="en ? 'Dark' : 'Тёмная'">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 14a8.8 8.8 0 0 1-10.5-10.5A9 9 0 1 0 20.5 14Z"/></svg>
      <span class="sr-only">{{ en ? "Dark" : "Тёмная" }}</span>
    </label>
  </fieldset>
</template>

<style scoped>
.theme-control {
  display:flex;
  align-items:center;
  margin:0;
  padding:2px;
  gap:2px;
  border:1px solid var(--vp-c-border);
  border-radius:6px;
  color:var(--vp-c-text-2);
  flex-shrink:0;
  min-width:0;
  position:relative;
}
.sr-only,.theme-control input {
  position:absolute;
  clip-path:inset(50%);
  width:1px;
  height:1px;
  overflow:hidden;
  white-space:nowrap;
  padding:0;
  border:0;
}
.theme-control label {
  display:grid;
  place-items:center;
  width:30px;
  height:29px;
  cursor:pointer;
  border-radius:3px;
  color:var(--vp-c-text-2);
}
.theme-control label:hover {
  color:var(--vp-c-text-1);
  background:color-mix(in srgb,var(--vp-c-text-1) 6%,transparent);
}
.theme-control input:checked+label {
  background:color-mix(in srgb,var(--vp-c-text-1) 11%,transparent);
  color:var(--vp-c-text-1);
}
.theme-control input:focus-visible+label {
  outline:2px solid var(--vp-c-brand-1);
  outline-offset:1px;
}
.theme-control svg {
  width:17px;
  height:17px;
  fill:none;
  stroke:currentColor;
  stroke-width:1.6;
  stroke-linecap:round;
  stroke-linejoin:round;
}
</style>
