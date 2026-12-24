<script setup lang="ts">
import { withBase } from 'vitepress'
import { onMounted } from 'vue'
import { useColorMode } from '@vueuse/core'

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
  <div class="stratum-landing">

<header class="site-header frame"><a class="brand" :href="withBase('/')" aria-label="Stratum"><img :src="withBase('/stratum.svg')" alt="">Stratum</a>
<nav aria-label="Основная навигация"><a :href="withBase('/documentation/')">Документация</a><a :href="withBase('/roadmap.html')">Дорожная карта</a><a href="https://github.com/k0dax09/stratum">GitHub <span aria-hidden="true">↗</span></a>
<fieldset class="theme-control" id="theme" aria-label="Цветовая тема">
<legend class="sr-only">Цветовая тема</legend>
<input id="theme-auto" type="radio" name="theme-mode" value="auto" v-model="mode"><label for="theme-auto" title="Системная"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M12 17v4m-4 0h8"/></svg><span class="sr-only">Системная</span></label>
<input id="theme-light" type="radio" name="theme-mode" value="light" v-model="mode"><label for="theme-light" title="Светлая"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M4.9 4.9 7 7m10 10 2.1 2.1m0-14.2L17 7M7 17l-2.1 2.1"/></svg><span class="sr-only">Светлая</span></label>
<input id="theme-dark" type="radio" name="theme-mode" value="dark" v-model="mode"><label for="theme-dark" title="Тёмная"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 14a8.8 8.8 0 0 1-10.5-10.5A9 9 0 1 0 20.5 14Z"/></svg><span class="sr-only">Тёмная</span></label>
</fieldset>
</nav></header>
<main class="frame">
<section class="hero">
<div class="copy">
<h1>Stratum</h1>
<h2>Управление Linux-инфраструктурой</h2>
<p>Задачи, группы устройств и подписанные модули. Единое открытое ядро.</p>
<div class="actions"><a class="button" :href="withBase('/documentation/')">Документация <span aria-hidden="true">→</span></a><a class="link" href="https://github.com/k0dax09/stratum">GitHub <span aria-hidden="true">↗</span></a></div>
</div>
<svg class="network" viewBox="0 0 600 530" role="img" aria-label="Изометрическая композиция из связанных узлов архитектуры Stratum">
<g class="grid" fill="none" stroke-width="1.15" stroke-dasharray="4 6"><path d="M300 33 55 172 55 376 300 514 550 376 550 172 300 33M300 33V514M55 172l245 138 250-138M55 376l245-139 250 139M55 274l245-138 250 138M178 102l245 138v204M423 102 178 240v204"/></g>
<g class="trace" fill="none" stroke-width="2.2" stroke-linejoin="round"><path d="M300 162V252M300 312 124 410M300 312l178 100"/></g>
<g class="junction"><circle cx="300" cy="211" r="4"/><circle cx="211" cy="361" r="4"/><circle cx="389" cy="362" r="4"/><circle cx="300" cy="33" r="3"/><circle cx="55" cy="172" r="3"/><circle cx="550" cy="172" r="3"/><circle cx="300" cy="514" r="3"/></g>
<defs>
<path id="node-top" d="M230 108Q230 104 237 100L288 71Q300 64 312 71L363 100Q370 104 370 108Q370 112 363 116L312 145Q300 152 288 145L237 116Q230 112 230 108Z"/>
<path id="node-side" d="M230 108Q230 112 237 116L288 145Q300 152 312 145L363 116Q370 112 370 108V133Q370 137 363 141L312 170Q300 177 288 170L237 141Q230 137 230 133Z"/>
</defs>
<g class="node" stroke-width="1.6" stroke-linejoin="round">
<use href="#node-side" class="edge"/><use href="#node-top" class="upper"/>
<g transform="translate(0 155)"><use href="#node-side" class="edge"/><use href="#node-top" class="upper"/></g>
<g transform="translate(-176 296)"><use href="#node-side" class="baseEdge"/><use href="#node-top" class="base"/></g>
<g transform="translate(178 296)"><use href="#node-side" class="baseEdge"/><use href="#node-top" class="base"/></g>
</g></svg>
</section>
<section class="facts" aria-label="Технологии проекта"><span>Ядро на Rust</span><span>ALT p11</span><span>Модульная архитектура</span></section>
</main>
<footer class="frame"><span>Stratum — открытый технический проект</span><a href="https://github.com/k0dax09/stratum">GitHub ↗</a></footer>
  </div>
</template>

<style scoped>
.stratum-landing {
  color-scheme:light;
  --bg:#fafafa;
  --ink:#242424;
  --muted:#646464;
  --line:#bdbdbd;
  --control:#262626;
  --control-text:#fff;
  --link:#302d64;
  --grid:#b6b7be;
  --trace:#29292e;
  --violet:#a99cf4;
  --violet-edge:#8980ca;
  --indigo:#4b487a;
  --indigo-edge:#6c6798;
  --node-stroke:#2b2b36;
  --focus:#6755e6;
}
:global(.dark .stratum-landing) {
  color-scheme:dark;
  --bg:#161719;
  --ink:#f0f0f2;
  --muted:#b1b2bc;
  --line:#414248;
  --control:#eae9f3;
  --control-text:#212127;
  --link:#b8aafa;
  --grid:#45464f;
  --trace:#9c9ba7;
  --violet:#8c7ae9;
  --violet-edge:#6556b1;
  --indigo:#4b487a;
  --indigo-edge:#39365d;
  --node-stroke:#b5acde;
  --focus:#b2a6f8;
}
.stratum-landing, .stratum-landing * {
  box-sizing:border-box;
}
.stratum-landing {
  min-height:100vh;
  margin:0;
  background:var(--bg);
  color:var(--ink);
  font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;
  -webkit-font-smoothing:antialiased;
}
a {
  color:inherit;
  text-decoration:none;
}
a:hover {
  color:var(--link);
}
a:focus-visible {
  outline:2px solid var(--focus);
  outline-offset:4px;
}
.frame {
  min-width:0;
  max-width:1510px;
  width:calc(100% - 112px);
  margin:0 auto;
}
.site-header {
  height:92px;
  border-bottom:1px solid var(--line);
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:30px;
}
.brand {
  font-size:29px;
  display:flex;
  align-items:center;
  gap:13px;
  letter-spacing:-.035em;
  font-weight:700;
  white-space:nowrap;
}
.brand img {
  width:43px;
  height:43px;
}
:global(.dark .stratum-landing .brand img) {
  filter:brightness(1.65);
}
nav {
  min-width:0;
  max-width:100%;
  display:flex;
  align-items:center;
  gap:29px;
  font-size:15px;
  white-space:nowrap;
}
.theme-control {
  display:flex;
  align-items:center;
  margin:0 0 0 4px;
  padding:2px;
  gap:2px;
  border:1px solid var(--line);
  border-radius:6px;
  color:var(--muted);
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
  color:var(--muted);
}
.theme-control label:hover {
  color:var(--ink);
  background:color-mix(in srgb,var(--ink) 6%,transparent);
}
.theme-control input:checked+label {
  background:color-mix(in srgb,var(--ink) 11%,transparent);
  color:var(--ink);
}
.theme-control input:focus-visible+label {
  outline:2px solid var(--focus);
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
.hero {
  display:grid;
  grid-template-columns:1.17fr .83fr;
  gap:36px;
  min-height:clamp(510px,66vh,660px);
  align-items:center;
  padding:53px 0;
}
.copy {
  padding:10px 0;
}
h1 {
  font-size:clamp(57px,6vw,78px);
  line-height:1.03;
  font-weight:730;
  letter-spacing:-.047em;
  margin:0 0 26px;
}
h2 {
  font-size:clamp(24px,2.7vw,37px);
  font-weight:500;
  line-height:1.24;
  letter-spacing:-.036em;
  margin:0 0 24px;
}
p {
  font-size:clamp(16px,1.5vw,20px);
  line-height:1.6;
  color:var(--muted);
  max-width:720px;
  margin:0 0 42px;
}
.actions {
  display:flex;
  gap:32px;
  align-items:center;
  flex-wrap:wrap;
  font-size:19px;
}
.button {
  display:inline-flex;
  align-items:center;
  gap:22px;
  padding:14px 26px;
  background:var(--control);
  color:var(--control-text)!important;
  border:1px solid var(--control);
  transition:opacity .12s;
}
.button:hover {
  opacity:.82;
}
.link {
  display:flex;
  gap:7px;
  align-items:center;
}
.network {
  min-width:0;
  width:100%;
  max-height:520px;
  display:block;
  overflow:visible;
}
.grid {
  stroke:var(--grid);
}
.trace {
  stroke:var(--trace);
}
.junction {
  fill:var(--trace);
}
.node {
  stroke:var(--node-stroke);
}
.upper {
  fill:var(--violet);
}
.edge {
  fill:var(--violet-edge);
}
.base {
  fill:var(--indigo);
}
.baseEdge {
  fill:var(--indigo-edge);
}
.facts {
  border-top:1px solid var(--line);
  display:grid;
  grid-template-columns:repeat(3,1fr);
  padding:29px 0;
  font-size:clamp(17px,2vw,25px);
  line-height:1.3;
  font-weight:480;
  letter-spacing:-.025em;
}
.facts span+span {
  border-left:1px solid var(--line);
  padding-left:12%;
}
footer {
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:16px;
  color:var(--muted);
  font-size:13px;
  padding:34px 0 26px;
}
@media(max-width:1000px) {
  .frame {
    width:calc(100% - 64px);
  }
  nav {
    gap:18px;
  }
  .hero {
    gap:22px;
    min-height:560px;
  }
  h1 {
    font-size:64px;
  }
  h2 {
    font-size:29px;
  }
}
@media(max-width:750px) {
  .frame {
    width:calc(100% - 36px);
  }
  .site-header {
    height:auto;
    min-height:70px;
    flex-wrap:wrap;
    gap:12px;
    padding:15px 0;
  }
  .brand {
    font-size:22px;
  }
  .brand img {
    width:29px;
    height:29px;
  }
  nav {
    gap:16px;
    flex-wrap:wrap;
    font-size:13px;
  }
  .theme-control {
    margin-left:0;
  }
  .theme-control label {
    width:29px;
    height:29px;
  }
  .hero {
    grid-template-columns:1fr;
    gap:18px;
    padding:46px 0 22px;
    min-height:initial;
  }
  h1 {
    font-size:56px;
    margin-bottom:17px;
  }
  h2 {
    font-size:27px;
    margin-bottom:13px;
  }
  p {
    font-size:16px;
    margin-bottom:25px;
  }
  .actions {
    font-size:15px;
    gap:23px;
  }
  .button {
    padding:12px 18px;
  }
  .network {
    max-height:315px;
    max-width:430px;
    margin:0 auto;
  }
  .facts {
    padding:19px 0;
    font-size:15px;
    gap:9px;
  }
  .facts span+span {
    padding-left:10px;
  }
  footer {
    font-size:11px;
    padding:22px 0;
    flex-wrap:wrap;
  }
}
@media(max-width:380px) {
  .facts {
    grid-template-columns:1fr;
    gap:14px;
  }
  .facts span+span {
    border:none;
    padding-left:0;
  }
  .site-header nav {
    gap:10px;
  }
}
@media(prefers-reduced-motion:reduce) {
  * {
    transition:none!important;
  }
}
</style>
