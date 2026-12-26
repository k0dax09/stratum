<script setup lang="ts">
import { useData } from 'vitepress'
const { lang } = useData()
const t = (ru: string, en: string) => lang.value.startsWith('en') ? en : ru
defineProps<{ kind: 'core' | 'modules' | 'rollout' | 'first-run' }>()
</script>
<template>
  <figure class="stratum-diagram">
    <template v-if="kind === 'core'">
      <figcaption><strong>{{ t('Как устроен Stratum', 'How Stratum works') }}</strong><span>{{ t('Управление, доставка и выполнение', 'Management, delivery and execution') }}</span></figcaption>
      <div class="stratum-diagram-scroll" tabindex="0" role="region" :aria-label="t('Схема, горизонтальная прокрутка при необходимости', 'Diagram, scroll horizontally if needed')"><svg class="stratum-topology" viewBox="0 0 620 388" role="img" :aria-label="t('Клиент API взаимодействует с ядром, ядро хранит состояние в PostgreSQL или SQLite. Устройства опрашивают сервер по HTTPS.', 'The API client talks to the core, which stores state in PostgreSQL or SQLite. Devices poll the server over HTTPS.')">
        <defs>
          <marker id="topology-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M1 1 7 4 1 7" fill="none" stroke="context-stroke" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></marker>
          <pattern id="topology-grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".9" fill="currentColor" opacity=".13"/></pattern>
          <g id="topology-device" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round">
            <rect x="-26" y="-17" width="52" height="32" rx="2"/><path d="M-13 24h26M0 15v9M-26 8h52"/><circle cx="20" cy="11.5" r="1.1" fill="currentColor" stroke="none"/>
          </g>
        </defs>
        <rect x="0" y="0" width="620" height="388" rx="4" fill="url(#topology-grid)"/>
        <g fill="none" stroke="var(--vp-c-text-3)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <path d="M163 94H255" marker-end="url(#topology-arrow)" marker-start="url(#topology-arrow)"/>
          <path d="M365 94H464" marker-end="url(#topology-arrow)" marker-start="url(#topology-arrow)"/>
          <path d="M104 265V221H516V265M310 265V221"/>
          <path d="M310 221V157" marker-end="url(#topology-arrow)" />
        </g>
        <g text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12">
          <text x="209" y="81">HTTPS</text><text x="415" y="81">SQL</text>
          <text x="323" y="202" text-anchor="start" fill="var(--vp-c-brand-1)" font-weight="600">{{ t('HTTPS · опрос / отчёт', 'HTTPS · poll / report') }}</text>
        </g>
        <g transform="translate(104 94)" fill="none" stroke="var(--vp-c-text-1)" stroke-width="1.8" stroke-linejoin="round">
          <rect x="-44" y="-29" width="88" height="56" rx="4"/><path d="M-44 -16H44M-29 -5l9 8-9 8m15 0h15"/><circle cx="-35" cy="-22" r="1.8" fill="currentColor" stroke="none"/>
        </g>
        <g transform="translate(310 94)" stroke="var(--vp-c-brand-1)" stroke-width="1.9">
          <path d="M-36 -38h72a5 5 0 0 1 5 5v66a5 5 0 0 1-5 5h-72a5 5 0 0 1-5-5v-66a5 5 0 0 1 5-5Z" fill="var(--stratum-primary-bg)"/>
          <path d="M-41 -13h82M-41 12h82M-26 -25h18m-18 25h18m-18 25h18" fill="none" stroke-linecap="round"/>
          <circle cx="25" cy="-25" r="2" fill="currentColor" stroke="none"/><circle cx="25" cy="0" r="2" fill="currentColor" stroke="none"/><circle cx="25" cy="25" r="2" fill="currentColor" stroke="none"/>
        </g>
        <g transform="translate(516 94)" fill="none" stroke="var(--vp-c-text-1)" stroke-width="1.8" stroke-linejoin="round">
          <path d="M-38 -24v48c0 19 76 19 76 0v-48" fill="var(--stratum-node-bg)"/><ellipse cx="0" cy="-24" rx="38" ry="12" fill="var(--stratum-node-bg)"/><path d="M-38 0c0 19 76 19 76 0"/>
        </g>
        <g text-anchor="middle" fill="var(--vp-c-text-1)" font-size="15" font-weight="600">
          <text x="104" y="48">{{ t('Клиент API', 'API client') }}</text><text x="310" y="42">Stratum Core</text><text x="516" y="45">{{ t('Хранилище', 'Storage') }}</text>
        </g>
        <g text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12">
          <text x="104" y="144">{{ t('CLI / интерфейс', 'CLI / interface') }}</text><text x="310" y="148">{{ t('Права · очередь · аудит', 'Permissions · queue · audit') }}</text><text x="516" y="144">PostgreSQL / SQLite</text>
        </g>
        <g fill="var(--vp-c-brand-1)"><circle cx="104" cy="221" r="3"/><circle cx="310" cy="221" r="3"/><circle cx="516" cy="221" r="3"/></g>
        <g color="var(--vp-c-brand-1)" stroke="currentColor"><use href="#topology-device" transform="translate(104 290)"/><use href="#topology-device" transform="translate(310 290)"/><use href="#topology-device" transform="translate(516 290)"/></g>
        <g text-anchor="middle" fill="var(--vp-c-text-1)" font-size="14" font-weight="600"><text x="104" y="333">{{ t('Linux-агент', 'Linux agent') }}</text><text x="310" y="333">{{ t('Linux-агент', 'Linux agent') }}</text><text x="516" y="333">{{ t('Linux-агент', 'Linux agent') }}</text></g>
        <g text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12"><text x="104" y="350">{{ t('Локальная SQLite', 'Local SQLite') }}</text><text x="310" y="350">{{ t('Локальная SQLite', 'Local SQLite') }}</text><text x="516" y="350">{{ t('Локальная SQLite', 'Local SQLite') }}</text></g>
        <path d="M58 361v10h504v-10" fill="none" stroke="var(--vp-c-text-3)" stroke-width="1" stroke-linecap="round"/>
        <text x="310" y="384" text-anchor="middle" fill="var(--vp-c-text-2)" font-size="11">{{ t('Управляемая группа устройств', 'Managed device group') }}</text>
      </svg></div>
      <p class="stratum-diagram-note">{{ t('Агент сам обращается к серверу; задание остаётся в очереди до получения. Полномочия и отчёты проверяются сервером.', 'The agent contacts the server; tasks stay queued until claimed. The server verifies permissions and reports.') }}</p>
    </template>
    <template v-else-if="kind === 'modules'">
      <figcaption><strong>{{ t('Жизненный цикл модуля', 'Module lifecycle') }}</strong><span>{{ t('Общий каталог, независимые разрешения', 'Shared catalog, independent permissions') }}</span></figcaption>
      <div class="stratum-diagram-scroll" tabindex="0" role="region" :aria-label="t('Схема, горизонтальная прокрутка при необходимости', 'Diagram, scroll horizontally if needed')"><svg class="stratum-topology" viewBox="0 0 620 250" role="img" :aria-label="t('Автор подписывает релиз. Сервер проверяет и добавляет его в общий каталог. Агент проверяет локальное доверие и права. Изолированный процесс принимает JSON и возвращает JSON.', 'The author signs the release. The server verifies it and adds it to the shared catalog. The agent checks local trust and permissions. The isolated process receives and returns JSON.')">
        <defs><marker id="module-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M1 1 7 4 1 7" fill="none" stroke="context-stroke" stroke-width="1.4"/></marker><pattern id="module-grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".9" fill="currentColor" opacity=".13"/></pattern></defs>
        <rect width="620" height="250" fill="url(#module-grid)"/>
        <g fill="none" stroke="var(--vp-c-text-3)" stroke-width="1.5" stroke-linecap="round">
          <path d="M116 104h56M271 104h56M426 104h56" marker-end="url(#module-arrow)"/>
        </g>
        <g fill="var(--vp-c-text-1)" font-size="14" text-anchor="middle" font-weight="600"><text x="67" y="33">{{ t('Релиз', 'Release') }}</text><text x="222" y="33">{{ t('Каталог', 'Catalog') }}</text><text x="377" y="33">{{ t('Агент', 'Agent') }}</text><text x="532" y="33">{{ t('Процесс', 'Process') }}</text></g>
        <g fill="none" stroke="var(--vp-c-text-1)" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round">
          <g transform="translate(67 103)"><path d="M-27-35H11L28-18V36H-27Z" fill="var(--stratum-node-bg)"/><path d="M11-35v17h17M-16-6h26m-26 10H4"/><circle cx="13" cy="21" r="9" fill="var(--stratum-primary-bg)" stroke="var(--vp-c-brand-1)"/><path d="m9 21 3 3 5-6" stroke="var(--vp-c-brand-1)"/></g>
          <g transform="translate(222 103)" stroke="var(--vp-c-brand-1)"><rect x="-32" y="-33" width="64" height="66" rx="3" fill="var(--stratum-primary-bg)"/><path d="M-32-11h64M-32 11h64M-20-22h16M-20 0h16M-20 22h16"/><circle cx="20" cy="-22" r="2" fill="currentColor"/><circle cx="20" cy="0" r="2" fill="currentColor"/><circle cx="20" cy="22" r="2" fill="currentColor"/></g>
          <g transform="translate(377 103)"><path d="M0-36 30-25V0Q27 23 0 36Q-27 23-30 0V-25Z" fill="var(--stratum-node-bg)"/><path d="m-12 0 9 9 17-20" stroke="var(--vp-c-brand-1)" stroke-width="2.8"/></g>
          <g transform="translate(532 103)"><rect x="-39" y="-39" width="78" height="78" rx="4" stroke="var(--vp-c-brand-1)" stroke-dasharray="5 5"/><rect x="-24" y="-22" width="48" height="44" rx="3" fill="var(--stratum-node-bg)"/><path d="m-15-6 7 6-7 6M-1 6h11"/></g>
        </g>
        <g fill="var(--vp-c-text-2)" font-size="12" text-anchor="middle"><text x="67" y="157">{{ t('Манифест, артефакт', 'Manifest, artifact') }}</text><text x="67" y="173">Ed25519 · SHA-256</text><text x="222" y="157">{{ t('Проверенный релиз', 'Verified release') }}</text><text x="222" y="173">{{ t('Глобальный каталог', 'Global catalog') }}</text><text x="377" y="157">{{ t('Доверие и права', 'Trust and permissions') }}</text><text x="377" y="173">{{ t('Конкретное устройство', 'Individual device') }}</text><text x="532" y="157">Bubblewrap</text><text x="532" y="173">{{ t('Только JSON I/O', 'JSON I/O only') }}</text></g>
        <path d="M40 197v9h230v-9M350 197v9h230v-9" fill="none" stroke="var(--vp-c-border)" stroke-width="1.3"/>
        <g text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12"><text x="155" y="230">{{ t('Публикация и выбор релиза', 'Publishing and release selection') }}</text><text x="465" y="230">{{ t('Доставка и изолированное выполнение', 'Delivery and isolated execution') }}</text></g>
      </svg></div>
      <p class="stratum-diagram-note">{{ t('Наличие модуля в каталоге не даёт права на выполнение. Агент проверяет условия независимо.', 'Catalog presence does not grant execution permission. The agent checks conditions independently.') }}</p>
    </template>
    <template v-else-if="kind === 'rollout'">
      <figcaption><strong>{{ t('Контролируемый выпуск', 'Controlled rollout') }}</strong><span>{{ t('Лабораторная схема поэтапной проверки', 'Lab staged verification') }}</span></figcaption>
      <div class="stratum-diagram-scroll" tabindex="0" role="region" :aria-label="t('Схема, горизонтальная прокрутка при необходимости', 'Diagram, scroll horizontally if needed')"><svg class="stratum-topology" viewBox="0 0 620 240" role="img" :aria-label="t('Тестовый стенд, затем пилотная группа, затем следующий этап. При отказе продвижение блокируется.', 'Test environment, then pilot group, then next stage. Failure blocks promotion.')">
        <defs><marker id="rollout-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M1 1 7 4 1 7" fill="none" stroke="context-stroke" stroke-width="1.4"/></marker><pattern id="rollout-grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".9" fill="currentColor" opacity=".13"/></pattern></defs>
        <rect width="620" height="240" fill="url(#rollout-grid)"/>
        <g fill="none" stroke="var(--vp-c-text-3)" stroke-width="1.6" marker-end="url(#rollout-arrow)"><path d="M130 102H279"/><path d="M341 102H490"/></g>
        <g text-anchor="middle" font-size="12" fill="var(--vp-c-text-2)"><text x="205" y="89">{{ t('проверка', 'check') }}</text><text x="415" y="89">{{ t('проверка', 'check') }}</text></g>
        <g fill="var(--vp-c-text-1)" font-size="15" text-anchor="middle" font-weight="600"><text x="100" y="38">{{ t('Тестовый стенд', 'Test environment') }}</text><text x="310" y="38">{{ t('Пилотная группа', 'Pilot group') }}</text><text x="520" y="38">{{ t('Следующий этап', 'Next stage') }}</text></g>
        <g fill="var(--stratum-node-bg)" stroke="var(--vp-c-text-3)" stroke-width="1.7"><circle cx="100" cy="102" r="29"/><circle cx="520" cy="102" r="29"/></g>
        <circle cx="310" cy="102" r="29" fill="var(--stratum-primary-bg)" stroke="var(--vp-c-brand-1)" stroke-width="2"/>
        <g fill="none" stroke="var(--vp-c-text-1)" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="M88 91h24v22H88Z M94 107l4 4 8-10"/><path d="M298 92h24v15h-24Zm7 20h10m-5-5v5" stroke="var(--vp-c-brand-1)"/><path d="M507 93h12v12h-12Zm15 0h12v12h-12Zm-15 15h12v12h-12Zm15 0h12v12h-12Z"/></g>
        <g text-anchor="middle" font-size="12" fill="var(--vp-c-text-2)"><text x="100" y="149">{{ t('Пакет и снимок', 'Package and snapshot') }}</text><text x="310" y="149">{{ t('Квитанции и результат', 'Receipts and result') }}</text><text x="520" y="149">{{ t('Только после допуска', 'Only after approval') }}</text></g>
        <g fill="none" stroke="var(--stratum-stop)" stroke-width="1.5" stroke-dasharray="4 5"><path d="M205 102v84h210v-84M310 186v16"/></g>
        <circle cx="310" cy="216" r="13" fill="var(--stratum-node-bg)" stroke="var(--stratum-stop)" stroke-width="1.7"/>
        <path d="m305 211 10 10m0-10-10 10" stroke="var(--stratum-stop)" stroke-width="1.8" stroke-linecap="round"/>
        <text x="331" y="221" fill="var(--stratum-stop)" font-size="13" font-weight="600">{{ t('Стоп при ошибке', 'Stop on failure') }}</text>
      </svg></div>
      <p class="stratum-diagram-note"><span class="stratum-stop">{{ t('Стоп при ошибке', 'Stop on failure') }}</span> {{ t('Неудачная или недостоверная проверка блокирует продвижение. Восстановление реального парка требует отдельной приёмки.', 'Failure or unreliable verification blocks promotion. Actual fleet recovery requires separate acceptance.') }}</p>
    </template>
    <template v-else>
      <figcaption><strong>{{ t('Порядок первого запуска', 'First-run sequence') }}</strong><span>{{ t('Без изменений рабочего парка', 'No changes to a working fleet') }}</span></figcaption>
      <div class="stratum-diagram-scroll" tabindex="0" role="region" :aria-label="t('Схема, горизонтальная прокрутка при необходимости', 'Diagram, scroll horizontally if needed')"><svg class="stratum-topology" viewBox="0 0 620 236" role="img" :aria-label="t('Проверить архив в staging, настроить сервер ALT p11 в виртуальной машине и проверить два тестовых агента.', 'Check the archive in staging, configure an ALT p11 server in a VM and verify two test agents.')">
        <defs><marker id="setup-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M1 1 7 4 1 7" fill="none" stroke="context-stroke" stroke-width="1.4"/></marker><pattern id="setup-grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".9" fill="currentColor" opacity=".13"/></pattern></defs>
        <rect width="620" height="236" fill="url(#setup-grid)"/>
        <g fill="none" stroke="var(--vp-c-text-3)" stroke-width="1.5" marker-end="url(#setup-arrow)"><path d="M148 101H244"/><path d="M376 101H472"/></g>
        <g fill="var(--vp-c-text-1)" text-anchor="middle" font-size="15" font-weight="600"><text x="100" y="34">{{ t('Проверка архива', 'Archive check') }}</text><text x="310" y="34">ALT p11 VM</text><text x="520" y="34">{{ t('Проверка агентов', 'Agent check') }}</text></g>
        <g fill="none" stroke="var(--vp-c-text-1)" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round">
          <g transform="translate(100 101)"><path d="M-26-35H8L26-17V35H-26Z" fill="var(--stratum-node-bg)"/><path d="M8-35v18h18"/><path d="M-7-27H0v7h-7v7H0v7h-7v7H0v7h-7" stroke="var(--vp-c-brand-1)"/><rect x="-10" y="8" width="13" height="14" rx="2" stroke="var(--vp-c-brand-1)"/><path d="M-6 17h5" stroke="var(--vp-c-brand-1)"/></g>
          <g transform="translate(310 101)" stroke="var(--vp-c-brand-1)"><rect x="-46" y="-34" width="92" height="64" rx="4" fill="var(--stratum-primary-bg)"/><path d="M-46 18H46M0 30v10m-19 0h38"/><rect x="-19" y="-21" width="38" height="29" rx="2"/><path d="M-19-7h38M8-14h3M8 1h3"/></g>
          <g transform="translate(520 101)"><rect x="-43" y="-24" width="38" height="29" rx="2"/><rect x="5" y="-24" width="38" height="29" rx="2"/><path d="M-24 5v9m-10 0h20M24 5v9m-10 0h20M-24 14v12h48V14"/><path d="m-30-10 5 5 9-10m30 5 5 5 9-10" stroke="var(--vp-c-brand-1)"/></g>
        </g>
        <g text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12"><text x="100" y="162">SHA-256 · DESTDIR</text><text x="310" y="162">PostgreSQL · TLS</text><text x="520" y="162">{{ t('Связь и задания', 'Connectivity and tasks') }}</text></g>
        <path d="M38 191v8h544v-8" fill="none" stroke="var(--vp-c-border)" stroke-width="1.3"/><text x="310" y="220" text-anchor="middle" fill="var(--vp-c-text-2)" font-size="12">{{ t('Изолированная тестовая среда', 'Isolated test environment') }}</text>
      </svg></div>
      <p class="stratum-diagram-note">{{ t('Проверка конфигурации не равна проверке запущенной службы. Начинайте с отдельной тестовой среды.', 'A configuration check is not a running-service check. Start with a separate test environment.') }}</p>
    </template>
  </figure>
</template>
