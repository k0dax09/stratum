<script lang="ts">
  import { onDestroy } from 'svelte';
  import { ApiError, createApi, errorText, packageFact, assessmentFact, taskLabel, validPackage, validToken } from './api.ts';
  import type { Device, DeviceDetail, Task } from './api.ts';

  type Phase = 'idle' | 'loading' | 'ready' | 'error';
  let client: ReturnType<typeof createApi> | null = $state(null);
  let credential = $state('');
  let groups = $state<string[]>([]);
  let group = $state('');
  let session = $state<Phase>('idle');
  let sessionError = $state('');
  let devices = $state<Device[]>([]);
  let tasks = $state<Task[]>([]);
  let groupPhase = $state<Phase>('idle');
  let deviceError = $state('');
  let taskError = $state('');
  let id = $state('');
  let detail = $state<DeviceDetail | null>(null);
  let detailPhase = $state<Phase>('idle');
  let detailError = $state('');
  let packageName = $state('');
  let submitting = $state(false);
  let submitText = $state('');
  let submitError = $state(false);
  let sessionAbort: AbortController | undefined;
  let groupAbort: AbortController | undefined;
  let detailAbort: AbortController | undefined;
  let submitAbort: AbortController | undefined;
  let requestKey: { group: string; packageName: string; key: string } | undefined;
  const statuses = { queued: 'В очереди', leased: 'В работе', applied: 'Выполнено', failed: 'Ошибка' };
  const formatter = new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'short' });

  function seen(value: number | null) {
    if (value === null) return 'Не выходило на связь';
    return Number.isFinite(value) ? formatter.format(new Date(value * 1000)) : 'Нет данных';
  }
  function contact(value: number | null) {
    if (value === null) return 'Нет связи';
    return Date.now() - value * 1000 > 60_000 ? 'Давно не было связи' : 'Недавно в сети';
  }
  function quantity(value: unknown) {
    return typeof value === 'number' && Number.isFinite(value)
      ? `${new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }).format(value / 1073741824)} ГиБ` : '—';
  }
  function plain(value: unknown) {
    return typeof value === 'string' || typeof value === 'number' ? String(value) : '—';
  }
  const inventory = $derived(
    detail?.last_inventory && typeof detail.last_inventory === 'object' && !Array.isArray(detail.last_inventory)
      ? detail.last_inventory as Record<string, unknown> : null,
  );
  function cancel() {
    sessionAbort?.abort(); groupAbort?.abort(); detailAbort?.abort(); submitAbort?.abort();
  }
  onDestroy(cancel);

  function leave(message = '') {
    cancel();
    client = null; credential = ''; groups = []; group = ''; devices = []; tasks = [];
    id = ''; detail = null; session = 'idle'; groupPhase = 'idle'; detailPhase = 'idle';
    sessionError = message; packageName = ''; submitting = false; submitText = ''; requestKey = undefined;
  }
  function receivedError(error: unknown) {
    if (error instanceof ApiError && error.status === 401) leave(errorText(error));
  }
  async function enter(event: SubmitEvent) {
    event.preventDefault();
    if (session === 'loading') return;
    const value = credential.trim();
    if (!validToken(value)) { sessionError = 'Ключ состоит из 64 шестнадцатеричных символов.'; return; }
    cancel();
    const controller = new AbortController();
    sessionAbort = controller;
    const api = createApi(value);
    credential = ''; sessionError = ''; session = 'loading';
    try {
      const result = await api.groups(controller.signal);
      if (controller.signal.aborted) return;
      groups = result; client = api; session = 'ready';
      if (result[0]) await choose(result[0]);
    } catch (error) {
      if (controller.signal.aborted) return;
      session = 'error'; sessionError = errorText(error);
    }
  }
  async function pickDevice(next: string) {
    if (!client || !group) return;
    detailAbort?.abort();
    const controller = new AbortController();
    detailAbort = controller;
    id = next; detail = null; detailError = ''; detailPhase = 'loading';
    try {
      const result = await client.device(group, next, controller.signal);
      if (!controller.signal.aborted) { detail = result; detailPhase = 'ready'; }
    } catch (error) {
      if (controller.signal.aborted) return;
      detailPhase = 'error'; detailError = errorText(error); receivedError(error);
    }
  }
  async function choose(next: string, keepSelection = false) {
    if (!client) return;
    const previous = keepSelection ? id : '';
    if (group !== next) {
      submitAbort?.abort(); submitText = ''; submitting = false; requestKey = undefined;
    }
    groupAbort?.abort(); detailAbort?.abort();
    const controller = new AbortController();
    groupAbort = controller;
    group = next; id = ''; detail = null; detailPhase = 'idle'; groupPhase = 'loading';
    devices = []; tasks = []; deviceError = ''; taskError = '';
    const [deviceResult, taskResult] = await Promise.allSettled([
      client.devices(next, controller.signal), client.tasks(next, controller.signal),
    ]);
    if (controller.signal.aborted) return;
    groupPhase = 'ready';
    if (deviceResult.status === 'fulfilled') {
      devices = deviceResult.value;
      if (previous && devices.some((d) => d.id === previous)) void pickDevice(previous);
    } else {
      deviceError = errorText(deviceResult.reason); receivedError(deviceResult.reason);
    }
    if (taskResult.status === 'fulfilled') tasks = taskResult.value;
    else { taskError = errorText(taskResult.reason); receivedError(taskResult.reason); }
  }
  async function runCheck(event: SubmitEvent) {
    event.preventDefault();
    const name = packageName.trim();
    if (!client || !group || submitting) return;
    if (!validPackage(name)) {
      submitError = true; submitText = 'Укажите имя пакета, например bash.'; return;
    }
    const selected = group;
    if (requestKey?.group !== group || requestKey.packageName !== name) {
      requestKey = { group, packageName: name, key: crypto.randomUUID() };
    }
    const controller = new AbortController();
    submitAbort = controller;
    submitting = true; submitText = ''; submitError = false;
    try {
      const batch = await client.packageCheck(selected, name, requestKey.key, controller.signal);
      if (controller.signal.aborted) return;
      submitText = `Задание №${batch.batch_id} принято. Проверок назначено: ${batch.task_ids.length}.`;
      packageName = ''; requestKey = undefined;
      await choose(selected, true);
    } catch (error) {
      if (controller.signal.aborted) return;
      submitError = true; submitText = errorText(error); receivedError(error);
    } finally {
      if (!controller.signal.aborted) submitting = false;
    }
  }
</script>

{#snippet brand()}
  <div class="brand"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span><span>Stratum</span></div>
{/snippet}

{#if !client}
  <main class="entry">
    {@render brand()}
    <section class="sign-in">
      {#if __FIXTURE__}<p class="tag demo">Тестовый стенд · вымышленные данные</p>{/if}
      <h1>Рабочие места</h1>
      <p class="muted">Подключитесь к локальному серверу, чтобы открыть группы устройств.</p>
      <form onsubmit={enter} class="login-form">
        <label for="token">Ключ Stratum</label>
        <input id="token" type="password" bind:value={credential} autocomplete="off" spellcheck="false" maxlength="64" required />
        {#if sessionError}<p class="inline-error" role="alert">{sessionError}</p>{/if}
        <button class="primary" type="submit" disabled={session === 'loading'}>{session === 'loading' ? 'Подключение…' : 'Подключиться'}</button>
      </form>
      <p class="note">Ключ хранится в памяти вкладки и удаляется при выходе или перезагрузке.</p>
    </section>
  </main>
{:else}
  <div class="shell">
    <aside class="sidebar">
      {@render brand()}
      <nav aria-label="Группы устройств">
        <p class="nav-title">Группы</p>
        {#each groups as name (name)}
          <button class:active={name === group} aria-current={name === group ? 'true' : undefined} onclick={() => choose(name)}>
            <span class="group-icon" aria-hidden="true">▪</span>{name}
          </button>
        {:else}
          <p class="note no-groups">Доступных групп нет</p>
        {/each}
      </nav>
      <div class="sidebar-bottom">
        <span class="connection"><i></i> Локальный сеанс</span>
        <button class="quiet" onclick={() => leave()}>Выйти</button>
      </div>
    </aside>

    <main class="content">
      <header class="heading">
        <div>
          {#if __FIXTURE__}<p class="tag demo">Тестовый стенд · вымышленные данные</p>{/if}
          <p class="section-label">ГРУППА УСТРОЙСТВ</p>
          <h1>{group || 'Нет доступных групп'}</h1>
        </div>
        {#if group}<button class="secondary" onclick={() => choose(group, true)} disabled={groupPhase === 'loading'}>Обновить</button>{/if}
      </header>

      {#if group}
        <div class="workspace" class:has-detail={Boolean(id)}>
          <section class="surface devices">
            <header class="surface-heading"><h2>Устройства</h2><span class="count">{devices.length}</span></header>
            {#if groupPhase === 'loading'}
              <p class="empty" role="status">Загрузка устройств…</p>
            {:else if deviceError}
              <p class="empty inline-error" role="alert">{deviceError}</p>
            {:else if devices.length === 0}
              <p class="empty">В этой группе пока нет устройств.</p>
            {:else}
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Устройство</th><th>Последняя связь</th><th>Состояние</th></tr></thead>
                  <tbody>
                    {#each devices as device (device.id)}
                      <tr class:selected={device.id === id}>
                        <td><button class="device-link" onclick={() => pickDevice(device.id)} aria-pressed={device.id === id}>{device.id}</button></td>
                        <td class="muted">{seen(device.last_seen_at)}</td>
                        <td><span class="contact" class:online={contact(device.last_seen_at) === 'Недавно в сети'}><i></i>{contact(device.last_seen_at)}</span></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
          </section>
          {#if id}
            <section class="surface detail" aria-label="Инвентаризация">
              <header class="surface-heading"><h2>{id}</h2><button class="quiet" onclick={() => { detailAbort?.abort(); id = ''; }}>Закрыть</button></header>
              {#if detailPhase === 'loading'}<p class="empty" role="status">Загрузка отчёта…</p>
              {:else if detailError}<p class="empty inline-error" role="alert">{detailError}</p>
              {:else if inventory}
                <dl>
                  <div><dt>Дистрибутив</dt><dd>{plain(inventory.distribution)} {plain(inventory.version)}</dd></div>
                  <div><dt>Процессор</dt><dd>{plain(inventory.cpu_model)}</dd></div>
                  <div><dt>Архитектура</dt><dd>{plain(inventory.architecture)}</dd></div>
                  <div><dt>Логические ядра</dt><dd>{plain(inventory.logical_cpus)}</dd></div>
                  <div><dt>Память</dt><dd>{quantity(inventory.ram_bytes)}</dd></div>
                  <div><dt>Корневой раздел</dt><dd>{quantity(inventory.root_available_bytes)} свободно из {quantity(inventory.root_total_bytes)}</dd></div>
                </dl>
              {:else}<p class="empty">Отчёта инвентаризации пока нет.</p>{/if}
            </section>
          {/if}
        </div>

        <section class="surface jobs">
          <header class="surface-heading jobs-heading">
            <div><h2>Задания</h2><p class="note">До пяти последних по этой группе.</p></div>
            <form class="package-form" onsubmit={runCheck}>
              <label for="package">Имя пакета</label>
              <div><input id="package" placeholder="bash" maxlength="128" bind:value={packageName} required /><button class="secondary" type="submit" disabled={submitting || groupPhase === 'loading'}>{submitting ? 'Отправка…' : 'Проверить пакет'}</button></div>
            </form>
          </header>
          {#if submitText}<p class:inline-error={submitError} class="feedback" role={submitError ? 'alert' : 'status'}>{submitText}</p>{/if}
          {#if groupPhase === 'loading'}<p class="empty" role="status">Загрузка заданий…</p>
          {:else if taskError}<p class="empty inline-error" role="alert">{taskError}</p>
          {:else if tasks.length === 0}<p class="empty">Заданий пока нет.</p>
          {:else}
            <div class="table-wrap"><table>
              <thead><tr><th>ID</th><th>Устройство</th><th>Операция</th><th>Состояние</th><th>Результат</th></tr></thead>
              <tbody>
                {#each tasks as task (task.id)}
                  <tr>
                    <td class="muted">#{task.id}</td><td class="mono">{task.device}</td>
                    <td>{taskLabel(task.action.type)}{#if task.action.package} <span class="mono muted package-caption">{task.action.package}</span>{/if}</td>
                    <td><span class="badge {task.status}">{statuses[task.status] ?? 'Неизвестно'}</span></td>
                    <td class="muted result">{task.action.type === 'package_assess' && assessmentFact(task.detail) ? assessmentFact(task.detail) : task.status === 'failed' ? (task.detail || 'Агент не вернул причину') : task.action.type === 'package_check' ? (packageFact(task.detail) || '—') : task.detail ? 'Отчёт получен' : '—'}</td>
                  </tr>
                {/each}
              </tbody>
            </table></div>
          {/if}
        </section>
      {/if}
    </main>
  </div>
{/if}
