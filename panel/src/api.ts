export type Device = { id: string; last_seen_at: number | null };
export type DeviceDetail = Device & { group: string; last_known_os: string | null; last_inventory: unknown };
export type Task = {
  id: number; batch_id: number; device: string;
  action: { type: string; package?: string };
  status: 'queued' | 'leased' | 'applied' | 'failed';
  attempt: number; lease_until: number | null; detail: string | null;
};
export type Batch = { batch_id: number; task_ids: number[] };

export const validToken = (value: string) => /^[a-fA-F0-9]{64}$/.test(value);
export const validPackage = (value: string) => /^[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}$/.test(value);
const validID = (value: string) => /^[A-Za-z0-9_-]{1,64}$/.test(value);
export type Fetcher = typeof fetch;

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number) {
    super('Stratum HTTP request failed');
    this.status = status;
  }
}
export function errorText(error: unknown) {
  if (!(error instanceof ApiError)) return 'Нет ответа от Stratum. Проверьте, что локальный сервер запущен.';
  switch (error.status) {
    case 400: case 422: return 'Сервер не принял запрос. Проверьте поля и повторите.';
    case 401: return 'Ключ не принят. Войдите с действующим ключом Stratum.';
    case 403: return 'У этого ключа нет доступа к операции или группе.';
    case 404: return 'Группа или устройство не найдено.';
    case 409: return 'Сервер отклонил задание: возможно, в группе нет устройств или запрос конфликтует с предыдущим.';
    case 502: case 504: return "Нет ответа от Stratum. Проверьте, что локальный сервер запущен.";
    default: return 'Сервер не смог выполнить запрос. Повторите позже.';
  }
}

const query = (group: string, extra: Record<string, string> = {}) => '?' + new URLSearchParams({ group, ...extra });

export function createApi(token: string, fetcher: Fetcher = fetch) {
  if (!validToken(token)) throw new Error('Invalid credential format');
  async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set('Authorization', 'Bearer ' + token);
    headers.set('Accept', 'application/json');
    const response = await fetcher(path, {
      ...init, headers, credentials: 'omit', cache: 'no-store', redirect: 'error',
    });
    if (!response.ok) throw new ApiError(response.status);
    return await response.json() as T;
  }
  return {
    groups: (signal?: AbortSignal) => request<string[]>('/v1/groups', { signal }),
    devices: (group: string, signal?: AbortSignal) => request<Device[]>('/v1/devices' + query(group), { signal }),
    device: (group: string, id: string, signal?: AbortSignal) =>
      request<DeviceDetail>('/v1/devices/' + encodeURIComponent(id) + query(group), { signal }),
    tasks: (group: string, signal?: AbortSignal) => request<Task[]>('/v1/tasks' + query(group, { recent: 'true' }), { signal }),
    packageCheck(group: string, name: string, key: string, signal?: AbortSignal) {
      if (!validID(group) || !validPackage(name) || !validID(key)) throw new Error('Invalid package-check fields');
      return request<Batch>('/v1/tasks', {
        method: 'POST', signal, headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key },
        body: JSON.stringify({ group, action: { type: 'package_check', package: name } }),
      });
    },
  };
}

export function taskLabel(type: string) {
  return ({
    package_check: 'Проверка пакета', package_assess: 'Сверка точной версии', package_list_check: 'Проверка списка пакетов',
    package_list_install: 'Установка пакетов', package_list_install_exact: 'Установка точной версии', package_update_exact: 'Обновление точной версии',
    inventory: 'Инвентаризация', os_release: 'Версия ОС', device_label: 'Метка устройства',
  } as Record<string, string>)[type] ?? 'Другое действие';
}
export function packageFact(detail: string | null): string | null {
  if (!detail) return null;
  try {
    const r = JSON.parse(detail);
    if (!r || typeof r !== 'object' || typeof r.installed !== 'boolean') return null;
    if (!r.installed) return 'Не установлен';
    return typeof r.version === 'string' ? `Установлен · ${r.version}` : 'Установлен';
  } catch { return null; }
}

export function assessmentFact(detail: string | null): string | null {
  if (!detail) return null;
  try {
    const r = JSON.parse(detail);
    if (!r || typeof r !== 'object' || typeof r.package !== 'string' || !validPackage(r.package)
      || typeof r.desired_version !== 'string' || !/^[A-Za-z0-9:._+~^-]{1,128}$/.test(r.desired_version)) return null;
    const labels: Record<string, string> = {
      match: 'Совпадает', mismatch: 'Не совпадает', missing: 'Не установлен', query_error: 'Ошибка RPM',
    };
    if (typeof r.verdict !== 'string' || !Object.hasOwn(labels, r.verdict)) return null;
    return `${labels[r.verdict]} · ожидается ${r.desired_version}`;
  } catch { return null; }
}
