import test from 'node:test';
import assert from 'node:assert/strict';
import { createApi, ApiError, packageFact, assessmentFact, taskLabel, validPackage, validToken } from '../src/api.ts';

const token = 'a'.repeat(64);
test('admin reads stay same-origin, encoded, no storage or cookies', async () => {
  const calls = [];
  const api = createApi(token, async (path, init) => {
    calls.push([path, init]);
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.redirect, 'error');
    assert.equal(init.headers.get('Authorization'), 'Bearer ' + token);
    return Response.json([]);
  });
  await api.groups();
  await api.devices('class & a');
  await api.device('class-a', 'pc/1');
  await api.tasks('class-a');
  assert.deepEqual(calls.map(([p]) => p), [
    '/v1/groups', '/v1/devices?group=class+%26+a',
    '/v1/devices/pc%2F1?group=class-a', '/v1/tasks?group=class-a&recent=true',
  ]);
});
test('single-package read-only request and typed HTTP error', async () => {
  const api = createApi(token, async (path, options) => {
    assert.equal(path, '/v1/tasks');
    assert.equal(options.method, 'POST');
    assert.equal(options.headers.get('Idempotency-Key'), 'test-id');
    assert.deepEqual(JSON.parse(options.body), { group: 'classroom', action: { type: 'package_check', package: 'bash' } });
    return Response.json({ error: 'access denied' }, { status: 403 });
  });
  await assert.rejects(api.packageCheck('classroom', 'bash', 'test-id'), (error) => error instanceof ApiError && error.status === 403);
  assert.throws(() => api.packageCheck('classroom', '--help', 'test-id'));
});
test('wire detail is text, parsed as a bounded package fact, never HTML', () => {
  assert.equal(packageFact('{"installed":true,"version":"5.2-alt1"}'), 'Установлен · 5.2-alt1');
  assert.equal(packageFact('{"installed":false,"version":null}'), 'Не установлен');
  assert.equal(packageFact('<img src=x onerror=alert(1)>'), null);
  assert.equal(packageFact('{"installed":"false"}'), null);
  assert.equal(validToken('x'.repeat(64)), false);
  assert.equal(validPackage('libstdc++6'), true);
});

test("exact and legacy install actions are visibly distinct", () => {
  assert.equal(taskLabel("package_list_install_exact"), "Установка точной версии");
  assert.equal(taskLabel("package_list_install"), "Установка пакетов");
  assert.equal(taskLabel("package_update_exact"), "Обновление точной версии");
});

test("group assessment shows exact read-only verdict, not generic success", () => {
  assert.equal(taskLabel("package_assess"), "Сверка точной версии");
  assert.equal(assessmentFact('{"package":"bash","desired_version":"5.2-alt1","verdict":"match"}'), "Совпадает · ожидается 5.2-alt1");
  assert.equal(assessmentFact('{"package":"bash","desired_version":"5.2-alt1","verdict":"mismatch"}'), "Не совпадает · ожидается 5.2-alt1");
  assert.equal(assessmentFact('{"package":"bash","desired_version":"5.2-alt1","verdict":"missing"}'), "Не установлен · ожидается 5.2-alt1");
  assert.equal(assessmentFact('{"package":"bash","desired_version":"5.2-alt1","verdict":"query_error"}'), "Ошибка RPM · ожидается 5.2-alt1");
  assert.equal(assessmentFact('{"package":"bash","desired_version":"<script>","verdict":"match"}'), null);
  assert.equal(assessmentFact('{"package":"bash","desired_version":"5.2-alt1","verdict":"unknown"}'), null);
});
