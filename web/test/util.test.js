import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatBytes, formatDuration, stateClass, stateKey, parseRoute, buildHash, flattenOverview,
  filterRows, summarize, uniqueSorted, priorityName, canOperate, formatTimestamp,
} from '../static/js/util.js';

test('formatBytes', () => {
  assert.equal(formatBytes(null), '—');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(48234496), '46.0 MiB');
  assert.equal(formatBytes(3 * 1024 ** 3), '3.0 GiB');
});

test('formatDuration', () => {
  assert.equal(formatDuration(undefined), '—');
  assert.equal(formatDuration(42), '42s');
  assert.equal(formatDuration(125), '2m 5s');
  assert.equal(formatDuration(3 * 3600 + 120), '3h 2m');
  assert.equal(formatDuration(86420), '1d 0h');
});

test('formatTimestamp', () => {
  assert.equal(formatTimestamp(''), '—');
  assert.match(formatTimestamp('2024-01-02T03:04:05Z'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.equal(formatTimestamp('garbage'), 'garbage');
});

test('states', () => {
  assert.equal(stateClass('active', 'running'), 'ok');
  assert.equal(stateClass('active', 'exited'), 'idle');
  assert.equal(stateClass('failed', 'failed'), 'bad');
  assert.equal(stateClass('activating', 'start'), 'warn');
  assert.equal(stateClass('inactive', 'dead'), 'idle');
  assert.equal(stateKey({ active_state: 'active' }), 'running');
  assert.equal(stateKey({ active_state: 'failed' }), 'failed');
  assert.equal(stateKey({ active_state: 'deactivating' }), 'transition');
  assert.equal(stateKey({ active_state: 'inactive' }), 'inactive');
});

test('routes round trip', () => {
  const hash = buildHash('unit', ['srv 1', 'app', 'web@x.service'], { tab: 'logs', empty: '' });
  assert.equal(hash, '#/unit/srv%201/app/web%40x.service?tab=logs');
  assert.deepEqual(parseRoute(hash), { name: 'unit', params: ['srv 1', 'app', 'web@x.service'], query: { tab: 'logs' } });
  assert.deepEqual(parseRoute(''), { name: 'dashboard', params: [], query: {} });
  assert.deepEqual(parseRoute('#/?state=failed'), { name: 'dashboard', params: [], query: { state: 'failed' } });
});

const overview = {
  hosts: [
    { name: 'a', status: 'online', users: [{ linux_user: 'app', units: [
      { unit_name: 'web.service', quadlet_file: 'web.container', active_state: 'active', role: 'operator' },
      { unit_name: 'db.service', quadlet_file: 'db.container', active_state: 'failed', role: 'viewer' }] }] },
    { name: 'b', status: 'offline', users: [{ linux_user: 'ops', units: [
      { unit_name: 'cache.service', quadlet_file: 'cache.container', active_state: 'inactive', role: 'viewer' }] }] },
    { name: 'c', status: 'unknown', users: [] },
  ],
};

test('flatten, filter and summarize', () => {
  const rows = flattenOverview(overview);
  assert.equal(rows.length, 3);
  assert.equal(rows[0].host, 'a');
  assert.equal(rows[2].linuxUser, 'ops');
  assert.equal(filterRows(rows, { host: 'a' }).length, 2);
  assert.equal(filterRows(rows, { state: 'failed' })[0].unit_name, 'db.service');
  assert.equal(filterRows(rows, { text: 'CACHE' }).length, 1);
  assert.equal(filterRows(rows, { user: 'app', state: 'running' }).length, 1);
  assert.deepEqual(summarize(rows), { total: 3, running: 1, failed: 1, inactive: 1, transition: 0 });
  assert.deepEqual(uniqueSorted(['b', 'a', 'b', '']), ['a', 'b']);
});

test('misc', () => {
  assert.equal(priorityName(3), 'err');
  assert.equal(priorityName(42), '42');
  assert.ok(canOperate('operator'));
  assert.ok(canOperate('admin'));
  assert.ok(!canOperate('viewer'));
});
