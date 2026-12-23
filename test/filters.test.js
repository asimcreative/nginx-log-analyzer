import test from 'node:test';
import assert from 'node:assert/strict';
import { buildFilter, parseStatusFilter } from '../src/filters.js';
import { entry } from './helpers.js';

test('status filter accepts codes, classes, ranges and lists', () => {
  const f = parseStatusFilter('404,5xx,301-302');
  assert.ok(f(404));
  assert.ok(f(503));
  assert.ok(f(302));
  assert.ok(!f(200));
  assert.ok(!f(303));
  assert.ok(!f(null));
  assert.throws(() => parseStatusFilter('abc'), /invalid status filter/);
  assert.throws(() => parseStatusFilter('504-500'), /invalid status range/);
});

test('no options means no filter', () => {
  assert.equal(buildFilter({}), null);
});

test('date-only --to includes the whole day, zone-less times use the log clock', () => {
  const f = buildFilter({ from: '2026-12-16', to: '2026-12-16' });
  assert.ok(f(entry({ time: '16/Dec/2026:00:00:00 +0500' })));
  assert.ok(f(entry({ time: '16/Dec/2026:23:59:59 +0500' })));
  assert.ok(!f(entry({ time: '17/Dec/2026:00:00:00 +0500' })));
  assert.ok(!f(entry({ time: '15/Dec/2026:23:59:59 +0500' })));

  const g = buildFilter({ from: '2026-12-16 10:00', to: '2026-12-16 10:59:59' });
  assert.ok(g(entry({ time: '16/Dec/2026:10:30:00 +0500' })));
  assert.ok(!g(entry({ time: '16/Dec/2026:11:00:00 +0500' })));
});

test('dates with a zone compare absolute time', () => {
  const f = buildFilter({ from: '2026-12-16T05:00:00Z' });
  assert.ok(f(entry({ time: '16/Dec/2026:10:00:00 +0500' })), '10:00+05 is 05:00Z');
  assert.ok(!f(entry({ time: '16/Dec/2026:09:59:59 +0500' })));
});

test('path prefix, regex, method, ip and bot filters', () => {
  assert.ok(buildFilter({ path: '/api/' })(entry({ url: '/api/v1/users?x=1' })));
  assert.ok(!buildFilter({ path: '/api/' })(entry({ url: '/apiary' })));
  assert.ok(buildFilter({ pathRegex: 'x=\\d' })(entry({ url: '/a?x=1' })));
  assert.ok(buildFilter({ method: 'post,put' })(entry({ method: 'PUT' })));
  assert.ok(!buildFilter({ method: 'POST' })(entry({ method: 'GET' })));
  assert.ok(buildFilter({ ip: '1.1.1.1, 198.51.100.10' })(entry({})));
  assert.ok(!buildFilter({ excludeBots: true })(entry({ ua: 'curl/8.0' })));
  assert.ok(buildFilter({ excludeBots: true })(entry({})));
});

test('invalid options throw readable errors', () => {
  assert.throws(() => buildFilter({ from: 'last week' }), /invalid --from/);
  assert.throws(() => buildFilter({ pathRegex: '(' }), /invalid --path-regex/);
});

test('--from later than --to is rejected instead of matching nothing', () => {
  assert.throws(() => buildFilter({ from: '2026-12-20', to: '2026-12-10' }), /invalid range/);
  assert.throws(() => buildFilter({ from: '2026-12-16 11:00', to: '2026-12-16 10:00' }), /invalid range/);
  assert.doesNotThrow(() => buildFilter({ from: '2026-12-16', to: '2026-12-16' }));
  assert.doesNotThrow(() => buildFilter({ from: '2026-12-16 10:00', to: '2026-12-16 10:00' }));
});
