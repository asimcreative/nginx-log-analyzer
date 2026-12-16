import test from 'node:test';
import assert from 'node:assert/strict';
import { Analyzer, topN, statusClass } from '../src/analyzer.js';
import { entry } from './helpers.js';

test('topN sorts by count then key', () => {
  const m = new Map([['b', 2], ['a', 2], ['c', 5], ['d', 1]]);
  assert.deepEqual(topN(m, 3), [['c', 5], ['a', 2], ['b', 2]]);
});

test('statusClass buckets codes', () => {
  assert.equal(statusClass(204), '2xx');
  assert.equal(statusClass(499), '4xx');
  assert.equal(statusClass(null), 'other');
  assert.equal(statusClass(600), 'other');
});

test('counts requests, statuses, URLs, IPs and bandwidth', () => {
  const a = new Analyzer({ top: 5 });
  a.add(entry({ url: '/a?x=1', bytes: 100 }));
  a.add(entry({ url: '/a?x=2', bytes: 300 }));
  a.add(entry({ url: '/b', status: 404, bytes: 50, ip: '203.0.113.9' }));
  a.add(entry({ url: '/c', status: 502, bytes: 0, method: 'POST' }));
  const r = a.result();

  assert.equal(r.summary.requests, 4);
  assert.equal(r.summary.uniqueIps, 2);
  assert.equal(r.summary.bytes, 450);
  assert.deepEqual(r.topUrls[0], { url: '/a', count: 2, percent: 50, bytes: 400 });
  assert.equal(r.topIps[0].ip, '198.51.100.10');
  assert.equal(r.topIps[0].count, 3);
  assert.deepEqual(
    r.statusClasses.map((s) => [s.class, s.count]),
    [['1xx', 0], ['2xx', 2], ['3xx', 0], ['4xx', 1], ['5xx', 1]],
  );
  assert.deepEqual(r.statusCodes.map((s) => s.code), ['200', '404', '502']);
  assert.equal(r.methods[1].method, 'POST');
  assert.equal(r.bandwidth.topUrls[0].url, '/a');
  assert.equal(r.bandwidth.averagePerRequest, 113);
});

test('keepQuery keeps the query string in URL keys', () => {
  const a = new Analyzer({ keepQuery: true });
  a.add(entry({ url: '/a?x=1' }));
  a.add(entry({ url: '/a?x=2' }));
  assert.equal(a.result().topUrls.length, 2);
});

test('tracks the first and last timestamp regardless of order', () => {
  const a = new Analyzer();
  a.add(entry({ time: '16/Dec/2026:12:00:00 +0500' }));
  a.add(entry({ time: '16/Dec/2026:09:00:00 +0500' }));
  a.add(entry({ time: '16/Dec/2026:11:00:00 +0500' }));
  const s = a.result().summary;
  assert.equal(new Date(s.first.wall).toISOString(), '2026-12-16T09:00:00.000Z');
  assert.equal(new Date(s.last.wall).toISOString(), '2026-12-16T12:00:00.000Z');
});

test('hour-of-day and timeline use the server wall clock', () => {
  const a = new Analyzer();
  a.add(entry({ time: '16/Dec/2026:10:05:00 +0500' }));
  a.add(entry({ time: '16/Dec/2026:10:55:00 +0500' }));
  a.add(entry({ time: '16/Dec/2026:23:59:59 -0800' }));
  a.add(entry({ time: '17/Dec/2026:00:00:01 +0500' }));
  const h = a.result().hours;
  assert.equal(h.hourOfDay.length, 24);
  assert.equal(h.hourOfDay[10].count, 2);
  assert.equal(h.hourOfDay[23].count, 1);
  assert.equal(h.hourOfDay[0].count, 1);
  assert.deepEqual(h.timeline, [
    { hour: '2026-12-16 10', count: 2 },
    { hour: '2026-12-16 23', count: 1 },
    { hour: '2026-12-17 00', count: 1 },
  ]);
});

test('4xx and 5xx hotspots group codes per path', () => {
  const a = new Analyzer();
  for (let i = 0; i < 3; i++) a.add(entry({ url: '/missing', status: 404 }));
  a.add(entry({ url: '/missing?x=1', status: 410 }));
  a.add(entry({ url: '/admin', status: 403 }));
  a.add(entry({ url: '/api/pay', status: 502 }));
  a.add(entry({ url: '/api/pay', status: 504 }));
  a.add(entry({ url: '/ok' }));
  const e = a.result().errors;
  assert.deepEqual(e['4xx'][0], { url: '/missing', count: 4, codes: { 404: 3, 410: 1 } });
  assert.equal(e['4xx'][1].url, '/admin');
  assert.deepEqual(e['5xx'], [{ url: '/api/pay', count: 2, codes: { 502: 1, 504: 1 } }]);
});

test('request time percentiles, slowest requests and slowest URLs', () => {
  const a = new Analyzer({ top: 3 });
  // 100 requests at 1..100 ms on /fast, plus slow outliers
  for (let i = 1; i <= 100; i++) a.add(entry({ url: '/fast', rt: (i / 1000).toFixed(3) }));
  a.add(entry({ url: '/report?id=1', rt: '4.200' }));
  a.add(entry({ url: '/report?id=2', rt: '2.800' }));
  a.add(entry({ url: '/export', rt: '75.000', status: 504 }));
  const t = a.result().timing;
  assert.equal(t.timedRequests, 103);
  assert.equal(t.p50, 0.052);
  assert.equal(t.p90, 0.093);
  assert.equal(t.p99, 4.2);
  assert.equal(t.max, 75);
  assert.equal(t.over1s, 3);
  assert.deepEqual(t.slowestRequests.map((r) => [r.url, r.time]), [['/export', 75], ['/report', 4.2], ['/report', 2.8]]);
  assert.equal(t.slowestRequests[0].status, 504);
  assert.deepEqual(t.slowestUrls.map((u) => u.url), ['/export', '/report', '/fast']);
  assert.equal(t.slowestUrls[1].count, 2);
  assert.equal(t.slowestUrls[1].average.toFixed(1), '3.5');
});

test('timing is null when the format has no request time', () => {
  const a = new Analyzer();
  a.add({ ...entry({}), requestTime: null });
  assert.equal(a.result().timing, null);
});
