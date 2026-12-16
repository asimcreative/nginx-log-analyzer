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
