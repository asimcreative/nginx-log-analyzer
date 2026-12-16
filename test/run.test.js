import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { analyze } from '../src/run.js';
import { line } from './helpers.js';

const FIXTURE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'access.log');

test('fixture: line accounting and auto-detected format', async () => {
  const r = await analyze({ files: [FIXTURE] });
  assert.deepEqual(r.lines, { read: 132, blank: 0, parsed: 131, unparsed: 1, filteredOut: 0, analyzed: 131 });
  assert.deepEqual(r.format, { name: 'auto', detected: ['combined-timed'] });
  assert.equal(r.summary.uniqueIps, 11);
  assert.equal(r.topUrls[0].url, '/wp-login.php');
  assert.equal(r.statusClasses.find((c) => c.class === '5xx').count, 5);
});

test('fixture: hotspots, timing and heuristics', async () => {
  const r = await analyze({ files: [FIXTURE] });
  assert.deepEqual(r.errors['5xx'][0], { url: '/api/checkout', count: 4, codes: { 502: 3, 504: 1 } });
  assert.equal(r.timing.max, 60);
  assert.equal(r.timing.slowestUrls[0].url, '/api/checkout');
  const s = r.suspicious;
  assert.equal(s.flagged, true);
  assert.deepEqual(s.bruteForce.ips.map((x) => [x.ip, x.count]), [['192.0.2.66', 25]]);
  assert.equal(s.probes.requests, 6);
  assert.equal(s.probes.patterns.length, 6);
  assert.equal(s.injections.ips[0].ip, '192.0.2.88');
  assert.deepEqual(s.scannerAgents.tools.map((t) => t.label), ['ZGrab', 'sqlmap']);
});

test('the same log gzipped gives the same numbers', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-run-'));
  const gz = path.join(dir, 'access.log.1.gz');
  fs.writeFileSync(gz, zlib.gzipSync(fs.readFileSync(FIXTURE)));
  const a = await analyze({ files: [FIXTURE] });
  const b = await analyze({ files: [gz] });
  assert.deepEqual(b.summary, a.summary);
  assert.deepEqual(b.topUrls, a.topUrls);
});

test('several files are combined, each with its own detected format', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-run-'));
  const plain = path.join(dir, 'combined.log');
  fs.writeFileSync(plain, line({ url: '/x' }).replace(/ 0\.010$/, '') + '\n');
  const r = await analyze({ files: [FIXTURE, plain] });
  assert.equal(r.lines.parsed, 132);
  assert.deepEqual(r.format.detected, ['combined-timed', 'combined']);
});

test('filters are applied after parsing and counted', async () => {
  const r = await analyze({ files: [FIXTURE], status: '5xx' });
  assert.equal(r.lines.analyzed, 5);
  assert.equal(r.lines.filteredOut, 126);
  const h = await analyze({ files: [FIXTURE], from: '2026-12-16 14:00', to: '2026-12-16 14:59:59' });
  assert.equal(h.summary.requests, 25, 'only the brute-force burst falls in 14:00-14:59');
  assert.ok(h.hours.hourOfDay.every((x, i) => i === 14 || x.count === 0));
});

test('an explicit format that does not fit leaves lines unparsed', async () => {
  const r = await analyze({ files: [FIXTURE], format: 'main', showUnparsed: true });
  assert.equal(r.lines.parsed, 0);
  assert.equal(r.unparsedSamples.length, 5);
});

test('a large synthetic log streams with flat state', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-big-'));
  const file = path.join(dir, 'big.log.gz');
  const lines = [];
  for (let i = 0; i < 300000; i++) {
    lines.push(line({ ip: `10.0.${(i >> 8) & 255}.${i & 255}`, url: `/item/${i % 500}`, status: i % 50 === 0 ? 500 : 200 }));
  }
  fs.writeFileSync(file, zlib.gzipSync(lines.join('\n') + '\n'));
  const r = await analyze({ files: [file], top: 3 });
  assert.equal(r.summary.requests, 300000);
  assert.equal(r.statusClasses.find((c) => c.class === '5xx').count, 6000);
  assert.equal(r.topUrls.length, 3);
});
