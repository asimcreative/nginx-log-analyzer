import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze } from '../src/run.js';
import { render, formatBytes, formatSeconds, formatTime, bar, truncate } from '../src/render.js';

const FIXTURE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'access.log');
const report = await analyze({ files: [FIXTURE], top: 5 });

test('formatters', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1536), '1.50 KB');
  assert.equal(formatBytes(1048576 * 20), '20.0 MB');
  assert.equal(formatBytes(1048576 - 1), '1.00 MB');
  assert.equal(formatBytes(1048576 - 103), '1023.9 KB');
  assert.equal(formatSeconds(0.0421), '42 ms');
  assert.equal(formatSeconds(8.5), '8.50 s');
  assert.equal(formatTime({ wall: Date.UTC(2026, 11, 16, 9, 5, 1), tz: '+0500' }), '2026-12-16 09:05:01 +0500');
  assert.equal(bar(5, 10, 10), '#####');
  assert.equal(bar(1, 1000, 10), '#', 'non-zero values always get one mark');
  assert.equal(bar(0, 10, 10), '');
  assert.equal(truncate('abcdefghij', 8), 'abcde...');
});

test('table output contains every section', () => {
  const out = render(report, 'table', {});
  for (const title of ['== Summary ==', '== Status codes ==', '== Top URLs ==', '== Top IPs ==', '== User agents ==',
    '== 4xx hotspots ==', '== 5xx hotspots ==', '== Requests per hour of day (server time) ==', '== Bandwidth ==',
    '== Request time ==', '== Suspicious patterns (heuristics) ==']) {
    assert.ok(out.includes(title), title);
  }
  assert.match(out, /14:00 +25 +#{50}/, 'the busiest hour gets the full bar');
  assert.match(out, /25 +192\.0\.2\.66 +\/wp-login\.php/);
});

test('sections can be selected and the timeline histogram used', () => {
  const out = render(report, 'table', { sections: ['hours'], histogram: 'timeline' });
  assert.ok(!out.includes('== Summary =='));
  assert.match(out, /2026-12-16 14:00 +25 +#+/);
});

test('markdown output is valid table syntax and escapes pipes', () => {
  const r = structuredClone(report);
  r.topUrls[0].url = '/a|b';
  const md = render(r, 'markdown', {});
  assert.ok(md.startsWith('# Access log report\n'));
  assert.ok(md.includes('## Top URLs'));
  assert.ok(md.includes('| --- | --- |') || md.includes('| ---: |'));
  assert.ok(md.includes('/a\\|b'));
  assert.ok(md.includes('```text'));
});

test('json output parses and honours sections', () => {
  const all = JSON.parse(render(report, 'json', {}));
  assert.equal(all.summary.requests, 131);
  assert.equal(all.suspicious.bruteForce.ips[0].ip, '192.0.2.66');
  const some = JSON.parse(render(report, 'json', { sections: ['status'] }));
  assert.ok(some.statusCodes);
  assert.equal(some.topUrls, undefined);
  assert.ok(some.lines, 'line accounting is always included');
});
