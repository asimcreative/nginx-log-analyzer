import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'nginx-log-analyzer.js');
const FIXTURE = path.join(ROOT, 'test', 'fixtures', 'access.log');

function run(args, input) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', input });
}

test('--help and --version', () => {
  const h = run(['--help']);
  assert.equal(h.status, 0);
  assert.match(h.stdout, /Usage:/);
  const v = run(['--version']);
  assert.equal(v.stdout.trim(), JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
});

test('default table report on the fixture', () => {
  const r = run([FIXTURE]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /== Top URLs ==/);
  assert.equal(r.stderr, '');
});

test('json output to stdout', () => {
  const r = run(['-o', 'json', '-n', '3', FIXTURE]);
  assert.equal(r.status, 0);
  const j = JSON.parse(r.stdout);
  assert.equal(j.topUrls.length, 3);
  assert.equal(j.lines.unparsed, 1);
});

test('reads gzip from stdin with -', () => {
  const r = run(['-o', 'json', '--sections', 'summary', '-'], zlib.gzipSync(fs.readFileSync(FIXTURE)));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).summary.requests, 131);
});

test('usage errors exit 2', () => {
  for (const args of [['--output', 'xml', FIXTURE], ['--top', '0', FIXTURE], ['--bogus', FIXTURE], ['--status', 'abc', FIXTURE], ['--sections', 'nope', FIXTURE], ['--from', '2026-12-20', '--to', '2026-12-10', FIXTURE]]) {
    const r = run(args);
    assert.equal(r.status, 2, args.join(' '));
    assert.match(r.stderr, /nginx-log-analyzer: /);
  }
});

test('missing files exit 1 with a short message', () => {
  const r = run([path.join(os.tmpdir(), 'nla-missing.log')]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /cannot open/);
});

test('a log that matches no format exits 1 and explains how to fix it', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-cli-'));
  const f = path.join(dir, 'weird.log');
  fs.writeFileSync(f, 'a|b|c\nd|e|f\n');
  const r = run([f]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /none of the 2 lines matched/);
});

test('custom format via --format', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-cli-'));
  const f = path.join(dir, 'pipe.log');
  fs.writeFileSync(f, '2026-12-16T10:00:00+05:00|192.0.2.1|GET /x HTTP/1.1|503|0.500\n2026-12-16T10:01:00+05:00|192.0.2.2|GET /y HTTP/1.1|200|0.020\n');
  const r = run(['-f', '$time_iso8601|$remote_addr|$request|$status|$request_time', '-o', 'json', f]);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.summary.requests, 2);
  assert.equal(j.timing.max, 0.5);
});

test('alert thresholds exit 3 and say why on stderr', () => {
  const ok = run(['--fail-5xx-rate', '10', '--sections', 'summary', FIXTURE]);
  assert.equal(ok.status, 0);
  const high = run(['--fail-5xx-rate', '1', '--sections', 'summary', FIXTURE]);
  assert.equal(high.status, 3);
  assert.match(high.stderr, /5xx rate 3\.82% is above 1%/);
  const sus = run(['--fail-on-suspicious', '--sections', 'summary', FIXTURE]);
  assert.equal(sus.status, 3);
  assert.match(sus.stderr, /suspicious/);
});

test('markdown output with filters', () => {
  const r = run(['-o', 'markdown', '--status', '4xx', '--sections', 'summary,errors', FIXTURE]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^# Access log report/);
  assert.match(r.stdout, /\| Requests analysed \| 11 \|/);
});

test('Apache LogFormat with %D microseconds', () => {
  const fmt = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D';
  const r = run(['-f', fmt, '-o', 'json', path.join(ROOT, 'test', 'fixtures', 'apache-timed.log')]);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.format.name, 'apache-custom');
  assert.equal(j.lines.parsed, 5);
  assert.equal(j.timing.max, 3.2);
  assert.equal(j.timing.slowestRequests[0].url, '/admin/save.php');
  assert.equal(j.statusCodes.find((s) => s.code === '304').count, 1);
  assert.equal(j.suspicious.probes.requests, 1);
  assert.equal(j.suspicious.scannerAgents.tools[0].label, 'Nmap');
});
