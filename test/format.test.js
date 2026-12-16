import test from 'node:test';
import assert from 'node:assert/strict';
import { compileFormat, apacheToNginx, isApacheFormat, tokenize, PRESETS } from '../src/format.js';

const LINE =
  '203.0.113.7 - - [16/Dec/2026:10:15:32 +0500] "GET /blog/post-1?ref=x HTTP/1.1" 200 5120 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"';

test('tokenize splits literals and variables, including ${var}', () => {
  const t = tokenize('$a [${b}] "$c"');
  assert.deepEqual(t.map((x) => x.type), ['var', 'lit', 'var', 'lit', 'var', 'lit']);
  assert.equal(t[2].name, 'b');
});

test('combined preset captures every field', () => {
  const { regex, fields } = compileFormat('combined');
  const m = regex.exec(LINE);
  assert.ok(m);
  assert.deepEqual(fields, [
    'remote_addr', 'remote_user', 'time_local', 'request', 'status',
    'body_bytes_sent', 'http_referer', 'http_user_agent',
  ]);
  assert.equal(m.groups.remote_addr, '203.0.113.7');
  assert.equal(m.groups.time_local, '16/Dec/2026:10:15:32 +0500');
  assert.equal(m.groups.request, 'GET /blog/post-1?ref=x HTTP/1.1');
  assert.equal(m.groups.status, '200');
  assert.equal(m.groups.http_user_agent, 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0');
});

test('quoted fields keep escaped quotes from nginx and Apache', () => {
  const { regex } = compileFormat('combined');
  const nginx = LINE.replace('"Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"', '"bad \\x22agent\\x22"');
  assert.equal(regex.exec(nginx).groups.http_user_agent, 'bad \\x22agent\\x22');
  const apache = LINE.replace('"Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"', '"say \\"hi\\""');
  assert.equal(regex.exec(apache).groups.http_user_agent, 'say \\"hi\\"');
});

test('combined-timed reads the trailing request time', () => {
  const { regex } = compileFormat('combined-timed');
  const m = regex.exec(LINE + ' 0.250');
  assert.equal(m.groups.request_time, '0.250');
  assert.equal(regex.exec(LINE), null, 'a line without the time does not match');
});

test('custom nginx format with a different field order', () => {
  const { regex } = compileFormat('$time_iso8601|$remote_addr|$status|$request_time|"$request"');
  const m = regex.exec('2026-12-16T10:00:00+05:00|198.51.100.4|502|1.004|"POST /api/pay HTTP/2.0"');
  assert.equal(m.groups.status, '502');
  assert.equal(m.groups.request_time, '1.004');
  assert.equal(m.groups.request, 'POST /api/pay HTTP/2.0');
});

test('Apache LogFormat strings are detected and translated', () => {
  const fmt = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D';
  assert.ok(isApacheFormat(fmt));
  assert.ok(!isApacheFormat(PRESETS.combined));
  assert.equal(
    apacheToNginx(fmt),
    '$remote_addr $remote_ident $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time_us',
  );
  const { regex, name } = compileFormat(fmt);
  assert.equal(name, 'apache-custom');
  const m = regex.exec(LINE.replace('203.0.113.7 - -', '203.0.113.7 - alice') + ' 125000');
  assert.equal(m.groups.remote_user, 'alice');
  assert.equal(m.groups.request_time_us, '125000');
});

test('a format without variables is rejected', () => {
  assert.throws(() => compileFormat('just text'), /no variables/);
});
