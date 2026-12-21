import test from 'node:test';
import assert from 'node:assert/strict';
import { compileFormat } from '../src/format.js';
import { makeParser, parseTimeLocal, parseIso, splitRequest, detectFormat, parseUserDate } from '../src/parse.js';

const LINE =
  '203.0.113.7 - - [16/Dec/2026:10:15:32 +0500] "GET /blog/post-1?ref=x HTTP/1.1" 200 5120 "https://example.com/" "Mozilla/5.0 Firefox/133.0"';

test('parseTimeLocal handles offsets and keeps the wall clock', () => {
  const t = parseTimeLocal('16/Dec/2026:10:15:32 +0500');
  assert.equal(new Date(t.ts).toISOString(), '2026-12-16T05:15:32.000Z');
  assert.equal(new Date(t.wall).toISOString(), '2026-12-16T10:15:32.000Z');
  assert.equal(t.tz, '+0500');
  assert.equal(new Date(parseTimeLocal('01/Jan/2027:00:00:00 -0330').ts).toISOString(), '2027-01-01T03:30:00.000Z');
  assert.equal(parseTimeLocal('16/Foo/2026:10:15:32 +0500'), null);
  assert.equal(parseTimeLocal('garbage'), null);
});

test('parseIso handles Z, offsets and missing zone', () => {
  assert.equal(new Date(parseIso('2026-12-16T10:15:32+05:00').ts).toISOString(), '2026-12-16T05:15:32.000Z');
  assert.equal(new Date(parseIso('2026-12-16T10:15:32Z').ts).toISOString(), '2026-12-16T10:15:32.000Z');
  assert.equal(parseIso('16-12-2026'), null);
});

test('splitRequest copes with junk requests', () => {
  assert.deepEqual(splitRequest('GET /a?b=1 HTTP/1.1'), { method: 'GET', target: '/a?b=1', protocol: 'HTTP/1.1' });
  assert.deepEqual(splitRequest('GET /'), { method: 'GET', target: '/', protocol: '' });
  assert.equal(splitRequest('-').method, '-');
  assert.equal(splitRequest('\\x16\\x03\\x01\\x00').target, '\\x16\\x03\\x01\\x00');
  assert.equal(splitRequest('').target, '-');
});

test('makeParser builds a normalised entry', () => {
  const parse = makeParser(compileFormat('combined-timed'));
  const e = parse(LINE + ' 1.250');
  assert.equal(e.ip, '203.0.113.7');
  assert.equal(e.method, 'GET');
  assert.equal(e.target, '/blog/post-1?ref=x');
  assert.equal(e.path, '/blog/post-1');
  assert.equal(e.status, 200);
  assert.equal(e.bytes, 5120);
  assert.equal(e.referer, 'https://example.com/');
  assert.equal(e.requestTime, 1.25);
  assert.equal(e.user, null);
  assert.equal(parse('not a log line'), null);
});

test('dash byte counts become 0 and upstream retries are summed', () => {
  const parse = makeParser(compileFormat('combined-upstream'));
  const e = parse(LINE.replace(' 5120 ', ' - ') + ' - 0.100, 0.250');
  assert.equal(e.bytes, 0);
  assert.equal(e.upstreamTime, 0.35);
  assert.equal(e.requestTime, 0.35, 'falls back to upstream time when request_time is -');
});

test('microsecond request time from Apache %D', () => {
  const parse = makeParser(compileFormat('%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D'));
  const e = parse(LINE + ' 2500000');
  assert.equal(e.requestTime, 2.5);
});

test('millisecond request time from Apache %{ms}T, and "-" means unknown, not 0', () => {
  const parse = makeParser(compileFormat('%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %{ms}T'));
  assert.equal(parse(LINE + ' 1250').requestTime, 1.25);
  assert.equal(parse(LINE + ' -').requestTime, null);
});

test('detectFormat prefers the most specific matching preset', () => {
  assert.equal(detectFormat([LINE, LINE]).name, 'combined');
  assert.equal(detectFormat([LINE + ' 0.010', LINE + ' 0.020']).name, 'combined-timed');
  assert.equal(detectFormat([LINE + ' "10.0.0.1"']).name, 'main');
  assert.equal(detectFormat(['203.0.113.7 - - [16/Dec/2026:10:15:32 +0500] "GET / HTTP/1.1" 200 12']).name, 'common');
  assert.equal(detectFormat(['hello', 'world']), null);
});

test('parseUserDate understands dates, local times and zones', () => {
  assert.deepEqual(parseUserDate('2026-12-16'), { ms: Date.UTC(2026, 11, 16), absolute: false, dateOnly: true });
  assert.equal(parseUserDate('2026-12-16 10:30').ms, Date.UTC(2026, 11, 16, 10, 30));
  assert.equal(parseUserDate('2026-12-16T10:30:00+05:00').ms, Date.UTC(2026, 11, 16, 5, 30));
  assert.equal(parseUserDate('2026-12-16T10:30:00Z').absolute, true);
  assert.equal(parseUserDate('yesterday'), null);
});

test('parseUserDate rejects dates and times that do not exist', () => {
  for (const s of ['2026-13-01', '2026-00-10', '2026-02-29', '2026-04-31', '2026-12-16 25:00', '2026-12-16 24:01', '2026-12-16 10:60', '2026-12-16T10:15:75Z']) {
    assert.equal(parseUserDate(s), null, s);
  }
  assert.equal(parseUserDate('2028-02-29').ms, Date.UTC(2028, 1, 29));
  assert.equal(parseUserDate('2026-12-16 24:00').ms, Date.UTC(2026, 11, 17));
});

test('a custom format with $uri and $args keeps the query string', () => {
  for (const name of ['$args', '$query_string']) {
    const parse = makeParser(compileFormat(`$remote_addr [$time_local] $request_method $uri ${name} $status`));
    const withQuery = parse('203.0.113.7 [16/Dec/2026:10:15:32 +0500] GET /search q=shoes 200');
    assert.equal(withQuery.target, '/search?q=shoes', name);
    assert.equal(withQuery.path, '/search', name);
    // nginx writes "-" when the request has no query string.
    const without = parse('203.0.113.7 [16/Dec/2026:10:15:32 +0500] GET /about - 200');
    assert.equal(without.target, '/about', name);
  }
  // Apache's %q already starts with "?" and is empty when there is no query.
  const apache = makeParser(compileFormat('%h %t %m %U%q %>s'));
  assert.equal(apache('203.0.113.7 [16/Dec/2026:10:15:32 +0500] GET /search?q=shoes 200').target, '/search?q=shoes');
  assert.equal(apache('203.0.113.7 [16/Dec/2026:10:15:32 +0500] GET /about 200').target, '/about');
});
