import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { readLines, splitLines, MAX_LINE } from '../src/reader.js';

function tmp(name, data) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nla-reader-'));
  const file = path.join(dir, name);
  fs.writeFileSync(file, data);
  return file;
}

async function collect(gen) {
  const out = [];
  for await (const l of gen) out.push(l);
  return out;
}

test('reads LF and CRLF lines, with or without a final newline', async () => {
  assert.deepEqual(await collect(readLines(tmp('a.log', 'one\ntwo\r\nthree'))), ['one', 'two', 'three']);
  assert.deepEqual(await collect(readLines(tmp('b.log', 'one\n\ntwo\n'))), ['one', '', 'two']);
  assert.deepEqual(await collect(readLines(tmp('empty.log', ''))), []);
});

test('multi-byte characters split across chunks are decoded intact', async () => {
  const chunks = [Buffer.from([0x2f, 0xd8]), Buffer.from([0xa7, 0x0a])]; // "/ا\n"
  assert.deepEqual(await collect(splitLines(chunks)), ['/ا']);
});

test('gzip files are detected by magic bytes, not by name', async () => {
  const text = 'first line\nsecond line\n';
  const file = tmp('rotated.log.1', zlib.gzipSync(text));
  assert.deepEqual(await collect(readLines(file)), ['first line', 'second line']);
});

test('concatenated gzip members are read completely', async () => {
  const data = Buffer.concat([zlib.gzipSync('a\nb\n'), zlib.gzipSync('c\n')]);
  assert.deepEqual(await collect(readLines(tmp('multi.gz', data))), ['a', 'b', 'c']);
});

test('a corrupt gzip file raises an error', async () => {
  const good = zlib.gzipSync('x\n'.repeat(1000));
  const bad = Buffer.concat([good.subarray(0, 20), Buffer.alloc(40, 0xff)]);
  await assert.rejects(() => collect(readLines(tmp('bad.gz', bad))));
});

test('a missing file raises ENOENT', async () => {
  await assert.rejects(() => collect(readLines(path.join(os.tmpdir(), 'nla-does-not-exist.log'))), /ENOENT/);
});

test('large gzip input streams line by line', async () => {
  const line = '198.51.100.1 - - [16/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 1 "-" "t"\n';
  const n = 200000;
  const file = tmp('big.log.gz', zlib.gzipSync(line.repeat(n)));
  let count = 0;
  for await (const l of readLines(file)) if (l.length > 0) count++;
  assert.equal(count, n);
});

test('a runaway line without newlines is cut at MAX_LINE', async () => {
  const out = await collect(splitLines([Buffer.alloc(MAX_LINE + 10, 0x61), Buffer.from('\nok\n')]));
  assert.equal(out[0].length, MAX_LINE);
  assert.equal(out[1].length, 10);
  assert.equal(out[2], 'ok');
});
