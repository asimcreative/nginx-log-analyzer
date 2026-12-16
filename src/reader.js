// Streams lines from files, gzip files or stdin without loading them in memory.

import fs from 'node:fs';
import zlib from 'node:zlib';
import { StringDecoder } from 'node:string_decoder';

// A single log line longer than this is almost certainly not a log line
// (binary file, missing newlines). It is cut and emitted so memory stays flat.
export const MAX_LINE = 1024 * 1024;

async function* bytesOf(src) {
  const raw = src === '-' ? process.stdin : fs.createReadStream(src, { highWaterMark: 256 * 1024 });
  yield* raw;
}

/**
 * Yields Buffers from a source, transparently gunzipping when the first
 * bytes are the gzip magic number (so rotated "access.log.2.gz" and
 * "zcat"-less stdin both work, whatever the file is called).
 */
export async function* openChunks(src) {
  const it = bytesOf(src);
  const first = await it.next();
  if (first.done) return;
  const head = first.value;
  if (head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b) {
    const gunzip = zlib.createGunzip();
    // Feed the gunzip from the same iterator; errors surface in the for-await below.
    (async () => {
      try {
        if (!gunzip.write(head)) await new Promise((r) => gunzip.once('drain', r));
        for (;;) {
          const n = await it.next();
          if (n.done) break;
          if (!gunzip.write(n.value)) await new Promise((r) => gunzip.once('drain', r));
        }
        gunzip.end();
      } catch (err) {
        gunzip.destroy(err);
      }
    })();
    yield* gunzip;
    return;
  }
  yield head;
  for (;;) {
    const n = await it.next();
    if (n.done) return;
    yield n.value;
  }
}

/** Splits a stream of Buffers into lines (LF or CRLF), decoding UTF-8. */
export async function* splitLines(chunks) {
  const decoder = new StringDecoder('utf8');
  let buf = '';
  for await (const chunk of chunks) {
    buf += decoder.write(chunk);
    let start = 0;
    let idx;
    while ((idx = buf.indexOf('\n', start)) !== -1) {
      let end = idx;
      if (end > start && buf.charCodeAt(end - 1) === 13) end--;
      yield buf.slice(start, end);
      start = idx + 1;
    }
    buf = start === 0 ? buf : buf.slice(start);
    while (buf.length > MAX_LINE) {
      yield buf.slice(0, MAX_LINE);
      buf = buf.slice(MAX_LINE);
    }
  }
  buf += decoder.end();
  if (buf.length > 0) yield buf.endsWith('\r') ? buf.slice(0, -1) : buf;
}

/** Lines of one source ("-" for stdin). */
export function readLines(src) {
  return splitLines(openChunks(src));
}
