import { compileFormat } from '../src/format.js';
import { makeParser } from '../src/parse.js';

const parse = makeParser(compileFormat('combined-timed'));

/** Builds a combined-timed log line from a few fields. */
export function line({
  ip = '198.51.100.10',
  time = '16/Dec/2026:10:00:00 +0500',
  method = 'GET',
  url = '/',
  status = 200,
  bytes = 100,
  referer = '-',
  ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0',
  rt = '0.010',
} = {}) {
  return `${ip} - - [${time}] "${method} ${url} HTTP/1.1" ${status} ${bytes} "${referer}" "${ua}" ${rt}`;
}

/** Parsed entry for the same fields. */
export function entry(fields) {
  return parse(line(fields));
}
