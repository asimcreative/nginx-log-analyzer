// Turns a regex match into a normalised entry object.

import { compileFormat, AUTO_ORDER } from './format.js';

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function offsetMinutes(sign, hh, mm) {
  const v = Number(hh) * 60 + Number(mm || 0);
  return sign === '-' ? -v : v;
}

/**
 * Parses nginx $time_local / Apache %t: "16/Dec/2026:10:15:32 +0500".
 * Returns { ts, wall, tz } where `ts` is absolute epoch ms, `wall` is the
 * server's wall clock expressed as if it were UTC (used for hour buckets and
 * zone-less filters) and `tz` the original offset text. Null when invalid.
 */
export function parseTimeLocal(s) {
  const m = /^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?: ([+-])(\d{2}):?(\d{2}))?$/.exec(s);
  if (!m || MONTHS[m[2]] === undefined) return null;
  const wall = Date.UTC(+m[3], MONTHS[m[2]], +m[1], +m[4], +m[5], +m[6]);
  const off = m[7] ? offsetMinutes(m[7], m[8], m[9]) : 0;
  return { ts: wall - off * 60000, wall, tz: m[7] ? `${m[7]}${m[8]}${m[9]}` : '+0000' };
}

/** Parses $time_iso8601: "2026-12-16T10:15:32+05:00". */
export function parseIso(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):?(\d{2}))?$/.exec(s);
  if (!m) return null;
  const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  const off = m[8] ? offsetMinutes(m[8], m[9], m[10]) : 0;
  return { ts: wall - off * 60000, wall, tz: m[8] ? `${m[8]}${m[9]}${m[10]}` : '+0000' };
}

function toInt(v) {
  if (v === undefined || v === '' || v === '-') return null;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : null;
}

// $upstream_response_time can be "0.120, 0.300" when nginx retried upstreams.
function toSeconds(v) {
  if (v === undefined || v === '' || v === '-') return null;
  let total = 0;
  let any = false;
  for (const part of String(v).split(/[,:]\s*/)) {
    const n = Number.parseFloat(part);
    if (Number.isFinite(n)) { total += n; any = true; }
  }
  return any ? total : null;
}

/** Splits "GET /path?q=1 HTTP/1.1" into its parts. Garbage stays visible. */
export function splitRequest(req) {
  if (req === undefined || req === null) return { method: '-', target: '-', protocol: '' };
  const m = /^([A-Z][A-Z0-9_-]{0,19}) (\S+)(?: (\S+))?$/.exec(req);
  if (!m) {
    // TLS handshakes on port 80, empty requests ("-"), binary junk...
    return { method: '-', target: req === '' ? '-' : req.slice(0, 200), protocol: '' };
  }
  return { method: m[1], target: m[2], protocol: m[3] || '' };
}

/**
 * Joins $uri with nginx's $args / $query_string ("a=1", or "-" when there is
 * none) or Apache's %q ("?a=1", or empty).
 */
function withQuery(uri, query) {
  if (!query || query === '-') return uri;
  return uri + (query.startsWith('?') ? query : `?${query}`);
}

/**
 * Builds a line parser for a compiled format. The returned function gives
 * an entry object or null when the line does not match.
 */
export function makeParser(compiled) {
  const { regex } = compiled;
  // Busy logs write many lines per second: remember the last timestamp.
  let lastTimeText = null;
  let lastTime = null;
  return function parse(line) {
    const m = regex.exec(line);
    if (!m) return null;
    const g = m.groups;

    let time = null;
    const timeText = g.time_local !== undefined ? g.time_local : g.time_iso8601;
    if (timeText !== undefined) {
      if (timeText === lastTimeText) time = lastTime;
      else {
        time = g.time_local !== undefined ? parseTimeLocal(timeText) : parseIso(timeText);
        lastTimeText = timeText;
        lastTime = time;
      }
    }

    let method;
    let target;
    let protocol;
    if (g.request !== undefined) {
      ({ method, target, protocol } = splitRequest(g.request));
    } else {
      method = g.request_method || '-';
      target = g.request_uri || (g.uri !== undefined ? withQuery(g.uri, g.query_string ?? g.args) : '-');
      protocol = g.server_protocol || '';
    }
    const q = target.indexOf('?');
    const path = q === -1 ? target : target.slice(0, q);

    let requestTime = null;
    if (g.request_time !== undefined) requestTime = toSeconds(g.request_time);
    else if (g.request_time_ms !== undefined) {
      const ms = toInt(g.request_time_ms);
      requestTime = ms === null ? null : ms / 1000;
    } else if (g.request_time_us !== undefined) {
      const us = toInt(g.request_time_us);
      requestTime = us === null ? null : us / 1e6;
    }
    if (requestTime === null && g.upstream_response_time !== undefined) {
      requestTime = toSeconds(g.upstream_response_time);
    }

    const status = toInt(g.status);
    const bytes = toInt(g.body_bytes_sent !== undefined ? g.body_bytes_sent : g.bytes_sent) || 0;

    return {
      ip: g.remote_addr || g.http_x_real_ip || '-',
      user: g.remote_user && g.remote_user !== '-' ? g.remote_user : null,
      ts: time ? time.ts : null,
      wall: time ? time.wall : null,
      tz: time ? time.tz : null,
      method,
      target,
      path,
      protocol,
      status,
      bytes,
      referer: g.http_referer && g.http_referer !== '-' ? g.http_referer : null,
      ua: g.http_user_agent && g.http_user_agent !== '-' ? g.http_user_agent : '-',
      host: g.host || g.server_name || null,
      requestTime,
      upstreamTime: g.upstream_response_time !== undefined ? toSeconds(g.upstream_response_time) : null,
    };
  };
}

/**
 * Picks the preset that matches most of the sample lines.
 * Returns the compiled format, or null when nothing matches at all.
 */
export function detectFormat(sampleLines) {
  const lines = sampleLines.filter((l) => l.trim() !== '');
  if (lines.length === 0) return null;
  let best = null;
  let bestHits = 0;
  for (const name of AUTO_ORDER) {
    const compiled = compileFormat(name);
    const hits = lines.reduce((n, l) => n + (compiled.regex.test(l) ? 1 : 0), 0);
    // A more specific preset wins as long as it matches at least as well
    // as anything less specific (AUTO_ORDER is most specific first).
    if (hits > bestHits) {
      best = compiled;
      bestHits = hits;
    }
  }
  return best;
}

/** True when the calendar date and time exist (Date.UTC rolls 31 February over to March). */
function isRealTime(y, mon, d, h = 0, min = 0, sec = 0) {
  const date = new Date(Date.UTC(y, mon - 1, d));
  if (date.getUTCMonth() !== mon - 1 || date.getUTCDate() !== d) return false;
  if (h === 24) return min === 0 && sec === 0; // ISO 8601 end of day
  return h < 24 && min < 60 && sec < 60;
}

/**
 * Parses a user supplied date for --from / --to.
 * "2026-12-16", "2026-12-16 10:00", "2026-12-16T10:00:00+05:00", "16/Dec/2026:10:00:00 +0500".
 * Returns { ms, absolute, dateOnly }. Without a zone the value is compared
 * against the log's own wall clock, which is what people usually mean.
 */
export function parseUserDate(s) {
  if (typeof s !== 'string' || s.trim() === '') return null;
  const v = s.trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (m) {
    if (!isRealTime(+m[1], +m[2], +m[3])) return null;
    return { ms: Date.UTC(+m[1], +m[2] - 1, +m[3]), absolute: false, dateOnly: true };
  }
  m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2})?$/.exec(v);
  if (m) {
    if (!isRealTime(+m[1], +m[2], +m[3], +m[4], +m[5], +(m[6] || 0))) return null;
    const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
    if (!m[7]) return { ms: wall, absolute: false, dateOnly: false };
    if (m[7] === 'Z') return { ms: wall, absolute: true, dateOnly: false };
    const z = /^([+-])(\d{2}):?(\d{2})$/.exec(m[7]);
    return { ms: wall - offsetMinutes(z[1], z[2], z[3]) * 60000, absolute: true, dateOnly: false };
  }
  const t = parseTimeLocal(v);
  if (t) return { ms: t.ts, absolute: true, dateOnly: false };
  return null;
}
