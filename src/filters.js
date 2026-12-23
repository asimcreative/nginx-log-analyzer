// Entry filters built from CLI options. Each filter is a predicate; an entry
// is kept only when every predicate returns true.

import { parseUserDate } from './parse.js';
import { classifyAgent } from './agents.js';

const DAY = 24 * 60 * 60 * 1000;

/**
 * Parses a status filter such as "404", "5xx", "500-504" or "2xx,301,404".
 * Returns a predicate on the numeric status.
 */
export function parseStatusFilter(spec) {
  const tests = [];
  for (const raw of String(spec).split(',')) {
    const part = raw.trim().toLowerCase();
    if (part === '') continue;
    let m;
    if ((m = /^([1-5])xx$/.exec(part))) {
      const c = Number(m[1]);
      tests.push((s) => Math.floor(s / 100) === c);
    } else if ((m = /^(\d{3})-(\d{3})$/.exec(part))) {
      const lo = Number(m[1]);
      const hi = Number(m[2]);
      if (lo > hi) throw new Error(`invalid status range: ${raw}`);
      tests.push((s) => s >= lo && s <= hi);
    } else if (/^\d{3}$/.test(part)) {
      const v = Number(part);
      tests.push((s) => s === v);
    } else {
      throw new Error(`invalid status filter: ${JSON.stringify(raw)} (use e.g. 404, 5xx, 500-504)`);
    }
  }
  if (tests.length === 0) throw new Error('empty status filter');
  return (status) => status !== null && tests.some((t) => t(status));
}

function timeValue(e, absolute) {
  return absolute ? e.ts : e.wall;
}

/**
 * Builds a single predicate from options:
 * from, to, status, path (prefix), pathRegex, method, ip, excludeBots.
 */
export function buildFilter(opts = {}) {
  const preds = [];

  const fromDate = opts.from ? parseUserDate(opts.from) : null;
  const toDate = opts.to ? parseUserDate(opts.to) : null;
  if (opts.from && !fromDate) throw new Error(`invalid --from date: ${JSON.stringify(opts.from)}`);
  if (opts.to && !toDate) throw new Error(`invalid --to date: ${JSON.stringify(opts.to)}`);
  // Only comparable when both are zone-less or both carry a zone.
  if (fromDate && toDate && fromDate.absolute === toDate.absolute) {
    const end = toDate.dateOnly ? toDate.ms + DAY - 1 : toDate.ms;
    if (fromDate.ms > end) throw new Error(`invalid range: --from ${JSON.stringify(opts.from)} is later than --to ${JSON.stringify(opts.to)}`);
  }

  if (opts.from) {
    const d = fromDate;
    preds.push((e) => e.ts !== null && timeValue(e, d.absolute) >= d.ms);
  }
  if (opts.to) {
    const d = toDate;
    // A bare date means "up to the end of that day".
    if (d.dateOnly) preds.push((e) => e.ts !== null && e.wall < d.ms + DAY);
    else preds.push((e) => e.ts !== null && timeValue(e, d.absolute) <= d.ms);
  }
  if (opts.status) {
    const ok = parseStatusFilter(opts.status);
    preds.push((e) => ok(e.status));
  }
  if (opts.path) {
    const prefixes = [].concat(opts.path);
    preds.push((e) => prefixes.some((p) => e.path.startsWith(p)));
  }
  if (opts.pathRegex) {
    let re;
    try {
      re = new RegExp(opts.pathRegex);
    } catch (err) {
      throw new Error(`invalid --path-regex: ${err.message}`);
    }
    preds.push((e) => re.test(e.target));
  }
  if (opts.method) {
    const set = new Set(String(opts.method).toUpperCase().split(',').map((s) => s.trim()).filter(Boolean));
    preds.push((e) => set.has(e.method));
  }
  if (opts.ip) {
    const set = new Set(String(opts.ip).split(',').map((s) => s.trim()).filter(Boolean));
    preds.push((e) => set.has(e.ip));
  }
  if (opts.excludeBots) {
    const cache = new Map();
    preds.push((e) => {
      let kind = cache.get(e.ua);
      if (kind === undefined) {
        kind = classifyAgent(e.ua).kind;
        if (cache.size > 20000) cache.clear();
        cache.set(e.ua, kind);
      }
      return kind === 'browser';
    });
  }

  if (preds.length === 0) return null;
  return (e) => {
    for (const p of preds) if (!p(e)) return false;
    return true;
  };
}
