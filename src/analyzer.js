// Aggregates parsed entries into report data. Everything is counted in a
// single pass with bounded state per distinct key, so the input can be any size.

import { classifyAgent } from './agents.js';

const AGENT_CACHE_MAX = 20000;

export function inc(map, key, by = 1) {
  map.set(key, (map.get(key) || 0) + by);
}

/** Top N of a Map<string, number>, highest first, ties broken by key. */
export function topN(map, n) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, n);
}

export function statusClass(status) {
  if (status === null || status === undefined) return 'other';
  const c = Math.floor(status / 100);
  return c >= 1 && c <= 5 ? `${c}xx` : 'other';
}

export class Analyzer {
  constructor(options = {}) {
    this.top = options.top || 10;
    this.keepQuery = Boolean(options.keepQuery);

    this.requests = 0;
    this.bytes = 0;
    this.first = null; // entry with the earliest timestamp
    this.last = null;

    this.statuses = new Map();
    this.classes = new Map([['1xx', 0], ['2xx', 0], ['3xx', 0], ['4xx', 0], ['5xx', 0], ['other', 0]]);
    this.methods = new Map();
    this.urls = new Map();
    this.urlBytes = new Map();
    this.ips = new Map();
    this.ipBytes = new Map();
    this.agents = new Map();
    this.agentKinds = new Map([['browser', 0], ['bot', 0], ['empty', 0]]);
    this.bots = new Map();
    this.browsers = new Map();
    this.agentCache = new Map();
  }

  classify(ua) {
    let c = this.agentCache.get(ua);
    if (c === undefined) {
      c = classifyAgent(ua);
      if (this.agentCache.size >= AGENT_CACHE_MAX) this.agentCache.clear();
      this.agentCache.set(ua, c);
    }
    return c;
  }

  urlKey(e) {
    return this.keepQuery ? e.target : e.path;
  }

  add(e) {
    this.requests++;
    this.bytes += e.bytes;

    if (e.ts !== null) {
      if (this.first === null || e.ts < this.first.ts) this.first = { ts: e.ts, wall: e.wall, tz: e.tz };
      if (this.last === null || e.ts > this.last.ts) this.last = { ts: e.ts, wall: e.wall, tz: e.tz };
    }

    inc(this.statuses, e.status === null ? '-' : String(e.status));
    inc(this.classes, statusClass(e.status));
    inc(this.methods, e.method);

    const url = this.urlKey(e);
    inc(this.urls, url);
    inc(this.urlBytes, url, e.bytes);
    inc(this.ips, e.ip);
    inc(this.ipBytes, e.ip, e.bytes);

    inc(this.agents, e.ua);
    const agent = this.classify(e.ua);
    inc(this.agentKinds, agent.kind);
    if (agent.kind === 'bot') inc(this.bots, agent.name);
    else if (agent.kind === 'browser') inc(this.browsers, agent.name);
  }

  result() {
    const n = this.top;
    const pct = (v) => (this.requests === 0 ? 0 : (v * 100) / this.requests);
    return {
      summary: {
        requests: this.requests,
        uniqueIps: this.ips.size,
        uniqueUrls: this.urls.size,
        bytes: this.bytes,
        first: this.first,
        last: this.last,
      },
      statusClasses: [...this.classes.entries()]
        .filter(([k, v]) => v > 0 || k !== 'other')
        .map(([cls, count]) => ({ class: cls, count, percent: pct(count) })),
      statusCodes: topN(this.statuses, 1000).map(([code, count]) => ({ code, count, percent: pct(count) })),
      methods: topN(this.methods, n).map(([method, count]) => ({ method, count, percent: pct(count) })),
      topUrls: topN(this.urls, n).map(([url, count]) => ({ url, count, percent: pct(count), bytes: this.urlBytes.get(url) })),
      topIps: topN(this.ips, n).map(([ip, count]) => ({ ip, count, percent: pct(count), bytes: this.ipBytes.get(ip) })),
      agents: {
        kinds: [...this.agentKinds.entries()].map(([kind, count]) => ({ kind, count, percent: pct(count) })),
        top: topN(this.agents, n).map(([agent, count]) => ({ agent, count, percent: pct(count), ...this.classify(agent) })),
        bots: topN(this.bots, n).map(([name, count]) => ({ name, count, percent: pct(count) })),
        browsers: topN(this.browsers, n).map(([name, count]) => ({ name, count, percent: pct(count) })),
      },
      bandwidth: {
        total: this.bytes,
        averagePerRequest: this.requests === 0 ? 0 : Math.round(this.bytes / this.requests),
        topUrls: topN(this.urlBytes, n).map(([url, bytes]) => ({ url, bytes, requests: this.urls.get(url) })),
        topIps: topN(this.ipBytes, n).map(([ip, bytes]) => ({ ip, bytes, requests: this.ips.get(ip) })),
      },
    };
  }
}
