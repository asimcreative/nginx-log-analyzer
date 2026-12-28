// Renders a report object as a plain text table, Markdown or JSON.

export const SECTIONS = ['summary', 'status', 'urls', 'ips', 'agents', 'errors', 'hours', 'bandwidth', 'slow', 'suspicious'];

export function formatNumber(n) {
  return Math.round(n).toLocaleString('en-US');
}

export function formatBytes(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  // 1023.96 KB would print as 1024.0 KB: move up to the next unit instead.
  if (i > 0 && i < units.length - 1 && Number(v.toFixed(v < 10 ? 2 : 1)) >= 1024) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(v < 10 ? 2 : 1)} ${units[i]}`;
}

export function formatPercent(p) {
  return `${p.toFixed(1)}%`;
}

export function formatSeconds(s) {
  if (s === null || s === undefined) return '-';
  if (s < 1) return `${Math.round(s * 1000)} ms`;
  return `${s.toFixed(s < 10 ? 2 : 1)} s`;
}

/** Server wall clock with the original offset, e.g. "2026-12-16 10:15:32 +0500". */
export function formatTime(t) {
  if (!t || t.wall === null || t.wall === undefined) return '-';
  return `${new Date(t.wall).toISOString().slice(0, 19).replace('T', ' ')} ${t.tz}`;
}

export function truncate(s, max) {
  const v = String(s);
  return v.length > max ? v.slice(0, max - 3) + '...' : v;
}

export function bar(value, maxValue, width = 40) {
  if (maxValue <= 0 || value <= 0) return '';
  return '#'.repeat(Math.max(1, Math.round((value / maxValue) * width)));
}

// ---------------------------------------------------------------- tables

function textTable(headers, rows, align) {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i]).length)));
  const fmt = (cells) =>
    cells
      .map((c, i) => (align[i] === 'r' ? String(c).padStart(widths[i]) : String(c).padEnd(widths[i])))
      .join('  ')
      .trimEnd();
  return [fmt(headers), widths.map((w) => '-'.repeat(w)).join('  '), ...rows.map(fmt)].join('\n');
}

function mdEscape(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/`/g, '\\`').replace(/\r?\n/g, ' ');
}

function mdTable(headers, rows, align) {
  const sep = align.map((a) => (a === 'r' ? '---:' : '---'));
  const line = (cells) => `| ${cells.map(mdEscape).join(' | ')} |`;
  return [line(headers), `| ${sep.join(' | ')} |`, ...rows.map(line)].join('\n');
}

// ---------------------------------------------------------------- sections
//
// Each section builder returns a list of blocks: { title } | { table } | { text } | { pre }.
// The text and Markdown renderers only differ in how they draw those blocks.

function summaryBlocks(r, width) {
  const s = r.summary;
  const rows = [
    ['Sources', r.sources.map((x) => `${x.file} (${x.format})`).join(', ')],
    ['Period', `${formatTime(s.first)}  ->  ${formatTime(s.last)}`],
    ['Lines read', formatNumber(r.lines.read)],
    ['Parsed', formatNumber(r.lines.parsed)],
    ['Unparsed', formatNumber(r.lines.unparsed)],
    ['Filtered out', formatNumber(r.lines.filteredOut)],
    ['Requests analysed', formatNumber(s.requests)],
    ['Unique IPs', formatNumber(s.uniqueIps)],
    ['Unique URLs', formatNumber(s.uniqueUrls)],
    ['Bandwidth', formatBytes(s.bytes)],
  ];
  if (r.timing) rows.push(['Median / p95 time', `${formatSeconds(r.timing.p50)} / ${formatSeconds(r.timing.p95)}`]);
  return [{ title: 'Summary' }, { table: { headers: ['Metric', 'Value'], rows: rows.map(([k, v]) => [k, truncate(v, width)]), align: ['l', 'l'] } }];
}

function statusBlocks(r) {
  const max = Math.max(0, ...r.statusClasses.map((c) => c.count));
  return [
    { title: 'Status codes' },
    {
      table: {
        headers: ['Class', 'Requests', 'Share', ''],
        rows: r.statusClasses.map((c) => [c.class, formatNumber(c.count), formatPercent(c.percent), bar(c.count, max, 30)]),
        align: ['l', 'r', 'r', 'l'],
      },
    },
    {
      table: {
        headers: ['Code', 'Requests', 'Share'],
        rows: r.statusCodes.map((c) => [c.code, formatNumber(c.count), formatPercent(c.percent)]),
        align: ['l', 'r', 'r'],
      },
    },
  ];
}

function urlBlocks(r, width) {
  return [
    { title: 'Top URLs' },
    {
      table: {
        headers: ['#', 'Requests', 'Share', 'Bytes', 'URL'],
        rows: r.topUrls.map((u, i) => [i + 1, formatNumber(u.count), formatPercent(u.percent), formatBytes(u.bytes), truncate(u.url, width)]),
        align: ['r', 'r', 'r', 'r', 'l'],
      },
    },
  ];
}

function ipBlocks(r) {
  return [
    { title: 'Top IPs' },
    {
      table: {
        headers: ['#', 'Requests', 'Share', 'Bytes', 'IP'],
        rows: r.topIps.map((u, i) => [i + 1, formatNumber(u.count), formatPercent(u.percent), formatBytes(u.bytes), u.ip]),
        align: ['r', 'r', 'r', 'r', 'l'],
      },
    },
  ];
}

function agentBlocks(r, width) {
  const a = r.agents;
  return [
    { title: 'User agents' },
    {
      text: a.kinds.map((k) => `${k.kind === 'bot' ? 'bots/scripts' : k.kind === 'empty' ? 'no agent' : 'browsers'}: ${formatNumber(k.count)} (${formatPercent(k.percent)})`).join('   '),
    },
    {
      table: {
        headers: ['#', 'Requests', 'Kind', 'User agent'],
        rows: a.top.map((u, i) => [i + 1, formatNumber(u.count), u.kind === 'bot' ? `bot: ${u.name}` : u.kind === 'empty' ? '-' : u.name, truncate(u.agent, width)]),
        align: ['r', 'r', 'l', 'l'],
      },
    },
    { title: 'Top bots and scripts', level: 3 },
    a.bots.length
      ? { table: { headers: ['Requests', 'Share', 'Bot'], rows: a.bots.map((b) => [formatNumber(b.count), formatPercent(b.percent), b.name]), align: ['r', 'r', 'l'] } }
      : { text: 'none' },
  ];
}

function hotspotTable(list, width) {
  if (list.length === 0) return { text: 'none' };
  return {
    table: {
      headers: ['Requests', 'Codes', 'URL'],
      rows: list.map((h) => [formatNumber(h.count), Object.entries(h.codes).map(([c, n]) => `${c}x${n}`).join(' '), truncate(h.url, width)]),
      align: ['r', 'l', 'l'],
    },
  };
}

function errorBlocks(r, width) {
  return [
    { title: '4xx hotspots' },
    hotspotTable(r.errors['4xx'], width),
    { title: '5xx hotspots' },
    hotspotTable(r.errors['5xx'], width),
  ];
}

function hourBlocks(r, mode) {
  const useTimeline = mode === 'timeline';
  const rows = useTimeline ? r.hours.timeline : r.hours.hourOfDay;
  const max = Math.max(0, ...rows.map((x) => x.count));
  const w = Math.max(...rows.map((x) => formatNumber(x.count).length), 1);
  const lines = rows.map((x) => `${useTimeline ? x.hour + ':00' : x.hour + ':00'}  ${formatNumber(x.count).padStart(w)}  ${bar(x.count, max, 50)}`);
  return [
    { title: useTimeline ? 'Requests per hour (timeline, server time)' : 'Requests per hour of day (server time)' },
    { pre: lines.length ? lines.join('\n') : 'no timestamps' },
  ];
}

function bandwidthBlocks(r, width) {
  const b = r.bandwidth;
  return [
    { title: 'Bandwidth' },
    { text: `Total ${formatBytes(b.total)}, average ${formatBytes(b.averagePerRequest)} per request` },
    {
      table: {
        headers: ['Bytes', 'Requests', 'URL'],
        rows: b.topUrls.map((u) => [formatBytes(u.bytes), formatNumber(u.requests), truncate(u.url, width)]),
        align: ['r', 'r', 'l'],
      },
    },
  ];
}

function slowBlocks(r, width) {
  const t = r.timing;
  if (!t) return [{ title: 'Slowest requests' }, { text: 'No request time in this log format (add $request_time to log_format to enable).' }];
  return [
    { title: 'Request time' },
    {
      text: `timed ${formatNumber(t.timedRequests)}  avg ${formatSeconds(t.average)}  p50 ${formatSeconds(t.p50)}  p90 ${formatSeconds(t.p90)}  p95 ${formatSeconds(t.p95)}  p99 ${formatSeconds(t.p99)}  max ${formatSeconds(t.max)}  over 1 s: ${formatNumber(t.over1s)}`,
    },
    { title: 'Slowest requests', level: 3 },
    {
      table: {
        headers: ['Time', 'Status', 'When', 'Request'],
        rows: t.slowestRequests.map((s) => [formatSeconds(s.time), s.status === null ? '-' : s.status, formatTime(s), truncate(`${s.method} ${s.url}`, width)]),
        align: ['r', 'r', 'l', 'l'],
      },
    },
    { title: 'Slowest URLs (average)', level: 3 },
    {
      table: {
        headers: ['Average', 'Max', 'Requests', 'URL'],
        rows: t.slowestUrls.map((u) => [formatSeconds(u.average), formatSeconds(u.max), formatNumber(u.count), truncate(u.url, width)]),
        align: ['r', 'r', 'r', 'l'],
      },
    },
  ];
}

function suspiciousBlocks(r, width) {
  const s = r.suspicious;
  const blocks = [{ title: 'Suspicious patterns (heuristics)' }, { text: s.note }];

  blocks.push({ title: `Login brute force (>= ${s.bruteForce.threshold} POSTs to a login URL)`, level: 3 });
  blocks.push(
    s.bruteForce.ips.length
      ? { table: { headers: ['POSTs', 'IP', 'Targets'], rows: s.bruteForce.ips.map((x) => [formatNumber(x.count), x.ip, Object.keys(x.targets).join(' ')]), align: ['r', 'l', 'l'] } }
      : { text: 'none' },
  );

  blocks.push({ title: `404 scanners (>= ${s.notFoundScanners.threshold} not-found responses)`, level: 3 });
  blocks.push(
    s.notFoundScanners.ips.length
      ? { table: { headers: ['404s', 'IP'], rows: s.notFoundScanners.ips.map((x) => [formatNumber(x.count), x.ip]), align: ['r', 'l'] } }
      : { text: 'none' },
  );

  const bucket = (title, b, key) => {
    blocks.push({ title: `${title} (${formatNumber(b.requests)} requests)`, level: 3 });
    if (b.requests === 0) {
      blocks.push({ text: 'none' });
      return;
    }
    blocks.push({ text: b[key].map((p) => `${p.label}: ${formatNumber(p.count)}`).join(', ') });
    blocks.push({
      table: {
        headers: ['Requests', 'IP', 'Example'],
        rows: b.ips.map((x) => [formatNumber(x.count), x.ip, truncate(x.sample || '', width)]),
        align: ['r', 'l', 'l'],
      },
    });
  };
  bucket('Secret / backup / admin probes', s.probes, 'patterns');
  bucket('Injection-like URLs', s.injections, 'patterns');
  bucket('Known scanner user agents', s.scannerAgents, 'tools');
  return blocks;
}

function buildBlocks(report, opts) {
  const width = opts.width || 70;
  const want = new Set(opts.sections || SECTIONS);
  const blocks = [];
  if (want.has('summary')) blocks.push(...summaryBlocks(report, width));
  if (want.has('status')) blocks.push(...statusBlocks(report));
  if (want.has('urls')) blocks.push(...urlBlocks(report, width));
  if (want.has('ips')) blocks.push(...ipBlocks(report));
  if (want.has('agents')) blocks.push(...agentBlocks(report, width));
  if (want.has('errors')) blocks.push(...errorBlocks(report, width));
  if (want.has('hours')) blocks.push(...hourBlocks(report, opts.histogram));
  if (want.has('bandwidth')) blocks.push(...bandwidthBlocks(report, width));
  if (want.has('slow')) blocks.push(...slowBlocks(report, width));
  if (want.has('suspicious')) blocks.push(...suspiciousBlocks(report, width));
  if (report.unparsedSamples && report.unparsedSamples.length) {
    blocks.push({ title: 'Unparsed line samples' }, { pre: report.unparsedSamples.map((l) => truncate(l, 200)).join('\n') });
  }
  return blocks;
}

// ---------------------------------------------------------------- renderers

export function renderText(report, opts = {}) {
  const out = [`nginx-log-analyzer ${report.tool.version}`];
  for (const b of buildBlocks(report, opts)) {
    if (b.title) {
      if (b.level === 3) out.push('', `-- ${b.title}`);
      else out.push('', `== ${b.title} ==`, '');
    } else if (b.table) out.push(textTable(b.table.headers, b.table.rows, b.table.align), '');
    else if (b.pre) out.push(b.pre);
    else if (b.text) out.push(b.text);
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n') + '\n';
}

export function renderMarkdown(report, opts = {}) {
  const out = [`# Access log report`, '', `_nginx-log-analyzer ${report.tool.version}_`];
  for (const b of buildBlocks(report, { ...opts, width: opts.width || 120 })) {
    if (b.title) out.push('', `${b.level === 3 ? '###' : '##'} ${b.title}`, '');
    else if (b.table) out.push(mdTable(b.table.headers, b.table.rows, b.table.align), '');
    else if (b.pre) out.push('```text', b.pre, '```', '');
    else if (b.text) out.push(b.text, '');
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
}

const JSON_KEYS = {
  summary: ['summary', 'methods'],
  status: ['statusClasses', 'statusCodes'],
  urls: ['topUrls'],
  ips: ['topIps'],
  agents: ['agents'],
  errors: ['errors'],
  hours: ['hours'],
  bandwidth: ['bandwidth'],
  slow: ['timing'],
  suspicious: ['suspicious'],
};

export function renderJson(report, opts = {}) {
  const want = opts.sections || SECTIONS;
  const out = { tool: report.tool, sources: report.sources, format: report.format, lines: report.lines };
  for (const s of want) for (const k of JSON_KEYS[s]) out[k] = report[k];
  if (report.unparsedSamples) out.unparsedSamples = report.unparsedSamples;
  return JSON.stringify(out, null, 2) + '\n';
}

export function render(report, format, opts) {
  if (format === 'json') return renderJson(report, opts);
  if (format === 'markdown' || format === 'md') return renderMarkdown(report, opts);
  return renderText(report, opts);
}
