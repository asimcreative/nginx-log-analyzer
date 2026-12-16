// Command line interface.

import { parseArgs } from 'node:util';
import { analyze, VERSION } from './run.js';
import { render, SECTIONS } from './render.js';
import { PRESETS } from './format.js';

export const EXIT = { OK: 0, ERROR: 1, USAGE: 2, THRESHOLD: 3 };

export const HELP = `nginx-log-analyzer ${VERSION}
Streaming access log analyzer for nginx and Apache (plain or .gz).

Usage:
  nginx-log-analyzer [options] <file...>
  zcat access.log.*.gz | nginx-log-analyzer [options] -

Input:
  -f, --format <fmt>          auto (default), ${Object.keys(PRESETS).join(', ')},
                              or a custom nginx log_format / Apache LogFormat string
      --show-unparsed         include up to 5 lines that did not match the format

Filters:
      --from <date>           e.g. 2026-12-16, "2026-12-16 10:00", 2026-12-16T05:00Z
      --to <date>             a bare date includes the whole day
  -s, --status <list>         404 | 5xx | 500-504 | 2xx,301,404
  -p, --path <prefix>         only paths starting with this (repeatable)
      --path-regex <re>       only URLs (with query) matching this regex
  -m, --method <list>         GET,POST,...
      --ip <list>             only these client IPs
      --exclude-bots          drop crawlers, scripts and empty user agents

Report:
  -o, --output <type>         table (default), json, markdown
  -n, --top <n>               rows per list (default 10)
      --sections <list>       ${SECTIONS.join(',')}
      --histogram <mode>      hour (hour of day, default) or timeline
      --keep-query            count /page?a=1 and /page?a=2 separately
      --width <n>             truncate long URLs / agents in tables (default 70)

Heuristics and alerting:
      --brute-force-threshold <n>  POSTs to a login URL per IP (default 20)
      --scan-404-threshold <n>     404 responses per IP (default 50)
      --fail-5xx-rate <pct>   exit 3 if 5xx responses exceed this share
      --fail-on-suspicious    exit 3 if any heuristic flagged traffic

  -h, --help                  show this help
  -v, --version               show the version

Exit codes: 0 ok, 1 runtime error, 2 usage error, 3 alert threshold exceeded.
`;

const OPTIONS = {
  format: { type: 'string', short: 'f' },
  'show-unparsed': { type: 'boolean' },
  from: { type: 'string' },
  to: { type: 'string' },
  status: { type: 'string', short: 's' },
  path: { type: 'string', short: 'p', multiple: true },
  'path-regex': { type: 'string' },
  method: { type: 'string', short: 'm' },
  ip: { type: 'string' },
  'exclude-bots': { type: 'boolean' },
  output: { type: 'string', short: 'o' },
  top: { type: 'string', short: 'n' },
  sections: { type: 'string' },
  histogram: { type: 'string' },
  'keep-query': { type: 'boolean' },
  width: { type: 'string' },
  'brute-force-threshold': { type: 'string' },
  'scan-404-threshold': { type: 'string' },
  'fail-5xx-rate': { type: 'string' },
  'fail-on-suspicious': { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
};

class UsageError extends Error {}

function positiveInt(name, v, def) {
  if (v === undefined) return def;
  if (!/^\d+$/.test(v) || Number(v) < 1) throw new UsageError(`--${name} must be a positive integer`);
  return Number(v);
}

/** Parses argv into analyze()/render() options. Throws UsageError. */
export function parseCli(argv) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (err) {
    throw new UsageError(err.message);
  }
  const v = parsed.values;
  if (v.help) return { help: true };
  if (v.version) return { version: true };

  const output = (v.output || 'table').toLowerCase();
  if (!['table', 'json', 'markdown', 'md'].includes(output)) throw new UsageError('--output must be table, json or markdown');

  let sections;
  if (v.sections) {
    sections = v.sections.split(',').map((s) => s.trim()).filter(Boolean);
    const bad = sections.filter((s) => !SECTIONS.includes(s));
    if (bad.length) throw new UsageError(`unknown section(s): ${bad.join(', ')}`);
  }
  const histogram = v.histogram || 'hour';
  if (!['hour', 'timeline'].includes(histogram)) throw new UsageError('--histogram must be hour or timeline');

  let fail5xx;
  if (v['fail-5xx-rate'] !== undefined) {
    fail5xx = Number(v['fail-5xx-rate']);
    if (!Number.isFinite(fail5xx) || fail5xx < 0 || fail5xx > 100) throw new UsageError('--fail-5xx-rate must be a percentage between 0 and 100');
  }

  if (parsed.positionals.length === 0 && process.stdin.isTTY) {
    throw new UsageError('no input file given (use - to read stdin)');
  }

  return {
    files: parsed.positionals,
    format: v.format || 'auto',
    showUnparsed: Boolean(v['show-unparsed']),
    from: v.from,
    to: v.to,
    status: v.status,
    path: v.path,
    pathRegex: v['path-regex'],
    method: v.method,
    ip: v.ip,
    excludeBots: Boolean(v['exclude-bots']),
    output,
    top: positiveInt('top', v.top, 10),
    sections,
    histogram,
    keepQuery: Boolean(v['keep-query']),
    width: positiveInt('width', v.width, undefined),
    bruteForceThreshold: positiveInt('brute-force-threshold', v['brute-force-threshold'], 20),
    scan404Threshold: positiveInt('scan-404-threshold', v['scan-404-threshold'], 50),
    fail5xxRate: fail5xx,
    failOnSuspicious: Boolean(v['fail-on-suspicious']),
  };
}

/** Decides whether the report crosses an alert threshold. Returns reasons. */
export function alertReasons(report, opts) {
  const reasons = [];
  if (opts.fail5xxRate !== undefined && report.summary.requests > 0) {
    const c = report.statusClasses.find((x) => x.class === '5xx');
    const rate = c ? c.percent : 0;
    if (rate > opts.fail5xxRate) reasons.push(`5xx rate ${rate.toFixed(2)}% is above ${opts.fail5xxRate}%`);
  }
  if (opts.failOnSuspicious && report.suspicious.flagged) reasons.push('suspicious traffic flagged by heuristics');
  return reasons;
}

export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  let opts;
  try {
    opts = parseCli(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr.write(`nginx-log-analyzer: ${err.message}\nTry --help.\n`);
      return EXIT.USAGE;
    }
    throw err;
  }
  if (opts.help) {
    io.stdout.write(HELP);
    return EXIT.OK;
  }
  if (opts.version) {
    io.stdout.write(`${VERSION}\n`);
    return EXIT.OK;
  }

  let report;
  try {
    report = await analyze(opts);
  } catch (err) {
    const usage = /^invalid |^empty status|log format has no variables/.test(err.message);
    io.stderr.write(`nginx-log-analyzer: ${err.code === 'ENOENT' ? `cannot open ${err.path}` : err.message}\n`);
    return usage ? EXIT.USAGE : EXIT.ERROR;
  }

  if (report.lines.read > report.lines.blank && report.lines.parsed === 0) {
    io.stderr.write(
      `nginx-log-analyzer: none of the ${report.lines.read - report.lines.blank} lines matched the log format ` +
        `(${report.format.name}). Pass --format with your log_format string, and --show-unparsed to see samples.\n`,
    );
    if (opts.showUnparsed && report.unparsedSamples) io.stderr.write(report.unparsedSamples.join('\n') + '\n');
    return EXIT.ERROR;
  }

  io.stdout.write(render(report, opts.output, opts));

  const reasons = alertReasons(report, opts);
  if (reasons.length) {
    io.stderr.write(`nginx-log-analyzer: ALERT: ${reasons.join('; ')}\n`);
    return EXIT.THRESHOLD;
  }
  return EXIT.OK;
}
