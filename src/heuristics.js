// Suspicious traffic heuristics.
//
// These are simple, explainable rules on URLs, methods, status codes and
// user agents. They WILL produce false positives (a developer hitting
// /wp-login.php 30 times, a security scanner you run yourself) and they miss
// anything that does not leave a trace in an access log. Treat the output
// as "worth a look", never as proof of an attack.

import { inc, topN } from './analyzer.js';

// Paths that legitimate visitors almost never request: secrets, VCS
// metadata, backups, admin tools and well-known exploit targets.
export const PROBE_PATTERNS = [
  ['.env file', /\/\.env(?:[./~_-]|$)/i],
  ['.git / .svn metadata', /\/\.(?:git|svn|hg)(?:\/|$)/i],
  ['cloud / ssh credentials', /\/\.(?:aws|ssh|docker|kube)\//i],
  ['.htpasswd / .htaccess', /\/\.ht(?:passwd|access)$/i],
  ['wp-config backup', /wp-config\.php(?:\.|~|\.bak|\.old|\.save|\.swp|$)/i],
  ['phpinfo', /\/(?:php)?info\.php$/i],
  ['phpMyAdmin', /\/(?:phpmyadmin|pma|myadmin|mysqladmin|dbadmin)(?:\/|$)/i],
  ['phpunit RCE', /\/vendor\/phpunit\//i],
  ['database / site backup', /\/[\w.-]*(?:backup|dump|database|db|site|www)[\w.-]*\.(?:sql|sql\.gz|zip|tar|tar\.gz|tgz|rar|7z)$/i],
  ['server-status', /\/server-(?:status|info)$/i],
  ['Spring actuator', /\/actuator(?:\/|$)/i],
  ['cgi-bin', /\/cgi-bin\//i],
  ['shell upload', /\/(?:shell|cmd|c99|r57|wso|alfa)\.php$/i],
  ['.DS_Store', /\/\.DS_Store$/i],
];

// Patterns in the decoded URL that look like injection attempts.
export const INJECTION_PATTERNS = [
  ['SQL injection', /union(?:\s|\+|\/\*.*?\*\/)+(?:all(?:\s|\+)+)?select|\bselect\s+\S.*\s+from\s+\S.*\s+where\s+\S|information_schema|\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\(|'\s*or\s*'?\d*'?\s*=\s*'?\d*|\bor\s+1\s*=\s*1\b/i],
  ['path traversal', /(?:\.\.\/){2,}|\.\.\\|\/etc\/passwd|\/proc\/self\/environ|c:\\windows/i],
  ['XSS', /<script\b|javascript:|onerror\s*=|onload\s*=/i],
  ['remote code / template', /\$\{jndi:|\{\{.*\}\}|<\?php|base64_decode\(|\beval\(/i],
];

// User agents of well-known scanners and attack tools.
export const SCANNER_AGENTS = [
  ['sqlmap', /sqlmap/i],
  ['Nikto', /nikto/i],
  ['Nmap', /nmap/i],
  ['masscan', /masscan/i],
  ['ZGrab', /zgrab/i],
  ['Nuclei', /nuclei/i],
  ['WPScan', /wpscan/i],
  ['Acunetix', /acunetix|acunetix-wvs/i],
  ['Netsparker', /netsparker|invicti/i],
  ['DirBuster', /dirbuster/i],
  ['Gobuster', /gobuster/i],
  ['ffuf', /\bffuf\b|Fuzz Faster U Fool/i],
  ['WhatWeb', /whatweb/i],
  ['Havij', /havij/i],
  ['OpenVAS', /openvas/i],
  ['Jorgee', /jorgee/i],
  ['Hydra', /\bhydra\b/i],
];

// Login endpoints that see password-guessing traffic.
export const LOGIN_ENDPOINTS = /^\/(?:wp-login\.php|xmlrpc\.php|administrator\/index\.php|user\/login|admin\/login|login\.php)$/i;

function safeDecode(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

function firstMatch(list, value) {
  for (const [label, re] of list) if (re.test(value)) return label;
  return null;
}

// One combined regex per list as a cheap pre-check: almost every line is
// clean, so the per-label loop only runs on the rare hit.
function combined(list) {
  return new RegExp(list.map(([, re]) => `(?:${re.source})`).join('|'), 'i');
}
const PROBE_ANY = combined(PROBE_PATTERNS);
const SCANNER_ANY = combined(SCANNER_AGENTS);
// Characters or words every injection pattern needs; skips decoding otherwise.
const INJECTION_HINT = /[%'<>{}$\\]|\.\.|select|sleep|benchmark|information_schema|\bor\b|javascript|onerror|onload|eval|base64|passwd|environ/i;

class Bucket {
  constructor() {
    this.total = 0;
    this.byIp = new Map();
    this.byLabel = new Map();
    this.samples = new Map(); // ip -> first matching URL (truncated)
  }

  add(ip, label, sample) {
    this.total++;
    inc(this.byIp, ip);
    inc(this.byLabel, label);
    if (!this.samples.has(ip) && this.samples.size < 10000) this.samples.set(ip, sample.slice(0, 120));
  }
}

export class Heuristics {
  constructor(options = {}) {
    this.top = options.top || 10;
    this.bruteForceThreshold = options.bruteForceThreshold || 20;
    this.scan404Threshold = options.scan404Threshold || 50;

    this.loginPosts = new Map(); // ip -> count
    this.loginTargets = new Map(); // ip -> Map(path -> count)
    this.notFound = new Map(); // ip -> 404 count
    this.probes = new Bucket();
    this.injections = new Bucket();
    this.scanners = new Bucket();
    this.uaCache = new Map();
  }

  add(e) {
    if (e.method === 'POST' && LOGIN_ENDPOINTS.test(e.path)) {
      inc(this.loginPosts, e.ip);
      let t = this.loginTargets.get(e.ip);
      if (!t) this.loginTargets.set(e.ip, (t = new Map()));
      inc(t, e.path.toLowerCase());
    }
    if (e.status === 404) inc(this.notFound, e.ip);

    if (PROBE_ANY.test(e.path)) {
      const probe = firstMatch(PROBE_PATTERNS, e.path);
      if (probe) this.probes.add(e.ip, probe, e.path);
    }

    if (e.target.length > 3 && INJECTION_HINT.test(e.target)) {
      const decoded = safeDecode(e.target);
      const inj = firstMatch(INJECTION_PATTERNS, decoded);
      if (inj) this.injections.add(e.ip, inj, e.target);
    }

    if (e.ua && e.ua !== '-') {
      let tool = this.uaCache.get(e.ua);
      if (tool === undefined) {
        tool = SCANNER_ANY.test(e.ua) ? firstMatch(SCANNER_AGENTS, e.ua) : null;
        if (this.uaCache.size > 20000) this.uaCache.clear();
        this.uaCache.set(e.ua, tool);
      }
      if (tool) this.scanners.add(e.ip, tool, e.ua);
    }
  }

  bucketResult(b, labelKey) {
    return {
      requests: b.total,
      [labelKey]: topN(b.byLabel, 100).map(([label, count]) => ({ label, count })),
      ips: topN(b.byIp, this.top).map(([ip, count]) => ({ ip, count, sample: b.samples.get(ip) })),
    };
  }

  result() {
    const brute = [...this.loginPosts.entries()].filter(([, c]) => c >= this.bruteForceThreshold);
    const bruteMap = new Map(brute);
    const scans = new Map([...this.notFound.entries()].filter(([, c]) => c >= this.scan404Threshold));
    const out = {
      note: 'Heuristics based on access log patterns only. Expect false positives; verify before blocking anything.',
      bruteForce: {
        threshold: this.bruteForceThreshold,
        ips: topN(bruteMap, this.top).map(([ip, count]) => ({
          ip,
          count,
          targets: Object.fromEntries(topN(this.loginTargets.get(ip), 5)),
        })),
        flaggedIps: brute.length,
      },
      notFoundScanners: {
        threshold: this.scan404Threshold,
        ips: topN(scans, this.top).map(([ip, count]) => ({ ip, count })),
        flaggedIps: scans.size,
      },
      probes: this.bucketResult(this.probes, 'patterns'),
      injections: this.bucketResult(this.injections, 'patterns'),
      scannerAgents: this.bucketResult(this.scanners, 'tools'),
    };
    out.flagged =
      out.bruteForce.flaggedIps > 0 ||
      out.notFoundScanners.flaggedIps > 0 ||
      out.probes.requests > 0 ||
      out.injections.requests > 0 ||
      out.scannerAgents.requests > 0;
    return out;
  }
}
