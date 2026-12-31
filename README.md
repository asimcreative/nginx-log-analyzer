# nginx Log Analyzer: command-line access log report for nginx and Apache

nginx Log Analyzer is a free, open-source command-line tool for developers and server admins that turns nginx and Apache access logs (plain or `.gz`) into a readable report of top URLs, status codes, IPs, bots, slow requests and suspicious traffic, as text, Markdown or JSON. Built by [Muhammad Asim Saleem](https://www.asimsaleem.dev).

```bash
npx @asimcreative/nginx-log-analyzer /var/log/nginx/access.log
```

[![CI](https://github.com/asimcreative/nginx-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/asimcreative/nginx-log-analyzer/actions/workflows/ci.yml) [![npm](https://img.shields.io/npm/v/@asimcreative/nginx-log-analyzer.svg)](https://www.npmjs.com/package/@asimcreative/nginx-log-analyzer) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Node 20+](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white) ![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![nginx | Apache](https://img.shields.io/badge/nginx%20%7C%20Apache-combined%20%26%20custom-009639?logo=nginx&logoColor=white)

## Features

Answer "what is hitting my server?" in seconds with a zero-dependency, streaming CLI.

- **Streams** every input line by line and never loads the file into memory. Memory grows with the number of *distinct* IPs, URLs and user agents, not with the file size (see [How the numbers are computed](#how-the-numbers-are-computed)). Gzip is detected from the file's magic bytes, so `access.log.2.gz`, oddly named rotations and `zcat`-free stdin all work.
- **Any format**: `combined`, `common`, nginx's `main`, combined plus `$request_time` / `$upstream_response_time`, or your own `log_format` / Apache `LogFormat` string. `--format auto` (the default) picks the preset.
- **The report you actually want**: top URLs, status codes, top IPs, user agents with crawler/script detection, 4xx and 5xx hotspots per URL, an ASCII requests-per-hour histogram, bandwidth, and request time percentiles with the slowest requests and URLs.
- **Suspicious traffic, clearly labelled as heuristics**: `wp-login.php` / `xmlrpc.php` brute force, `.env` / `.git` / backup probes, SQL injection and traversal-looking URLs, sqlmap / Nikto / ZGrab style user agents, and IPs collecting hundreds of 404s.
- **Filters** by date range, status, path, method, IP, and "humans only".
- **Cron-friendly**: plain text for email, Markdown for tickets and chat, JSON for scripts, and exit code `3` when a 5xx rate or heuristic threshold is crossed.

Requires Node.js 20 or newer. No `npm install` of anything else.

---

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Sample output](#sample-output)
- [Options](#options)
- [Log formats](#log-formats)
- [Recipes](#recipes)
- [Exit codes](#exit-codes)
- [How the numbers are computed](#how-the-numbers-are-computed)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Development](#development)
- [License](#license)

## Install

```bash
# Run it once without installing
npx @asimcreative/nginx-log-analyzer access.log

# Or install the command globally
npm install -g @asimcreative/nginx-log-analyzer
nginx-log-analyzer access.log

# Or run from a clone, nothing else to install
git clone https://github.com/asimcreative/nginx-log-analyzer.git
cd nginx-log-analyzer
node bin/nginx-log-analyzer.js --help

# Or put it on your PATH
npm install -g .
nginx-log-analyzer --version
```

On a server without git, copying the `bin/` and `src/` folders plus `package.json` is enough.

## Quick start

```bash
# Today's log
nginx-log-analyzer /var/log/nginx/access.log

# Current log plus every rotated one, compressed or not
nginx-log-analyzer /var/log/nginx/access.log*

# Only errors in a time window, as Markdown
nginx-log-analyzer --from "2026-12-16 09:00" --to "2026-12-16 12:00" \
  --status 5xx -o markdown /var/log/nginx/access.log

# Pipe anything in
zcat /var/log/nginx/access.log.*.gz | nginx-log-analyzer -
```

Reading `/var/log/nginx` usually needs root or the `adm` group (`sudo usermod -aG adm $USER`, then log in again).

## Sample output

Real output on the synthetic log in `test/fixtures/access.log` (`nginx-log-analyzer -n 5 test/fixtures/access.log`, shortened):

```text
nginx-log-analyzer 1.0.4

== Summary ==

Metric             Value
-----------------  --------------------------------------------------------
Sources            test/fixtures/access.log (combined-timed)
Period             2026-12-16 00:16:44 +0500  ->  2026-12-16 22:15:00 +0500
Lines read         132
Parsed             131
Unparsed           1
Filtered out       0
Requests analysed  131
Unique IPs         11
Unique URLs        21
Bandwidth          2.86 MB
Median / p95 time  108 ms / 203 ms

== Status codes ==

Class  Requests  Share
-----  --------  -----  ------------------------------
1xx           0   0.0%
2xx         115  87.8%  ##############################
3xx           0   0.0%
4xx          11   8.4%  ###
5xx           5   3.8%  #

== 5xx hotspots ==

Requests  Codes        URL
--------  -----------  -------------
       4  502x3 504x1  /api/checkout
       1  500x1        /product

== Requests per hour of day (server time) ==

02:00   8  ################
03:00  16  ################################
04:00   5  ##########
...
14:00  25  ##################################################
15:00   8  ################

== Request time ==

timed 131  avg 1.29 s  p50 108 ms  p90 178 ms  p95 203 ms  p99 30.0 s  max 60.0 s  over 1 s: 5

-- Slowest requests
  Time  Status  When                       Request
------  ------  -------------------------  -------------------
60.0 s     504  2026-12-16 11:41:20 +0500  POST /api/checkout
30.0 s     502  2026-12-16 11:40:20 +0500  POST /api/checkout
8.51 s     200  2026-12-16 11:41:40 +0500  GET /reports/export

== Suspicious patterns (heuristics) ==

Heuristics based on access log patterns only. Expect false positives; verify before blocking anything.

-- Login brute force (>= 20 POSTs to a login URL)
POSTs  IP          Targets
-----  ----------  -------------
   25  192.0.2.66  /wp-login.php

-- Secret / backup / admin probes (6 requests)
.env file: 1, .git / .svn metadata: 1, database / site backup: 1, phpinfo: 1, phpunit RCE: 1, wp-config backup: 1
Requests  IP          Example
--------  ----------  -------
       6  192.0.2.77  /.env

-- Known scanner user agents (8 requests)
ZGrab: 6, sqlmap: 2
```

The full report also has top URLs, top IPs, user agents and bots, 4xx hotspots, bandwidth by URL and slowest URLs by average.

Markdown (`-o markdown`) renders the same sections as GitHub-style tables; JSON (`-o json`) contains every number with full precision, for example:

```json
{
  "lines": { "read": 132, "blank": 0, "parsed": 131, "unparsed": 1, "filteredOut": 0, "analyzed": 131 },
  "errors": {
    "5xx": [ { "url": "/api/checkout", "count": 4, "codes": { "502": 3, "504": 1 } } ]
  }
}
```

## Options

| Option | Default | Description |
| --- | --- | --- |
| `-f, --format <fmt>` | `auto` | `auto`, `combined`, `common`, `main`, `combined-timed`, `combined-upstream`, or a custom nginx `log_format` / Apache `LogFormat` string |
| `--show-unparsed` | off | Include up to 5 lines that did not match the format |
| `--from <date>` | | Start of the window: `2026-12-16`, `"2026-12-16 10:00"`, `2026-12-16T05:00:00Z` |
| `--to <date>` | | End of the window (inclusive); a bare date includes the whole day |
| `-s, --status <list>` | | `404`, `5xx`, `500-504` or a list `2xx,301,404` |
| `-p, --path <prefix>` | | Only paths starting with this; repeat for several |
| `--path-regex <re>` | | Only URLs (including the query string) matching this regex |
| `-m, --method <list>` | | `GET,POST,...` |
| `--ip <list>` | | Only these client IPs |
| `--exclude-bots` | off | Drop crawlers, scripts and requests without a user agent |
| `-o, --output <type>` | `table` | `table`, `json` or `markdown` |
| `-n, --top <n>` | `10` | Rows per list |
| `--sections <list>` | all | `summary,status,urls,ips,agents,errors,hours,bandwidth,slow,suspicious` |
| `--histogram <mode>` | `hour` | `hour` (24 buckets, hour of day) or `timeline` (one bucket per actual hour) |
| `--keep-query` | off | Count `/page?a=1` and `/page?a=2` as different URLs |
| `--width <n>` | `70` | Truncate long URLs and agents in text tables |
| `--brute-force-threshold <n>` | `20` | POSTs to a login URL per IP before it is flagged |
| `--scan-404-threshold <n>` | `50` | 404 responses per IP before it is flagged |
| `--fail-5xx-rate <pct>` | | Exit `3` if 5xx responses exceed this share of requests |
| `--fail-on-suspicious` | off | Exit `3` if any heuristic flagged traffic |
| `-h, --help` / `-v, --version` | | |

Dates without a zone are compared with the **server's own clock as written in the log** (the `+0500` part is respected), which is what "from 10:00" normally means. Add `Z` or `+05:00` to compare absolute time instead.

## Log formats

`--format auto` reads the first 50 non-empty lines of each file and picks the most specific preset that matches them:

| Preset | nginx `log_format` |
| --- | --- |
| `combined` | `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"` |
| `common` | `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent` |
| `main` | combined + ` "$http_x_forwarded_for"` |
| `combined-timed` | combined + ` $request_time` |
| `combined-upstream` | combined + ` $request_time $upstream_response_time` |

Apache's `combined` LogFormat writes exactly the same lines as nginx's, so Apache logs work with no options.

For anything else, pass your format string as it appears in the config:

```bash
# nginx: copy the log_format line (without the name and the trailing ;)
nginx-log-analyzer -f '$remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time "$http_user_agent"' access.log

# nginx with ISO timestamps and a custom separator
nginx-log-analyzer -f '$time_iso8601|$remote_addr|$request|$status|$request_time' app.log

# Apache: LogFormat strings are detected and translated (%D, %T and %{ms}T give timing)
nginx-log-analyzer -f '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D' /var/log/apache2/access.log
```

Recognised variables include `$remote_addr`, `$remote_user`, `$time_local`, `$time_iso8601`, `$request` (or `$request_method` + `$request_uri`), `$status`, `$body_bytes_sent` / `$bytes_sent`, `$http_referer`, `$http_user_agent`, `$host`, `$request_time` and `$upstream_response_time` (nginx retries such as `0.120, 0.300` are summed). Other variables are matched and ignored. Escaped quotes (`\x22` from nginx, `\"` from Apache) inside quoted fields are handled.

## Recipes

**Daily email from cron** (05:30, yesterday's rotated log):

```cron
30 5 * * * /usr/local/bin/nginx-log-analyzer --exclude-bots -n 15 /var/log/nginx/access.log.1 2>&1 | mail -s "nginx report $(hostname)" ops@example.com
```

Cron needs `%` escaped as `\%` if you add `date +%F` style commands to the line.

**Alert when 5xx goes above 2 % in the last rotation**, otherwise stay quiet:

```cron
*/30 * * * * nginx-log-analyzer --sections summary,status,errors --fail-5xx-rate 2 /var/log/nginx/access.log > /tmp/nla.txt 2>&1 || mail -s "5xx alert $(hostname)" ops@example.com < /tmp/nla.txt
```

**Who is hammering wp-login.php?**

```bash
nginx-log-analyzer --path /wp-login.php --method POST --sections ips,suspicious /var/log/nginx/access.log*
```

**Slowest API endpoints this week** (needs `$request_time` in the format):

```bash
nginx-log-analyzer --path /api/ --from 2026-12-10 --sections slow -n 20 /var/log/nginx/access.log*
```

**Weekly Markdown report for a ticket or wiki**:

```bash
nginx-log-analyzer -o markdown --histogram timeline access.log* > report-$(date +%F).md
```

**Feed a script with JSON**:

```bash
nginx-log-analyzer -o json --sections suspicious access.log | jq -r '.suspicious.bruteForce.ips[].ip'
```

**Several virtual hosts at once**:

```bash
for f in /var/log/nginx/*.access.log; do
  echo "### $f"; nginx-log-analyzer -n 5 --sections summary,status,errors "$f"
done
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Report printed, no threshold crossed |
| `1` | Runtime error: unreadable file, corrupt gzip, or no line matched the format |
| `2` | Usage error: unknown option, bad value, invalid filter or regex |
| `3` | Report printed, but `--fail-5xx-rate` or `--fail-on-suspicious` triggered (reason on stderr) |

The report goes to stdout; errors and alert reasons go to stderr.

## How the numbers are computed

- **Single pass.** Every line is parsed, filtered and counted once. State is one counter per distinct IP, URL, user agent and status, so memory grows with the number of *distinct* values, not with the file size. Logs with millions of distinct URLs (for example unique query strings with `--keep-query`) will need more memory. Two measurements on Node.js 22, 1,000,000 lines each (about 100 MB of log): 50 distinct URLs and 200 IPs peaked at about 115 MB RSS; every line with its own URL and IP peaked at about 700 to 800 MB. For logs like the second one, leave `--keep-query` off (query strings are then dropped from URLs), split the run by time with `--from` / `--to`, or pre-filter with `grep`.
- **Percentiles** come from an exact 1 ms histogram up to 60 s, so p50/p95/p99 are exact to the millisecond (nginx logs request time in ms anyway). Anything slower than 60 s is counted and reported as the max.
- **Hours** use the timestamp as written in the log, not your machine's timezone, so a Karachi server's 14:00 stays 14:00 wherever you run the tool.
- **URLs** drop the query string by default (`/search?q=a` and `/search?q=b` are one URL). Heuristics still look at the full URL.
- **Bots**: a user agent is a bot/script when it matches a named crawler (Googlebot, Bingbot, AhrefsBot, ...), a generic `bot`/`crawler`/`spider` pattern, or does not look like a browser at all (`curl`, `python-requests`, app clients). The header is client controlled, so this is an estimate.
- **Unparsed lines** (wrong format, binary junk, truncated writes) are counted and skipped, never guessed.

### About the heuristics

The "Suspicious patterns" section is a set of simple, explainable rules:

| Rule | Flags |
| --- | --- |
| Login brute force | IPs with at least `--brute-force-threshold` POSTs to `wp-login.php`, `xmlrpc.php`, `administrator/index.php`, `user/login`, `admin/login`, `login.php` |
| 404 scanners | IPs with at least `--scan-404-threshold` 404 responses |
| Probes | Requests for `.env`, `.git/`, `.aws/`, `wp-config.php` backups, `phpinfo.php`, phpMyAdmin, `vendor/phpunit`, SQL/zip backups, `server-status`, web shells... |
| Injection-like URLs | Decoded URLs containing `UNION SELECT`, `' or '1'='1`, `sleep(5)`, `../../`, `/etc/passwd`, `<script`, `${jndi:`... |
| Scanner agents | sqlmap, Nikto, Nmap, masscan, ZGrab, Nuclei, WPScan, Acunetix, Gobuster, ffuf... |

They will flag your own security scans, a developer retrying a login, or a blog post whose URL contains `select`. They miss anything that does not show up in an access log (POST bodies, slow attacks spread over many IPs). Use them to decide where to look, then confirm before blocking anyone.

## Security notes

- Access logs contain personal data (IP addresses, sometimes user names and emails in URLs). Treat reports the same way as the logs: do not post them publicly without removing IPs.
- **Query strings are hidden by default** in URL rankings because they often carry tokens, password reset codes or session ids. `--keep-query`, `--show-unparsed` and the "Example" column of the heuristics can show full URLs; review before sharing.
- The tool only reads files. It never writes next to your logs, never resolves IPs (no DNS lookups), and makes no network connections.
- Run it as an unprivileged user in the `adm` group instead of root where possible.

## Troubleshooting

**"none of the N lines matched the log format"**: your `log_format` is not one of the presets. Copy it from `nginx.conf` (`grep -A3 log_format /etc/nginx/nginx.conf`) and pass it with `-f '...'`. Add `--show-unparsed` to see what the lines look like.

**Many "Unparsed" lines but not all**: usually a mix of formats in one file (the format was changed mid-file), or lines from another tool in the same log. Split the file by date or pass the newer format explicitly.

**No "Request time" section**: the format has no `$request_time` (or `%D`/`%T` for Apache). Add it to your `log_format` and reload nginx: `log_format timed '... "$http_user_agent" $request_time';`.

**Wrong hours**: hours are the server's local time from the log line. If the server writes UTC, the histogram is UTC.

**"cannot open"**: check the path and permissions (`ls -l /var/log/nginx/`), or run with `sudo` / as a member of `adm`.

**Corrupt gzip error**: a rotation was still being compressed, or the file is truncated. `gzip -t file.gz` confirms it.

**Slow on huge files**: run with `--sections` limited to what you need, or pre-filter with `grep` (`grep ' 50[0-9] ' access.log | nginx-log-analyzer -`). Throughput depends mostly on CPU; the tool never loads the file into memory.

## FAQ

### Is nginx Log Analyzer free?

Yes. It is open source under the MIT licence, has zero npm dependencies and only needs Node.js 20 or newer.

### Does it work with Apache access logs?

Yes. It reads the `combined` and `common` formats used by both nginx and Apache, nginx's `main` format with request times, and any custom nginx `log_format` or Apache `LogFormat` string passed with `-f`.

### Can it read rotated and gzipped logs?

Yes. Pass several files at once (`access.log*`) or pipe them on stdin; gzip is detected from the file's magic bytes, so `access.log.2.gz` works without `zcat`.

### Can it detect bots, brute force and vulnerability scans?

It labels crawlers and scripts by user agent and flags login brute force, secret and backup probes, injection-like URLs, scanner user agents and IPs collecting many 404s. These are simple heuristics from the access log only, so expect false positives and verify before blocking anyone.

### Can I run it from cron and get alerted?

Yes. It prints plain text for email, Markdown for tickets and JSON for scripts, and exits with code `3` when `--fail-5xx-rate` or `--fail-on-suspicious` is triggered, so a cron job can mail you only when something is wrong. See [Recipes](#recipes) and [Exit codes](#exit-codes).

### Does it send my logs anywhere?

No. It only reads files, never resolves IPs and makes no network connections.

## Development

```bash
npm test        # node --test, no dependencies
```

The tests use only synthetic fixtures (`test/fixtures/`, documentation IP ranges like `192.0.2.0/24`) and temporary files, including a 300,000 line gzip stream.

## License

[MIT](LICENSE) © 2026 Muhammad Asim Saleem · [asimsaleem.dev](https://www.asimsaleem.dev)
