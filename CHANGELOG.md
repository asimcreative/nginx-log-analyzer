# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.4] - 2026-12-31

Published from GitHub Actions with npm provenance, so npm shows where and how this version was built.

## [1.0.3] - 2026-12-31

Published to npm as `@asimcreative/nginx-log-analyzer`.

### Fixed

- Byte totals just under the next unit, such as 1,048,575 bytes, showed as `1024.0 KB`. They now show as `1.00 MB`.
- `--from` later than `--to` now exits with code 2 and a clear message. It used to produce an empty report with no hint why.

## [1.0.2] - 2026-12-21

### Fixed

- `--from` and `--to` now reject dates and times that do not exist, such as `2026-02-31` or `2026-12-16 10:75`, with exit code 2. They were rolled over to another day before (31 February became 3 March), so the report silently covered a different period.
- Custom nginx formats that log `$uri` and the query string separately: `$query_string` was glued to the path (`/searchq=shoes`, or `/about-` without a query) and `$args` was ignored. Both now give `/search?q=shoes` and `/about`.
- Apache `%{ms}T`: a request time of `-` is now treated as unknown instead of 0 seconds, so it no longer lowers response-time stats and the upstream time fallback works, as it already did for `%D` and `%T`.

## [1.0.1] - 2026-12-16

### Fixed

- README: removed the claim that a 5 GB log uses the same memory as a 5 KB one. The file is streamed, but memory grows with the number of distinct IPs, URLs and user agents. The README now gives two measured examples and what to do with logs that have millions of distinct URLs.

### Changed

- Node.js 20 or newer is required (`engines`); Node 18 is end of life.
- README: the static "tests" badge is replaced by a plain note on how to run the tests.

## [1.0.0] - 2026-12-16

### Added

- Streaming reader for plain files, gzip (detected by magic bytes, including multi-member files) and stdin, with constant memory per line.
- Log format compiler for nginx `log_format` and Apache `LogFormat` strings, presets `combined`, `common`, `main`, `combined-timed`, `combined-upstream`, and `--format auto` detection.
- Report sections: summary, status classes and codes, top URLs, top IPs, user agents with crawler/script classification, 4xx and 5xx hotspots, ASCII requests-per-hour histogram (hour of day or timeline), bandwidth, request time percentiles with slowest requests and URLs.
- Suspicious traffic heuristics: login brute force, 404 scanners, secret and backup probes, injection-like URLs and scanner user agents.
- Filters: `--from`, `--to`, `--status`, `--path`, `--path-regex`, `--method`, `--ip`, `--exclude-bots`.
- Output as text tables, Markdown or JSON, with `--sections` and `--top`.
- Alerting exit code `3` with `--fail-5xx-rate` and `--fail-on-suspicious`.
