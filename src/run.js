// Glue: sources -> lines -> parser -> filter -> analyzer + heuristics.

import fs from 'node:fs';
import { compileFormat } from './format.js';
import { makeParser, detectFormat } from './parse.js';
import { readLines } from './reader.js';
import { buildFilter } from './filters.js';
import { Analyzer } from './analyzer.js';
import { Heuristics } from './heuristics.js';

export const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const DETECT_SAMPLE = 50;

/**
 * Analyses one or more sources and returns the report object.
 *
 * options: files[], format ('auto' | preset | custom string), top, keepQuery,
 * bruteForceThreshold, scan404Threshold, showUnparsed, and the filter
 * options understood by buildFilter().
 */
export async function analyze(options) {
  const files = options.files && options.files.length ? options.files : ['-'];
  const formatOpt = options.format || 'auto';
  const filter = buildFilter(options);
  const analyzer = new Analyzer({ top: options.top, keepQuery: options.keepQuery });
  const heuristics = new Heuristics({
    top: options.top,
    bruteForceThreshold: options.bruteForceThreshold,
    scan404Threshold: options.scan404Threshold,
  });

  const fixed = formatOpt === 'auto' ? null : compileFormat(formatOpt);
  const lines = { read: 0, blank: 0, parsed: 0, unparsed: 0, filteredOut: 0, analyzed: 0 };
  const unparsedSamples = [];
  const formats = [];

  for (const file of files) {
    let parse = fixed ? makeParser(fixed) : null;
    let used = fixed;
    const pending = [];
    let nonBlank = 0;

    const handle = (line) => {
      lines.read++;
      if (line.length === 0 || line.trim() === '') {
        lines.blank++;
        return;
      }
      const e = parse ? parse(line) : null;
      if (!e) {
        lines.unparsed++;
        if (options.showUnparsed && unparsedSamples.length < 5) unparsedSamples.push(line.slice(0, 300));
        return;
      }
      lines.parsed++;
      if (filter && !filter(e)) {
        lines.filteredOut++;
        return;
      }
      lines.analyzed++;
      analyzer.add(e);
      heuristics.add(e);
    };

    for await (const line of readLines(file)) {
      if (!parse) {
        // Auto mode: buffer the first lines of each file to pick a preset.
        pending.push(line);
        if (line.trim() !== '') nonBlank++;
        if (nonBlank < DETECT_SAMPLE) continue;
        used = detectFormat(pending) || compileFormat('combined');
        parse = makeParser(used);
        for (const l of pending) handle(l);
        pending.length = 0;
        continue;
      }
      handle(line);
    }
    if (!parse) {
      used = detectFormat(pending) || compileFormat('combined');
      parse = makeParser(used);
      for (const l of pending) handle(l);
    }
    formats.push({ file: file === '-' ? '(stdin)' : file, format: used.name });
  }

  const result = analyzer.result();
  const report = {
    tool: { name: 'nginx-log-analyzer', version: VERSION },
    sources: formats,
    format: fixed ? { name: fixed.name, definition: fixed.source } : { name: 'auto', detected: [...new Set(formats.map((f) => f.format))] },
    lines,
    ...result,
    suspicious: heuristics.result(),
  };
  if (options.showUnparsed) report.unparsedSamples = unparsedSamples;
  return report;
}
