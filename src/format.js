// Turns an nginx `log_format` string (or an Apache `LogFormat` string) into a
// regular expression with one named capture group per variable.
//
// The regex is built from the literal text between variables, so any custom
// format works as long as the fields are separated by something constant.

const COMBINED =
  '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"';

export const PRESETS = {
  combined: COMBINED,
  common: '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent',
  // nginx's sample "main" format from the default nginx.conf
  main: `${COMBINED} "$http_x_forwarded_for"`,
  // combined with $request_time appended, the most common timed variant
  'combined-timed': `${COMBINED} $request_time`,
  // combined + request time + upstream time, typical for PHP-FPM / proxies
  'combined-upstream': `${COMBINED} $request_time $upstream_response_time`,
};

// Order used by --format auto: most specific first, because the regexes are
// not anchored at the end and a shorter format also matches longer lines.
export const AUTO_ORDER = ['combined-upstream', 'combined-timed', 'main', 'combined', 'common'];

// Apache mod_log_config directives mapped to the nginx variable that holds
// the same value. %t prints its own brackets in Apache, nginx does not.
const APACHE_MAP = {
  h: '$remote_addr',
  a: '$remote_addr',
  l: '$remote_ident',
  u: '$remote_user',
  t: '[$time_local]',
  r: '$request',
  s: '$status',
  '>s': '$status',
  b: '$body_bytes_sent',
  B: '$body_bytes_sent',
  O: '$bytes_sent',
  I: '$request_length',
  D: '$request_time_us',
  T: '$request_time',
  v: '$host',
  V: '$host',
  m: '$request_method',
  U: '$uri',
  q: '$query_string',
  H: '$server_protocol',
};

export function isApacheFormat(fmt) {
  return !fmt.includes('$') && /%(?:[<>]?[a-zA-Z]|\{[^}]+\}[a-zA-Z])/.test(fmt);
}

/** Converts an Apache LogFormat string into the equivalent nginx-style string. */
export function apacheToNginx(fmt) {
  return fmt.replace(/%(%|\{([^}]+)\}([a-zA-Z])|([<>]?[a-zA-Z]))/g, (all, _x, name, kind, dir) => {
    if (all === '%%') return '%';
    if (name !== undefined) {
      if (kind === 'i') return '$http_' + name.toLowerCase().replace(/-/g, '_');
      if (kind === 'T') {
        if (name === 'ms') return '$request_time_ms';
        if (name === 'us') return '$request_time_us';
        return '$request_time';
      }
      if (kind === 't') return '[$time_local]';
      return '$apache_' + name.toLowerCase().replace(/[^a-z0-9]/g, '_') + '_' + kind;
    }
    const plain = dir.replace(/^</, '');
    return APACHE_MAP[dir] || APACHE_MAP[plain] || '$apache_' + plain.replace('>', '');
  });
}

// Stricter captures for well-known numeric fields. They make --format auto
// reliable (a quoted field is never mistaken for $request_time) and reject
// corrupted lines instead of producing nonsense numbers.
const NUM = '-|\\d+';
const SECS = '-|\\d+(?:\\.\\d+)?';
// "0.120, 0.300 : 0.050" when nginx retried or redirected internally
const UPSTREAM = '(?:-|\\d+(?:\\.\\d+)?)(?:(?:, | : )(?:-|\\d+(?:\\.\\d+)?))*';
const FIELD_PATTERNS = {
  status: '\\d{3}|-',
  body_bytes_sent: NUM,
  bytes_sent: NUM,
  request_length: NUM,
  request_time: SECS,
  request_time_ms: NUM,
  request_time_us: NUM,
  upstream_response_time: UPSTREAM,
  upstream_connect_time: UPSTREAM,
  upstream_header_time: UPSTREAM,
};
for (const k of Object.keys(FIELD_PATTERNS)) FIELD_PATTERNS[k] = `(?:${FIELD_PATTERNS[k]})`;

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&');
}

/**
 * Splits a format into literal and variable tokens.
 * Supports `$name` and `${name}` like nginx does.
 */
export function tokenize(fmt) {
  const tokens = [];
  const re = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g;
  let last = 0;
  let m;
  while ((m = re.exec(fmt)) !== null) {
    if (m.index > last) tokens.push({ type: 'lit', value: fmt.slice(last, m.index) });
    tokens.push({ type: 'var', name: m[1] || m[2] });
    last = re.lastIndex;
  }
  if (last < fmt.length) tokens.push({ type: 'lit', value: fmt.slice(last) });
  return tokens;
}

/**
 * Compiles a format (preset name, nginx string or Apache string) into
 * `{ name, source, regex, fields }`.
 */
export function compileFormat(input) {
  let name = 'custom';
  let source = input;
  if (Object.prototype.hasOwnProperty.call(PRESETS, input)) {
    name = input;
    source = PRESETS[input];
  } else if (isApacheFormat(input)) {
    name = 'apache-custom';
    source = apacheToNginx(input);
  }

  const tokens = tokenize(source);
  if (!tokens.some((t) => t.type === 'var')) {
    throw new Error(`log format has no variables: ${JSON.stringify(input)}`);
  }

  const fields = [];
  const seen = new Map();
  let pattern = '^';
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === 'lit') {
      // Collapse runs of spaces so double-spaced lines still match.
      pattern += escapeRegex(t.value).replace(/ +/g, ' +');
      continue;
    }
    const prev = tokens[i - 1];
    const next = tokens[i + 1];
    const quoted = prev && prev.type === 'lit' && prev.value.endsWith('"') &&
      next && next.type === 'lit' && next.value.startsWith('"');

    let group = t.name;
    const count = seen.get(t.name) || 0;
    seen.set(t.name, count + 1);
    if (count > 0) group = `${t.name}__${count}`;
    fields.push(group);

    let capture;
    if (FIELD_PATTERNS[t.name] && !quoted) {
      capture = FIELD_PATTERNS[t.name];
    } else if (quoted) {
      // Inside quotes: anything but an unescaped quote. nginx writes " as \x22,
      // Apache as \", both are handled.
      capture = '(?:[^"\\\\]|\\\\.)*';
    } else if (next && next.type === 'lit') {
      const stop = next.value[0];
      capture = stop === ' ' ? '\\S*' : `[^${escapeRegex(stop)}]*`;
    } else if (next && t.name === 'uri' && next.name === 'query_string') {
      // Apache's %U%q: %q brings its own "?", which marks the boundary.
      capture = '[^\\s?]*';
    } else if (next) {
      // Two variables back to back: cannot know the boundary, be lazy.
      capture = '.*?';
    } else {
      capture = '\\S*';
    }
    pattern += `(?<${group}>${capture})`;
  }

  return { name, source, regex: new RegExp(pattern), fields };
}
