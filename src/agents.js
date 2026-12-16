// User agent classification: named crawlers, generic bots/scripts, browsers.
// This is pattern matching on a header the client controls, so treat it as a
// hint: anyone can claim to be Googlebot.

const NAMED_BOTS = [
  ['Googlebot', /Googlebot|Google-InspectionTool|GoogleOther/i],
  ['Google AdsBot', /AdsBot-Google|Mediapartners-Google/i],
  ['Bingbot', /bingbot|BingPreview|msnbot/i],
  ['YandexBot', /YandexBot|YandexImages|YandexMobileBot/i],
  ['Baiduspider', /Baiduspider/i],
  ['DuckDuckBot', /DuckDuckBot/i],
  ['Applebot', /Applebot/i],
  ['AhrefsBot', /AhrefsBot/i],
  ['SemrushBot', /SemrushBot/i],
  ['MJ12bot', /MJ12bot/i],
  ['DotBot', /DotBot/i],
  ['PetalBot', /PetalBot/i],
  ['Bytespider', /Bytespider/i],
  ['facebookexternalhit', /facebookexternalhit|meta-externalagent/i],
  ['Twitterbot', /Twitterbot/i],
  ['LinkedInBot', /LinkedInBot/i],
  ['WhatsApp', /WhatsApp/i],
  ['Slackbot', /Slackbot|Slack-ImgProxy/i],
  ['UptimeRobot', /UptimeRobot/i],
  ['Pingdom', /Pingdom/i],
  ['sqlmap', /sqlmap/i],
  ['Nikto', /nikto/i],
  ['Nmap', /nmap/i],
  ['masscan', /masscan/i],
  ['ZGrab', /zgrab/i],
  ['Nuclei', /nuclei/i],
  ['WPScan', /wpscan/i],
  ['curl', /^curl\//i],
  ['Wget', /^Wget\//i],
  ['python-requests', /python-requests/i],
  ['Python urllib', /Python-urllib/i],
  ['Go http client', /Go-http-client/i],
  ['okhttp', /okhttp/i],
  ['Java', /^Java\//i],
  ['libwww-perl', /libwww-perl/i],
  ['Scrapy', /Scrapy/i],
  ['HeadlessChrome', /HeadlessChrome/i],
];

const GENERIC_BOT = /bot\b|bot\/|crawl|spider|slurp|scan|fetch|monitor|http-?client|preview|archiver|\bheadless\b/i;

/**
 * Classifies a user agent string.
 * @returns {{ kind: 'bot'|'browser'|'empty', name: string }}
 */
export function classifyAgent(ua) {
  if (!ua || ua === '-') return { kind: 'empty', name: '(no user agent)' };
  for (const [name, re] of NAMED_BOTS) if (re.test(ua)) return { kind: 'bot', name };
  if (GENERIC_BOT.test(ua)) {
    // Use the product token ("FooBot/2.1" -> "FooBot") as the name.
    const m = /([A-Za-z][\w.-]*(?:bot|crawler|spider|scanner)[\w.-]*)/i.exec(ua) || /^([^\s/;()]+)/.exec(ua);
    return { kind: 'bot', name: m ? m[1] : ua.slice(0, 40) };
  }
  if (!/^Mozilla\/|^Opera\//.test(ua)) {
    // Not a browser and not a known bot: a script or an app. Group by product.
    const m = /^([^\s/;()]+)/.exec(ua);
    return { kind: 'bot', name: m ? m[1] : ua.slice(0, 40) };
  }
  return { kind: 'browser', name: browserFamily(ua) };
}

/** Very small browser family detector, good enough for a summary line. */
export function browserFamily(ua) {
  if (/Edg\//.test(ua)) return 'Edge';
  if (/OPR\/|Opera/.test(ua)) return 'Opera';
  if (/SamsungBrowser/.test(ua)) return 'Samsung Internet';
  if (/Firefox\//.test(ua)) return 'Firefox';
  if (/Chrome\/|CriOS\//.test(ua)) return 'Chrome';
  if (/Safari\//.test(ua)) return 'Safari';
  if (/MSIE |Trident\//.test(ua)) return 'Internet Explorer';
  return 'Other browser';
}
