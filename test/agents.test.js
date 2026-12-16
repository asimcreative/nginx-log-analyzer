import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyAgent, browserFamily } from '../src/agents.js';
import { Analyzer } from '../src/analyzer.js';
import { entry } from './helpers.js';

test('named crawlers are recognised', () => {
  assert.deepEqual(
    classifyAgent('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'),
    { kind: 'bot', name: 'Googlebot' },
  );
  assert.equal(classifyAgent('Mozilla/5.0 (compatible; bingbot/2.0)').name, 'Bingbot');
  assert.equal(classifyAgent('Mozilla/5.0 (compatible; AhrefsBot/7.0)').name, 'AhrefsBot');
  assert.equal(classifyAgent('curl/8.5.0').name, 'curl');
});

test('unknown bots are named after their product token', () => {
  assert.deepEqual(classifyAgent('Mozilla/5.0 (compatible; FooCrawler/1.2)'), { kind: 'bot', name: 'FooCrawler' });
  assert.deepEqual(classifyAgent('MyMonitor/3.0'), { kind: 'bot', name: 'MyMonitor' });
  assert.deepEqual(classifyAgent('SomeApp/1.0 (Android)'), { kind: 'bot', name: 'SomeApp' });
});

test('browsers and empty agents', () => {
  assert.equal(classifyAgent('-').kind, 'empty');
  assert.equal(classifyAgent('').kind, 'empty');
  const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
  assert.deepEqual(classifyAgent(chrome), { kind: 'browser', name: 'Chrome' });
  assert.equal(browserFamily(chrome + ' Edg/131.0'), 'Edge');
  assert.equal(browserFamily('Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1'), 'Safari');
  assert.equal(browserFamily('Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'), 'Firefox');
});

test('analyzer reports agent kinds, bots and browsers', () => {
  const a = new Analyzer();
  a.add(entry({ ua: 'Mozilla/5.0 (compatible; Googlebot/2.1)' }));
  a.add(entry({ ua: 'Mozilla/5.0 (compatible; Googlebot/2.1)' }));
  a.add(entry({ ua: 'curl/8.5.0' }));
  a.add(entry({}));
  a.add(entry({ ua: '-' }));
  const r = a.result().agents;
  assert.deepEqual(r.kinds.map((k) => [k.kind, k.count]), [['browser', 1], ['bot', 3], ['empty', 1]]);
  assert.deepEqual(r.bots[0], { name: 'Googlebot', count: 2, percent: 40 });
  assert.equal(r.browsers[0].name, 'Chrome');
  assert.equal(r.top[0].kind, 'bot');
});
