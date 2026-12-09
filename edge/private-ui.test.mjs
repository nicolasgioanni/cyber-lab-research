import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const script = readFileSync(new URL('../site/assets/private.js', import.meta.url), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));
const allowed = () => new Response(null, {headers: {'Content-Type': 'text/html; charset=utf-8'}});

function privatePage() {
  const calls = [], redirects = [], timers = new Map();
  let next = 0;
  const window = new EventTarget(), document = new EventTarget();
  const body = {hidden:false, content:'Private review queue', replaceChildren() { this.content = ''; }};
  document.body = body;
  document.hidden = false;
  document.getElementById = () => null;
  const fetch = (path, options) => new Promise((resolve, reject) => { calls.push({path, options, resolve, reject}); });
  const location = {pathname:'/review', replace(dest) {
    assert.equal(body.hidden, true);
    assert.equal(body.content, '');
    redirects.push(dest);
  }};
  runInNewContext(script, {window, document, location, fetch, AbortController,
    setTimeout(fn, ms) { timers.set(++next, {fn, ms}); return next; },
    clearTimeout(id) { timers.delete(id); }});
  return {calls, body, redirects, window, document, timers};
}

test('a visible owner view rechecks the same private path each minute and clears before redirect', async () => {
  const ui = privatePage();
  assert.equal(ui.calls.length, 1);
  const {path, options} = ui.calls[0];
  assert.equal(path, '/review');
  for (const [key, value] of Object.entries({method:'HEAD', redirect:'manual', credentials:'same-origin', cache:'no-store'})) {
    assert.equal(options[key], value);
  }
  ui.calls[0].resolve(allowed());
  await flush();
  const interval = [...ui.timers.values()].find(item => item.ms === 60000);
  assert.ok(interval);
  interval.fn();
  ui.calls[1].resolve(new Response(null, {status:403}));
  await flush();
  assert.deepEqual(ui.redirects, ['/login']);
});

test('a stale in-flight success cannot reveal a hidden or restored private view', async () => {
  const ui = privatePage();
  ui.document.hidden = true;
  ui.document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(ui.body.hidden, true);
  assert.equal(ui.calls[0].options.signal.aborted, true);
  ui.calls[0].resolve(allowed());
  await flush();
  assert.equal(ui.body.hidden, true);
  ui.document.hidden = false;
  ui.document.dispatchEvent(new Event('visibilitychange'));
  ui.calls[1].resolve(allowed());
  await flush();
  assert.equal(ui.body.hidden, false);
  ui.window.dispatchEvent(new Event('pagehide'));
  assert.equal(ui.body.hidden, true);
  ui.window.dispatchEvent(Object.assign(new Event('pageshow'), {persisted:true}));
  assert.equal(ui.body.hidden, true);
  ui.calls[2].resolve(new Response(null, {status:303, headers:{Location:'/login'}}));
  await flush();
  assert.deepEqual(ui.redirects, ['/login']);
});

test('a failed HEAD check or a browser challenge clears the private queue', async () => {
  for (const reply of [null, new Response(null, {headers:{'Content-Type':'text/html', 'cf-mitigated':'challenge'}})]) {
    const ui = privatePage();
    if (reply) ui.calls[0].resolve(reply);
    else ui.calls[0].reject(new TypeError('offline'));
    await flush();
    assert.deepEqual(ui.redirects, ['/login']);
  }
});
