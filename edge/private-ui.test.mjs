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

test('signup requires a fresh acknowledgment and discards request fields on departure', () => {
  const window = new EventTarget();
  const document = new EventTarget();
  document.body = {hidden:false};
  const fields = new Map();
  document.getElementById = id => {
    if (!fields.has(id)) fields.set(id, new EventTarget());
    return fields.get(id);
  };
  const form = document.getElementById('account-form');
  const agreement = document.getElementById('request-terms');
  const label = document.getElementById('request-label');
  const receipt = document.getElementById('request-id');
  form.dataset = {action:'register'};
  form.reset = () => { agreement.checked = false; label.value = ''; };
  agreement.checked = true;
  const script = readFileSync(new URL('../site/assets/accounts.js', import.meta.url), 'utf8');
  let reloads = 0;
  runInNewContext(script,{window,document,location:{reload() { reloads++; }},AbortController,clearTimeout});
  assert.equal(agreement.checked,false);
  label.value = 'Fixture applicant';
  agreement.checked = true;
  receipt.value = 'fixture-request-id';
  window.dispatchEvent(new Event('pagehide'));
  assert.equal(document.body.hidden,true);
  assert.equal(agreement.checked,false);
  assert.equal(label.value,'');
  assert.equal(receipt.value,'');
  window.dispatchEvent(Object.assign(new Event('pageshow'),{persisted:true}));
  assert.equal(reloads,1);
});

test('review clears rows and pending decisions when hidden and reads a fresh queue on return', async () => {
  class Element extends EventTarget {
    children = [];
    textContent = '';
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren() { this.children = []; }
    get childElementCount() { return this.children.length; }
    setAttribute() {}
    before() {}
    after() {}
    showModal() { this.open = true; }
    close() { this.open = false; }
  }
  const window = new EventTarget(), document = new EventTarget(), calls = [];
  const elements = new Map();
  document.getElementById = id => {
    if (!elements.has(id)) elements.set(id,new Element());
    return elements.get(id);
  };
  document.createElement = () => new Element();
  const fetch = (url, options) => new Promise(resolve => calls.push({url,options,resolve}));
  const script = readFileSync(new URL('../site/assets/review.js', import.meta.url), 'utf8');
  let passkey;
  const navigator = {credentials:{get(options) { return new Promise(resolve => { passkey = {...options,resolve}; }); }}};
  const PublicKeyCredential = {parseRequestOptionsFromJSON(value) { return value; }};
  runInNewContext(script, {window,document,fetch,URL,navigator,PublicKeyCredential,
    location:{origin:'https://lab.example'},AbortController,AbortSignal});
  const list = elements.get('review-list'), modal = elements.get('review-confirm');
  const item = {label:'Fixture applicant',id:'fixture-id',created_at:0,status:'pending'};
  calls[0].resolve(Response.json({items:[item],after:null}));
  await flush();
  assert.equal(list.childElementCount,1);
  list.children[0].children[3].children[0].dispatchEvent(new Event('click'));
  assert.equal(modal.open,true);
  assert.match(elements.get('review-confirm-details').textContent,/Fixture applicant/);
  assert.equal(calls[1].url,'/api/review/decision/options');
  assert.equal(elements.get('review-apply').disabled,true);
  calls[1].resolve(Response.json({challenge:'test',userVerification:'required'}));
  await flush();
  assert.equal(elements.get('review-apply').disabled,false);
  elements.get('review-apply').dispatchEvent(new Event('click'));
  assert.equal(passkey.publicKey.userVerification,'required');

  document.hidden = true;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(list.childElementCount,0);
  assert.equal(modal.open,false);
  assert.equal(elements.get('review-confirm-details').textContent,'');
  assert.equal(passkey.signal.aborted,true);
  passkey.resolve({toJSON() { return {}; }});
  await flush();
  elements.get('review-apply').dispatchEvent(new Event('click'));
  assert.equal(calls.length,2);
  document.hidden = false;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(calls.length,3);
  assert.equal(calls[2].options.cache,'no-store');
  document.hidden = true;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(calls[2].options.signal.aborted,true);
  calls[2].resolve(Response.json({items:[item],after:null}));
  await flush();
  assert.equal(list.childElementCount,0);

  const summary=elements.get('security-summary'), results=elements.get('security-results');
  document.hidden=false;
  summary.open=true;
  summary.dispatchEvent(new Event('toggle'));
  assert.equal(calls[3].url,'/api/review/security-summary');
  const counts={asOf:1700000000,lastCleanup:null,cleanupStatus:'unknown',repeatedSignInSources:1,
    failedOwnerConfirmations:2,permissionChanges:3,queueReads:4,serviceFailureSamples:5,rateLimitSamples:6};
  calls[3].resolve(Response.json(counts));
  await flush();
  assert.equal(results.children[1].textContent,'1');
  assert.equal(results.children.at(-1).textContent,'Awaiting first report');
  elements.get('security-refresh').dispatchEvent(new Event('click'));
  document.hidden=true;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(calls[4].options.signal.aborted,true);
  calls[4].resolve(Response.json(counts));
  await flush();
  assert.equal(results.childElementCount,0);
});
