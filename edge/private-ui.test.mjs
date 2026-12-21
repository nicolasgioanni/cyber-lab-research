import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {webcrypto} from 'node:crypto';

const script = readFileSync(new URL('../site/assets/private.js', import.meta.url), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));
const allowed = (seconds=300) => new Response('<main></main>', {headers: {
  'Content-Type': 'text/html; charset=utf-8','X-Lab-View':'verified','X-Lab-Idle-Remaining':String(seconds)
}});

function privatePage() {
  const calls = [], redirects = [], timers = new Map();
  let next = 0, now = 1700000000000, tick = 0;
  const window = new EventTarget(), document = new EventTarget(), listeners = new Map();
  const listen = window.addEventListener.bind(window);
  window.addEventListener = (type,handler,options) => { listeners.set(type,handler); listen(type,handler,options); };
  const body = {hidden:false, content:'Neutral session check', replaceChildren(...nodes) { this.content = nodes.length ? 'Neutral retry' : ''; }};
  const nodes = [];
  document.createElement = tag => {
    const el = Object.assign(new EventTarget(), {tag, append() {}, focus() {}});
    nodes.push(el);
    return el;
  };
  document.body = body;
  document.hidden = false;
  document.getElementById = () => null;
  document.querySelector = selector => ({replaceChildren(...nodes) { if (selector === '#lab-main') body.content=nodes.join(''); }});
  class DOMParser {
    parseFromString() {
      const main = {contains:() => true, childNodes:['Private review queue']};
      return {title:'Access requests', body:{className:'review-page'},
        getElementById:() => main, querySelector:selector => selector==='#lab-main' ? main : {childNodes:[]}};
    }
  }
  const fetch = (path, options) => new Promise((resolve, reject) => { calls.push({path, options, resolve, reject}); });
  window.labBrowserSession = {fetch};
  const location = {pathname:'/review', reload() { redirects.push('/review'); }, replace(dest) {
    assert.equal(body.hidden, true);
    assert.equal(body.content, '');
    redirects.push(dest);
  }};
  runInNewContext(script, {window, document, location, DOMParser, AbortController, Event,
    Date:{now:()=>now}, performance:{now:()=>tick},
    setTimeout(fn, ms) { timers.set(++next, {fn, ms}); return next; },
    clearTimeout(id) { timers.delete(id); }});
  return {calls, body, redirects, window, document, timers, nodes,
    advance(wall, monotonic=wall) { now+=wall; tick+=monotonic; },
    input(type, overrides={}) { return listeners.get(type)({isTrusted:true,stopImmediatePropagation() {},...overrides}); }
  };
}

test('the private shell requires a verified GET and rechecks the visible private path within 30 seconds', async () => {
  const ui = privatePage();
  assert.equal(ui.calls.length, 1);
  const {path, options} = ui.calls[0];
  assert.equal(path, '/review');
  assert.equal(options.method,'GET');
  assert.equal(ui.body.content,'Neutral session check');
  ui.calls[0].resolve(allowed());
  await flush();
  const interval = [...ui.timers.values()].find(item => item.ms === 20000);
  assert.ok(interval);
  assert.equal(ui.body.content,'Private review queue');
  interval.fn();
  assert.equal(ui.calls[1].options.method,'HEAD');
  ui.calls[1].resolve(new Response(null, {status:403}));
  await flush();
  assert.deepEqual(ui.redirects, ['/login#review']);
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
  assert.equal(ui.body.content, '');
  assert.equal(ui.calls.length,2);
  assert.deepEqual(ui.redirects, ['/review']);
});

test('only trusted private inputs report activity, without sending input contents', async () => {
  const ui = privatePage();
  ui.calls[0].resolve(allowed(280));
  await flush();
  ui.input('pointerdown',{isTrusted:false});
  ui.input('keydown',{repeat:true});
  ui.window.dispatchEvent(new Event('focus'));
  assert.equal(ui.calls[1].options.method,'HEAD');
  ui.calls[1].resolve(allowed(280));
  await flush();
  ui.input('keydown',{key:'private'});
  assert.equal(ui.calls[2].path,'/api/session/activity');
  assert.equal(ui.calls[2].options.body,'{}');
  assert.equal(ui.calls[2].options.method,'POST');
  ui.input('click');
  assert.equal(ui.calls.length,3);
  ui.calls[2].resolve(new Response(null,{status:204,headers:{'X-Lab-Idle-Remaining':'300'}}));
  await flush();
  ui.advance(4000);
  ui.input('wheel');
  assert.equal(ui.calls.length,3);
  ui.advance(1000);
  ui.input('pointerdown');
  assert.equal(ui.calls.length,4);
  ui.calls[3].resolve(new Response(null,{status:401}));
  await flush();
  assert.deepEqual(ui.redirects,['/login#review']);
  assert.equal(ui.body.content,'');
});

test('the server deadline clears private content before rechecking activity in another tab', async () => {
  const ui = privatePage();
  ui.calls[0].resolve(allowed(3));
  await flush();
  const idle = [...ui.timers.values()].find(item=>item.ms===3000);
  assert.ok(idle);
  ui.advance(3000);
  idle.fn();
  assert.equal(ui.body.hidden,true);
  assert.equal(ui.body.content,'');
  assert.deepEqual(ui.redirects,[]);
  assert.equal(ui.calls[1].options.method,'GET');
  ui.calls[1].resolve(allowed(240)); await flush();
  assert.equal(ui.body.hidden,false);
  assert.equal(ui.body.content,'Private review queue');
});

test('returning from sleep cannot turn stale input into a new activity report',async()=>{
  for(const [wall,mono] of [[310000,500],[-20000,310000]]) {
    const ui=privatePage();
    ui.calls[0].resolve(allowed()); await flush();
    ui.advance(wall,mono);
    let stopped=false;
    ui.input('keydown',{stopImmediatePropagation(){stopped=true;}});
    assert.ok(stopped);
    assert.equal(ui.body.content,'');
    assert.equal(ui.calls.length,2);
    assert.equal(ui.calls[1].options.method,'GET');
    ui.calls[1].resolve(new Response(null,{status:401})); await flush();
    assert.deepEqual(ui.redirects,['/login#review']);
  }
});

test('late signed reads cannot resurrect private contents after the idle deadline',async()=>{
  const ui=privatePage();
  ui.calls[0].resolve(allowed(90)); await flush();
  const periodic=[...ui.timers.values()].find(item=>item.ms===20000);
  periodic.fn();
  ui.advance(90000);
  const idle=[...ui.timers.values()].find(item=>item.ms===90000);
  idle.fn();
  ui.calls[1].resolve(allowed(60)); await flush();
  assert.deepEqual(ui.redirects,[]);
  assert.equal(ui.body.content,'');
  assert.equal(ui.body.hidden,true);
  ui.calls[2].resolve(new Response(null,{status:401})); await flush();
  assert.deepEqual(ui.redirects,['/login#review']);
});

test('unsigned shell HTML never mounts the private view', async () => {
  const ui = privatePage();
  ui.calls[0].resolve(new Response(null, {headers:{'Content-Type':'text/html'}}));
  await flush();
  assert.deepEqual(ui.redirects, ['/login#review']);
});

test('a transient liveness failure clears private contents and offers an in-place retry without a passkey', async () => {
  for (const reply of [null, new Response(null,{status:429}), new Response(null,{status:503}),
      new Response(null,{status:403,headers:{'cf-mitigated':'challenge'}})]) {
    const ui = privatePage();
    ui.calls[0].resolve(allowed());
    await flush();
    const interval = [...ui.timers.values()].find(item=>item.ms===20000);
    interval.fn();
    if (reply) ui.calls[1].resolve(reply);
    else ui.calls[1].reject(new TypeError('offline'));
    await flush();
    assert.deepEqual(ui.redirects,[]);
    assert.equal(ui.body.content,'Neutral retry');
    assert.equal(ui.body.hidden,false);
    const retry=ui.nodes.find(node=>node.textContent==='Try again');
    retry.dispatchEvent(new Event('click'));
    assert.deepEqual(ui.redirects,['/review']);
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
  window.labBrowserSession = {fetch};
  runInNewContext(script, {window,document,URL,navigator,PublicKeyCredential,
    location:{origin:'https://lab.example'},AbortController,AbortSignal});
  window.dispatchEvent(new Event('lab-private-ready'));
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
  assert.ok(calls[2].options.signal);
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

test('browser session proof survives another tab through a stored non-exportable key and cannot fall back to cookie-only fetch', async () => {
  const source=readFileSync(new URL('../site/assets/session.js',import.meta.url),'utf8');
  const records=new Map(), calls=[];
  const store={
    index:()=>({openCursor:()=>({})}),
    put:record=>{records.set(record.id,record);return {result:record.id};},
    get:key=>({result:records.get(key)}),
    delete:key=>({result:records.delete(key)})
  };
  const db={transaction() {
    const tx={objectStore:()=>store};
    setImmediate(()=>tx.oncomplete());
    return tx;
  }};
  const indexedDB={open() {
    const request={result:db};
    setImmediate(()=>request.onsuccess());
    return request;
  }};
  const origin='https://lab.example';
  let keyId, nonce=0;
  const fetch=async(target, options)=>{
    calls.push({target:String(target),options});
    if(target==='/api/session/challenge') return Response.json({keyId,nonce:String(++nonce)});
    return Response.json({ok:true});
  };
  function tab() {
    const window=new EventTarget();
    runInNewContext(source,{window,location:{origin},crypto:webcrypto,fetch,indexedDB,
      IDBKeyRange:{upperBound:x=>x},Response,Headers,URL,AbortSignal,TextEncoder,btoa});
    return window.labBrowserSession;
  }
  const publicKeys=await Promise.all([tab().createLoginKey(),tab().createLoginKey()]);
  assert.equal(records.size,2);
  const raw=Buffer.from(publicKeys[0],'base64');
  const digest=async bytes=>Buffer.from(await webcrypto.subtle.digest('SHA-256',bytes)).toString('hex');
  keyId=await digest(raw);
  const record=records.get(keyId);
  assert.equal(record.privateKey.extractable,false);
  await assert.rejects(webcrypto.subtle.exportKey('jwk',record.privateKey));
  const target='/api/review/decision', body='{"action":"approve"}';
  await tab().fetch(target,{method:'POST',headers:{'Content-Type':'application/json'},body});
  const signed=calls.at(-1);
  assert.equal(signed.target,origin+target);
  assert.equal(signed.options.cache,'no-store');
  assert.equal(signed.options.credentials,'same-origin');
  assert.equal(signed.options.headers.get('X-Lab-Nonce'),'1');
  const message=JSON.stringify(['lab-session-v1','1','POST',origin+target,await digest(Buffer.from(body))]);
  const key=await webcrypto.subtle.importKey('raw',raw,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  assert.ok(await webcrypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,
    Buffer.from(signed.options.headers.get('X-Lab-Signature'),'base64'),Buffer.from(message)));
  records.delete(keyId);
  assert.equal((await tab().fetch(target,{method:'POST',body})).status,401);
  assert.equal(calls.length,3);
  assert.equal(calls.at(-1).target,'/api/session/challenge');
});
