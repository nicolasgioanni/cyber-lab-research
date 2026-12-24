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
  const channel = new EventTarget();
  class BroadcastChannel {
    constructor() { return channel; }
  }
  window.BroadcastChannel = BroadcastChannel;
  channel.close = channel.postMessage = () => {};
  window.labBrowserSession = {fetch,bindSignOut(clearView) { this.clearView = clearView; },
    warnSignOut(clearView) { clearView(); this.warned = true; }};
  const location = {pathname:'/review', reload() { redirects.push('/review'); }, replace(dest) {
    assert.equal(body.hidden, true);
    assert.equal(body.content, '');
    redirects.push(dest);
  }};
  runInNewContext(script, {window, document, location, DOMParser, AbortController, BroadcastChannel, Event,
    Date:{now:()=>now}, performance:{now:()=>tick},
    setTimeout(fn, ms) { timers.set(++next, {fn, ms}); return next; },
    clearTimeout(id) { timers.delete(id); }});
  return {calls, body, redirects, window, document, timers, nodes, channel,
    advance(wall, monotonic=wall) { now+=wall; tick+=monotonic; },
    input(type, overrides={}) { return listeners.get(type)({isTrusted:true,stopImmediatePropagation() {},...overrides}); }
  };
}

async function homePage(kind) {
  const window=new EventTarget(), document=new EventTarget(), feedback={}, reads=[], redirects=[];
  const origin='https://lab.example';
  const location={origin,pathname:'/verify',reload:()=>redirects.push(location.pathname),replace:path=>redirects.push(path)};
  const history={replaceState(_,title,url) {location.pathname=new URL(url,origin).pathname;}};
  const groups=Array.from({length:3},()=>{
    const login={href:'/login',textContent:'Sign in',querySelector:()=>null};
    const request={href:'/signup',textContent:'Request access',replaceWith(button){group.second=button;}};
    const group={login,second:request,querySelector:selector=>selector==='a[href="/login"]'?login:request};
    return group;
  });
  const dialog=Object.assign(new EventTarget(),{querySelectorAll:()=>[],close(){}});
  document.getElementById=id=>id==='home-session-status'?feedback:dialog;
  document.body={dataset:{resume:kind},replaceWith(body){document.body=body;}};
  document.adoptNode=body=>body;
  document.createElement=()=>({dataset:{}});
  document.querySelectorAll=()=>groups;
  document.querySelector=()=>null;
  const main={childElementCount:1,firstElementChild:{matches:()=>true},replaceChildren(){},querySelector:()=>null};
  const body={classList:{toggle(){}},replaceChildren(){this.empty=true;}};
  class DOMParser { parseFromString() {return {body,querySelector:selector=>selector==='main'?main:null};} }
  window.scrollTo=()=>{};
  window.labBrowserSession={
    entry:async()=>new Response('Home',{headers:{'X-Lab-Entry':kind,'X-Lab-Session-Seconds':'145'}}),
    fetch:(path,options)=>new Promise(resolve=>reads.push({path,options,resolve})),
    bindSignOut(clear){this.clear=clear;}
  };
  const source=readFileSync(new URL('../site/assets/admission.js',import.meta.url),'utf8');
  runInNewContext(source,{window,document,history,location,DOMParser,AbortController,AbortSignal,Event,URL,TextEncoder,
    setTimeout(){},clearTimeout(){}});
  await flush();
  assert.equal(document.body,body);
  return {groups,window,document,reads,body,feedback,redirects};
}

test('visitor Home keeps Sign in and Request access until a fresh proof and re-entry', async () => {
  const ui=await homePage('visit');
  for(const group of ui.groups) {
    assert.equal(group.login.href,'/login');
    assert.equal(group.second.href,'/signup');
  }
  assert.equal(ui.window.labBrowserSession.clear,undefined);
  ui.window.dispatchEvent(new Event('focus'));
  assert.equal(ui.reads[0].options.method,'HEAD');
  ui.reads[0].resolve(new Response(null,{status:401}));
  await flush();
  assert.deepEqual(ui.redirects,[]);
  ui.document.dispatchEvent(new Event('visibilitychange'));
  ui.reads[1].resolve(allowed());
  await flush();
  assert.deepEqual(ui.redirects,['/verify']);
});

test('signed Home updates all controls and rechecks on navigation and focus without renewing access', async () => {
  const ui=await homePage('session');
  for(const group of ui.groups) {
    assert.equal(group.login.href,'/dashboard');
    assert.equal(group.login.textContent,'Dashboard');
    assert.equal(group.second.type,'button');
    assert.equal(group.second.textContent,'Sign out');
  }
  assert.equal(typeof ui.window.labBrowserSession.clear,'function');
  ui.document.dispatchEvent(new Event('lab:navigate'));
  ui.reads[0].resolve(new Response(null,{status:503}));
  await flush();
  assert.match(ui.feedback.textContent,/check unavailable/i);
  assert.deepEqual(ui.redirects,[]);
  ui.window.dispatchEvent(new Event('focus'));
  ui.reads[1].resolve(new Response(null,{status:401}));
  await flush();
  assert.deepEqual(ui.reads.map(r=>[r.path,r.options.method]),[['/dashboard','HEAD'],['/dashboard','HEAD']]);
  assert.equal(ui.body.empty,true);
  assert.deepEqual(ui.redirects,['/verify']);
});

test('Home and sign-out actions do not renew the private session',async () => {
  const ui = privatePage();
  ui.calls[0].resolve(allowed());
  await flush();
  for (const selector of ['a[href="/"]','#account-logout','[data-sign-out]']) {
    for (const type of ['pointerdown','keydown','click']) {
      ui.input(type,{target:{closest:selectors=>selectors.includes(selector)}});
    }
  }
  assert.equal(ui.calls.length,1);
  assert.equal(ui.body.content,'Private review queue');
  ui.window.labBrowserSession.clearView();
  assert.equal(ui.body.content,'');
  assert.equal(ui.timers.size,0);
});

test('sign-out in another tab drops even hidden private markup before checking the server',async () => {
  const ui = privatePage();
  ui.calls[0].resolve(allowed());
  await flush();
  ui.document.hidden = true;
  ui.document.dispatchEvent(new Event('visibilitychange'));
  ui.channel.dispatchEvent(Object.assign(new Event('message'),{data:'signed-out'}));
  assert.equal(ui.body.content,'');
  assert.equal(ui.calls.length,1);
  ui.document.hidden = false;
  ui.document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(ui.calls[1].options.method,'GET');
  ui.calls[1].resolve(new Response(null,{status:401}));
  await flush();
  assert.deepEqual(ui.redirects,['/login#review']);
});

test('uncertain logout in another tab suspends the private page and ignores late success',async () => {
  const ui = privatePage();
  ui.calls[0].resolve(allowed());
  await flush();
  ui.window.dispatchEvent(new Event('focus'));
  ui.channel.dispatchEvent(Object.assign(new Event('message'),{data:'sign-out-unconfirmed'}));
  assert.equal(ui.window.labBrowserSession.warned,true);
  ui.calls[1].resolve(allowed());
  await flush();
  assert.equal(ui.body.content,'');
  assert.deepEqual(ui.redirects,[]);
});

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

function reviewFixture() {
  class Element extends EventTarget {
    open = false;
    children = [];
    textContent = '';
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.textContent = ''; this.children = nodes; }
    get childElementCount() { return this.children.length; }
    setAttribute() {}
    focus() {}
    showModal() { this.open = true; }
    close() { this.open = false; }
    click() { this.dispatchEvent(new Event('click')); }
    get text() { return [this.textContent,...this.children.map(node=>node.text)].join(' '); }
  }
  const window = new EventTarget(), document = new EventTarget(), calls = [];
  const elements = new Map();
  const template = readFileSync(new URL('../review-template.html',import.meta.url),'utf8');
  for (const match of template.matchAll(/\bid="([^"]+)"/g)) elements.set(match[1],new Element());
  document.getElementById = id => elements.get(id);
  document.createElement = () => new Element();
  const fetch = (url, options) => new Promise(resolve => calls.push({url,options,resolve}));
  const script = readFileSync(new URL('../site/assets/review.js', import.meta.url), 'utf8');
  let passkey;
  const navigator = {credentials:{get(options) { return new Promise(resolve => { passkey = {...options,resolve}; }); }}};
  const PublicKeyCredential = {parseRequestOptionsFromJSON(value) { return value; }};
  window.labBrowserSession = {fetch};
  const timers = new Set();
  runInNewContext(script, {window,document,URL,navigator,PublicKeyCredential,
    location:{origin:'https://lab.example'},AbortController,AbortSignal,
    setTimeout(fn) { timers.add(fn); return fn; },clearTimeout(fn) { timers.delete(fn); }});
  window.dispatchEvent(new Event('lab-private-ready'));
  const list = elements.get('review-list'), modal = elements.get('review-confirm');
  const item = {label:'Fixture applicant',id:'fixture-id',created_at:0,status:'pending',version:'v1'};
  const now = Math.floor(Date.now()/1000);
  const respond = async data => { calls.at(-1).resolve(Response.json(data)); await flush(); };
  return {elements,window,document,calls,list,modal,item,now,respond,timers,get passkey(){return passkey;}};
}

test('review clears rows and pending decisions when hidden and reads a fresh queue on return', async () => {
  const fixture = reviewFixture();
  const {elements,window,document,calls,list,modal,item,now,respond} = fixture;
  await respond({items:[item],after:null,asOf:now});
  assert.equal(list.childElementCount,1);
  list.children[0].children[3].children[0].click();
  assert.equal(modal.open,true);
  assert.match(elements.get('review-confirm-title').textContent,/Fixture applicant/);
  assert.match(elements.get('review-confirm-details').textContent,/fixture-id/);
  assert.equal(elements.get('guest-settings').hidden,false);
  assert.equal(calls.length,1);
  elements.get('review-prepare').click();
  assert.equal(calls[1].url,'/api/review/decision/options');
  assert.deepEqual(JSON.parse(calls[1].options.body),{id:item.id,version:item.version,action:'approve',
    grant:{mode:'immediate',startAt:null,activateBy:null,expiresAt:null,duration:86400,limit:1}});
  assert.equal(elements.get('review-apply').disabled,true);
  calls[1].resolve(Response.json({challenge:'test',userVerification:'required'}));
  await flush();
  assert.equal(elements.get('review-apply').disabled,false);
  elements.get('review-apply').dispatchEvent(new Event('click'));
  const passkey = fixture.passkey;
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
  calls[2].resolve(Response.json({items:[item],after:null,asOf:now}));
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


test('owner reviews scheduled dates, activation deadlines and sign-in limits before any passkey challenge',async()=>{
  const ui=reviewFixture();
  const {elements,calls,list,item,now,respond}=ui;
  const field = key => elements.get('guest-'+key);
  const date = offset => {
    const d = new Date((now+offset)*1000);
    return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
  };
  const approve = () => list.children[0].children[3].children[0].click();
  const prepare = () => elements.get('review-prepare').click();
  await respond({items:[item],after:null,asOf:now});
  approve();
  field('limit').value='21';
  prepare();
  assert.match(field('preview').textContent,/1 to 20/);
  field('limit').value='20';
  field('unit').value='86400';
  field('length').value='8';
  prepare();
  assert.match(field('preview').textContent,/seven days/);
  field('mode').value='first';
  field('length').value='7';
  prepare();
  assert.equal(field('activate-label').hidden,false);
  assert.match(field('preview').textContent,/first sign-in deadline/);
  field('activate').value=date(3600);
  field('end-mode').value='fixed';
  field('expiry').value=date(600);
  prepare();
  assert.match(field('preview').textContent,/after any activation deadline/);
  assert.equal(calls.length,1);
  field('end-mode').value='duration';
  prepare();
  assert.equal(calls.length,2);
  assert.match(field('preview').textContent,/can shorten/);
  assert.deepEqual(JSON.parse(calls[1].options.body).grant,{mode:'first',startAt:null,activateBy:Date.parse(date(3600))/1000,
    expiresAt:null,duration:604800,limit:20});
  elements.get('review-cancel').click();
  assert.ok(calls[1].options.signal.aborted);
  approve();
  field('mode').value='scheduled';
  field('start').value=date(3600);
  field('end-mode').value='fixed';
  field('expiry').value=date(14800);
  prepare();
  assert.deepEqual(JSON.parse(calls[2].options.body).grant,{mode:'scheduled',startAt:Date.parse(date(3600))/1000,
    activateBy:null,expiresAt:Date.parse(date(14800))/1000,duration:null,limit:1});
  await respond({challenge:'one',userVerification:'required'});
  for(const expire of ui.timers) expire();
  assert.equal(ui.modal.open,false);
  elements.get('review-apply').click();
  assert.equal(ui.passkey,undefined);
  assert.match(elements.get('review-status').textContent,/expired/);
});

test('an owner can see the final live session, inspect retained events and confirm a replacement once',async()=>{
  const ui=reviewFixture();
  const {elements,calls,list,item,now,respond}=ui;
  const guest = {...item,status:'active',grant:{mode:'immediate',expiresAt:now+7200,remaining:0,limit:3},
    session:{startedAt:now-180,validUntil:now+200}};
  await respond({items:[],after:null,asOf:now});
  elements.get('review-filters').children[1].click();
  await respond({items:[guest],after:null,asOf:now});
  const row=list.children[0];
  assert.match(row.text,/Signed in/);
  assert.match(row.text,/0 of 3/);
  const actions=row.children[3].children;
  assert.deepEqual(actions.map(node=>node.textContent),['End session','Replace access','Revoke access']);
  const history=row.children[4];
  history.open=true;
  history.dispatchEvent(new Event('toggle'));
  assert.equal(calls.at(-1).url.search,'?history=fixture-id');
  await respond({events:[{at:now-200,event:'idle_expiry',calculated:true,detail:'Earlier session'}]});
  assert.match(history.text,/calculated.*Idle expiry.*Earlier session/);
  actions[1].click();
  elements.get('guest-limit').value='3';
  elements.get('review-prepare').click();
  const input=JSON.parse(calls.at(-1).options.body);
  assert.equal(input.action,'replace');
  assert.equal(input.version,item.version);
  assert.equal(input.grant.limit,3);
  await respond({challenge:'one',userVerification:'required'});
  elements.get('guest-limit').value='5';
  elements.get('review-apply').click();
  ui.passkey.resolve({toJSON:()=>({id:'synthetic'})});
  await flush();
  assert.deepEqual(JSON.parse(calls.at(-1).options.body),{...input,challenge:'one',credential:{id:'synthetic'}});
  await respond({status:'active'});
  assert.equal(calls.at(-1).url.search,'?status=active');
  await respond({items:[{...guest,session:null,version:'v2',grant:{...guest.grant,limit:3,remaining:3}}],asOf:now});
  assert.match(list.text,/3 of 3/);
  assert.doesNotMatch(list.text,/End session/);
  assert.match(elements.get('review-status').textContent,/replaced/);
  actions[1].click();
  assert.equal(ui.modal.open,false);
});

test('ending a session and revoking a registration use different confirmations without grant settings',async()=>{
  const ui=reviewFixture();
  const {elements,calls,list,item,now,respond}=ui;
  const guest = {...item,status:'active',grant:{mode:'immediate',expiresAt:now+7200,remaining:2,limit:3},
    session:{startedAt:now-180,validUntil:now+200}};
  await respond({items:[],asOf:now});
  elements.get('review-filters').children[1].click();
  await respond({items:[guest],asOf:now});
  const actions=list.children[0].children[3].children;
  actions[0].click();
  assert.equal(elements.get('guest-settings').hidden,true);
  assert.deepEqual(JSON.parse(calls.at(-1).options.body),{id:item.id,version:item.version,action:'end'});
  assert.match(elements.get('review-confirm-details').textContent,/Session started/);
  elements.get('review-cancel').click();
  const stale=calls.at(-1);
  actions[2].click();
  assert.deepEqual(JSON.parse(calls.at(-1).options.body),{id:item.id,version:item.version,action:'revoke'});
  assert.match(elements.get('review-confirm-details').textContent,/block this registration/);
  stale.resolve(Response.json({challenge:'old',userVerification:'required'}));
  await flush();
  assert.equal(elements.get('review-apply').disabled,true);
  await respond({challenge:'current',userVerification:'required'});
  elements.get('review-apply').click();
  ui.passkey.resolve({toJSON:()=>({id:'synthetic'})});
  await flush();
  assert.equal(JSON.parse(calls.at(-1).options.body).challenge,'current');
  await respond({status:'revoked'});
  await respond({items:[],asOf:now});
  assert.equal(list.childElementCount,0);
  assert.match(elements.get('review-status').textContent,/revoked/);
  elements.get('review-filters').children[2].click();
  await respond({items:[{...item,status:'revoked'}],asOf:now});
  assert.match(list.text,/View history/);
  assert.doesNotMatch(list.text,/Replace access|End session|Approve/);
});

test('an unavailable status clears all actions and history until a fresh list succeeds',async()=>{
  const ui=reviewFixture();
  const {elements,calls,list,item,now,respond}=ui;
  await respond({items:[item],after:item.id,asOf:now});
  const row=list.children[0];
  const history=row.children[4];
  history.open=true;
  history.dispatchEvent(new Event('toggle'));
  const old=calls.at(-1);
  elements.get('review-next').click();
  assert.equal(list.inert,true);
  calls.at(-1).resolve(new Response(null,{status:503}));
  await flush();
  assert.equal(list.childElementCount,0);
  assert.ok(old.options.signal.aborted);
  old.resolve(Response.json({events:[{at:now,event:'sign_in',detail:'Hidden guest'}]}));
  await flush();
  assert.doesNotMatch(history.text,/Hidden guest/);
  assert.match(elements.get('review-status').textContent,/Status unavailable/);
  row.children[3].children[0].click();
  assert.equal(ui.modal.open, false);
  elements.get('review-refresh').click();
  await respond({items:[item],asOf:now});
  assert.equal(list.inert,false);
  assert.equal(list.childElementCount,1);
});

test('owner decision response loss triggers a signed refresh before any retry, with no automatic resubmission',async()=>{
  const ui=reviewFixture();
  const {elements,calls,list,item,now,respond}=ui;
  await respond({items:[item],after:null,asOf:now});
  const deny=list.children[0].children[3].children[1];
  deny.click();
  assert.equal(elements.get('guest-settings').hidden,true);
  await respond({challenge:'two',userVerification:'required'});
  elements.get('review-apply').click();
  ui.passkey.resolve({toJSON:()=>({id:'synthetic'})});
  await flush();
  calls.at(-1).resolve(new Response(null,{status:503}));
  await flush();
  assert.equal(calls.at(-1).url.search,'?status=pending');
  assert.ok(!list.childElementCount);
  await respond({items:[],asOf:now});
  assert.match(elements.get('review-status').textContent,/unconfirmed/i);
  deny.click();
  assert.equal(ui.modal.open,false);
  assert.equal(calls.filter(c=>c.url==='/api/review/decision').length,1);
});

function sessionTabs() {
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
  function tab(overrides={}) {
    const window=new EventTarget();
    runInNewContext(source,{window,location:{origin},crypto:webcrypto,fetch,indexedDB,
      IDBKeyRange:{upperBound:x=>x},Response,Headers,URL,AbortSignal,TextEncoder,btoa,Event,...overrides});
    return window.labBrowserSession;
  }
  return {origin,records,calls,tab,select(id) { keyId=id; }};
}

test('browser session proof survives another tab through a stored non-exportable key and cannot fall back to cookie-only fetch', async () => {
  const {tab,records,calls,origin,select}=sessionTabs();
  const publicKeys=await Promise.all([tab().createLoginKey(),tab().createLoginKey()]);
  assert.equal(records.size,2);
  const raw=Buffer.from(publicKeys[0],'base64');
  const digest=async bytes=>Buffer.from(await webcrypto.subtle.digest('SHA-256',bytes)).toString('hex');
  const keyId=await digest(raw);
  select(keyId);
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

test('Home proof pins this tab to the same session for logout, even when another tab changes account', async () => {
  const {tab,records,calls,origin}=sessionTabs();
  await tab().createLoginKey();
  await tab().createLoginKey();
  const [first,second]=records.keys();
  let keyId=first;
  const active=tab({fetch:async target=>{
    if(target==='/api/session/challenge') return Response.json({keyId,nonce:'prompt'});
    calls.push(String(target));
    return new Response('Home',{headers:{'X-Lab-Entry':'session'}});
  }});
  await active.entry('/verify',{},'session');
  keyId=second;
  await assert.rejects(active.fetch('/api/accounts/logout',{method:'POST',body:'{}'}),/account changed/);
  assert.deepEqual(calls,[origin+'/verify']);
  assert.equal(records.size,2);
});

test('sign-out clears the view immediately, warns on failed proof or connection, and retries only on request', async () => {
  const {origin,tab,records}=sessionTabs();
  await tab().createLoginKey();
  const [keyId]=records.keys();
  const notices=[],redirects=[],requests=[];
  let warned;
  const warning=new Promise(resolve=>{warned=resolve;});
  function element(tag) {
    return {tag,children:[],hidden:false,append(...items){this.children.push(...items);},
      setAttribute(){},addEventListener(name,fn){this[name]=fn;},
      focus(){if(this.textContent==='Retry sign-out') warned();}};
  }
  const control=element('button');
  let visible='private',cleared=false;
  const document={body:{replaceChildren(node){visible=node;}},createElement:element,querySelectorAll:()=>[control]};
  class BroadcastChannel { postMessage(message) { notices.push(message); } close() {} }
  const session=tab({document,BroadcastChannel,location:{origin,replace:path=>redirects.push(path)},
    fetch:async(target,options)=>{
      if(target==='/api/session/challenge') return Response.json({keyId,nonce:String(requests.length)});
      requests.push({target:String(target),options});
      if(requests.length===1) return new Response(null,{status:401});
      if(requests.length===2) throw Error('offline');
      if(requests.length===3) return new Response(null,{status:204,headers:{'cf-mitigated':'challenge'}});
      return new Response(null,{status:204});
    }});
  session.bindSignOut(()=>{cleared=true;visible=null;});
  control.click();
  assert.equal(cleared,true);
  const [heading,message,actions]=visible.children[0].children;
  assert.equal(heading.textContent,'Signing out…');
  assert.equal(actions.hidden,true);
  await warning;
  const [retry,check]=actions.children;
  for(let i=1;i<=3;i++) {
    assert.match(heading.textContent,/unconfirmed/);
    assert.match(message.textContent,/may still be active/);
    assert.equal(actions.hidden,false);
    assert.equal(check.href,'/dashboard');
    assert.equal(records.has(keyId),true);
    assert.equal(requests.length,i);
    assert.deepEqual(redirects,[]);
    assert.deepEqual(notices,Array(i).fill('sign-out-unconfirmed'));
    await retry.click();
  }
  assert.deepEqual(redirects,['/login']);
  assert.equal(records.has(keyId),false);
  assert.equal(notices.at(-1),'signed-out');
  for(const {target,options} of requests) {
    assert.equal(target,origin+'/api/accounts/logout');
    assert.equal(options.method,'POST');
    assert.ok(options.headers.has('X-Lab-Signature'));
  }
});
