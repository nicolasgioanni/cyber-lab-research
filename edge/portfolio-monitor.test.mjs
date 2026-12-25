import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {Database} from './local-db.mjs';

const source=readFileSync(new URL('./dashboard.mjs',import.meta.url),'utf8');
const {portfolioSnapshot:readSite,cleanWeekly}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nconst WEEK=604800; export {portfolioSnapshot,cleanWeekly};').toString('base64'));
let db;
const portfolioSnapshot=()=>readSite(db);
const clearFeed=()=>db.engine.exec('DELETE FROM site_check_feed; INSERT INTO site_check_feed(singleton) VALUES(1);');
const run=(id,date,event='schedule',extra={})=>({id,created_at:date,run_attempt:1,workflow_id:466196683,
  path:'.github/workflows/observability.yml',repository:{id:1285636508,private:false},head_repository:{id:1285636508},
  head_branch:'main',event,status:'completed',...extra});
const job=(name,marker,extra={})=>({name,status:'completed',conclusion:'success',steps:[{name:marker,status:'completed',conclusion:'success'}],...extra});
const monday=run(12,'2026-10-05T16:00:00Z'), tuesday=run(13,'2026-10-06T16:00:00Z');
function fixture(t,runs,jobs) {
  const calls=[];
  db=new Database();
  for (const file of ['account-schema.sql','schema.sql','monitor-schema.sql'])
    db.engine.exec(readFileSync(new URL(file,import.meta.url),'utf8'));
  t.after(()=>db.engine.close());
  const descriptors=['fetch','caches'].map(name=>[name,Object.getOwnPropertyDescriptor(globalThis,name)]);
  const originalNow=Date.now;
  t.after(()=>{
    for (const [name,descriptor] of descriptors) {
      if (descriptor) Object.defineProperty(globalThis,name,descriptor);
      else delete globalThis[name];
    }
    Date.now=originalNow;
  });
  Date.now=()=>Date.parse('2026-10-10T00:00:00Z');
  globalThis.fetch=async(url,options)=>{
    calls.push(url); assert.equal(options.redirect,'manual'); assert.ok(options.signal); assert.ok(options.headers['User-Agent']);
    if (url.includes('/workflows/')) return Response.json({workflow_runs:runs});
    const match=/\/runs\/(\d+)\/attempts\/(\d+)\/jobs/.exec(url); assert.ok(match);
    const value=jobs[match[1]]; if (!value) return new Response('',{status:503});
    const list=Array.isArray(value)?value:value.jobs;
    return Response.json({total_count:Array.isArray(value)?value.length:value.total_count,
      jobs:list.map(job=>({run_id:Number(match[1]),run_attempt:Number(match[2]),...job}))});
  };
  return calls;
}
const pub=job('public','SOC v1 public 81 0 0');
const post=job('postmark','SOC v1 postmark reject review 2');
test('selects only the latest site run, uses exact attempt and caches only site projection',async t=>{
  const calls=fixture(t,[monday,{...tuesday,run_attempt:2}],{12:[post],13:[pub]});
  const expected={public:{runId:13,at:Date.parse(tuesday.created_at)/1000,status:'pass',passed:81,failed:0,unavailable:0}};
  assert.deepEqual(await portfolioSnapshot(),expected);
  assert.ok(calls.some(url=>url.includes('/13/attempts/2/jobs')));
  assert.deepEqual(await portfolioSnapshot(),expected); assert.equal(calls.length,2);
});
test('manual site runs cannot supply mail even if they still carry legacy markers',async t=>{
  const nyMonday=run(15,'2026-10-06T02:00:00Z');
  const manual=run(16,'2026-10-07T12:00:00Z','workflow_dispatch');
  fixture(t,[manual,nyMonday],{16:[pub,post]});
  const result=await portfolioSnapshot(); assert.equal(result.public.runId,16); assert.equal(result.postmark,undefined);
});
test('newer pending or incomplete runs do not fall back to old successful results',async t=>{
  fixture(t,[monday,{...tuesday,status:'in_progress'}],{12:[post]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pending'); assert.equal(result.public.passed,null); assert.equal(result.postmark,undefined);
});
test('rejects malformed and contradictory producer markers and failed successful claims',async t=>{
  fixture(t,[monday],{12:[job('public','SOC v1 public 81 1 0'),job('postmark','SOC v1 postmark reject review 2',{conclusion:'failure'})]});
  const result=await portfolioSnapshot();
  assert.deepEqual([result.public.status,result.public.passed],['unavailable',null]);
});
test('exhausted transient failures are retryable and not cached as null',async t=>{
  const calls=fixture(t,[monday],{});
  assert.equal((await portfolioSnapshot()).retryable,true);
  const first=calls.length;
  assert.equal((await portfolioSnapshot()).retryable,true);
  assert.ok(calls.length>first);
});

test('retries a transient workflow response once without repeating successful jobs',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  const goodFetch=globalThis.fetch, calls=[];
  globalThis.fetch=async (url,options)=>{
    calls.push(url);
    if (calls.length===1) return new Response('',{status:503});
    return goodFetch(url,options);
  };
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pass'); assert.equal(result.postmark,undefined);
  assert.equal(calls.filter(url=>url.includes('/workflows/')).length,2);
  assert.equal(calls.filter(url=>url.includes('/jobs?')).length,1);
});

test('retries a failed body stream and a network failure on individual requests',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  const goodFetch=globalThis.fetch, calls=[];
  globalThis.fetch=async (url,options)=>{
    calls.push(url);
    const count=calls.filter(call=>call===url).length;
    if (url.includes('/workflows/') && count===1) return new Response(new ReadableStream({
      pull(controller) { controller.error(new Error('connection lost')); }
    }),{headers:{'Content-Type':'application/json'}});
    if (url.includes('/jobs?') && count===1) throw new TypeError('network failure');
    return goodFetch(url,options);
  };
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pass'); assert.equal(result.postmark,undefined);
  assert.equal(calls.filter(url=>url.includes('/workflows/')).length,2);
  assert.equal(calls.filter(url=>url.includes('/jobs?')).length,2);
});

test('retries 408 and transient server errors once, then signals retryable',async t=>{
  fixture(t,[],{});
  for (const status of [408,500,502,503,504]) {
    clearFeed();
    let calls=0;
    globalThis.fetch=async ()=>{calls++; return new Response('',{status});};
    const result=await portfolioSnapshot();
    assert.equal(result.retryable,true,`status ${status}`);
    assert.equal(calls,2,`status ${status}`);
  }
});

test('stalled attempts time out after at least two seconds within the overall budget',async t=>{
  fixture(t,[],{});
  clearFeed();
  const descriptor=Object.getOwnPropertyDescriptor(globalThis,'performance');
  t.after(()=>Object.defineProperty(globalThis,'performance',descriptor));
  let elapsed=0;
  Object.defineProperty(globalThis,'performance',{configurable:true,value:{now:()=>elapsed}});
  t.mock.timers.enable({apis:['setTimeout']});
  const signals=[];
  globalThis.fetch=(_url,{signal})=>{signals.push(signal); return new Promise(()=>{});};
  const snapshot=portfolioSnapshot();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(signals.length,1);
  elapsed=1999; t.mock.timers.tick(1999);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(signals[0].aborted,false);
  elapsed=3000; t.mock.timers.tick(1001);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(signals[0].aborted,true); assert.equal(signals.length,2);
  elapsed=4999; t.mock.timers.tick(1999);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(signals[1].aborted,false);
  elapsed=6000; t.mock.timers.tick(1001);
  const result=await snapshot;
  assert.equal(signals[1].aborted,true); assert.equal(signals.length,2);
  assert.equal(result.retryable,true);
});

test('rate limits, Retry-After, malformed JSON and invalid metadata are terminal',async t=>{
  fixture(t,[],{});
  const cases=[
    ()=>new Response('',{status:403}),
    ()=>new Response('',{status:429}),
    ()=>new Response('',{status:503,headers:{'Retry-After':'30'}}),
    ()=>new Response('{',{headers:{'Content-Type':'application/json'}}),
    ()=>Response.json({workflow_runs:[run(17,'2026-10-08T12:00:00Z','schedule',{head_repository:{id:99}}),monday]})
  ];
  for (const make of cases) {
    clearFeed();
    let calls=0;
    globalThis.fetch=async ()=>{calls++; return make();};
    assert.equal((await portfolioSnapshot()).public,null);
    assert.equal(calls,1);
  }
});

test('rate-limit cooldown is cached and suppresses rapid requests',async t=>{
  fixture(t,[],{});
  t.mock.method(console,'warn',()=>{});
  let now=Date.now(),calls=0;
  Date.now=()=>now;
  globalThis.fetch=async()=>{calls++; return new Response('',{status:429,headers:{'Retry-After':'120'}});};
  const limited={public:null,siteIssue:'limit',siteRetryAt:now/1000+120};
  assert.deepEqual(await portfolioSnapshot(),limited); assert.equal(calls,1);
  now+=119000;
  assert.deepEqual(await portfolioSnapshot(),limited); assert.equal(calls,1);
  now+=1000;
  assert.equal((await portfolioSnapshot()).public,null); assert.equal(calls,2);
});

test('diagnostics do not expose provider exceptions or malformed body content',async t=>{
  fixture(t,[],{});
  clearFeed();
  const warn=t.mock.method(console,'warn',()=>{});
  const sensitive=['private-provider-body','https://private.example/token','secret-token-value'];
  globalThis.fetch=async()=>{throw new Error(sensitive.join(' '));};
  assert.equal((await portfolioSnapshot()).retryable,true);
  globalThis.fetch=async()=>new Response('{'+sensitive.join(' '),{headers:{'Content-Type':'application/json'}});
  assert.equal((await portfolioSnapshot()).public,null);
  const logs=warn.mock.calls.map(call=>call.arguments.join(' ')).join('\n');
  assert.match(logs,/network/); assert.match(logs,/validation/);
  for (const value of sensitive) assert.equal(logs.includes(value),false);
});

test('does not fetch jobs from old Monday or manual runs to obtain mail data',async t=>{
  const calls=fixture(t,[tuesday,monday],{13:[pub],12:[post]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pass');
  assert.equal(result.postmark,undefined);
  assert.equal(calls.filter(url=>url.includes('/13/attempts/')).length,1);
  assert.equal(calls.filter(url=>url.includes('/12/attempts/')).length,0);
});

test('ignores old caches and stores only a bounded projection, never provider or mail data',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  let cacheReads=0;
  globalThis.caches={default:{match:async()=>{cacheReads++;return Response.json({postmark:{status:'review'}});}}};
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pass'); assert.equal(result.postmark,undefined);
  assert.equal(cacheReads,0);
  const row=db.engine.prepare('SELECT * FROM site_check_feed').get();
  assert.deepEqual(JSON.parse(row.report),result.public);
  assert.equal(row.refresh_after,Date.now()/1000+600);
  assert.equal(row.lease_until,0);
  db.engine.prepare('UPDATE site_check_feed SET report=?').run(JSON.stringify({...result.public,passed:17,other:'extra'}));
  globalThis.fetch=async()=>{throw Error('offline')};
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'busy',retryable:true});
});

test('invalid trusted metadata does not select an older success',async t=>{
  const bad=run(17,'2026-10-08T12:00:00Z','schedule',{head_repository:{id:99}});
  fixture(t,[bad,monday],{12:[pub,post]});
  assert.equal((await portfolioSnapshot()).public,null);
});

test('job identity, failed markers and pre-contract jobs never produce a success',async t=>{
  fixture(t,[monday],{12:[job('public','SOC v1 public 81 0 0',{run_attempt:2}),
    job('postmark','SOC v1 postmark reject review 2',{steps:[{name:'SOC v1 postmark reject review 2',status:'completed',conclusion:'failure'}]})]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'unavailable'); assert.equal(result.postmark,undefined);
});
test('missing producer steps do not manufacture a previous result',async t=>{
  fixture(t,[monday],{12:[job('public','old health check'),job('postmark','old dmarc check')]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'unavailable'); assert.equal(result.postmark,undefined);
});

test('failed jobs expose successful contract steps and contradictory success states are rejected',async t=>{
  fixture(t,[monday],{12:[job('public','SOC v1 public 79 1 1',{conclusion:'failure'}),
    job('postmark','SOC v1 postmark quarantine investigate 0',{conclusion:'failure'})]});
  const result=await portfolioSnapshot();
  assert.deepEqual([result.public.status,result.public.failed,result.postmark],['fail',1,undefined]);
});
test('weekly summary requires exact fields, times, policy and matching outcomes',()=>{
  const periodEnd=Date.parse('2026-12-21T00:00:00Z')/1000;
  const at=periodEnd+14*3600+17*60;
  const report={version:1,at,periodEnd,sourceAt:at-10,status:'insufficient',policy:'none',cleanWeeks:0};
  for (const [status,cleanWeeks] of [['review',2],['investigate',0],['insufficient',0],['insufficient',1]]) {
    const input={...report,status,cleanWeeks};
    assert.deepEqual(cleanWeekly(input,at),input);
  }
  for (const change of [{extra:'forbidden'},{runId:2},{version:2},{policy:'unknown'},{at:at-1},{at:at+1},
    {sourceAt:periodEnd-1},{sourceAt:at+1},{sourceAt:at-0.5},{status:'pass'},{status:'review',cleanWeeks:1},
    {status:'investigate',cleanWeeks:1},{periodEnd:periodEnd-1},{periodEnd:periodEnd-86400},
    {cleanWeeks:2},{cleanWeeks:null},{cleanWeeks:-1}]) {
    assert.throws(()=>cleanWeekly({...report,...change},at));
  }
  const late=at+2*86400;
  assert.throws(()=>cleanWeekly({...report,at:late},late));
  assert.throws(()=>cleanWeekly({...report,at:periodEnd+604800,sourceAt:periodEnd+604800},periodEnd+604800));
  assert.throws(()=>cleanWeekly(report,at+604800));
  assert.deepEqual(cleanWeekly(report,at+604799),report);
});
test('weekly boundary uses Monday New York time across the DST change',()=>{
  const periodEnd=Date.parse('2026-10-26T00:00:00Z')/1000;
  const at=periodEnd+13*3600+17*60;
  const report={version:1,at,periodEnd,sourceAt:at-100,status:'review',policy:'quarantine',cleanWeeks:2};
  assert.throws(()=>cleanWeekly({...report,at:at-1},at));
  assert.deepEqual(cleanWeekly(report,at),report);
  assert.deepEqual(cleanWeekly(report,at+604800+3599),report);
  assert.throws(()=>cleanWeekly(report,at+604800+3600));
});

test('partial job pages fail closed',async t=>{
  fixture(t,[monday],{12:{total_count:3,jobs:[pub,post]}});
  assert.equal((await portfolioSnapshot()).public,null);
});
test('duplicate contract markers fail closed',async t=>{
  const duplicate=job('public','SOC v1 public 81 0 0');
  duplicate.steps.push({...duplicate.steps[0]});
  fixture(t,[monday],{12:[duplicate,post]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'unavailable');
  assert.equal(result.public.passed,null);
  assert.equal(result.postmark,undefined);
});

test('jobs without a valid total count fail closed',async t=>{
  fixture(t,[monday],{12:{jobs:[pub,post]}});
  assert.equal((await portfolioSnapshot()).public,null);
});

test('redirects are not followed or accepted as a monitoring result',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  const redirects=[];
  globalThis.fetch=async (_url,options)=>{
    redirects.push(options.redirect);
    return new Response(JSON.stringify({workflow_runs:[]}),{status:302,headers:{Location:'https://example.invalid/','Content-Type':'application/json'}});
  };
  assert.equal((await portfolioSnapshot()).public,null);
  assert.deepEqual(redirects,['manual']);
});
test('non-200, redirected and malformed content-type responses fail closed',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  const cases=[
    ()=>new Response(JSON.stringify({workflow_runs:[]}),{status:201,headers:{'Content-Type':'application/json'}}),
    ()=>new Response(JSON.stringify({workflow_runs:[]}),{status:200,headers:{'Content-Type':'application/jsonp'}}),
    ()=>new Response(JSON.stringify({workflow_runs:[]}),{status:200,headers:{'Content-Type':'application/json; malformed'}}),
    ()=>new Response(JSON.stringify({workflow_runs:[]}),{status:200,headers:{'Content-Type':'text/plain'}}),
    ()=>{const response=Response.json({workflow_runs:[]}); Object.defineProperty(response,'redirected',{value:true}); return response;}
  ];
  for (const make of cases) {
    const redirects=[];
    clearFeed();
    globalThis.fetch=async (_url,options)=>{redirects.push(options.redirect); return make();};
    assert.equal((await portfolioSnapshot()).public,null);
    assert.deepEqual(redirects,['manual']);
  }
});

test('accepts GitHub JSON with a UTF-8 charset',async t=>{
  fixture(t,[],{});
  globalThis.fetch=async()=>new Response(JSON.stringify({workflow_runs:[]}),{
    status:200,headers:{'Content-Type':'application/json; charset=utf-8'}});
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'empty',siteRetryAt:Date.now()/1000+60});
});

test('a refused request with quota left recovers in a minute instead of waiting for the hourly reset',async t=>{
  const calls=fixture(t,[tuesday],{13:[pub]});
  let now=Date.now();
  Date.now=()=>now;
  const upstream=globalThis.fetch;
  globalThis.fetch=async()=>new Response('',{status:403,headers:{
    'x-ratelimit-remaining':'49','x-ratelimit-reset':String(now/1000+3000)}});
  const denied={public:null,siteIssue:'denied',siteRetryAt:now/1000+60};
  assert.deepEqual(await portfolioSnapshot(),denied);
  globalThis.fetch=upstream;
  now+=59000;
  assert.deepEqual(await portfolioSnapshot(),denied);
  assert.equal(calls.length,0);
  now+=1000;
  const fresh=await portfolioSnapshot();
  assert.equal(fresh.public.passed,81); assert.equal(calls.length,2);
  assert.equal(fresh.siteIssue,undefined);
});

test('provider cooldown and verified history are distinct, with automatic recovery to the newest failure',async t=>{
  const runs=[run(21,'2026-10-09T16:00:00Z')];
  const calls=fixture(t,runs,{21:[pub],22:[job('public','SOC v1 public 80 1 0',{conclusion:'failure'})]});
  let now=Date.now();
  Date.now=()=>now;
  const {public:verified}=await portfolioSnapshot();
  const upstream=globalThis.fetch;
  now+=601000;
  const reset=now/1000+600;
  globalThis.fetch=async()=>new Response('',{status:403,headers:{
    'retry-after':'120','x-ratelimit-remaining':'0','x-ratelimit-reset':String(reset)}});
  const delayed={public:null,siteIssue:'limit',lastSite:verified,siteRetryAt:reset};
  assert.deepEqual(await portfolioSnapshot(),delayed);
  globalThis.fetch=upstream;
  runs.unshift(run(22,'2026-10-10T00:12:00Z'));
  now+=599000;
  assert.deepEqual(await portfolioSnapshot(),delayed); assert.equal(calls.length,2);
  now+=1000;
  const current=await portfolioSnapshot();
  assert.deepEqual([current.public.status,current.public.runId,current.public.failed],['fail',22,1]);
  assert.equal(current.lastSite,undefined); assert.equal(calls.length,4);
});

test('parallel cold readers share a single lookup and a crashed lease expires',async t=>{
  const calls=fixture(t,[monday],{12:[pub]});
  let now=Date.now();
  Date.now=()=>now;
  const replies=await Promise.all([portfolioSnapshot(),portfolioSnapshot(),portfolioSnapshot()]);
  assert.equal(replies.filter(r=>r.public?.passed===81).length,1);
  assert.equal(replies.filter(r=>r.siteIssue==='busy').length,2);
  assert.equal((await portfolioSnapshot()).public.passed,81);
  assert.equal(calls.length,2);
  clearFeed();
  db.engine.prepare('UPDATE site_check_feed SET lease_until=?').run(now/1000+12);
  assert.equal((await portfolioSnapshot()).siteIssue,'busy');
  now+=12000;
  assert.equal((await portfolioSnapshot()).public.passed,81);
  assert.equal(calls.length,4);
});

test('a known new attempt suppresses earlier history even when its jobs are temporarily unavailable',async t=>{
  const runs=[run(23,'2026-10-09T16:00:00Z')];
  fixture(t,runs,{23:[pub]});
  let now=Date.now();
  Date.now=()=>now;
  assert.equal((await portfolioSnapshot()).public.passed,81);
  now+=601000;
  runs[0].run_attempt++;
  const upstream=globalThis.fetch;
  globalThis.fetch=async(url,options)=>url.includes('/jobs?')?new Response('',{status:429}):upstream(url,options);
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'limit',siteRetryAt:now/1000+60});
  assert.equal(db.engine.prepare('SELECT report FROM site_check_feed').get().report,null);
});

test('pending results are checked again on the next poll, terminal validation clears any prior success',async t=>{
  const runs=[run(24,'2026-10-09T20:00:00Z','schedule',{status:'queued'})];
  fixture(t,runs,{24:[pub]});
  let now=Date.now();
  Date.now=()=>now;
  assert.equal((await portfolioSnapshot()).public.status,'pending');
  runs[0].status='completed';
  now+=30000;
  assert.equal((await portfolioSnapshot()).public.passed,81);
  now+=601000;
  runs[0].repository.private=true;
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'invalid',siteRetryAt:now/1000+60});
});

test('the final allowed response respects quota on subsequent calls without extending freshness',async t=>{
  const runs=[run(25,'2026-10-09T20:00:00Z')];
  const calls=fixture(t,runs,{25:[pub]});
  let now=Date.now();
  Date.now=()=>now;
  const reset=now/1000+1800;
  const upstream=globalThis.fetch;
  let last='jobs';
  globalThis.fetch=async(url,options)=>{
    const res=await upstream(url,options);
    if (url.includes(last)) {
      res.headers.set('x-ratelimit-remaining','0');
      res.headers.set('x-ratelimit-reset',String(reset));
    }
    return res;
  };
  const {public:verified}=await portfolioSnapshot();
  assert.equal(verified.passed,81);
  now+=600000;
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'limit',lastSite:verified,siteRetryAt:reset});
  assert.equal(calls.length,2);
  clearFeed();
  last='workflows';
  assert.deepEqual(await portfolioSnapshot(),{public:null,siteIssue:'limit',siteRetryAt:reset});
  assert.equal(calls.length,3);
});
