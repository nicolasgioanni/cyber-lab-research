import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./dashboard.mjs',import.meta.url),'utf8');
const {portfolioSnapshot,cleanWeekly}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nconst WEEK=604800; export {portfolioSnapshot,cleanWeekly};').toString('base64'));
const run=(id,date,event='schedule',extra={})=>({id,created_at:date,run_attempt:1,workflow_id:466196683,
  path:'.github/workflows/observability.yml',repository:{id:1285636508,private:false},head_repository:{id:1285636508},
  head_branch:'main',event,status:'completed',...extra});
const job=(name,marker,extra={})=>({name,status:'completed',conclusion:'success',steps:[{name:marker,status:'completed',conclusion:'success'}],...extra});
const monday=run(12,'2026-10-05T16:00:00Z'), tuesday=run(13,'2026-10-06T16:00:00Z');
function fixture(t,runs,jobs) {
  const calls=[]; let saved;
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
  globalThis.caches={default:{match:async()=>saved?.clone(),put:async(_key,response)=>{saved=response.clone();}}};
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
    globalThis.caches=undefined;
    let calls=0;
    globalThis.fetch=async ()=>{calls++; return new Response('',{status});};
    const result=await portfolioSnapshot();
    assert.equal(result.retryable,true,`status ${status}`);
    assert.equal(calls,2,`status ${status}`);
  }
});

test('stalled attempts time out after at least two seconds within the overall budget',async t=>{
  fixture(t,[],{});
  globalThis.caches=undefined;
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
    globalThis.caches=undefined;
    let calls=0;
    globalThis.fetch=async ()=>{calls++; return make();};
    assert.equal(await portfolioSnapshot(),null);
    assert.equal(calls,1);
  }
});

test('rate-limit cooldown is cached and suppresses rapid requests',async t=>{
  fixture(t,[],{});
  t.mock.method(console,'warn',()=>{});
  let now=Date.now(), saved, expires=0, calls=0;
  Date.now=()=>now;
  globalThis.caches={default:{match:async()=>now<expires?saved.clone():undefined,put:async (_key,response)=>{
    saved=response.clone();
    const ttl=Number(/max-age=(\d+)/.exec(response.headers.get('Cache-Control'))?.[1]);
    assert.equal(ttl,120); expires=now+ttl*1000;
  }}};
  globalThis.fetch=async()=>{calls++; return new Response('',{status:429,headers:{'Retry-After':'120'}});};
  assert.equal(await portfolioSnapshot(),null); assert.equal(calls,1);
  now+=119000;
  assert.equal(await portfolioSnapshot(),null); assert.equal(calls,1);
  now+=1000;
  assert.equal(await portfolioSnapshot(),null); assert.equal(calls,2);
});

test('diagnostics do not expose provider exceptions or malformed body content',async t=>{
  fixture(t,[],{});
  globalThis.caches=undefined;
  const warn=t.mock.method(console,'warn',()=>{});
  const sensitive=['private-provider-body','https://private.example/token','secret-token-value'];
  globalThis.fetch=async()=>{throw new Error(sensitive.join(' '));};
  assert.equal((await portfolioSnapshot()).retryable,true);
  globalThis.fetch=async()=>new Response('{'+sensitive.join(' '),{headers:{'Content-Type':'application/json'}});
  assert.equal(await portfolioSnapshot(),null);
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

test('ignores the old cache with GitHub mail results and stores the new result under a versioned key',async t=>{
  const calls=fixture(t,[monday],{12:[pub,post]});
  const keys=[];
  globalThis.caches={default:{match:async key=>{
    keys.push(String(key));
    return String(key).includes('/v2/') ? Response.json({postmark:{status:'review'}}) : undefined;
  },put:async (key)=>{keys.push(String(key));}}};
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pass'); assert.equal(result.postmark,undefined);
  assert.ok(calls.length>0);
  assert.ok(keys.length>=2); assert.ok(keys.every(key=>key.endsWith('/v3/site')));
});

test('invalid trusted metadata does not select an older success',async t=>{
  const bad=run(17,'2026-10-08T12:00:00Z','schedule',{head_repository:{id:99}});
  fixture(t,[bad,monday],{12:[pub,post]});
  assert.equal(await portfolioSnapshot(),null);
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
  assert.equal(await portfolioSnapshot(),null);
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
  assert.equal(await portfolioSnapshot(),null);
});

test('redirects are not followed or accepted as a monitoring result',async t=>{
  fixture(t,[monday],{12:[pub,post]});
  const redirects=[];
  globalThis.fetch=async (_url,options)=>{
    redirects.push(options.redirect);
    return new Response(JSON.stringify({workflow_runs:[]}),{status:302,headers:{Location:'https://example.invalid/','Content-Type':'application/json'}});
  };
  assert.equal(await portfolioSnapshot(),null);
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
    globalThis.caches=undefined;
    globalThis.fetch=async (_url,options)=>{redirects.push(options.redirect); return make();};
    assert.equal(await portfolioSnapshot(),null);
    assert.deepEqual(redirects,['manual']);
  }
});

test('accepts GitHub JSON with a UTF-8 charset',async t=>{
  fixture(t,[],{});
  globalThis.fetch=async()=>new Response(JSON.stringify({workflow_runs:[]}),{
    status:200,headers:{'Content-Type':'application/json; charset=utf-8'}});
  assert.deepEqual(await portfolioSnapshot(),{public:null});
});
