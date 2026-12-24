import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./dashboard.mjs',import.meta.url),'utf8');
const {portfolioSnapshot}=await import('data:text/javascript;base64,'+Buffer.from(source+'\nexport {portfolioSnapshot};').toString('base64'));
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
test('selects independent newest runs, uses exact attempt and caches only projection',async t=>{
  const calls=fixture(t,[monday,{...tuesday,run_attempt:2}],{12:[post],13:[pub]});
  const expected={public:{runId:13,at:Date.parse(tuesday.created_at)/1000,status:'pass',passed:81,failed:0,unavailable:0},
    postmark:{runId:12,at:Date.parse(monday.created_at)/1000,status:'review',policy:'reject',cleanWeeks:2}};
  assert.deepEqual(await portfolioSnapshot(),expected);
  assert.ok(calls.some(url=>url.includes('/13/attempts/2/jobs')));
  assert.deepEqual(await portfolioSnapshot(),expected); assert.equal(calls.length,3);
});
test('manual runs qualify for postmark',async t=>{
  const nyMonday=run(15,'2026-10-06T02:00:00Z');
  const manual=run(16,'2026-10-07T12:00:00Z','workflow_dispatch');
  fixture(t,[manual,nyMonday],{16:[pub,post]});
  const result=await portfolioSnapshot(); assert.equal(result.public.runId,16); assert.equal(result.postmark.runId,16);
});
test('newer pending or incomplete runs do not fall back to old successful results',async t=>{
  fixture(t,[monday,{...tuesday,status:'in_progress'}],{12:[post]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'pending'); assert.equal(result.public.passed,null); assert.equal(result.postmark.status,'review');
});
test('rejects malformed and contradictory producer markers and failed successful claims',async t=>{
  fixture(t,[monday],{12:[job('public','SOC v1 public 81 1 0'),job('postmark','SOC v1 postmark reject review 2',{conclusion:'failure'})]});
  const result=await portfolioSnapshot();
  assert.deepEqual([result.public.status,result.public.passed,result.postmark.status,result.postmark.cleanWeeks],['unavailable',null,'unavailable',null]);
});
test('upstream errors are isolated and cached',async t=>{
  const calls=fixture(t,[monday],{});
  assert.equal(await portfolioSnapshot(),null); assert.equal(await portfolioSnapshot(),null); assert.equal(calls.length,2);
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
  assert.equal(result.public.status,'unavailable'); assert.equal(result.postmark.status,'unavailable');
});
test('missing producer steps do not manufacture a previous result',async t=>{
  fixture(t,[monday],{12:[job('public','old health check'),job('postmark','old dmarc check')]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.status,'unavailable'); assert.equal(result.postmark.policy,'unavailable');
});

test('failed jobs expose successful contract steps and contradictory success states are rejected',async t=>{
  fixture(t,[monday],{12:[job('public','SOC v1 public 79 1 1',{conclusion:'failure'}),
    job('postmark','SOC v1 postmark quarantine investigate 0',{conclusion:'failure'})]});
  const result=await portfolioSnapshot();
  assert.deepEqual([result.public.status,result.public.failed,result.postmark.status,result.postmark.policy],['fail',1,'investigate','quarantine']);
});
test('review requires a known policy and two clean weeks',async t=>{
  fixture(t,[monday],{12:[pub,job('postmark','SOC v1 postmark unavailable review 2')]});
  assert.equal((await portfolioSnapshot()).postmark.status,'unavailable');
});

test('Monday in New York qualifies even when the UTC date is Tuesday',async t=>{
  const nyMonday=run(15,'2026-10-06T02:00:00Z');
  fixture(t,[tuesday,nyMonday],{13:[pub],15:[post]});
  const result=await portfolioSnapshot();
  assert.equal(result.public.runId,13);
  assert.equal(result.postmark.runId,15);
  assert.equal(result.postmark.status,'review');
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
  assert.equal(result.postmark.status,'review');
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
  assert.deepEqual(await portfolioSnapshot(),{public:null,postmark:null});
});
