import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./dashboard.mjs',import.meta.url),'utf8');
const load=owner=>import('data:text/javascript;base64,'+
  Buffer.from(source+'\nconst OWNER_PORTAL='+owner+'; export {cleanDaily,dailySnapshot};').toString('base64'));
const {cleanDaily,dailySnapshot}=await load(false);
const {dailySnapshot:ownerSnapshot}=await load(true);
const lab='https://lab.nicolasmgioanni.dev',owner='https://owner.lab.nicolasmgioanni.dev';

function sample(now) {
  const latest={at:now-100,next:now+86300,delivery:'delivered',gap:'waiting',due:now+172700,
    alertAt:null,problem:'none'};
  return {version:1,enabled:true,asOf:now,root:latest,
    lab:{...latest,gap:'overdue',due:now-3600,alertAt:now-1200,problem:'failure'},
    notify:{...latest,at:null,next:now-100,delivery:'none',gap:'none',due:null,problem:'missed'}};
}

test('daily snapshot accepts only the intended production host and policy and passes no arguments',async()=>{
  const data=sample(Math.floor(Date.now()/1000)),calls=[];
  const e={LAB_DMARC_GUARD_ENV:'production',LAB_DAILY_MAIL:{readDaily:async(...args)=>{
    calls.push(args);
    return data;
  }}};
  assert.equal(await dailySnapshot({...e,LAB_DMARC_GUARD_ENV:'preview'},'staged',lab),null);
  assert.equal(await dailySnapshot(e,'enforced','https://preview.pages.dev'),null);
  assert.equal(await dailySnapshot(e,'staged',owner),null);
  assert.equal(await dailySnapshot(e,'unconfigured',lab),null);
  assert.equal(await ownerSnapshot(e,'staged',owner),null);
  assert.equal(await ownerSnapshot(e,'enforced',lab),null);
  assert.deepEqual(calls,[]);
  assert.deepEqual(await dailySnapshot(e,'staged',lab),data);
  assert.deepEqual(await dailySnapshot(e,'enforced',lab),data);
  assert.deepEqual(await ownerSnapshot(e,'enforced',owner),data);
  assert.deepEqual(calls,[[],[],[]]);
});

test('daily status keeps old delivery issues separate from new tests and enforces freshness',()=>{
  const now=1800000000,data=sample(now);
  const clean=cleanDaily(data,now+2700);
  assert.deepEqual(clean,data);
  assert.notEqual(clean.lab,data.lab);
  assert.equal(cleanDaily(data,now+2701),null);
  const disabled={...data,enabled:false};
  for (const key of ['root','lab','notify']) disabled[key]={...data[key],next:null};
  assert.deepEqual(cleanDaily(disabled,now),disabled);
  for (const change of [
    {delivery:'submitted',gap:'covered',due:null},
    {delivery:'failed',problem:'failure',gap:'unavailable',due:null},
    {delivery:'unconfirmed',problem:'unconfirmed'},
    {next:now-1,problem:'unavailable'}
  ]) {
    const updated={...data,root:{...data.root,...change}};
    assert.deepEqual(cleanDaily(updated,now),updated);
  }
});

test('invalid times, extra keys, provider data and unrecognized labels never reach the dashboard',()=>{
  const now=1800000000,data=sample(now);
  for (const change of [{version:2},{asOf:now+1},{asOf:now-0.5},{asOf:0},{email:'discard'},
    {enabled:'false'},{notify:null},{lab:[]},{root:undefined}])
    assert.equal(cleanDaily({...data,...change},now),null);
  for (const change of [{at:now+1},{at:0},{at:null},{next:'0'},{next:now+48*3600+1},{next:1.5},
    {due:now*1000},{due:now-1},{due:null},{gap:'overdue'},{alertAt:now+1},{alertAt:-1},
    {delivery:'sent'},{delivery:'none'},{gap:'extra'},{problem:'extra'},{raw:true},{alertAt:undefined}])
    assert.equal(cleanDaily({...data,root:{...data.root,...change}},now),null,JSON.stringify(change));
});

test('missing, failed or stalled daily reads end independently within two seconds',async t=>{
  const read=readDaily=>dailySnapshot({LAB_DMARC_GUARD_ENV:'production',LAB_DAILY_MAIL:{readDaily}},'staged',lab);
  assert.equal(await dailySnapshot({LAB_DMARC_GUARD_ENV:'production'},'staged',lab),null);
  assert.equal(await read(()=>{throw Error('private provider error');}),null);
  assert.equal(await read(async()=>{throw Error('private provider error');}),null);
  t.mock.timers.enable({apis:['setTimeout']});
  let settled=false;
  const pending=read(()=>new Promise(()=>{})).then(result=>{settled=true;return result;});
  t.mock.timers.tick(1999);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(settled,false);
  t.mock.timers.tick(1);
  assert.equal(await pending,null);
});
