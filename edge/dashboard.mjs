// The example and live paths share the same narrow read-only contract.
// A disconnected live connector must never silently substitute example records.
function sampleHome(now) {
  const event = (id,at,event,route,outcome,severity) =>
    ({id,at,event,route,outcome,severity,ip:null,country:null,revision:null});
  return {version:1,source:'synthetic',asOf:now,health:{status:'current',lastSync:now,gap:false,more:false},
    hosts:[{name:'sensor-01',status:'online',lastSeen:now-60}],
    alerts:[{id:2,at:now-120,event:'owner_role_changed',severity:'critical'}],
    events:[event(2,now-120,'owner_role_changed','owner','changed','critical'),
            event(1,now-180,'signed_in','login','allowed','info')]};
}

function cleanHome(data, now) {
  const time = value => Number.isSafeInteger(value) && value>0 && value<=now;
  const label = name => typeof name==='string' && /^[a-zA-Z0-9_-]{1,60}$/.test(name);
  const check = condition => {if (!condition) throw Error('Invalid snapshot');};
  const health=data.health;
  check(data.version===1 && data.source==='home' && time(data.asOf) && now-data.asOf<900 &&
    ['current','stale','disconnected'].includes(health.status) && (health.lastSync===null || time(health.lastSync)) &&
    typeof health.more==='boolean' && typeof health.gap==='boolean' &&
    [data.hosts,data.events,data.alerts].every(a=>Array.isArray(a) && a.length<=20));
  const entry = ({id,at,event,severity}) => {
    check(Number.isSafeInteger(id) && id>0 && time(at) && at>now-WEEK && label(event) &&
      ['info','warning','critical'].includes(severity));
    return {id,at,event,severity};
  };
  return {version:1,source:'home',asOf:data.asOf,
    health:{lastSync:health.lastSync,more:health.more,gap:health.gap,
      status:health.status==='current' && (health.more || !health.lastSync || now-health.lastSync>=900) ? 'stale' : health.status},
    hosts:data.hosts.map(({name,status,lastSeen})=>{
      check(label(name) && ['online','offline','unknown'].includes(status) && (lastSeen===null || time(lastSeen)));
      return {name,status,lastSeen};
    }),alerts:data.alerts.map(entry),
    events:data.events.map(row=>{
      const {ip,country,revision,route,outcome}=row;
      check(label(route) && label(outcome) && (ip===null || (typeof ip==='string' && monitorIP(ip)===ip)) &&
        (country===null || /^[A-Z]{2}$/.test(country)) && (revision===null || /^[a-f0-9]{16}$/.test(revision)));
      return {...entry(row),route,outcome,ip,country,revision};
    })};
}

async function homeSnapshot(env,mode,now) {
  if (env.LAB_HOME_MODE !== 'live') return sampleHome(now);
  // Only a service binding to the future private adapter can select the origin.
  // No public URL is accepted from a browser, environment variable or snapshot.
  try {
    if (mode!=='enforced' || !env.LAB_HOME || !/^[a-f0-9]{64}$/.test(env.LAB_HOME_TOKEN || '') ||
        await digest(text.encode(env.LAB_HOME_TOKEN)) === env.LAB_SOC_TOKEN_SHA256) throw Error();
    const result=await env.LAB_HOME.fetch('https://home.internal/v1/snapshot',{
      method:'GET',headers:{Authorization:'Bearer '+env.LAB_HOME_TOKEN},redirect:'error',signal:AbortSignal.timeout(4500)});
    if (!result.ok || !result.headers.get('Content-Type')?.startsWith('application/json')) throw Error();
    const reader=result.body.getReader(), chunks=[];
    let size=0;
    for (;;) {
      const {done,value}=await reader.read();
      if (done) break;
      size+=value.length;
      if (size>65536) { await reader.cancel(); throw Error(); }
      chunks.push(value);
    }
    return cleanHome(JSON.parse(await new Blob(chunks).text()),Math.floor(Date.now()/1000));
  } catch { return {source:'home',health:{status:'disconnected',lastSync:null},hosts:[],alerts:[],events:[]}; }
}

// Only the authorized production owner route can call the private guard.
// Project an exact, bounded contract; never pass provider fields through to the browser.
function cleanEmailSecurity(data,now) {
  const keys=(value,expected)=>value && typeof value==='object' && !Array.isArray(value) &&
    Object.keys(value).length===expected.length && expected.every(key=>Object.hasOwn(value,key));
  const time=value=>Number.isSafeInteger(value) && value>0 && value<=now;
  const nullableCount=(value,max)=>value===null || (Number.isSafeInteger(value) && value>=0 && value<=max);
  const fields=['version','asOf','armed','policy','spf','dkim','cleanWeeks','verifiedPaths','failures',
    'rollbackReady','nextReview','state','incidents'];
  if (!keys(data,fields) || data.version!==1 || !time(data.asOf) || now-data.asOf>2700 ||
      typeof data.armed!=='boolean' || !['none','quarantine','reject','unknown'].includes(data.policy) ||
      !['pass','fail','unknown'].includes(data.spf) || !['pass','fail','unknown'].includes(data.dkim) ||
      !nullableCount(data.cleanWeeks,2) || !nullableCount(data.verifiedPaths,6) || !nullableCount(data.failures,9999) ||
      typeof data.rollbackReady!=='boolean' || !(data.nextReview===null ||
        (Number.isSafeInteger(data.nextReview) && data.nextReview>0 && data.nextReview<=8640000000000)) ||
      !['observing','blocked','ready','promoted','rolled_back','locked','error'].includes(data.state) ||
      !Array.isArray(data.incidents) || data.incidents.length>5 || data.incidents.some(incident=>
        !keys(incident,['at','kind']) || !time(incident.at) ||
        !['auth_loss','delivery_failure','operator','rollback'].includes(incident.kind))) throw Error('Invalid guard status');
  return {version:1,asOf:data.asOf,armed:data.armed,policy:data.policy,spf:data.spf,dkim:data.dkim,
    cleanWeeks:data.cleanWeeks,verifiedPaths:data.verifiedPaths,failures:data.failures,
    rollbackReady:data.rollbackReady,nextReview:data.nextReview,state:data.state,
    incidents:data.incidents.map(({at,kind})=>({at,kind}))};
}
async function emailSecuritySnapshot(env,mode,now,origin) {
  const eligible=OWNER_PORTAL ? origin==='https://owner.lab.nicolasmgioanni.dev' && mode==='enforced' :
    origin==='https://lab.nicolasmgioanni.dev' && ['staged','enforced'].includes(mode);
  if (!eligible || env.LAB_DMARC_GUARD_ENV!=='production' || !env.LAB_DMARC_GUARD) return null;
  const controller=new AbortController();
  let timer;
  try {
    return await Promise.race([(async()=>{
      const result=await env.LAB_DMARC_GUARD.fetch('https://guard.internal/v1/status',{
        method:'GET',redirect:'manual',signal:controller.signal});
      if (!result.ok || result.redirected || !/^application\/json(?:\s*;|$)/i.test(result.headers.get('content-type') || '') || !result.body) throw Error();
      const reader=result.body.getReader(),chunks=[];
      let size=0;
      for (;;) {
        const {done,value}=await reader.read();
        if (done) break;
        size+=value.length;
        if (size>8192) { await reader.cancel(); throw Error(); }
        chunks.push(value);
      }
      return cleanEmailSecurity(JSON.parse(await new Blob(chunks).text()),Math.floor(Date.now()/1000));
    })(),new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort(); reject(Error('Guard timeout'));},2500);})]);
  } catch { return null; }
  finally { clearTimeout(timer); controller.abort(); }
}

async function ownerMonitor(request,env,ownerArgs) {
  if (new URL(request.url).search) return reviewJson({error:'Invalid dashboard request.'},400);
  if (request.method==='HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
  const db=env.LAB_EVENTS;
  const state = await db.prepare('SELECT mode,unixepoch() AS now FROM owner_device_policy WHERE singleton=1').first();
  const [lab,home,portfolio,emailSecurity]=await Promise.all([labAlerts(env),homeSnapshot(env,state.mode,state.now),portfolioSnapshot(),
    emailSecuritySnapshot(env,state.mode,state.now,new URL(request.url).origin)]);
  if (!await db.prepare(OWNER_SESSION).bind(...ownerArgs).first()) return sessionEnded();
  return reviewJson({asOf:state.now,lab,home,portfolio,emailSecurity});
}

// The dashboard consumes only a small, public producer contract. The cache contains
// the projected result, never GitHub's response or any owner request information.
const PORTFOLIO_API='https://api.github.com/repos/nicolasgioanni/Smart-Porfolio';
const PORTFOLIO_CACHE='https://portfolio-monitor.internal/v2/summary';
const PORTFOLIO_WORKFLOW=466196683, PORTFOLIO_REPO=1285636508;

// Distinguish transport failures from invalid or untrusted producer responses.
const PORTFOLIO_NETWORK=Symbol('network'), PORTFOLIO_TIMEOUT=Symbol('timeout'), PORTFOLIO_HTTP=Symbol('http'),
  PORTFOLIO_RATE=Symbol('rate-limit'), PORTFOLIO_VALIDATION=Symbol('response-validation');
const portfolioTemporary=error=>[PORTFOLIO_NETWORK,PORTFOLIO_TIMEOUT,PORTFOLIO_HTTP].includes(error);
const PORTFOLIO_CATEGORIES=new Set([PORTFOLIO_NETWORK,PORTFOLIO_TIMEOUT,PORTFOLIO_HTTP,PORTFOLIO_RATE,PORTFOLIO_VALIDATION]);
function portfolioDiagnostic(stage,error) {
  console.warn('Portfolio monitor',stage,PORTFOLIO_CATEGORIES.has(error)?error.description:'response-validation');
}
async function portfolioRead(url,context,controller) {
  let res;
  try {
    res=await fetch(url,{headers:{'Accept':'application/vnd.github+json','User-Agent':'cyber-lab-owner-dashboard',
      'X-GitHub-Api-Version':'2022-11-28'},redirect:'manual',signal:controller.signal});
  } catch { throw PORTFOLIO_NETWORK; }
  if (controller.signal.aborted) throw PORTFOLIO_TIMEOUT;
  const retryAfter=res.headers.get('retry-after');
  if (retryAfter || res.status===403 || res.status===429) {
    const seconds=/^\d+$/.test(retryAfter || '') ? Number(retryAfter) :
      Math.ceil((Date.parse(retryAfter || '')-Date.now())/1000);
    const reset=(res.status===403 || res.status===429) ?
      Number(res.headers.get('x-ratelimit-reset'))-Math.floor(Date.now()/1000) : 0;
    context.backoff=Math.min(86400,Math.max(context.backoff,60,Number.isFinite(seconds)?seconds:0,Number.isFinite(reset)?reset:0));
    throw PORTFOLIO_RATE;
  }
  if (!res.redirected && (res.status===408 || [500,502,503,504].includes(res.status))) throw PORTFOLIO_HTTP;
  if (res.status!==200 || res.redirected || !/^[ \t]*application\/json[ \t]*(?:;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8")[ \t]*)?$/i.test(res.headers.get('content-type') || '') || !res.body) throw PORTFOLIO_VALIDATION;
  const reader=res.body.getReader(), chunks=[];
  let size=0;
  for (;;) {
    let part;
    try { part=await reader.read(); } catch { throw PORTFOLIO_NETWORK; }
    if (controller.signal.aborted) throw PORTFOLIO_TIMEOUT;
    if (part.done) break;
    size+=part.value.length;
    if (size>1048576) throw PORTFOLIO_VALIDATION;
    chunks.push(part.value);
  }
  try { return JSON.parse(await new Blob(chunks).text()); } catch { throw PORTFOLIO_VALIDATION; }
}
async function portfolioJson(url,context,stage) {
  let previous;
  for (let attempt=0;attempt<2;attempt++) {
    const remaining=context.deadline-performance.now();
    // An initial jobs request can use the remaining budget; retries need at least two seconds.
    if (remaining<=0 || (attempt>0 && remaining<2000) || context.backoff) {
      const error=previous || PORTFOLIO_TIMEOUT;
      portfolioDiagnostic(stage,error);
      throw error;
    }
    const controller=new AbortController();
    let timer;
    try {
      const value=await Promise.race([portfolioRead(url,context,controller),
        new Promise((_,reject)=>{ timer=setTimeout(()=>{controller.abort(); reject(PORTFOLIO_TIMEOUT);},Math.min(2800,remaining)); })]);
      if (previous) portfolioDiagnostic(stage,previous);
      return value;
    } catch (error) {
      if (!portfolioTemporary(error) || attempt===1 || context.backoff) {
        portfolioDiagnostic(stage,error);
        throw error;
      }
      previous=error;
    } finally { clearTimeout(timer); controller.abort(); }
  }
}

function portfolioRun(run) {
  const at=Date.parse(run.created_at)/1000;
  return Number.isSafeInteger(run.id) && run.id>0 && Number.isSafeInteger(run.run_attempt) && run.run_attempt>0 &&
    Number.isSafeInteger(at) && at>0 && at<=Math.floor(Date.now()/1000)+300 && run.workflow_id===PORTFOLIO_WORKFLOW &&
    run.path==='.github/workflows/observability.yml' && run.repository?.id===PORTFOLIO_REPO &&
    run.repository?.private===false && run.head_repository?.id===PORTFOLIO_REPO &&
    run.head_branch==='main' && ['schedule','workflow_dispatch'].includes(run.event);
}
function portfolioMonday(run) {
  return new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',weekday:'short'}).format(new Date(run.created_at))==='Mon';
}
function portfolioResult(run,jobs,kind) {
  const base={runId:run.id,at:Date.parse(run.created_at)/1000};
  const pending=run.status!=='completed';
  const fallback=kind==='public' ? {...base,status:pending?'pending':'unavailable',passed:null,failed:null,unavailable:null} :
    {...base,status:pending?'pending':'unavailable',policy:'unavailable',cleanWeeks:null};
  if (pending || !jobs || !Array.isArray(jobs.jobs)) return fallback;
  const matches=jobs.jobs.filter(job=>job.name===kind);
  if (matches.length!==1 || !Array.isArray(matches[0].steps)) return fallback;
  const job=matches[0];
  const prefix='SOC v1 '+kind+' ';
  const steps=job.steps.filter(step=>typeof step.name==='string' && step.name.startsWith(prefix));
  if (steps.length!==1 || job.run_id!==run.id || job.run_attempt!==run.run_attempt ||
      job.status!=='completed' || !['success','failure'].includes(job.conclusion) ||
      steps[0].status!=='completed' || steps[0].conclusion!=='success') return fallback;
  const step=steps[0];
  if (kind==='public') {
    const match=/^SOC v1 public (0|[1-9]\d*) (0|[1-9]\d*) (0|[1-9]\d*)$/.exec(step.name);
    if (!match) return fallback;
    const [passed,failed,unavailable]=match.slice(1).map(Number);
    if (![passed,failed,unavailable].every(Number.isSafeInteger) || passed+failed+unavailable!==81) return fallback;
    const status=failed?'fail':unavailable?'unavailable':'pass';
    if (job.conclusion!==(status==='pass'?'success':'failure')) return fallback;
    return {...base,status,passed,failed,unavailable};
  }
  const match=/^SOC v1 postmark (none|quarantine|reject|unavailable) (unconfigured|unavailable|insufficient|investigate|review) ([0-2])$/.exec(step.name);
  if (!match) return fallback;
  const [,policy,status,weeks]=match;
  const successful=['review','insufficient'].includes(status);
  if (job.conclusion!==(successful?'success':'failure') ||
      (status==='review' && (policy==='unavailable' || weeks!=='2')) ||
      (status==='insufficient' && (policy==='unavailable' || weeks==='2'))) return fallback;
  return {...base,status,policy,cleanWeeks:Number(weeks)};
}
async function portfolioSnapshot() {
  const cache=globalThis.caches?.default;
  try {
    const cached=await cache?.match(PORTFOLIO_CACHE);
    if (cached) return await cached.json();
  } catch { /* cache errors must not affect the dashboard */ }
  let result=null, retryable=false;
  const context={deadline:performance.now()+6000,backoff:0};
  try {
    const data=await portfolioJson(PORTFOLIO_API+'/actions/workflows/'+PORTFOLIO_WORKFLOW+'/runs?branch=main&per_page=20',context,'list');
    if (!Array.isArray(data.workflow_runs)) { portfolioDiagnostic('list',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION; }
    const candidates=data.workflow_runs.filter(run=>['schedule','workflow_dispatch'].includes(run.event));
    if (candidates.some(run=>!portfolioRun(run))) { portfolioDiagnostic('list',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION; }
    const runs=candidates.sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at) || b.id-a.id);
    const publicRun=runs[0], postmarkRun=runs.find(run=>run.event==='workflow_dispatch' || portfolioMonday(run));
    const selected=[...new Map([publicRun,postmarkRun].filter(Boolean).map(run=>[run.id,run])).values()];
    const jobs=new Map(await Promise.all(selected.filter(run=>run.status==='completed').map(async run=>{
      try {
        const value=await portfolioJson(PORTFOLIO_API+'/actions/runs/'+run.id+'/attempts/'+run.run_attempt+'/jobs?per_page=100',context,'jobs');
        if (!Array.isArray(value.jobs) || !Number.isSafeInteger(value.total_count) || value.total_count!==value.jobs.length) {
          portfolioDiagnostic('jobs',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION;
        }
        return [run.id,value];
      } catch (error) {
        if (portfolioTemporary(error)) retryable=true;
        return [run.id,null];
      }
    })));
    // Each selected run is independent; a failed or invalid jobs page cannot supply that column.
    const project=(run,kind)=>run && (run.status!=='completed' || jobs.get(run.id)) ? portfolioResult(run,jobs.get(run.id),kind) : null;
    result={public:project(publicRun,'public'),postmark:project(postmarkRun,'postmark')};
    if (selected.length && !result.public && !result.postmark) result=null;
  } catch (error) { retryable=portfolioTemporary(error); }
  if (retryable && !context.backoff) return {...(result || {public:null,postmark:null}),retryable:true};
  try {
    if (cache) await cache.put(PORTFOLIO_CACHE,Response.json(result,{headers:{'Cache-Control':'public, max-age='+
      (context.backoff || (result?'600':'60'))}}));
  } catch { /* cache availability is optional */ }
  return result;
}
