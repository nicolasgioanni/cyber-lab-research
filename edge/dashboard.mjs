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
const guardKeys=(value,expected)=>value && typeof value==='object' && !Array.isArray(value) &&
  Object.keys(value).length===expected.length && expected.every(key=>Object.hasOwn(value,key));
function cleanEmailSecurity(data,now) {
  const time=value=>Number.isSafeInteger(value) && value>0 && value<=now;
  const nullableCount=(value,max)=>value===null || (Number.isSafeInteger(value) && value>=0 && value<=max);
  const fields=['version','asOf','armed','policy','spf','dkim','cleanWeeks','verifiedPaths','failures',
    'rollbackReady','nextReview','state','incidents'];
  if (!guardKeys(data,fields) || data.version!==1 || !time(data.asOf) || now-data.asOf>2700 ||
      typeof data.armed!=='boolean' || !['none','quarantine','reject','unknown'].includes(data.policy) ||
      !['pass','fail','unknown'].includes(data.spf) || !['pass','fail','unknown'].includes(data.dkim) ||
      !nullableCount(data.cleanWeeks,2) || !nullableCount(data.verifiedPaths,6) || !nullableCount(data.failures,9999) ||
      typeof data.rollbackReady!=='boolean' || !(data.nextReview===null ||
        (Number.isSafeInteger(data.nextReview) && data.nextReview>0 && data.nextReview<=8640000000000)) ||
      !['observing','blocked','ready','promoted','rolled_back','locked','error'].includes(data.state) ||
      !Array.isArray(data.incidents) || data.incidents.length>5 || data.incidents.some(incident=>
        !guardKeys(incident,['at','kind']) || !time(incident.at) ||
        !['auth_loss','delivery_failure','operator','rollback'].includes(incident.kind))) throw Error('Invalid guard status');
  return {version:1,asOf:data.asOf,armed:data.armed,policy:data.policy,spf:data.spf,dkim:data.dkim,
    cleanWeeks:data.cleanWeeks,verifiedPaths:data.verifiedPaths,failures:data.failures,
    rollbackReady:data.rollbackReady,nextReview:data.nextReview,state:data.state,
    incidents:data.incidents.map(({at,kind})=>({at,kind}))};
}
// Monday's 09:17 New York report covers two complete weeks ending at midnight UTC.
// Calculate the opening time for the actual Monday to account for daylight saving.
function weeklyOpens(monday) {
  const hour=new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',hourCycle:'h23',hour:'2-digit'})
    .format(new Date((monday+14*3600)*1000));
  if (hour!=='09' && hour!=='10') throw Error('Invalid weekly schedule');
  return monday+(hour==='09' ? 14 : 13)*3600+17*60;
}
function cleanWeekly(data,now) {
  const fields=['version','at','periodEnd','sourceAt','policy','status','cleanWeeks'];
  if (!guardKeys(data,fields)) throw Error('Invalid weekly summary');
  const {version,at,periodEnd,sourceAt,policy,status,cleanWeeks}=data;
  if (version!==1 || ![at,periodEnd,sourceAt].every(v=>Number.isSafeInteger(v) && v>0 && v<=now) ||
      now-at>8*86400 || sourceAt<periodEnd || sourceAt>at || at-sourceAt>86400 || periodEnd%86400!==0 ||
      new Date(periodEnd*1000).getUTCDay()!==1 || at<weeklyOpens(periodEnd) || at>=periodEnd+WEEK ||
      now>=weeklyOpens(periodEnd+WEEK) || !['none','quarantine','reject'].includes(policy) ||
      !(status==='review' && cleanWeeks===2 || status==='investigate' && cleanWeeks===0 ||
        status==='insufficient' && [0,1].includes(cleanWeeks))) throw Error('Invalid weekly summary');
  return {version,at,periodEnd,sourceAt,policy,status,cleanWeeks};
}
// A separate live view keeps incoming reports out of the frozen weekly decision.
function cleanCoverage(data,now) {
  const fields=['version','asOf','since','collected','reports','issues','unknown','eligibleWeeks',
    'external','externalAt','gap','alertAt','inbox'];
  if (!guardKeys(data,fields)) throw Error('Invalid mail coverage');
  const {version,asOf,since,collected,reports,issues,unknown,eligibleWeeks,external,externalAt,gap,alertAt,inbox}=data;
  const count=(value,max)=>Number.isSafeInteger(value) && value>=0 && value<=max;
  if (version!==1 || !count(asOf,now) || !asOf || now-asOf>2700 ||
      ![since,collected,externalAt,alertAt].every(t=>t===null || (count(t,asOf) && t>0)) ||
      (since!==null && collected!==null && since>collected) ||
      ![reports,issues,unknown].every(n=>n===null || count(n,400)) ||
      (reports!==null && (issues ?? 0)+(unknown ?? 0)>reports) ||
      !(eligibleWeeks===null || count(eligibleWeeks,2)) ||
      !['none','pending','sent','delivered','failed','unavailable'].includes(external) ||
      !['no_traffic','waiting','overdue','covered','unavailable'].includes(gap)) throw Error('Invalid mail coverage');
  const domains=['root','lab','notify'];
  let totals=null;
  if (inbox!==null) {
    if (!guardKeys(inbox,domains)) throw Error('Invalid reporting domains');
    totals={};
    for (const domain of domains) {
      const item=inbox[domain];
      if (!guardKeys(item,['reports','messages','failures']) ||
          ![item.reports,item.messages,item.failures].every(n=>count(n,1e12)) ||
          item.failures>item.messages || item.reports>item.messages) throw Error('Invalid domain counts');
      totals[domain]={reports:item.reports,messages:item.messages,failures:item.failures};
    }
  }
  return {version,asOf,since,collected,reports,issues,unknown,eligibleWeeks,external,externalAt,gap,alertAt,inbox:totals};
}
function emailSecuritySnapshot(env,mode,now,origin) {
  return guardSnapshot(env,mode,origin,'https://guard.internal/v1/status',cleanEmailSecurity);
}
function weeklySnapshot(env,mode,origin) {
  return guardSnapshot(env,mode,origin,'https://guard.internal/v1/weekly',cleanWeekly);
}
function coverageSnapshot(env,mode,origin) {
  return guardSnapshot(env,mode,origin,'https://guard.internal/v1/coverage',cleanCoverage);
}
function mailMonitorEligible(env,mode,origin) {
  if (env.LAB_DMARC_GUARD_ENV!=='production') return false;
  return OWNER_PORTAL ? origin==='https://owner.lab.nicolasmgioanni.dev' && mode==='enforced' :
    origin==='https://lab.nicolasmgioanni.dev' && ['staged','enforced'].includes(mode);
}

// The daily timer returns only a fixed, read-only projection. Delivery and
// aggregate coverage can refer to different attempts on the same domain.
function cleanDaily(data,now) {
  const time=(t,limit)=>Number.isSafeInteger(t) && t>0 && t<=limit;
  if (!guardKeys(data,['version','asOf','enabled','root','lab','notify']) ||
      data.version!==1 || !time(data.asOf,now) || now-data.asOf>2700 || typeof data.enabled!=='boolean') return null;
  const {version,asOf,enabled}=data;
  const out={version,asOf,enabled};
  for (const key of ['root','lab','notify']) {
    const item=data[key];
    if (!guardKeys(item,['at','next','delivery','gap','due','alertAt','problem'])) return null;
    const {at,next,delivery,gap,due,alertAt,problem}=item;
    if (![at,alertAt].every(t=>t===null || time(t,asOf)) ||
        ![next,due].every(t=>t===null || time(t,asOf+48*3600)) ||
        !['none','submitted','delivered','unconfirmed','failed'].includes(delivery) ||
        !['none','waiting','covered','overdue','unavailable'].includes(gap) ||
        !['none','failure','unconfirmed','missed','unavailable'].includes(problem) ||
        (delivery==='none')!==(at===null) ||
        (gap==='waiting' && (due===null || due<asOf)) ||
        (gap==='overdue' && (due===null || due>asOf))) return null;
    out[key]={at,next,delivery,gap,due,alertAt,problem};
  }
  return out;
}
async function dailySnapshot(env,mode,origin) {
  if (!mailMonitorEligible(env,mode,origin) || !env.LAB_DAILY_MAIL) return null;
  let timer;
  try {
    const data=await Promise.race([env.LAB_DAILY_MAIL.readDaily(),
      new Promise(resolve=>{timer=setTimeout(()=>resolve(null),2000);})]);
    return cleanDaily(data,Math.floor(Date.now()/1000));
  } catch { return null; }
  finally { clearTimeout(timer); }
}

async function guardSnapshot(env,mode,origin,url,validate) {
  if (!mailMonitorEligible(env,mode,origin) || !env.LAB_DMARC_GUARD) return null;
  const controller=new AbortController();
  let timer;
  try {
    return await Promise.race([(async()=>{
      const result=await env.LAB_DMARC_GUARD.fetch(url,{
        method:'GET',redirect:'manual',signal:controller.signal});
      if (result.status!==200 || result.redirected || !/^application\/json(?:\s*;|$)/i.test(result.headers.get('content-type') || '') || !result.body) throw Error();
      const reader=result.body.getReader(),chunks=[];
      let size=0;
      for (;;) {
        const {done,value}=await reader.read();
        if (done) break;
        size+=value.length;
        if (size>8192) { await reader.cancel(); throw Error(); }
        chunks.push(value);
      }
      return validate(JSON.parse(await new Blob(chunks).text()),Math.floor(Date.now()/1000));
    })(),new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort(); reject(Error('Guard timeout'));},2500);})]);
  } catch { return null; }
  finally { clearTimeout(timer); controller.abort(); }
}

// Independent public DNS observations on the signed owner path only. No request
// headers, account identifiers or destination addresses enter these queries.
const reportingDomains=[['root','_dmarc','none'],['lab','_dmarc.lab','reject'],['notify','_dmarc.notify.lab','reject']];
const reportingResolvers=['https://cloudflare-dns.com/dns-query','https://dns.google/resolve'];
let lastReportingCheck;
async function publicPolicy(resolver,name,expected,signal) {
  try {
    const res=await fetch(resolver+'?name='+name+'&type=16',{method:'GET',redirect:'manual',
      headers:{Accept:'application/dns-json'},signal});
    if (res.status!==200 || res.redirected || !res.body ||
        !/^application\/(?:dns-)?json(?:\s*;|$)/i.test(res.headers.get('content-type')||'')) return null;
    const reader=res.body.getReader(), chunks=[];
    let bytes=0;
    for (;;) {
      const {done,value}=await reader.read();
      if (done) break;
      bytes+=value.length;
      if (bytes>8192) { await reader.cancel(); return null; }
      chunks.push(value);
    }
    const data=JSON.parse(await new Blob(chunks).text());
    if (data.TC!==false || ![0,3].includes(data.Status) || data.Question?.length!==1 ||
        data.Question[0].type!==16 || data.Question[0].name?.toLowerCase().replace(/\.$/,'')!==name) return null;
    if (data.Status===3 || !data.Answer?.length) return false;
    if (!Array.isArray(data.Answer) || data.Answer.length!==1) return false;
    const record=data.Answer[0];
    if (record.type!==16 || record.name?.toLowerCase().replace(/\.$/,'')!==name) return false;
    return record.data===expected || record.data==='"'+expected+'"';
  } catch { return null; }
}
async function reportingDns() {
  const at=Math.floor(Date.now()/1000);
  if (lastReportingCheck && at>=lastReportingCheck.at && at-lastReportingCheck.at<60) return lastReportingCheck;
  const controller=new AbortController();
  let timer;
  try {
    const rows=await Promise.race([
      Promise.all(reportingDomains.map(async ([key,label,policy])=>{
        const expected='v=DMARC1; p='+policy+'; rua=mailto:dmarc-reports@check.nicolasmgioanni.dev;';
        const results=await Promise.all(reportingResolvers.map(resolver=>
          publicPolicy(resolver,label+'.nicolasmgioanni.dev',expected,controller.signal)));
        const verdict=results.every(v=>v===true) ? policy : results.every(v=>v===false) ? 'mismatch' : 'unknown';
        return [key,verdict];
      })),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('DNS deadline')),1800);})
    ]);
    // Only fixed labels and the observation time are retained in memory.
    lastReportingCheck={at,...Object.fromEntries(rows)};
    return lastReportingCheck;
  } catch { return null; }
  finally { clearTimeout(timer); controller.abort(); }
}

async function ownerMonitor(request,env,ownerArgs) {
  if (new URL(request.url).search) return reviewJson({error:'Invalid dashboard request.'},400);
  if (request.method==='HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
  const db=env.LAB_EVENTS;
  const state = await db.prepare('SELECT mode,unixepoch() AS now FROM owner_device_policy WHERE singleton=1').first();
  const origin=new URL(request.url).origin;
  const [lab,home,site,emailSecurity,postmark,coverage,daily]=await Promise.all([
    labAlerts(env),homeSnapshot(env,state.mode,state.now),portfolioSnapshot(db),
    emailSecuritySnapshot(env,state.mode,state.now,origin),weeklySnapshot(env,state.mode,origin),
    coverageSnapshot(env,state.mode,origin),dailySnapshot(env,state.mode,origin)]);
  // Join only inside this owner request. No mail data enters the public site cache.
  const portfolio={...site,postmark,coverage};
  if (daily) portfolio.daily=daily;
  if (coverage) portfolio.reportingDns=await reportingDns();
  if (!await db.prepare(OWNER_SESSION).bind(...ownerArgs).first()) return sessionEnded();
  return reviewJson({asOf:state.now,lab,home,portfolio,emailSecurity});
}

// The dashboard consumes only a small, public producer contract. The cache contains
// the projected result, never GitHub's response or any owner request information.
const PORTFOLIO_API='https://api.github.com/repos/nicolasgioanni/Smart-Porfolio';
const PORTFOLIO_WORKFLOW=466196683, PORTFOLIO_REPO=1285636508;

// Distinguish transport failures from invalid or untrusted producer responses.
const PORTFOLIO_NETWORK=Symbol('network'), PORTFOLIO_TIMEOUT=Symbol('timeout'), PORTFOLIO_HTTP=Symbol('http'),
  PORTFOLIO_DENIED=Symbol('denied'), PORTFOLIO_RATE=Symbol('rate-limit'), PORTFOLIO_VALIDATION=Symbol('response-validation');
const portfolioTemporary=error=>[PORTFOLIO_NETWORK,PORTFOLIO_TIMEOUT,PORTFOLIO_HTTP].includes(error);
const PORTFOLIO_CATEGORIES=new Set([PORTFOLIO_NETWORK,PORTFOLIO_TIMEOUT,PORTFOLIO_HTTP,PORTFOLIO_RATE,PORTFOLIO_DENIED,PORTFOLIO_VALIDATION]);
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
  // A reset time appears even on responses with plenty of quota left.
  const exhausted=res.headers.get('x-ratelimit-remaining')==='0';
  if (exhausted) {
    const reset=Number(res.headers.get('x-ratelimit-reset'))-Math.floor(Date.now()/1000);
    context.backoff=Math.min(86400,Math.max(60,Number.isSafeInteger(reset)?reset:0));
  }
  if (retryAfter || res.status===403 || res.status===429) {
    const seconds=/^\d+$/.test(retryAfter || '') ? Number(retryAfter) :
      Math.ceil((Date.parse(retryAfter || '')-Date.now())/1000);
    context.backoff=Math.min(86400,Math.max(context.backoff,60,Number.isFinite(seconds)?seconds:0));
    if (res.status===403 && !exhausted && !retryAfter) throw PORTFOLIO_DENIED;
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
  if (context.backoff) throw PORTFOLIO_RATE;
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
function portfolioResult(run,jobs) {
  const base={runId:run.id,at:Date.parse(run.created_at)/1000};
  const pending=run.status!=='completed';
  const fallback={...base,status:pending?'pending':'unavailable',passed:null,failed:null,unavailable:null};
  if (pending || !jobs || !Array.isArray(jobs.jobs)) return fallback;
  const matches=jobs.jobs.filter(job=>job.name==='public');
  if (matches.length!==1 || !Array.isArray(matches[0].steps)) return fallback;
  const job=matches[0];
  const prefix='SOC v1 public ';
  const steps=job.steps.filter(step=>typeof step.name==='string' && step.name.startsWith(prefix));
  if (steps.length!==1 || job.run_id!==run.id || job.run_attempt!==run.run_attempt ||
      job.status!=='completed' || !['success','failure'].includes(job.conclusion) ||
      steps[0].status!=='completed' || steps[0].conclusion!=='success') return fallback;
  const step=steps[0];
  const match=/^SOC v1 public (0|[1-9]\d*) (0|[1-9]\d*) (0|[1-9]\d*)$/.exec(step.name);
  if (!match) return fallback;
  const [passed,failed,unavailable]=match.slice(1).map(Number);
  if (![passed,failed,unavailable].every(Number.isSafeInteger) || passed+failed+unavailable!==81) return fallback;
  const status=failed?'fail':unavailable?'unavailable':'pass';
  if (job.conclusion!==(status==='pass'?'success':'failure')) return fallback;
  return {...base,status,passed,failed,unavailable};
}
// Recheck the exact public projection before returning a stored row. Cached
// history is informational only and never fills the current result on an error.
function storedSite(value,now) {
  if (!value || value.length>256) return null;
  let report;
  try { report=JSON.parse(value); } catch { return null; }
  if (!guardKeys(report,['runId','at','status','passed','failed','unavailable'])) return null;
  const {runId,at,status,passed,failed,unavailable}=report;
  if (!Number.isSafeInteger(runId) || runId<=0 || !Number.isSafeInteger(at) || at<=0 || at>now+300) return null;
  const counts=[passed,failed,unavailable];
  if (counts.every(n=>n===null)) return ['pending','unavailable'].includes(status) ? report : null;
  if (!counts.every(n=>Number.isSafeInteger(n) && n>=0) || passed+failed+unavailable!==81 ||
      status!==(failed?'fail':unavailable?'unavailable':'pass')) return null;
  return report;
}

function portfolioDelay(issue,retryAt,previous,now) {
  const result={public:null,siteIssue:issue};
  if (retryAt>now) result.siteRetryAt=retryAt;
  else if (issue==='busy') result.retryable=true;
  if (['limit','busy','denied'].includes(issue) && previous && previous.passed!==null &&
      previous.at<=now && now-previous.at<=36*3600) result.lastSite=previous;
  return result;
}

async function portfolioSnapshot(db) {
  const start=Math.floor(Date.now()/1000),lease=start+12;
  let previous=null;
  try {
    const row=await db.prepare('SELECT refresh_after,valid_until,lease_until,issue,report FROM site_check_feed WHERE singleton=1').first();
    previous=storedSite(row.report,start);
    if (row.refresh_after>start) {
      if (row.issue) return portfolioDelay(row.issue,row.refresh_after,previous,start);
      if (row.valid_until<=start) return portfolioDelay('limit',row.refresh_after,previous,start);
      if (previous) return {public:previous};
    }
    // Concurrent dashboard tabs, regions and cold starts share one bounded
    // refresh. A crashed invocation cannot hold the lease indefinitely.
    if (row.lease_until>start) return portfolioDelay('busy',0,previous,start);
    const claimed=await db.prepare('UPDATE site_check_feed SET lease_until=? WHERE singleton=1 AND lease_until<=? AND refresh_after=?')
      .bind(lease,start,row.refresh_after).run();
    if (claimed.meta.changes!==1) return portfolioDelay('busy',0,previous,start);
  } catch {
    portfolioDiagnostic('cache',PORTFOLIO_VALIDATION);
    return portfolioDelay('busy',0,null,start);
  }
  const context={deadline:performance.now()+6000,backoff:0};
  let report=null,issue=null,delay=60;
  try {
    const data=await portfolioJson(PORTFOLIO_API+'/actions/workflows/'+PORTFOLIO_WORKFLOW+'/runs?branch=main&per_page=20',context,'list');
    if (!Array.isArray(data.workflow_runs)) { portfolioDiagnostic('list',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION; }
    const candidates=data.workflow_runs.filter(run=>['schedule','workflow_dispatch'].includes(run.event));
    if (candidates.some(run=>!portfolioRun(run))) { portfolioDiagnostic('list',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION; }
    const runs=candidates.sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at) || b.id-a.id);
    const run=runs[0];
    // Once the latest run is known, a prior run or attempt cannot stand in for it.
    previous=null;
    let jobs;
    if (run?.status==='completed') {
      jobs=await portfolioJson(PORTFOLIO_API+'/actions/runs/'+run.id+'/attempts/'+run.run_attempt+'/jobs?per_page=100',context,'jobs');
      if (!Array.isArray(jobs.jobs) || !Number.isSafeInteger(jobs.total_count) || jobs.total_count!==jobs.jobs.length) {
        portfolioDiagnostic('jobs',PORTFOLIO_VALIDATION); throw PORTFOLIO_VALIDATION;
      }
    }
    if (!run) issue='empty';
    else {
      report=portfolioResult(run,jobs);
      if (report.passed!==null) delay=600;
      else if (report.status==='pending') delay=30;
    }
  } catch (error) {
    issue=error===PORTFOLIO_RATE ? 'limit' : error===PORTFOLIO_DENIED ? 'denied' :
      portfolioTemporary(error) ? 'busy' : 'invalid';
    if (issue==='busy') delay=0;
    if (issue!=='invalid') report=previous;
  }
  const now=Math.floor(Date.now()/1000);
  const next=now+Math.max(delay,context.backoff);
  try {
    const saved=await db.prepare('UPDATE site_check_feed SET refresh_after=?,valid_until=?,lease_until=0,issue=?,report=? WHERE singleton=1 AND lease_until=?')
      .bind(next,issue ? 0 : now+delay,issue,report ? JSON.stringify(report) : null,lease).run();
    if (saved.meta.changes!==1) return portfolioDelay('busy',0,null,now);
  } catch { portfolioDiagnostic('cache',PORTFOLIO_VALIDATION); }
  return issue ? portfolioDelay(issue,next,report,now) : {public:report};
}
