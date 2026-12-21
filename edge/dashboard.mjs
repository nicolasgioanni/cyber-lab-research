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

async function ownerMonitor(request,env,ownerArgs) {
  if (new URL(request.url).search) return reviewJson({error:'Invalid dashboard request.'},400);
  if (request.method==='HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
  const db=env.LAB_EVENTS;
  const state = await db.prepare('SELECT mode,unixepoch() AS now FROM owner_device_policy WHERE singleton=1').first();
  const [lab,home]=await Promise.all([labAlerts(env),homeSnapshot(env,state.mode,state.now)]);
  if (!await db.prepare(OWNER_SESSION).bind(...ownerArgs).first()) return sessionEnded();
  return reviewJson({asOf:state.now,lab,home});
}
