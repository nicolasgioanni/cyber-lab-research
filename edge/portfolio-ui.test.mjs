import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const source=readFileSync(new URL('../site/assets/dashboard.js',import.meta.url),'utf8');
const now=1800000000;
class Node {
  constructor(tag) { this.tag=tag; this.children=[]; this.dataset={}; this.classList={add(){}}; }
  append(...children) { this.children.push(...children); }
  setAttribute() {}
  set textContent(value) { this.text=String(value); this.children=[]; }
  get textContent() { return (this.text || '')+this.children.map(child=>child.textContent).join(' '); }
}
function dashboard() {
  const events={};
  let requests=0;
  const window={labBrowserSession:{fetch(){ requests++; throw Error('unexpected request'); }},
    addEventListener(name,fn){ events[name]=fn; }};
  const document={hidden:false,createElement:tag=>new Node(tag),querySelector:()=>null,addEventListener(){}};
  const FixedDate=class extends Date { static now() { return now*1000; } };
  const script=source.replace("  window.addEventListener('lab-private-ready', start);",
    "  window.testPortfolio=portfolioStatus; window.testEmail=emailSecurityStatus; window.testAlerts=alerts;\n  window.addEventListener('lab-private-ready', start);");
  runInNewContext(script,{window,document,location:{pathname:'/dashboard'},Date:FixedDate,clearTimeout,AbortController});
  return {render:window.testPortfolio,email:window.testEmail,alerts:window.testAlerts,events,get requests(){ return requests; }};
}
const links=node=>[...(node.tag==='a' ? [node] : []),...node.children.flatMap(links)];

test('portfolio health labels Cloudflare weekly coverage and links only the GitHub site run',()=>{
  const card=dashboard().render({public:{runId:123,at:now-20,status:'pass',passed:9,failed:0,unavailable:0},
    postmark:{runId:456,at:now-30,sourceAt:now-60,periodEnd:Date.parse('2027-01-11T00:00:00Z')/1000,status:'review',policy:'none',cleanWeeks:2}});
  assert.match(card.textContent,/Site checks.*Passed.*9 passed · 0 failed · 0 unavailable.*Current/s);
  assert.match(card.textContent,/DMARC reporting.*Cloudflare · Weekly.*Review.*2 \/ 2.*None.*2026-12-28 – 2027-01-10.*Current.*Data collected.*Reported/s);
  assert.deepEqual(links(card).map(link=>link.href),[
    'https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/123']);
});

test('missing and stale reports remain distinct from current data',()=>{
  const render=dashboard().render;
  assert.match(render(null).textContent,/Site checks.*Unknown.*DMARC reporting.*Unknown/s);
  const card=render({public:{at:now-36*3600-1,status:'fail'},postmark:{at:now-8*86400-1,status:'insufficient'}});
  assert.match(card.textContent,/Hold · stale.*Stale.*Hold · stale.*Stale/s);
  assert.doesNotMatch(card.textContent,/Failed|insufficient data/);
  const oldGood=render({public:{at:now-36*3600-1,status:'pass'},postmark:{at:now-8*86400-1,status:'review'}});
  assert.doesNotMatch(oldGood.textContent,/Passed|Review/);
  const boundary=render({public:{at:now-36*3600,status:'pending'},postmark:{at:now-8*86400,status:'investigate'}});
  assert.match(boundary.textContent,/Pending.*Current.*Investigate.*Current/s);
});

test('untrusted fields cannot produce markup, links or trusted labels',()=>{
  const card=dashboard().render({public:{runId:'123/../../evil',at:999999999999999,status:'<img>',passed:'<img>'},
    postmark:{runId:-1,at:now+1,status:{toString:'bad'},policy:'__proto__',cleanWeeks:-1}});
  assert.doesNotMatch(card.textContent,/<img>|__proto__/);
  assert.match(card.textContent,/Hold · no current report.*Unavailable.*DMARC reporting.*Hold · no current report/s);
  assert.equal(links(card).length,0);
});

const previousSite={runId:123,at:now-60,status:'pass',passed:81,failed:0,unavailable:0};
const delayedSite={public:null,siteIssue:'limit',siteRetryAt:now+120,lastSite:previousSite};

test('site delays explicitly separate the retry time from the previous run',()=>{
  const ui=dashboard();
  const card=ui.render(delayedSite);
  assert.match(card.textContent,/Result Hold · GitHub rate limit.*Retry after 2027-01-15 08:02:00 UTC/s);
  assert.match(card.textContent,/Last verified checks 81 succeeded · 0 failed · 0 unavailable.*Previous run 2027-01-15 07:59:00 UTC.*View previous site check run/s);
  assert.doesNotMatch(card.textContent,/Current|Passed|View site check run/);
  assert.deepEqual(links(card).map(a=>a.href),['https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/123']);
  assert.match(ui.render({public:null,siteIssue:'denied'}).textContent,/Hold · GitHub denied access/);
  assert.match(ui.render({public:null,siteIssue:'busy'},true).textContent,/Retrying… Refresh delayed/);
  assert.equal(ui.requests,0);
});

test('invalid or missing workflow evidence never shows prior checks',()=>{
  const render=dashboard().render;
  for (const [siteIssue,expected] of [['invalid','Report failed validation'],['empty','No eligible workflow run'],
    ['__proto__','no current report'],['<img>','no current report'],[['busy'],'no current report']]) {
    const card=render({...delayedSite,siteIssue});
    assert.ok(card.textContent.includes('Result Hold · '+expected));
    assert.doesNotMatch(card.textContent,/Last verified|Previous run|81 succeeded|__proto__|<img>/);
    assert.equal(links(card).length,0);
  }
  for (const patch of [{at:now+1},{at:now-36*3600-1},{runId:'123/other'},{status:'pending'},{failed:-1}]) {
    const card=render({...delayedSite,lastSite:{...previousSite,...patch}});
    assert.doesNotMatch(card.textContent,/Last verified|Previous run/);
    assert.equal(links(card).length,0);
  }
  for (const siteRetryAt of [now,now-1,'1800000120',now+86401,Number.MAX_SAFE_INTEGER])
    assert.doesNotMatch(render({...delayedSite,siteRetryAt}).textContent,/Retry after/);
});

test('an actual workflow run always takes precedence over delay metadata',()=>{
  for (const status of ['pending','fail','pass','unavailable']) {
    const card=dashboard().render({...delayedSite,public:{runId:456,at:now,status}});
    assert.match(card.textContent,/Freshness Current/);
    assert.doesNotMatch(card.textContent,/GitHub rate limit|Retry after|Last verified|Previous run|81 succeeded/);
    assert.deepEqual(links(card).map(a=>a.href),['https://github.com/nicolasgioanni/Smart-Porfolio/actions/runs/456']);
  }
});

const live={version:1,asOf:now,since:now-86401,collected:now-20,reports:0,issues:0,unknown:0,eligibleWeeks:0,
  external:'delivered',externalAt:now-40,gap:'waiting',alertAt:null,
  inbox:{root:{reports:7,messages:8,failures:3},lab:{reports:0,messages:0,failures:0},
    notify:{reports:5,messages:12,failures:0}}};
const report={at:now-60,status:'insufficient',cleanWeeks:0};

test('live status separates test delivery, history and other domains from the weekly score',()=>{
  const ui=dashboard();
  const card=ui.render({postmark:report,coverage:live});
  assert.match(card.textContent,/0 \/ 2.*Postmark coverage.*No reports yet.*Building · 0 \/ 2 full weeks.*Retained reports 0/s);
  assert.match(card.textContent,/Gmail test Delivered.*Awaiting reports.*Last gap alert None recorded/s);
  assert.match(card.textContent,/Last 14 days.*RootDNS unconfirmed 7 8 3.*labDNS unconfirmed 0 0 0.*notify.labDNS unconfirmed 5 12 0/s);
  assert.equal(ui.requests,0);
  assert.equal(links(card).length,0);
  const show=patch=>ui.render({postmark:report,coverage:{...live,reports:2,eligibleWeeks:2,...patch}}).textContent;
  assert.match(show({gap:'overdue',alertAt:now-60}),/Weekly coverage incomplete.*Overdue · 48h or more.*Last gap alert .* UTC/s);
  assert.match(show({issues:1}),/Check authentication.*1 flagged/s);
  assert.match(show({unknown:1}),/Unclassified reports.*1 unclassified/s);
  assert.match(show({external:'failed'}),/Gmail test Failed/);
});

test('unavailable or stale mail evidence cannot look like a clean or zero report count',()=>{
  const show=patch=>dashboard().render({postmark:report,coverage:{...live,...patch}}).textContent;
  const expired=show({asOf:now-2701});
  assert.match(expired,/Hold · insufficient data.*Live mail coverage unavailable/s);
  assert.doesNotMatch(expired,/No reports yet|Root|Delivered/);
  const stale=show({collected:now-86401,gap:'covered'});
  assert.match(stale,/Collection stale.*History Unavailable.*Retained reports Unavailable.*Delivered.*Report window Unavailable.*RootDNS unconfirmed 7/s);
  assert.doesNotMatch(stale,/No reports yet|Covered/);
  const partial=show({collected:null,since:null,reports:null,external:'<img>',inbox:null});
  assert.match(partial,/Collection Unavailable.*Retained reports Unavailable.*Gmail test Unavailable.*Domain counts unavailable/s);
  assert.doesNotMatch(partial,/No reports yet|<img>|Root/);
  assert.match(show({collected:now-86400}),/No reports yet/);
});

test('only a current confirmed gap appears in Overview and Alerts',()=>{
  const {alerts}=dashboard();
  const lab={alerts:[],recovered:[]},overdue={...live,gap:'overdue'};
  assert.match(alerts(lab,true,overdue).textContent,/Warning DMARC coverage overdue 1 open/);
  assert.match(alerts(lab,false,overdue).textContent,/DMARC coverage overdue.*after 48 hours/s);
  for (const info of [live,{...overdue,collected:now-86401},{...overdue,asOf:now-2701},null])
    assert.doesNotMatch(alerts(lab,true,info).textContent,/DMARC coverage overdue/);
  lab.alerts.push({event:'device_revoked',severity:'critical'});
  assert.match(alerts(lab,true,overdue).textContent,/Critical Device revoked 2 open/);
});

const dailyEntry={delivery:'delivered',at:now-60,next:now+3600,gap:'covered',due:null,
  problem:'none',alertAt:null};
const daily={version:1,asOf:now,enabled:true,
  root:{...dailyEntry,delivery:'submitted',gap:'waiting',due:now+7200},
  lab:{...dailyEntry,problem:'missed',gap:'overdue',due:now-3600,alertAt:now-120},
  notify:dailyEntry};

test('daily delivery and report windows display independently of other domains and weekly evidence',()=>{
  const ui=dashboard();
  const text=ui.render({postmark:report,coverage:live,daily}).textContent;
  assert.match(text,/0 \/ 2.*RootDNS unconfirmed 7 8 3.*Daily Gmail tests Running · Updated 2027-01-15 08:00:00 UTC/s);
  assert.match(text,/Root Delivery Submitted Last test 2027-01-15 07:59:00 UTC Next test 2027-01-15 09:00:00 UTC DMARC · 48h Awaiting report Oldest deadline 2027-01-15 10:00:00 UTC Last alert None recorded/);
  assert.match(text,/lab Delivery Delivered.*DMARC · 48h Overdue Oldest deadline 2027-01-15 07:00:00 UTC Open issue Scheduled test missed Last alert 2027-01-15 07:58:00 UTC/s);
  assert.match(text,/notify\.lab Delivery Delivered.*DMARC · 48h Covered Last alert None recorded/s);
  const separate=ui.render({daily:{...daily,enabled:false}}).textContent;
  assert.match(separate,/Live mail coverage unavailable.*Daily Gmail tests Paused.*Next test Paused.*Open issue Scheduled test missed/s);
  assert.doesNotMatch(separate,/09:00:00 UTC/);
  assert.equal(ui.requests,0);
});

test('Alerts include earlier delivery issues and independent overdue report windows',()=>{
  const {alerts}=dashboard(), lab={alerts:[],recovered:[]};
  assert.match(alerts(lab,true,live,daily).textContent,/Warning lab · Scheduled test missed 2 open/);
  assert.match(alerts(lab,false,live,daily).textContent,
    /lab · Scheduled test missed Daily Gmail test.*lab · DMARC coverage overdue Oldest deadline · 2027-01-15 07:00:00 UTC/s);
  const issues={...daily,root:{...dailyEntry,problem:'failure',delivery:'failed'},
    lab:{...dailyEntry,problem:'unconfirmed',delivery:'unconfirmed'},
    notify:{...dailyEntry,problem:'unavailable',gap:'unavailable'}};
  assert.match(alerts(lab,false,null,issues).textContent,
    /Root · Delivery failed.*lab · Delivery unconfirmed.*notify\.lab · Monitor unavailable/s);
  const urgent={...lab,alerts:[{event:'device_revoked',severity:'critical'}]};
  assert.match(alerts(urgent,true,{...live,gap:'overdue'},issues).textContent,/Critical Device revoked 5 open/);
  assert.match(alerts(lab,true,live,{...daily,lab:dailyEntry}).textContent,/No active alerts/);
});

test('stale, missing or invalid daily snapshots cannot produce live test status or open incidents',()=>{
  const {alerts,render}=dashboard(), lab={alerts:[],recovered:[]};
  for (const data of [null,{...daily,version:2},{...daily,asOf:now-2701},{...daily,asOf:now+1}]) {
    const text=render({daily:data}).textContent;
    assert.match(text,/Daily test status (is stale|unavailable)/);
    assert.doesNotMatch(text,/Submitted|Delivered|Overdue|Scheduled test missed|Covered/);
    assert.match(alerts(lab,true,null,data).textContent,/No active alerts/);
  }
  assert.match(render({daily:{...daily,asOf:now-2700}}).textContent,/Root Delivery Submitted/);
  const malformed={delivery:'<invalid>',at:now+1,next:Number.MAX_SAFE_INTEGER,problem:'__proto__',
    gap:['overdue'],due:'bad',alertAt:-1};
  const untrusted={...daily,root:malformed,lab:malformed,notify:malformed};
  const card=render({daily:untrusted});
  assert.match(card.textContent,/Root Delivery Unavailable Last test Unavailable Next test Unavailable DMARC · 48h Unavailable Last alert Unavailable/);
  assert.doesNotMatch(card.textContent,/<invalid>|__proto__|Oldest deadline/);
  assert.equal(links(card).length,0);
  assert.match(alerts(lab,true,null,untrusted).textContent,/No active alerts/);
});

test('private events do not start monitoring without the owner review link',()=>{
  const ui=dashboard();
  ui.events['lab-private-ready']();
  ui.events['lab-private-verified']();
  assert.equal(ui.requests,0);
});

function pollingDashboard(responses,{realRender=false}={}) {
  const events={}, documentEvents={}, timers=new Map(), requests=[], renders=[];
  let nextTimer=0;
  const window={labBrowserSession:{fetch(path,options){
    requests.push({path,signal:options.signal});
    const response=responses.shift();
    if (!response) throw Error('unexpected request '+path);
    return typeof response==='function' ? response(path,options) : Promise.resolve({ok:true,json:async()=>response});
  }},addEventListener(name,fn){ events[name]=fn; }};
  const document={hidden:false,createElement:tag=>new Node(tag),addEventListener(name,fn){ documentEvents[name]=fn; }};
  const root={setAttribute(){},remove(){ this.removed=true; }};
  const panel={replaceChildren(){},contains(){ return false; },querySelectorAll(){ return []; }};
  const script=source.replace("  window.addEventListener('lab-private-ready', start);",`
  window.testPolling={
    init(){ view={root:window.testRoot,checked:{},panels:new Map([['Overview',window.testPanel]]),active:'Overview'}; },
    refresh, clear,
    getView(){ return view; },
    setRevocation(value){ revocation=value; },
    useDevices(state){ view.active='Devices'; view.panels.set('Devices',window.testPanel);
      view.snapshot={}; view.state=state; view.deviceKey=JSON.stringify(state);
      view.portfolioChecked=true; view.quickRetryPending=true; }
  };
  ${realRender ? '' : 'render=()=>window.testRender(view);'}
  window.addEventListener('lab-private-ready', start);`);
  window.testRoot=root;
  window.testPanel=panel;
  window.testRender=value=>renders.push({portfolio:value.snapshot.portfolio,quick:value.quickRetryPending});
  runInNewContext(script,{window,document,location:{pathname:'/dashboard'},Date,
    setTimeout(fn,delay){ const id=++nextTimer; timers.set(id,{fn,delay}); return id; },
    clearTimeout(id){ timers.delete(id); },AbortController,AbortSignal,Event});
  window.testPolling.init();
  return { ...window.testPolling,events,documentEvents,document,timers,requests,renders,root,
    fire(){ const [id,timer]=timers.entries().next().value; timers.delete(id); return timer.fn(); } };
}
const snapshot=portfolio=>({asOf:now,portfolio});
const transient={retryable:true,public:null,postmark:null};
const recovered={public:{at:now,status:'pass'},postmark:{at:now,status:'review'}};
const responseSet=portfolio=>[snapshot(portfolio),{},{}];

test('cold-load transient failure retries once early and recovers automatically',async()=>{
  const ui=pollingDashboard([...responseSet(transient),snapshot(recovered),{}]);
  await ui.refresh();
  assert.equal([...ui.timers.values()][0].delay,4000);
  assert.equal(ui.renders.at(-1).quick,true);
  await ui.fire();
  assert.equal(ui.renders.at(-1).portfolio,recovered);
  assert.equal(ui.renders.at(-1).quick,false);
  assert.equal([...ui.timers.values()][0].delay,30000);
  assert.equal(ui.requests.filter(r=>r.path.endsWith('/monitor')).length,2);
});

test('retrying labels apply only to missing columns during the quick retry',()=>{
  const render=dashboard().render;
  const card=render({retryable:true,public:null,postmark:{at:now,status:'review',cleanWeeks:2}},true);
  assert.match(card.textContent,/Site checks.*Retrying….*DMARC reporting.*Review/s);
  assert.equal((card.textContent.match(/Retrying…/g) || []).length,1);
  assert.doesNotMatch(render(transient,false).textContent,/Retrying…/);
  const stale=render({public:{at:now-36*3600-1,status:'pass'},postmark:{at:now+1,status:'review'}},true);
  assert.match(stale.textContent,/Hold · stale.*Hold · no current report/s);
  assert.doesNotMatch(stale.textContent,/Retrying…/);
});

test('repeated transient failures return to ordinary polling and terminal misses do not retry early',async()=>{
  const ui=pollingDashboard([...responseSet(transient),snapshot(transient),{},snapshot(transient),{}]);
  await ui.refresh();
  await ui.fire();
  assert.equal([...ui.timers.values()][0].delay,30000);
  assert.equal(ui.renders.at(-1).quick,false);
  await ui.fire();
  assert.equal([...ui.timers.values()][0].delay,30000);
  const terminal=pollingDashboard(responseSet({public:null,postmark:null}));
  await terminal.refresh();
  assert.equal([...terminal.timers.values()][0].delay,30000);
});

test('manual refresh replaces the early timer and hides the retry indication',async()=>{
  const ui=pollingDashboard([...responseSet(transient),...responseSet(transient)]);
  await ui.refresh();
  await ui.refresh(true);
  assert.equal(ui.timers.size,1);
  assert.equal([...ui.timers.values()][0].delay,30000);
  assert.equal(ui.renders.at(-1).quick,false);
});

test('suspension and hidden teardown cancel the early timer and pending revocation',async()=>{
  for (const action of ['suspend','hidden']) {
    const ui=pollingDashboard(responseSet(transient));
    await ui.refresh();
    const revocation=new AbortController();
    ui.setRevocation(revocation);
    if (action==='hidden') { ui.document.hidden=true; ui.documentEvents.visibilitychange(); }
    else ui.events['lab-private-suspended']();
    assert.equal(ui.timers.size,0);
    assert.equal(revocation.signal.aborted,true);
    assert.equal(ui.getView(),null);
    assert.equal(ui.root.removed,true);
  }
});

test('teardown aborts an in-flight early retry without scheduling another timer',async()=>{
  let resolveMonitor;
  const ui=pollingDashboard([...responseSet(transient),()=>new Promise(resolve=>{ resolveMonitor=resolve; }),{}]);
  await ui.refresh();
  const retry=ui.fire();
  assert.equal(ui.renders.at(-1).quick,true);
  const monitor=ui.requests.at(-2);
  ui.clear();
  assert.equal(monitor.signal.aborted,true);
  resolveMonitor({ok:true,json:async()=>snapshot(recovered)});
  await retry;
  assert.equal(ui.timers.size,0);
  assert.equal(ui.getView(),null);
});


test('refresh preserves a pending device confirmation when device state is unchanged',async()=>{
  const state={mode:'enforced',current:'mac',devices:['mac','iphone']};
  const ui=pollingDashboard([snapshot(transient),state,{}],{realRender:true});
  ui.useDevices(state);
  const revocation=new AbortController();
  ui.setRevocation(revocation);
  await ui.refresh(true);
  assert.equal(revocation.signal.aborted,false);
  assert.equal([...ui.timers.values()][0].delay,30000);
});


test('email security shows guard posture and review evidence without promising promotion',()=>{
  const render=dashboard().email;
  const data={asOf:now-20,armed:true,policy:'quarantine',spf:'pass',dkim:'fail',cleanWeeks:1,
    verifiedPaths:3,failures:2,rollbackReady:true,nextReview:now+3600,state:'ready',
    incidents:[{at:now-60,kind:'auth_loss'}]};
  const text=render(data).textContent;
  assert.match(text,/Email security.*Ready for review.*Quarantine.*SPF.*Pass.*DKIM.*Fail/s);
  assert.match(text,/Clean weeks.*1 \/ 2.*Verified paths.*3 \/ 6.*Confirmed failures.*2/s);
  assert.match(text,/Next review.*review does not promise promotion.*Authentication loss/s);
  assert.match(text,/Check email delivery/);
  assert.match(render({...data,failures:0,state:'rolled_back'}).textContent,/Check email delivery/);
  assert.doesNotMatch(render({...data,failures:0,state:'observing'}).textContent,/Check email delivery/);
  assert.match(render(null).textContent,/Status unavailable/);
  const unavailable=render({...data,cleanWeeks:null,verifiedPaths:null}).textContent;
  assert.match(unavailable,/Clean weeks.*Unavailable.*Verified paths.*Unavailable/s);
  assert.doesNotMatch(unavailable,/Unavailable \/ [26]/);
  assert.match(render({...data,asOf:now-2701}).textContent,/Status unavailable/);
  assert.doesNotMatch(render({...data,state:'<img>',policy:'<img>',incidents:[{at:now,kind:'<img>'}]}).textContent,/<img>/);
});

test('the DNS label is independent of the inbox count and never trusts stale or unexpected policy data',()=>{
  const show=patch=>dashboard().render({coverage:live,reportingDns:{at:now,root:'none',lab:'reject',notify:'reject',...patch}}).textContent;
  assert.match(show({}),/RootMonitor · Reporting on 7 8 3.*labReject · Reporting on 0 0 0.*notify.labReject · Reporting on 5 12 0/s);
  assert.doesNotMatch(show({at:now-300}),/Reporting on/);
  assert.doesNotMatch(show({at:now+1}),/Reporting on/);
  assert.match(show({lab:'none',root:'mismatch'}),/RootCheck reporting DNS.*labDNS unconfirmed/s);
  assert.doesNotMatch(show({root:'<invalid>'}),/<invalid>/);
});

test('the owner DNS check compares fixed records on both resolvers and returns no raw data',async()=>{
  const server=readFileSync(new URL('./dashboard.mjs',import.meta.url),'utf8');
  async function run(change=(body)=>body) {
    const calls=[];
    const reader={AbortController,Blob,setTimeout,clearTimeout,fetch:async(url,options)=>{
      const {origin,searchParams}=new URL(url), name=searchParams.get('name');
      calls.push({origin,name,options});
      const policy=name==='_dmarc.nicolasmgioanni.dev'?'none':'reject';
      const raw='v=DMARC1; p='+policy+'; rua=mailto:dmarc-reports@check.nicolasmgioanni.dev;';
      const record={name:name+'.',type:16,data:origin.includes('google') ? raw : '"'+raw+'"'};
      const body={Status:0,TC:false,Question:[{name,type:16}],Answer:[record]};
      const altered=change(body,origin);
      return altered instanceof Response ? altered : Response.json(altered);
    }};
    const data=await runInNewContext(server+'; (async()=>{await reportingDns();return reportingDns()})()',reader);
    assert.equal(calls.length,6);
    assert.equal(new Set(calls.map(c=>c.origin+c.name)).size,6);
    for(const {origin,name,options} of calls){
      assert.ok(['https://cloudflare-dns.com','https://dns.google'].includes(origin));
      assert.match(name,/^_dmarc(?:\.(?:notify\.)?lab)?\.nicolasmgioanni\.dev$/);
      assert.equal(options.redirect,'manual');
      assert.deepEqual(Object.keys(options.headers),['Accept']);
    }
    assert.deepEqual(Object.keys(data).sort(),['at','lab','notify','root']);
    return [data.root,data.lab,data.notify];
  }
  assert.deepEqual(await run(),['none','reject','reject']);
  const mismatch=Array(3).fill('mismatch'),unknown=Array(3).fill('unknown');
  assert.deepEqual(await run(d=>({...d,Answer:[...d.Answer,...d.Answer]})),mismatch);
  assert.deepEqual(await run(d=>{d.Answer[0].data=d.Answer[0].data.replace('check.', 'other.');return d;}),mismatch);
  assert.deepEqual(await run((d,origin)=>origin.includes('google')?{...d,Status:3,Answer:[]}:d),unknown);
  assert.deepEqual(await run(()=>Response.redirect('https://example.invalid')),unknown);
  assert.deepEqual(await run(()=>Response.json({unused:'a'.repeat(9000)})),unknown);
  assert.deepEqual(await run(d=>({...d,TC:true})),unknown);
});
