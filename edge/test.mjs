import {test,before,after} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes,sign as signFixture} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,existsSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {Database} from './local-db.mjs';
import {localAdmissionLimiter} from './local-limiter.mjs';
import prune from './retention.mjs';

const root = fileURLToPath(new URL('../',import.meta.url));
const host = 'https://lab.nicolasmgioanni.dev';
const runtime = mkdtempSync(join(tmpdir(),'lab-edge-'));
const encoder = new TextEncoder();
const algorithm = {name:'ECDSA',namedCurve:'P-256'};
let handle,ownerHandle,revision,snapshot,emailSnapshot,publicEmailSnapshot,weeklyOwner,weeklyPages,coverageOwner,coveragePages;
before(async () => {
  execFileSync('python3',['edge/package.py',runtime],{cwd:root});
  writeFileSync(join(runtime,'worker.mjs'),readFileSync(join(runtime,'_worker.js'),'utf8')+'\nexport {handle,POLICY_REVISION,homeSnapshot,emailSecuritySnapshot,weeklySnapshot,coverageSnapshot};');
  ({handle,POLICY_REVISION:revision,homeSnapshot:snapshot,emailSecuritySnapshot:publicEmailSnapshot,weeklySnapshot:weeklyPages,coverageSnapshot:coveragePages} = await import(pathToFileURL(join(runtime,'worker.mjs'))));
  const ownerDir=join(runtime,'owner');
  execFileSync('python3',['edge/package.py','--owner',ownerDir],{cwd:root});
  writeFileSync(join(ownerDir,'test-owner.mjs'),readFileSync(join(ownerDir,'owner.mjs'),'utf8')+'\nexport {handle,emailSecuritySnapshot,weeklySnapshot,coverageSnapshot};');
  ({handle:ownerHandle,emailSecuritySnapshot:emailSnapshot,weeklySnapshot:weeklyOwner,coverageSnapshot:coverageOwner}=await import(pathToFileURL(join(ownerDir,'test-owner.mjs'))));
});
after(() => rmSync(runtime,{force:true,recursive:true}));

function env() {
  return {BOT_CONTROL:'turnstile',LAB_EVENTS:new Database(),LAB_ADMISSION_LIMITER:localAdmissionLimiter(),TURNSTILE_SITE_KEY:'public_test_key',TURNSTILE_SECRET_KEY:'fixture-secret',
    ASSETS:{fetch:async () => new Response('static design asset')}};
}
function call(e,path,opts={}) {
  const {method='GET',cookie,body,origin=host,headers={},fetcher,otherHost=host} = opts;
  const h = new Headers({'CF-Connecting-IP':'192.0.2.10','User-Agent':'synthetic-agent',...headers});
  if (cookie) h.set('Cookie',cookie);
  if (method === 'POST') h.set('Origin',origin);
  const request = new Request(otherHost+path,{method,body,headers:h});
  Object.defineProperty(request,'cf',{value:{country:'US'}});
  return handle(request,e,fetcher);
}
const select = (e,sql,...params) => e.LAB_EVENTS.engine.prepare(sql).all(...params);
async function identity() {
  const key = await crypto.subtle.generateKey(algorithm,false,['sign','verify']);
  const raw = Buffer.from(await crypto.subtle.exportKey('raw',key.publicKey));
  return {privateKey:key.privateKey,publicKey:raw.toString('base64'),keyId:createHash('sha256').update(raw).digest('hex')};
}
function issue(e,id,opts={}) {
  const fetcher = async (url,init) => {
    assert.equal(url,'https://challenges.cloudflare.com/turnstile/v0/siteverify');
    assert.equal(init.redirect,'manual');
    assert.equal(init.body.get('secret'),'fixture-secret');
    assert.equal(init.body.get('remoteip'),'192.0.2.10');
    assert.equal(init.body.get('response'),'fixture-token');
    return Response.json({success:true,hostname:'lab.nicolasmgioanni.dev',action:'lab_admission',cdata:id.keyId});
  };
  return call(e,'/access/verify',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:'fixture-token',publicKey:id.publicKey}),fetcher,...opts});
}
async function notice(e,id,opts={}) {
  const result = await issue(e,id,opts);
  assert.equal(result.status,200);
  const cookie = result.headers.getSetCookie()[0];
  assert.match(cookie,/^__Host-lab_visit_[0-9a-f]{64}=[0-9a-f]{64}; Path=\/; Secure; HttpOnly; SameSite=Strict$/);
  return {...await result.json(),cookie:cookie.split(';')[0],setCookies:result.headers.getSetCookie()};
}
async function sign(id,challenge,overrides={}) {
  const {nonce,keyId,target,policyRevision}= {...challenge,...overrides};
  const params='("@method" "@target-uri" "x-lab-policy-revision");keyid="'+keyId+'";nonce="'+nonce+'";alg="ecdsa-p256-sha256"';
  const message='"@method": POST\n"@target-uri": '+target+'\n"x-lab-policy-revision": '+policyRevision+'\n"@signature-params": '+params;
  const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},id.privateKey,encoder.encode(message));
  return {'X-Lab-Policy-Revision':policyRevision,'Signature-Input':'lab='+params,'Signature':'lab=:'+Buffer.from(signature).toString('base64')+':'};
}
const accept=(e,n,headers,opts={}) => call(e,'/access/accept',{method:'POST',cookie:n.cookie,headers,...opts});

test('all document loads, aliases and data links with any legacy cookie go through the empty verification shell',async()=>{
  const e=env();
  for (const path of ['/','/index.html','/entry','/entry.html','/challenge','/research','/data/worker-1.json?token=sensitive']) {
    const res=await call(e,path,{cookie:'__Host-lab_access=previous-accepted-cookie'});
    assert.equal(res.headers.get('Location'),'/verify');
    assert.equal(res.status,303);
    assert.doesNotMatch(await res.text(),/Gitleaks/i);
  }
  const gate=await call(e,'/verify',{cookie:'__Host-lab_access=old'});
  const html=await gate.text();
  assert.match(html,/data-sitekey="public_test_key"/);
  assert.match(html,/id="turnstile-widget"/);
  assert.match(html,/id="notice-stage"[^>]+hidden/);
  assert.doesNotMatch(html,/Gitleaks|8 of 8|127\.0\.0\.1|console\.login|__TURNSTILE_SITEKEY__/i);
  assert.match(gate.headers.get('Set-Cookie'),/Max-Age=0/);
  assert.match(gate.headers.get('Cache-Control'),/no-store/);
  assert.equal(gate.headers.get('Referrer-Policy'),'same-origin');
  assert.match(gate.headers.get('Content-Security-Policy'),/frame-src https:\/\/challenges.cloudflare.com/);
  assert.equal((await call(e,'/verify',{method:'HEAD'})).headers.get('Set-Cookie'),null);
  assert.equal((await call(e,'/data/worker-1.json',{otherHost:'https://demo.pages.dev'})).headers.get('Location'),host+'/verify');
  assert.equal((await call(e,'/access/accept',{otherHost:'https://demo.pages.dev',method:'POST'})).status,403);
  assert.equal((await call({},'/exit')).status,200);
  assert.equal((await call(e,'/_worker.js')).status,404);
  for (const p of ['index.html','entry.html','exit.html','data']) assert.equal(existsSync(join(runtime,p)),false);
  assert.deepEqual(JSON.parse(readFileSync(join(runtime,'_routes.json'))),{version:1,include:['/*'],exclude:[]});
  assert.match(readFileSync(join(runtime,'404.html'),'utf8'),/unavailable/);
});

test('provider validation is bound to the hostname, action and page public key, including under concurrency',async()=>{
  const e=env(),id=await identity();
  for (const change of [{success:false},{hostname:'other.example'},{action:'other'},{cdata:'other'}]) {
    const result=await issue(e,id,{fetcher:async()=>Response.json({success:true,hostname:'lab.nicolasmgioanni.dev',action:'lab_admission',cdata:id.keyId,...change})});
    assert.equal(result.status,403); assert.equal(result.headers.get('Set-Cookie'),null);
  }
  for (const status of [302,503]) {
    assert.equal((await issue(e,id,{fetcher:async()=>new Response(null,{status})})).status,503);
  }
  assert.equal((await issue(e,id,{origin:'https://elsewhere.example'})).status,403);
  assert.equal((await issue(e,id,{body:'{"token":"invalid","publicKey":""}'})).status,403);
  assert.equal((await issue(e,id,{body:'x'.repeat(5000)})).status,403);
  assert.equal((await call(e,'/access/verify')).status,405);
  assert.deepEqual((await Promise.all([issue(e,id),issue(e,id)])).map(r=>r.status).sort(),[200,409]);
  assert.equal(select(e,'SELECT * FROM admission_proofs').length,1);
});

test('only one duplicate signed acceptance succeeds and only its POST returns the portal',async()=>{
  const e=env(),id=await identity(),wrong=await identity();
  assert.equal(id.privateKey.extractable,false);
  const n=await notice(e,id);
  const proof=await sign(id,n);
  assert.equal((await accept(e,n,{})).status,403);
  assert.equal((await accept(e,n,await sign(wrong,n))).status,403);
  assert.equal((await accept(e,n,await sign(id,n,{target:host+'/different'}))).status,403);
  assert.equal((await accept(e,n,await sign(id,n,{nonce:'0'.repeat(64)}))).status,403);
  assert.equal((await accept(e,n,proof,{origin:'https://elsewhere.example'})).status,403);
  assert.equal((await accept(e,n,{...proof,'Sec-Fetch-Site':'cross-site'})).status,403);
  assert.equal((await accept(e,n,proof,{cookie:n.cookie+'; '+n.cookie})).status,403);
  assert.equal((await accept(e,n,proof,{cookie:''})).status,403);
  const responses=await Promise.all([accept(e,n,proof),accept(e,n,proof)]);
  assert.deepEqual(responses.map(r=>r.status).sort(),[200,403]);
  const win=responses.find(r=>r.ok);
  assert.match(await win.text(),/data-portal-home/);
  assert.match(win.headers.get('Set-Cookie'),/Max-Age=0/);
  assert.match(win.headers.get('Cache-Control'),/no-store/);
  assert.equal((await accept(e,n,proof)).status,403);
  for (const p of ['/','/data/worker-1.json']) assert.equal((await call(e,p,{cookie:n.cookie})).headers.get('Location'),'/verify');
  assert.equal((await issue(e,id)).status,409);
  const events=select(e,"SELECT * FROM access_events WHERE event='accepted'");
  assert.equal(events.length,1); assert.equal(events[0].policy_revision,n.policyRevision); assert.equal(events[0].country,'US'); assert.equal(events[0].ip,'192.0.2.10');
  const all=JSON.stringify(select(e,'SELECT * FROM access_events'));
  for (const sensitive of [n.cookie,n.nonce,id.publicKey,proof.Signature,'fixture-token']) assert.ok(!all.includes(sensitive));
});

test('independent tabs can finish together, decline and expiry revoke only the matching page',async()=>{
  const e=env(),first=await identity(),second=await identity(),third=await identity();
  const [a,b,c]=await Promise.all([notice(e,first),notice(e,second),notice(e,third)]);
  const jar=[a.cookie,b.cookie,c.cookie].join('; ');
  const denied=await call(e,'/access/decline',{method:'POST',cookie:jar,headers:{'X-Lab-Visit':first.keyId}});
  assert.equal(denied.status,204);
  assert.match(denied.headers.get('Set-Cookie'),/Max-Age=0/);
  assert.equal((await accept(e,a,await sign(first,a),{cookie:jar})).status,403);
  const [resultB,resultC]=await Promise.all([
    accept(e,b,await sign(second,b),{cookie:jar}),accept(e,c,await sign(third,c),{cookie:jar})
  ]);
  assert.equal(resultB.status,200); assert.equal(resultC.status,200);
  const fourth=await identity(),d=await notice(e,fourth);
  e.LAB_EVENTS.engine.prepare("UPDATE admission_grants SET expires=0 WHERE stage='notice'").run();
  assert.equal((await accept(e,d,await sign(fourth,d))).status,403);
  assert.equal((await call(e,'/verify',{cookie:a.cookie})).headers.get('Set-Cookie'),null);
});

test('abandoned pending cookies are bounded and the independent retention job also prunes page proofs',async()=>{
  const e=env(),id=await identity();
  const cookies=Array.from({length:14},(_,i)=>'__Host-lab_visit_'+i.toString(16).padStart(64,'0')+'='+'a'.repeat(64));
  const n=await notice(e,id,{cookie:cookies.join('; ')});
  assert.equal(n.setCookies.length,4);
  assert.ok(n.setCookies.slice(1).every(item=>item.endsWith('Max-Age=0')));
  e.LAB_EVENTS.engine.exec("UPDATE admission_grants SET expires=0; INSERT INTO access_events(at,event,path) VALUES(0,'notice','/verify')");
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT * FROM admission_proofs').length,0);
  assert.equal(select(e,'SELECT * FROM access_events WHERE at=0').length,0);
  assert.equal(select(e,'SELECT * FROM access_events').length,1);
  e.LAB_EVENTS.engine.exec("INSERT INTO access_events(id,at,event,path) VALUES(25005,unixepoch(),'verification_opened','/verify')");
  await call(e,'/verify');
  assert.equal(select(e,'SELECT * FROM access_events WHERE id=1').length,0);
});
test('disabled edge or missing database fails closed, with immutable shell assets',async()=>{
  const e=env();
  for (const invalid of [{...e,BOT_CONTROL:'managed_challenge'},{...e,TURNSTILE_SECRET_KEY:''},{}])
    assert.equal((await call(invalid,'/verify')).status,503);
  const html=await (await call(e,'/verify')).text();
  const assets=readdirSync(join(runtime,'assets'));
  const urls=[...html.matchAll(/(?:href|src)="(\/assets\/[^"]+)"/g)].map(match=>match[1]);
  for (const suffix of ['.css','.js','.png']) assert.ok(urls.some(url=>url.endsWith(suffix)));
  for (const url of urls) {
    const name=url.split('/').at(-1);
    assert.ok(assets.includes(name),name);
    const data=readFileSync(join(runtime,'assets',name));
    assert.ok(name.includes('.'+createHash('sha256').update(data).digest('hex').slice(0,16)+'.'),name);
    assert.match((await call(e,url)).headers.get('Cache-Control'),/immutable/);
  }
  const current=await call(e,'/assets/portal.css');
  const stale=await call(e,'/assets/portal.0000000000000000.css');
  assert.equal((await call(e,'/assets/study.css')).status,404);
  assert.equal((await call(e,'/assets/study.0000000000000000.css')).status,404);
  assert.equal(current.status,303);
  assert.equal(current.headers.get('Location'),stale.headers.get('Location'));
  e.LAB_EVENTS.engine.close();
  assert.equal((await call(e,'/verify')).status,503);
});

test('only the lab admission POSTs share the per-IP budget before verification or database work', async () => {
  const e = env();
  let time = 100000;
  e.LAB_ADMISSION_LIMITER = localAdmissionLimiter(() => time);
  const attempts = Array.from({length:20}, (_, i) =>
    call(e, i % 2 ? '/access/verify' : '/access/accept', {method:'POST'}));
  const initial = await Promise.all(attempts);
  assert.ok(initial.every(r => r.status === 403)); // Passed the limiter, then lacked admission proof.
  const events = () => select(e, 'SELECT count(*) AS n FROM access_events')[0].n;
  const before = events();
  for (const path of ['/access/verify', '/access/accept']) {
    const res = await call(e, path, {method:'POST', headers:{'X-Forwarded-For':'203.0.113.9'}});
    assert.equal(res.status, 429);
    assert.equal(res.headers.get('Retry-After'), '10');
    assert.match(res.headers.get('Cache-Control'), /no-store/);
  }
  assert.equal(events(), before);
  assert.equal((await call(e, '/access/verify', {method:'POST', headers:{'CF-Connecting-IP':'2001:db8::2'}})).status, 403);
  assert.equal((await call(e, '/verify')).status, 200);
  assert.equal((await call(e, '/access/decline', {method:'POST'})).status, 204);
  assert.equal((await call(e, '/access/verify')).status, 405);
  assert.equal((await call(e, '/access/verify', {method:'POST', otherHost:'https://nicolasmgioanni.dev'})).status, 403);
  time += 10000;
  assert.equal((await call(e,'/access/accept', {method:'POST'})).status, 403);
});

test('a missing or unavailable rate-limit service fails closed only where required', async () => {
  const e = env();
  e.LAB_ADMISSION_LIMITER = {fetch:async () => new Response(null,{status:502})};
  assert.equal((await call(e,'/access/verify',{method:'POST'})).status,503);
  delete e.LAB_ADMISSION_LIMITER;
  assert.equal((await call(e,'/access/accept',{method:'POST'})).status,503);
  assert.equal((await call(e,'/verify')).status,200);
});

test('rejected routing and anonymous exit actions leave the lab event log untouched',async()=>{
  const e=env();
  await call(e,'/login');
  const count=()=>select(e,'SELECT count(*) AS n FROM access_events')[0].n;
  assert.equal((await call(e,'/access/accept',{method:'PUT'})).status,405);
  assert.equal((await call(e,'/access/verify',{method:'POST',origin:'https://example.org'})).status,403);
  assert.equal((await call(e,'/access/decline',{method:'POST'})).status,204);
  assert.equal((await call(e,'/api/missing')).status,404);
  delete e.TURNSTILE_SECRET_KEY;
  delete e.LAB_ADMISSION_LIMITER;
  const logout=await call(e,'/api/accounts/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  assert.equal(logout.status,401);
  assert.equal(logout.headers.get('Set-Cookie'),null);
  assert.equal(count(),1);
  assert.deepEqual(select(e,'SELECT event FROM access_events').map(x=>x.event),['verification_opened']);
});

test('a full visit log budget still serves the entry page and preserves the admission budget',async()=>{
  const e=env();
  e.LAB_ADMISSION_LIMITER=localAdmissionLimiter(()=>1000);
  for (let visit=0;visit<21;visit++) assert.equal((await call(e,'/verify')).status,200);
  assert.equal(select(e,"SELECT count(*) AS n FROM access_events WHERE event='verification_opened'")[0].n,20);
  assert.equal((await issue(e,await identity())).status,200);
});

test('only published policy documents open without admission, including during an outage', async () => {
  const routes = ['/access-notice','/privacy','/cookies','/terms','/security','/ai-disclosure'];
  for (const path of routes) {
    const result = await call({}, path);
    assert.equal(result.status, 200, path);
    assert.equal(result.headers.get('Set-Cookie'), null);
    const html = await result.text();
    assert.match(html, /legal-document/);
    assert.doesNotMatch(html, /data-research-view=|id="turnstile-widget"/);
    assert.equal(await (await call({},path,{method:'HEAD'})).text(), '');
    assert.equal((await call(env(),path,{method:'POST'})).status,405);
    assert.equal(existsSync(join(runtime,path.slice(1)+'.html')), false);
    assert.equal((await call({},path,{otherHost:'https://demo.pages.dev'})).headers.get('Location'),host+path);
  }
  const e = env();
  for (const path of ['/agents','/validation','/retrieval','/verify?view=agents',
    '/verify?view=validation','/verify?view=retrieval','/verify?view=unknown','/verify?view=']) {
    for (const [origin,destination] of [[host,'/verify'],['https://demo.pages.dev',host+'/verify']]) {
      const result=await call(e,path,{otherHost:origin});
      assert.equal(result.status,303,path);
      assert.equal(result.headers.get('Location'),destination,path);
      assert.equal(await result.text(),'');
    }
  }
  for (const path of ['/terms.html','/privacy/index.html','/access-notice/extra','/entry','/index.html']) {
    const result = await call(e,path);
    assert.equal(result.status,303);
    assert.equal(result.headers.get('Location'),'/verify');
  }
});

test('guests receive just the portal and public notices, including in raw HTML, metadata and assets',async()=>{
  const e=env();
  await call(e,'/login');
  const applicant=accountFixture(e,'pending');
  const marker='Pending applicant '+crypto.randomUUID();
  e.LAB_EVENTS.engine.prepare('UPDATE account_requests SET label=? WHERE id=?').run(marker,applicant.id);
  const key=await identity(), grant=await notice(e,key);
  const result=await accept(e,grant,await sign(key,grant));
  assert.equal(result.status,200);
  assert.match(result.headers.get('Cache-Control'),/no-store/);
  const home=await result.text();
  const main=home.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i)?.[1];
  assert.ok(main,'the admitted document must have a main region');
  assert.match(main,/data-portal-home/);
  assert.equal(main.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim(),'Cyber Lab Sign in Request access');
  assert.deepEqual([...main.matchAll(/<a\b[^>]*\bhref="([^"]+)"/g)].map(m=>m[1]),['/login','/signup']);

  const guestPages=['/verify','/login','/signup','/exit','/access-notice','/privacy','/cookies','/terms','/security','/ai-disclosure'];
  const studies=/data-research-view|engine-workflow|Security remediation engine|Planned workflow|Trace the advisory|Detecting committed secrets|Patching a dependency|Gitleaks|CVE-2022-25883|npm-remediation-001|Retrieval-augmented|github\.com\/nicolasgioanni\/cyber-lab-research|(?:["'/])(?:agents|validation|retrieval)(?:[/"'#?]|$)/i;
  function checkContent(text,source) {
    assert.equal(text.match(studies)?.[0],undefined,source);
    assert.ok(!text.includes(marker) && !text.includes(applicant.id),source);
  }
  const allowedProviders=new Set(['https://developers.cloudflare.com','https://docs.github.com',
    'https://www.cloudflare.com','https://www.w3.org']);
  function checkDocument(html,source) {
    checkContent(html,source);
    for (const [,href] of html.matchAll(/<a\b[^>]*?\bhref=["']([^"']+)["']/gi)) {
      const url=new URL(href,host);
      if (url.origin===host || url.href==='mailto:ngioanni@uw.edu') continue;
      assert.ok(allowedProviders.has(url.origin),source+' unexpected link: '+url.origin);
    }
  }
  checkDocument(home,'complete admission response');
  for (const path of guestPages) {
    const document=await call(e,path);
    assert.equal(document.status,200,path);
    const html=await document.text();
    assert.match(html,/<title>[^<]*Cyber Lab<\/title>/,path);
    checkDocument(html,path);
  }
  checkContent(readFileSync(join(runtime,'_worker.js'),'utf8'),'packaged Worker');
  for (const name of readdirSync(join(runtime,'assets'))) {
    assert.match(name,/\.(?:css|js|woff2|png|txt)$/);
    if (/\.(?:css|js|txt)$/.test(name)) checkContent(readFileSync(join(runtime,'assets',name),'utf8'),name);
  }
  for (const path of ['/experiment/history/worker-1.json','/experiment/remediation/trial.json',
    '/data/worker-2.json','/index.html','/private-shell.html']) {
    const res=await call(e,path);
    assert.equal(res.status,303,path);
    assert.equal(res.headers.get('Location'),'/verify');
    assert.equal(await res.text(),'');
  }
});

test('direct account pages disclose monitoring and link to a usable private recovery route', async () => {
  const e=env();
  const entry=await enterLab(e);
  const login=await (await admittedCall(e,entry,'/login')).text();
  const signup=await (await admittedCall(e,entry,'/signup')).text();
  for (const html of [login,signup]) {
    const notice=html.match(/<p class="[^"]*account-monitoring[^"]*">([\s\S]*?)<\/p>/)?.[0];
    assert.ok(notice && html.indexOf(notice)<html.indexOf('<form'));
    assert.match(notice,/Cloudflare/);
    assert.match(notice,/href="\/access-notice"/);
  }
  assert.match(login,/href="\/security#account-recovery">Lost your passkey/);
  const handoff=signup.match(/<p [^>]*id="request-handoff"[^>]*>([\s\S]*?)<\/p>/)?.[0];
  assert.ok(handoff && signup.indexOf(handoff)<signup.indexOf('id="request-label"'));
  assert.match(handoff,/request ID/i);
  assert.match(handoff,/14 days/);
  assert.match(handoff,/href="\/security#account-recovery"/);
  const help=await (await call(e,'/security')).text();
  assert.match(help,/id="account-recovery"/);
  assert.match(help,/href="mailto:/);
});

test('upgrades legacy events, verifies the displayed policy revision, and preserves old records', async () => {
  const e = env();
  e.LAB_EVENTS.engine.exec(`CREATE TABLE access_events (
    id INTEGER PRIMARY KEY, at INTEGER, event TEXT, path TEXT, ip TEXT, country TEXT, user_agent TEXT
  ); INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'accepted','/access/accept');`);
  const gate = await (await call(e,'/verify')).text();
  const id = await identity();
  const n = await notice(e,id);
  assert.ok(n.policyRevision && gate.includes('data-policy-revision="'+n.policyRevision+'"'));
  assert.equal(select(e,'SELECT policy_revision FROM access_events WHERE id=1')[0].policy_revision,null);
  const outdated = await sign(id,n,{policyRevision:'previous-policy'});
  assert.equal((await accept(e,n,outdated)).status,409);
  assert.equal((await accept(e,n,{...outdated,'X-Lab-Policy-Revision':n.policyRevision})).status,403);
  assert.equal(select(e,"SELECT * FROM access_events WHERE event='accepted'").length,1);
  const oldId = await identity(), old = await notice(e,oldId);
  const previousDigest = createHash('sha256').update('previous-policy:' + old.nonce).digest('hex');
  e.LAB_EVENTS.engine.prepare('UPDATE admission_proofs SET nonce=? WHERE key_id=?').run(previousDigest,old.keyId);
  assert.equal((await accept(e,old,await sign(oldId,old))).status,403);
  const accepted = await accept(e,n,await sign(id,n));
  assert.equal(accepted.status,200);
  assert.equal(accepted.headers.get('X-Lab-Session-Seconds'),'300');
  const html = await accepted.text();
  assert.match(html,/data-portal-home/);
  assert.equal(select(e,"SELECT policy_revision FROM access_events WHERE event='accepted' ORDER BY id DESC")[0].policy_revision,n.policyRevision);
});

// This ephemeral P-256 test authenticator signs the actual Worker challenges.
function reviewAuthenticator() {
  const {privateKey,publicKey} = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk = publicKey.export({format:'jwk'});
  // COSE EC2 / ES256, P-256 curve, followed by its two 32-byte coordinates.
  const cose = Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),
    Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);
  return {publicKey:cose.toString('base64url'), sign(challenge,id,counter,flags=5) {
    const client = Buffer.from(JSON.stringify({type:'webauthn.get',origin:host,challenge}));
    const state = Buffer.alloc(5);
    state[0] = flags;
    state.writeUInt32BE(counter,1);
    const auth = Buffer.concat([createHash('sha256').update(new URL(host).hostname).digest(),state]);
    const data = Buffer.concat([auth,createHash('sha256').update(client).digest()]);
    return {type:'public-key',id,rawId:id,clientExtensionResults:{},
      response:{clientDataJSON:client.toString('base64url'),authenticatorData:auth.toString('base64url'),
        signature:signFixture('sha256',data,privateKey).toString('base64url'),userHandle:null}};
  }};
}

function sessionProof(signer, nonce, path, {method='GET',body=''}={}) {
  const bodyDigest=createHash('sha256').update(body).digest('hex');
  const data=JSON.stringify(['lab-session-v1',nonce,method,host+path,bodyDigest]);
  const signature=signFixture('sha256',Buffer.from(data),{key:signer,dsaEncoding:'ieee-p1363'});
  return {'X-Lab-Nonce':nonce,'X-Lab-Signature':signature.toString('base64')};
}

async function sessionChallenge(e,account) {
  const reply=await call(e,'/api/session/challenge',{cookie:account.cookie,method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'});
  assert.equal(reply.status,200);
  const challenge=await reply.json();
  assert.equal(challenge.keyId,account.browser.keyId);
  return challenge.nonce;
}

async function browserCall(e,account,path,options={}) {
  const nonce=await sessionChallenge(e,account);
  const headers={...options.headers,...sessionProof(account.browser.privateKey,nonce,path,options)};
  return call(e,path,{cookie:account.cookie,...options,headers});
}

function reviewPost(e,account,path,body,overrides={}) {
  return browserCall(e,account,'/api/review/decision'+path,{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body),...overrides});
}

function seedSession(e,account,principal=account.id) {
  const db=e.LAB_EVENTS.engine;
  db.prepare('INSERT INTO account_sessions VALUES(?,?,unixepoch(),unixepoch()+3600)').run(account.digest,principal);
  db.prepare('INSERT INTO account_session_revision(session_digest,policy_revision) VALUES(?,?)').run(account.digest,revision);
  db.prepare('INSERT INTO account_session_keys(session_digest,public_key,key_id,challenge_key) VALUES(?,?,?,?)')
    .run(account.digest,account.browser.publicKey,account.browser.keyId,randomBytes(32).toString('base64url'));
}

const standardGrant={mode:'immediate',startAt:null,activateBy:null,duration:86400,expiresAt:null,limit:1};
async function reviewItem(e,owner,id,status='active') {
  const res=await browserCall(e,owner,'/api/review/requests?status='+status);
  assert.equal(res.status,200);
  return (await res.json()).items.find(item=>item.id===id);
}
async function preparedReview(e,owner,id,action,counter,flags,grant=standardGrant) {
  const status=['approve','deny'].includes(action)?'pending':'active';
  const {version}=await reviewItem(e,owner,id,status);
  const decision = {id,action,version};
  if (['approve','replace'].includes(action)) decision.grant=grant;
  const res = await reviewPost(e,owner,'/options',decision);
  assert.equal(res.status,200);
  const options = await res.json();
  assert.equal(options.userVerification,'required');
  assert.equal(options.allowCredentials[0].id,owner.id);
  return {...decision,challenge:options.challenge,credential:owner.key.sign(options.challenge,owner.id,counter,flags)};
}

function accountFixture(e,status,owner=false) {
  const id = crypto.randomUUID(), now = Math.floor(Date.now()/1000);
  const secret = createHash('sha256').update('test session ' + id).digest('base64url');
  const digest = createHash('sha256').update(secret).digest('base64url');
  const sql = e.LAB_EVENTS.engine;
  const key = owner ? reviewAuthenticator() : null;
  sql.prepare(`INSERT INTO account_requests
    (id,label,user_handle,credential_id,public_key,counter,policy_revision,created_at,expires_at,status)
    VALUES (?,?,?,?,?,0,'test policy',?,?,?)`).run(id,'Synthetic tester',id,id,key?.publicKey || 'test',now,now+300,status);
  if (owner) sql.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(id);
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const point=publicKey.export({format:'jwk'});
  const raw=Buffer.concat([Buffer.from([4]),Buffer.from(point.x,'base64url'),Buffer.from(point.y,'base64url')]);
  const browser={privateKey,publicKey:raw.toString('base64'),keyId:createHash('sha256').update(raw).digest('hex')};
  const account={id,digest,key,browser,cookie:'__Host-lab_account='+secret};
  if (!owner && status==='active') sql.prepare(`INSERT INTO guest_grants
    (account_id,grant_id,approved_at,mode,starts_at,duration_seconds,expires_at,max_uses)
    VALUES (?,?,unixepoch(),'immediate',unixepoch(),86400,unixepoch()+86400,1)`).run(id,crypto.randomUUID());
  if (status==='active') seedSession(e,account);
  return account;
}

test('owner summary separates sign-in failures, actual sign-ins, provider outages and successful decisions',async()=>{
  const e=env(), path='/api/review/security-summary';
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), member=accountFixture(e,'active'), pending=accountFixture(e,'pending');
  const json={'Content-Type':'application/json'};
  assert.equal((await call(e,path)).status,401);
  assert.equal((await browserCall(e,member,path)).status,403);
  assert.equal((await call(e,path,{otherHost:'https://test.pages.dev'})).status,403);
  assert.equal((await browserCall(e,owner,path+'?include=rows')).status,400);
  const initial=await (await browserCall(e,owner,path)).json();
  assert.equal(initial.cleanupStatus,'unknown');
  assert.equal(initial.lastCleanup,null);
  assert.deepEqual(initial.hourlyDenials,Array.from({length:24},(_,i)=>({
    start:initial.asOf-(24-i)*3600,count:0,partial:false
  })));

  const entry=await enterLab(e);
  const login=(stage,body,extra={})=>admittedCall(e,entry,'/api/accounts/login/'+stage,
    {method:'POST',headers:json,body:JSON.stringify(body),...extra});
  for(let i=0;i<5;i++) assert.equal((await login('verify',{})).status,403);
  // The old deployment didn't label the cause. Include only its final verify route.
  const old=e.LAB_EVENTS.engine.prepare("INSERT INTO access_events(at,event,path,ip) VALUES(unixepoch()-60,'account_denied',?,?)");
  for(let i=0;i<5;i++) {
    old.run('/api/accounts/login/verify','192.0.2.11');
    old.run('/api/accounts/register/verify','192.0.2.12');
    old.run('/api/accounts/login/options','192.0.2.13');
  }
  const unavailable=async()=>Response.json({success:false,'error-codes':['internal-error']});
  assert.equal((await login('options',{token:'fixture-token',publicKey:owner.browser.publicKey},{fetcher:unavailable})).status,503);
  assert.equal(select(e,"SELECT count(*) n FROM security_samples WHERE event='provider_unavailable'")[0].n,1);
  const provider=async()=>Response.json({success:true,hostname:new URL(host).hostname,action:'lab_login'});
  const start=await login('options',{token:'second-fixture',publicKey:owner.browser.publicKey},{fetcher:provider});
  assert.equal(start.status,200);
  assert.equal(select(e,"SELECT count(*) n FROM access_events WHERE event='signed_in'")[0].n,0);
  const {challenge}=await start.json(), assertion=owner.key.sign(challenge,owner.id,1);
  assertion.response.userHandle=owner.id;
  const signed=await login('verify',{credential:assertion},{cookie:start.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ')});
  assert.equal(signed.status,200);
  assert.equal(select(e,"SELECT count(*) n FROM access_events WHERE event='signed_in'")[0].n,1);
  assert.equal(select(e,"SELECT count(*) n FROM access_events WHERE event='login_denied'")[0].n,5);
  await browserCall(e,owner,'/review',{method:'HEAD'});
  await browserCall(e,owner,'/api/review/requests',{method:'HEAD'});
  await browserCall(e,owner,'/api/review/requests');
  assert.equal((await reviewPost(e,owner,'',{id:pending.id,action:'approve'})).status,400);
  const proof=await preparedReview(e,owner,pending.id,'approve',2);
  assert.equal((await reviewPost(e,owner,'',proof)).status,200);
  const result=await browserCall(e,owner,path), summary=await result.json();
  assert.match(result.headers.get('Cache-Control'),/no-store/);
  assert.equal(summary.repeatedSignInSources,2);
  assert.deepEqual(summary.hourlyDenials.at(-1),{start:summary.asOf-3600,count:5,partial:true});
  assert.equal(summary.hourlyDenials.reduce((sum,h)=>sum+h.count,0),5);
  assert.equal(summary.queueReads,2);
  assert.equal(summary.failedOwnerConfirmations,1);
  assert.equal(summary.permissionChanges,initial.permissionChanges+1);
  assert.equal(summary.serviceFailureSamples,1);
  assert.equal(summary.rateLimitSamples,0);
  const payload=JSON.stringify(summary);
  for(const privateValue of ['192.0.2.',owner.id,pending.id,'Synthetic tester',challenge]) assert.ok(!payload.includes(privateValue));
});

test('hourly owner chart uses final denials and flags only affected rolling hours',async()=>{
  const e=env(), path='/api/review/security-summary';
  await call(e,'/login');
  // Freeze SQLite halfway through a minute so one sample spans two buckets.
  const now=Math.floor(Date.now()/60000)*60+30, db=e.LAB_EVENTS.engine;
  db.function('unixepoch',()=>BigInt(now));
  const owner=accountFixture(e,'active',true);
  const add=db.prepare('INSERT INTO access_events(at,event,path) VALUES(?,?,?)');
  const verify='/api/accounts/login/verify';
  for (const age of [86400,86399,3600,3599,0,-1]) add.run(now-age,'login_denied',verify);
  for (const event of ['login_start_denied','login_input_rejected','signed_in'])
    add.run(now-100,event,verify);
  add.run(now-100,'login_denied','/api/accounts/login/options');
  add.run(now-100,'account_denied','/api/accounts/register/verify');
  const sample=db.prepare('INSERT INTO security_samples VALUES(?,?,?)');
  sample.run(now-4*3600-30,'telemetry_unavailable','login');
  sample.run(now-8100-30,'denial_log_limited','login');
  sample.run(now-120-30,'denial_log_limited','register');
  sample.run(now-120-30,'rate_limited','login');
  const summary=await (await browserCall(e,owner,path)).json();
  assert.equal(summary.asOf,now);
  assert.deepEqual(summary.hourlyDenials,Array.from({length:24},(_,i)=>({
    start:now-(24-i)*3600,count:({0:1,22:1,23:2})[i]??0,partial:[19,20,21].includes(i)
  })));
  assert.equal(summary.repeatedSignInSources,0);
  assert.equal(summary.rateLimitSamples,1);
  assert.ok(!('buckets' in summary || 'retainedFrom' in summary));
});

test('truncated event history marks earlier hours partial and a failed summary never returns zeros',async()=>{
  const e=env(), path='/api/review/security-summary';
  await call(e,'/login');
  const owner=accountFixture(e,'active',true);
  // Reproduce the retained ID endpoints after trimming records across routes.
  e.LAB_EVENTS.engine.exec(`DELETE FROM access_events;
    INSERT INTO access_events(id,at,event,path) VALUES
    (2,unixepoch()-5400,'login_denied','/api/accounts/login/verify'),
    (25001,unixepoch(),'accepted','/access/accept')`);
  const {hourlyDenials}=await (await browserCall(e,owner,path)).json();
  assert.ok(hourlyDenials.slice(0,-1).every(hour=>hour.partial));
  assert.equal(hourlyDenials.at(-2).count,1);
  assert.equal(hourlyDenials.at(-1).partial,false);
  e.LAB_EVENTS.engine.exec('DROP TABLE retention_health');
  const failed=await browserCall(e,owner,path);
  assert.equal(failed.status,503);
  assert.doesNotMatch(await failed.text(),/hourlyDenials|retention_health|SELECT/);
});

test('observations are bounded by route and minute, expire, and grant no access when telemetry fails',async()=>{
  const e=env(), limited={fetch:async()=>new Response(null,{status:429})};
  await call(e,'/login');
  const owner=accountFixture(e,'active',true);
  e.LAB_ADMISSION_LIMITER=limited;
  for(const ip of ['192.0.2.81','192.0.2.82','192.0.2.83']) {
    const result=await call(e,'/access/verify',{method:'POST',headers:{'CF-Connecting-IP':ip}});
    assert.equal(result.status,429);
  }
  const records=select(e,'SELECT * FROM security_samples');
  assert.equal(records.length,1); assert.equal(records[0].event,'rate_limited'); assert.equal(records[0].route,'admission');
  assert.deepEqual(Object.keys(records[0]).sort(),['at','event','route']);
  e.LAB_EVENTS.engine.exec("INSERT INTO security_samples VALUES(0,'rate_limited','review')");
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT count(*) n FROM security_samples WHERE at=0')[0].n,0);
  const summary=async()=> (await browserCall(e,owner,'/api/review/security-summary')).json();
  assert.equal((await summary()).cleanupStatus,'current');
  assert.equal((await summary()).rateLimitSamples,1);
  e.LAB_EVENTS.engine.exec('UPDATE retention_health SET last_success=unixepoch()-7201');
  assert.equal((await summary()).cleanupStatus,'stale');
  // A failed cleanup cannot attest to success. Optional event recording cannot
  // turn a provider refusal into success, or undo a completed session revocation.
  e.LAB_EVENTS.engine.exec('DROP TABLE monitor_stream; DROP TABLE security_samples');
  await assert.rejects(prune.scheduled(null,e));
  assert.ok(select(e,'SELECT unixepoch()-last_success gap FROM retention_health')[0].gap>=7201);
  assert.equal((await call(e,'/api/accounts/login/options',{method:'POST'})).status,429);
  e.LAB_EVENTS.engine.exec('DROP TABLE access_events');
  const out=await browserCall(e,owner,'/api/accounts/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  assert.equal(out.status,204); assert.match(out.headers.get('Set-Cookie'),/Max-Age=0/);
  assert.equal((await call(e,'/dashboard',{cookie:owner.cookie})).status,303);
});

test('only documents that render Turnstile allow its scripts and frames', async () => {
  const e=env();
  for (const path of ['/verify','/login','/signup']) {
    const csp=(await call(e,path)).headers.get('Content-Security-Policy');
    assert.match(csp,/script-src 'self' https:\/\/challenges\.cloudflare\.com;/);
    assert.match(csp,/frame-src https:\/\/challenges\.cloudflare\.com/);
  }
  const owner=accountFixture(e,'active',true);
  for (const path of ['/dashboard','/review','/access-notice','/privacy','/cookies','/security','/terms','/ai-disclosure','/exit']) {
    const result=await call(e,path,{cookie:owner.cookie});
    assert.equal(result.status,200,path);
    const csp=result.headers.get('Content-Security-Policy');
    assert.match(csp,/script-src 'self'; frame-src 'none'/);
    assert.doesNotMatch(csp,/challenges\.cloudflare\.com/);
  }
});

test('only the winning owner claim activates a registration', async () => {
  const e=env();
  await call(e,'/login');
  const db=e.LAB_EVENTS;
  const expired=accountFixture(e,'pending').id;
  db.engine.prepare('UPDATE account_requests SET expires_at=unixepoch() WHERE id=?').run(expired);
  const insert=db.engine.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)');
  assert.throws(() => insert.run(expired), /Owner registration is unavailable/);
  assert.equal(db.engine.prepare('SELECT count(*) AS n FROM account_owner').get().n,0);

  const ids=[accountFixture(e,'pending').id,accountFixture(e,'pending').id];
  const claim=db.prepare(`INSERT INTO account_owner(account_id,singleton)
    SELECT id,1 FROM account_requests WHERE id=?
      AND (status='active' OR (status='pending' AND expires_at>unixepoch()))
      AND NOT EXISTS(SELECT 1 FROM account_owner)`);
  const results=await Promise.all(ids.map(id => db.batch([claim.bind(id)])));
  assert.deepEqual(results.map(result => result[0].meta.changes).sort(),[0,1]);
  const winner=db.engine.prepare('SELECT account_id FROM account_owner').get().account_id;
  for (const id of [expired,...ids]) {
    const status=db.engine.prepare('SELECT status FROM account_requests WHERE id=?').get(id).status;
    assert.equal(status,id===winner?'active':'pending');
  }
  const audit=db.engine.prepare('SELECT request_id,decision FROM account_decisions').all();
  assert.deepEqual(audit.map(row => [row.request_id,row.decision]),[[winner,'active']]);
});

test('protected pages, aliases and owner APIs never render private data before authorization', async () => {
  const e=env();
  for (const route of ['/login','/signup']) {
    const page=await call(e,route);
    assert.equal(page.status,200);
    assert.match(await page.text(),/data-sitekey="public_test_key"/);
  }
  for (const route of ['/dashboard','/review']) {
    for (const method of ['GET','HEAD']) {
      const res=await call(e,route,{method});
      assert.equal(res.headers.get('Location'),route==='/review'?'/login#review':'/login'); assert.equal(await res.text(),'');
    }
    assert.equal((await call(e,route,{otherHost:'https://demo.pages.dev'})).headers.get('Location'),host+route);
    assert.equal(existsSync(join(runtime,route.slice(1)+'.html')),false);
  }
  assert.equal((await call(e,'/api/review/requests')).status,401);
  assert.equal((await call(e,'/api/review/decision')).status,405);
  assert.equal((await call(e,'/api/review/requests',{otherHost:'https://demo.pages.dev'})).status,403);
  const user=accountFixture(e,'active');
  const page=await browserCall(e,user,'/dashboard');
  assert.equal(page.status,200); assert.match(page.headers.get('Cache-Control'),/no-store/);
  const dashboardHtml = await page.text();
  assert.doesNotMatch(dashboardHtml,/href="\/(?:review|login|signup)"|data-research-view|id="review-list"/);
  assert.equal((dashboardHtml.match(/href="\/dashboard"/g) || []).length,2);
  assert.match(dashboardHtml,/private\.[a-f0-9]{16}\.js/);
  const loginHtml = await (await call(e,'/login')).text();
  assert.match(loginHtml,/href="\/signup"/);
  assert.doesNotMatch(loginHtml,/private\.[a-f0-9]{16}\.js/);
  assert.equal((await browserCall(e,user,'/api/review/requests')).status,403);
  assert.equal((await browserCall(e,user,'/review')).status,403);
  assert.equal((await call(e,'/dashboard',{cookie:user.cookie+'; '+user.cookie})).status,303);
  const pending=accountFixture(e,'pending');
  e.LAB_EVENTS.engine.prepare('INSERT INTO account_sessions VALUES(?,?,unixepoch(),unixepoch()+60)').run(pending.digest,pending.id);
  assert.equal((await call(e,'/dashboard',{cookie:pending.cookie})).status,303);
});

test('private reads require the key bound at sign-in and a distinct proof for each request', async () => {
  const e=env();
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), other=accountFixture(e,'active');
  const applicant=accountFixture(e,'pending');
  for (const path of ['/dashboard','/review']) {
    const shell=await call(e,path,{cookie:owner.cookie});
    assert.equal(shell.status,200);
    assert.equal(shell.headers.get('X-Lab-View'),null);
    assert.match(shell.headers.get('Cache-Control'),/no-store/);
    assert.doesNotMatch(await shell.text(),/Review access requests|Pending requests|id="account-logout"|id="review-list"/i);
    const unsignedHead=await call(e,path,{cookie:owner.cookie,method:'HEAD'});
    assert.equal(unsignedHead.status,401);
    assert.equal(unsignedHead.headers.get('X-Lab-View'),null);
    assert.equal((await browserCall(e,owner,path,{method:'HEAD'})).headers.get('X-Lab-View'),'verified');
  }
  const queue='/api/review/requests';
  for (const path of [queue,'/api/review/security-summary']) {
    for (const method of ['GET','HEAD']) {
      const result=await call(e,path,{cookie:owner.cookie,method});
      assert.ok([401,403].includes(result.status));
      assert.ok(!(await result.text()).includes(applicant.id));
    }
  }
  const target=queue+'?status=pending', nonce=await sessionChallenge(e,owner);
  const headers=sessionProof(owner.browser.privateKey,nonce,target);
  const wrongKey=sessionProof(other.browser.privateKey,nonce,target);
  const raw=(path,options={})=>call(e,path,{cookie:owner.cookie,headers,...options});
  for (const result of [
    await raw(target,{headers:wrongKey}), await raw(queue), await raw(target,{method:'HEAD'}),
    await raw(target,{cookie:other.cookie})
  ]) assert.ok([401,403].includes(result.status));
  const simultaneous=await Promise.all([raw(target),raw(target)]);
  assert.equal(simultaneous.filter(r=>r.ok).length,1);
  const winner=simultaneous.find(r=>r.ok);
  assert.ok((await winner.json()).items.some(item=>item.id===applicant.id));
  assert.ok([401,403].includes((await raw(target)).status));
  const logout='/api/accounts/logout', post={method:'POST',body:'{}'};
  const logoutProof=sessionProof(owner.browser.privateKey,await sessionChallenge(e,owner),logout,post);
  const tampered=await call(e,logout,{cookie:owner.cookie,...post,body:'{ }',
    headers:{'Content-Type':'application/json',...logoutProof}});
  assert.ok([401,403].includes(tampered.status));
  assert.equal(tampered.headers.get('Set-Cookie'),null);
  assert.equal((await browserCall(e,owner,'/dashboard')).headers.get('X-Lab-View'),'verified');
  // A session issued by an older release has no associated browser public key.
  e.LAB_EVENTS.engine.prepare('DELETE FROM account_session_keys WHERE session_digest=?').run(owner.digest);
  assert.equal((await call(e,'/dashboard',{cookie:owner.cookie})).headers.get('Location'),'/login');
  assert.equal((await call(e,'/api/session/challenge',{cookie:owner.cookie,method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'})).status,401);
  assert.equal((await call(e,queue,{cookie:owner.cookie})).status,401);
});

test('bound sessions have an absolute deadline independent of the admission provider',async()=>{
  const e=env();
  await call(e,'/login');
  const owner=accountFixture(e,'active',true);
  delete e.LAB_ADMISSION_LIMITER;
  delete e.TURNSTILE_SECRET_KEY;
  const before=select(e,'SELECT expires_at FROM account_sessions WHERE digest=?',owner.digest)[0];
  const queue='/api/review/requests';
  const options={method:'GET'};
  assert.equal((await browserCall(e,owner,queue,options)).status,200);
  assert.deepEqual(select(e,'SELECT expires_at FROM account_sessions WHERE digest=?',owner.digest)[0],before);
  const nonce=await sessionChallenge(e,owner);
  const headers=sessionProof(owner.browser.privateKey,nonce,queue,options);
  // Advance only D1's clock. This exercises expiry again in the atomic consumption statement.
  const later=Math.floor(Date.now()/1000)+61;
  e.LAB_EVENTS.engine.function('unixepoch',()=>later);
  const denied=await call(e,queue,{cookie:owner.cookie,headers});
  assert.equal(denied.status,401);
  assert.doesNotMatch(await denied.text(),/items/);
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT count(*) n FROM account_session_keys')[0].n,1);
  e.LAB_EVENTS.engine.prepare('UPDATE account_sessions SET expires_at=0').run();
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT count(*) n FROM account_session_keys')[0].n,0);
  assert.equal(select(e,'SELECT count(*) n FROM account_used_proofs')[0].n,0);
});

test('private tabs share a five-minute inactivity deadline and only signed activity can extend it',async t=>{
  const e=env(), db=e.LAB_EVENTS.engine;
  const start=Math.floor(Date.now()/1000);
  let now=start;
  t.mock.method(Date,'now',()=>now*1000);
  db.function('unixepoch',()=>now);
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), other=accountFixture(e,'active');
  const pending=accountFixture(e,'pending').id;
  const activity='/api/session/activity', queue='/api/review/requests';
  const post={method:'POST',headers:{'Content-Type':'application/json'},body:'{}'};
  const remaining=r=>Number(r.headers.get('X-Lab-Idle-Remaining'));
  const expiry=()=>select(e,'SELECT expires_at FROM account_sessions WHERE digest=?',owner.digest)[0].expires_at;

  now+=240;
  // Loading another tab, refreshing, background liveness and opening the queue are reads.
  assert.equal((await call(e,'/review',{cookie:owner.cookie})).status,200);
  assert.equal(remaining(await browserCall(e,owner,'/review')),60);
  assert.equal(remaining(await browserCall(e,owner,'/dashboard',{method:'HEAD'})),60);
  assert.ok((await (await browserCall(e,owner,queue)).json()).items.some(item=>item.id===pending));
  assert.equal((await call(e,activity,{...post,cookie:owner.cookie})).status,401);
  assert.equal((await call(e,activity,{...post,cookie:owner.cookie,origin:'https://example.org'})).status,403);
  assert.equal(remaining(await browserCall(e,owner,'/review')),60);

  // An authentic foreground signal can renew both tabs. A duplicate must never renew twice.
  const nonce=await sessionChallenge(e,owner);
  const headers={...post.headers,...sessionProof(owner.browser.privateKey,nonce,activity,post)};
  const send=()=>call(e,activity,{...post,headers,cookie:owner.cookie});
  const first=await send();
  assert.equal(first.status,204);
  assert.equal(remaining(first),300);
  now+=15;
  assert.equal((await send()).status,401);
  assert.equal(remaining(await browserCall(e,owner,'/dashboard',{method:'HEAD'})),285);
  assert.equal(remaining(await browserCall(e,other,'/dashboard')),45);
  assert.equal(expiry(),start+3600);

  now=start+539;
  const finalNonce=await sessionChallenge(e,owner);
  assert.equal(remaining(await browserCall(e,owner,'/review')),1);
  now+=1;
  for (const [path,options] of [[activity,post],[queue,{}],['/api/review/security-summary',{}]]) {
    const staleHeaders={...options.headers,...sessionProof(owner.browser.privateKey,finalNonce,path,options)};
    const res=await call(e,path,{...options,cookie:owner.cookie,headers:staleHeaders});
    assert.equal(res.status,401);
    assert.ok(!(await res.text()).includes(pending));
  }
  assert.equal((await call(e,'/api/session/challenge',{...post,cookie:owner.cookie})).status,401);
  for(const path of ['/dashboard','/review']) {
    const locked=await call(e,path,{cookie:owner.cookie});
    assert.equal(locked.status,303);
    assert.equal(await locked.text(),'');
  }
  assert.equal(expiry(),start+3600);
});

test('an in-flight activity or private operation cannot complete after the idle boundary',async t=>{
  const start=Math.floor(Date.now()/1000);
  let now=start;
  t.mock.method(Date,'now',()=>now*1000);
  // Pause each operation independently immediately before its final database statement.
  for (const operation of ['activity','queue','summary','decision']) {
    now=start;
    const e=env(), db=e.LAB_EVENTS;
    db.engine.function('unixepoch',()=>now);
    await call(e,'/login');
    const owner=accountFixture(e,'active',true), pending=accountFixture(e,'pending');
    now=start+299;
    let path, options={}, statement;
    if (operation==='activity') {
      path='/api/session/activity';
      options={method:'POST',headers:{'Content-Type':'application/json'},body:'{}'};
      statement='INSERT INTO account_session_activity';
    } else if (operation==='queue') {
      path='/api/review/requests';
      statement='SELECT a.*,unixepoch() AS asOf';
    } else if (operation==='summary') {
      path='/api/review/security-summary';
      statement='SELECT unixepoch() AS asOf';
    } else {
      path='/api/review/decision';
      const decision=await preparedReview(e,owner,pending.id,'approve',1);
      options={method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(decision)};
      statement='INSERT INTO guest_review_log(';
    }
    const nonce=await sessionChallenge(e,owner);
    const prepare=db.prepare.bind(db);
    db.prepare=sql=>{
      if (sql.startsWith(statement)) now=start+300;
      return prepare(sql);
    };
    const headers={...options.headers,...sessionProof(owner.browser.privateKey,nonce,path,options)};
    const result=await call(e,path,{cookie:owner.cookie,...options,headers});
    assert.equal(now,start+300,operation);
    assert.equal(result.status,401,operation);
    assert.ok(!(await result.text()).includes(pending.id));
    assert.equal(select(e,'SELECT status FROM account_requests WHERE id=?',pending.id)[0].status,'pending');
    assert.equal(select(e,'SELECT count(*) AS n FROM active_browser_sessions')[0].n,0);
  }
});

test('activity cannot extend the one-hour absolute limit or give a legacy session a new lease on migration',async t=>{
  const e=env(), db=e.LAB_EVENTS.engine;
  let now=Math.floor(Date.now()/1000);
  t.mock.method(Date,'now',()=>now*1000);
  db.function('unixepoch',()=>now);
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), old=accountFixture(e,'active');
  const post={method:'POST',headers:{'Content-Type':'application/json'},body:'{}'};
  db.prepare('DELETE FROM account_session_activity WHERE session_digest=?').run(old.digest);
  db.prepare('UPDATE account_sessions SET authenticated_at=? WHERE digest=?').run(now-301,old.digest);
  assert.equal((await call(e,'/api/session/challenge',{...post,cookie:old.cookie})).status,401);
  db.prepare('UPDATE account_sessions SET expires_at=? WHERE digest=?').run(now+10,owner.digest);
  const renewed=await browserCall(e,owner,'/api/session/activity',post);
  assert.equal(renewed.status,204);
  assert.equal(renewed.headers.get('X-Lab-Idle-Remaining'),'10');
  now+=10;
  assert.equal((await call(e,'/api/session/challenge',{...post,cookie:owner.cookie})).status,401);
});

test('only a recently authenticated owner may approve, deny or revoke; audit and session changes are atomic', async () => {
  const e=env(); await call(e,'/signup');
  const owner=accountFixture(e,'active',true), applicant=accountFixture(e,'pending'), denied=accountFixture(e,'pending');
  const opts={cookie:owner.cookie};
  assert.match(await (await browserCall(e,owner,'/dashboard')).text(),/href="\/review"/);
  const review = await browserCall(e,owner,'/review');
  assert.equal(review.status,200);
  const reviewHtml = await review.text();
  assert.doesNotMatch(reviewHtml,/href="\/(?:login|signup)"/);
  assert.match(reviewHtml,/private\.[a-f0-9]{16}\.js/);
  const list=await (await browserCall(e,owner,'/api/review/requests')).json();
  assert.equal(list.items.length,2);
  assert.deepEqual(Object.keys(list.items[0]).sort(),['created_at','grant','id','label','session','status','version']);
  const decide=(body,overrides={}) => reviewPost(e,owner,'',body,overrides);
  const plain = {id:applicant.id,action:'approve'};
  assert.equal((await decide(plain,{origin:'https://other.example'})).status,403);
  assert.equal((await decide({id:owner.id,action:'revoke'})).status,400);
  const approval = await preparedReview(e,owner,applicant.id,'approve',1);
  assert.equal((await decide(plain)).status,400);
  assert.equal((await decide({...approval,action:'deny',grant:undefined})).status,409);
  assert.equal((await decide({...approval,id:denied.id})).status,409);
  const pair=await Promise.all([decide(approval),decide(approval)]);
  assert.deepEqual(pair.map(x=>x.status).sort(),[200,409]);
  assert.equal((await decide(approval)).status,409);
  assert.equal((await decide(await preparedReview(e,owner,denied.id,'deny',2))).status,200);
  assert.equal((await reviewPost(e,owner,'/options',{...approval,id:denied.id})).status,409);
  seedSession(e,applicant);
  assert.equal((await browserCall(e,applicant,'/dashboard')).status,200);
  const revoke = await preparedReview(e,owner,applicant.id,'revoke',3);
  assert.equal((await reviewPost(e,applicant,'',revoke)).status,403);
  await browserCall(e,owner,'/api/session/activity',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  e.LAB_EVENTS.engine.prepare('UPDATE account_sessions SET authenticated_at=unixepoch()-601 WHERE digest=?').run(owner.digest);
  assert.equal((await decide(revoke)).status,401);
  e.LAB_EVENTS.engine.prepare('UPDATE account_sessions SET authenticated_at=unixepoch() WHERE digest=?').run(owner.digest);
  assert.equal((await decide(revoke)).status,200);
  assert.equal((await call(e,'/dashboard',{cookie:applicant.cookie})).status,303);
  assert.deepEqual(select(e,'SELECT actor,decision FROM guest_review_log ORDER BY rowid').map(row=>[row.actor,row.decision]),
    [[owner.id,'approve'],[owner.id,'deny'],[owner.id,'revoke']]);
  const logout=await browserCall(e,owner,'/api/accounts/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  assert.equal(logout.status,204); assert.match(logout.headers.get('Set-Cookie'),/Max-Age=0/);
  assert.equal((await call(e,'/api/review/requests',opts)).status,401);
});

test('assigning and transferring the owner role requires a fresh sign-in',async () => {
  const e=env();
  await call(e,'/login');
  const db=e.LAB_EVENTS.engine;
  const original=accountFixture(e,'active'), replacement=accountFixture(e,'active'), pending=accountFixture(e,'pending');
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(original.id);
  assert.equal((await call(e,'/review',{cookie:original.cookie})).status,303);
  seedSession(e,original);
  assert.equal((await browserCall(e,original,'/review')).status,200);
  const transfer=db.prepare('UPDATE account_owner SET account_id=? WHERE singleton=1');
  assert.throws(() => transfer.run(pending.id),/active account/);
  assert.equal((await browserCall(e,original,'/review')).status,200);
  transfer.run(replacement.id);
  for (const previous of [original,replacement]) {
    assert.equal((await call(e,'/dashboard',{cookie:previous.cookie})).status,303);
    assert.equal((await call(e,'/api/review/requests',{cookie:previous.cookie})).status,401);
  }
  seedSession(e,replacement);
  assert.equal((await browserCall(e,replacement,'/review')).status,200);
});

test('owner freshness is checked at transaction time as the database clock crosses the deadline',async () => {
  const e=env();
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), applicant=accountFixture(e,'pending');
  const db=e.LAB_EVENTS;
  let clock=Math.floor(Date.now()/1000);
  db.engine.function('unixepoch',() => clock);
  await browserCall(e,owner,'/api/session/activity',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  db.engine.prepare('UPDATE account_sessions SET authenticated_at=unixepoch()-599 WHERE digest=?').run(owner.digest);
  const proof=await preparedReview(e,owner,applicant.id,'approve',1);
  const prepare=db.prepare.bind(db);
  db.prepare=sql => {
    if (sql.startsWith('INSERT INTO guest_review_log(')) clock+=2;
    return prepare(sql);
  };
  const res=await browserCall(e,owner,'/api/review/decision',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(proof)});
  assert.equal(res.status,401);
  assert.equal((await res.json()).reauthenticate,true);
  assert.equal(db.engine.prepare('SELECT status FROM account_requests WHERE id=?').get(applicant.id).status,'pending');
  assert.equal(db.engine.prepare('SELECT count(*) n FROM guest_review_log').get().n,0);
});

test('owner confirmation requires user verification, a live challenge and the issuing session', async () => {
  const e=env();
  await call(e,'/login');
  const owner=accountFixture(e,'active',true), applicant=accountFixture(e,'pending');
  const invalid=await preparedReview(e,owner,applicant.id,'approve',1,1);
  assert.equal((await reviewPost(e,owner,'',invalid)).status,400);
  const proof=await preparedReview(e,owner,applicant.id,'approve',1);
  const other=accountFixture(e,'pending');
  seedSession(e,other,owner.id);
  assert.equal((await reviewPost(e,other,'',proof)).status,409);
  e.LAB_EVENTS.engine.prepare('UPDATE guest_review_challenges SET expires_at=unixepoch()-1').run();
  assert.equal((await reviewPost(e,owner,'',proof)).status,409);
  // Unusable proofs may remain stored until a new issuance or parent session cleanup.
  assert.ok(select(e,'SELECT count(*) AS n FROM guest_review_challenges')[0].n > 0);
  e.LAB_EVENTS.engine.prepare('UPDATE account_sessions SET expires_at=unixepoch()-1 WHERE digest=?').run(owner.digest);
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT count(*) AS n FROM guest_review_challenges')[0].n,0);
  assert.equal(select(e,'SELECT status FROM account_requests WHERE id=?',applicant.id)[0].status,'pending');
  assert.equal(select(e,'SELECT count(*) AS n FROM guest_review_log')[0].n,0);
});

async function enterLab(e) {
  const id=await identity(), pending=await notice(e,id);
  const result=await accept(e,pending,await sign(id,pending));
  assert.equal(result.status,200);
  const entry=result.headers.getSetCookie().find(value=>value.startsWith('__Host-lab_entry='));
  assert.match(entry,/; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=300$/);
  return {id,cookie:entry.split(';')[0]};
}

async function visitorHeaders(e,entry,path,{method='GET',body=''}={}) {
  const result=await call(e,'/access/challenge',{method:'POST',cookie:entry.cookie});
  assert.equal(result.status,200);
  const {keyId,nonce}=await result.json();
  assert.equal(keyId,entry.id.keyId);
  const hash=createHash('sha256').update(body).digest('hex');
  const msg=JSON.stringify(['lab-visit-v1',nonce,method,host+path,hash]);
  const proof=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},entry.id.privateKey,encoder.encode(msg));
  return {'X-Lab-Entry':'visit','X-Lab-Nonce':nonce,'X-Lab-Signature':Buffer.from(proof).toString('base64')};
}
async function admittedCall(e,entry,path,opts={}) {
  const headers={...opts.headers,...await visitorHeaders(e,entry,path,opts)};
  return call(e,path,{...opts,cookie:[entry.cookie,opts.cookie].filter(Boolean).join('; '),headers});
}
test('each new path hides the account forms, a visitor cookie alone cannot read them or start a ceremony',async()=>{
  const e=env(),entry=await enterLab(e);
  for (const path of ['/login','/signup','/verify']) {
    for(const cookie of ['',entry.cookie]) {
      const html=await (await call(e,path,{cookie})).text();
      assert.match(html,/id="turnstile-widget"/);
      assert.doesNotMatch(html,/id="account-form"|data-portal-home/);
      assert.equal(html.match(/<details name="notice"/g).length,5);
      assert.equal((await call(e,path,{cookie,headers:{'X-Lab-Entry':'visit'}})).status,401);
    }
    const signed={cookie:entry.cookie,headers:await visitorHeaders(e,entry,path)};
    const pair=await Promise.all([call(e,path,signed),call(e,path,signed)]);
    assert.deepEqual(pair.map(r=>r.status).sort(),[200,401]);
    assert.match(await pair.find(r=>r.ok).text(),path==='/verify'?/data-portal-home/:/id="account-form"/);
  }
  for (const stage of ['login/options','login/verify','register/options','register/verify']) {
    const res=await call(e,'/api/accounts/'+stage,{method:'POST',cookie:entry.cookie,body:'{}'});
    assert.equal(res.status,401);
  }
  assert.equal(select(e,'SELECT * FROM account_challenges').length,0);
});
test('visitor proof checks body, route, revision and original expiry independently of cookie lifetime',async()=>{
  const e=env(),entry=await enterLab(e);
  const path='/api/accounts/login/options', method='POST',body='{}';
  const headers=await visitorHeaders(e,entry,path,{method,body}),cookie=entry.cookie;
  assert.equal((await call(e,path,{method,body:'{ }',cookie,headers})).status,401);
  assert.equal((await call(e,path.replace('login','register'),{method,body,cookie,headers})).status,401);
  const late=await visitorHeaders(e,entry,'/signup');
  e.LAB_EVENTS.engine.exec("UPDATE visit_bindings SET revision='changed'");
  assert.equal((await call(e,'/access/challenge',{method,cookie})).status,401);
  assert.equal((await call(e,'/signup',{headers:late,cookie})).status,401);
  e.LAB_EVENTS.engine.prepare("UPDATE visit_bindings SET revision=?").run(revision);
  e.LAB_EVENTS.engine.exec("UPDATE admission_grants SET expires=unixepoch()+25");
  const res=await admittedCall(e,entry,'/login');
  assert.ok(+res.headers.get('X-Lab-Session-Seconds')<=25);
  e.LAB_EVENTS.engine.exec("UPDATE admission_grants SET expires=unixepoch()");
  assert.equal((await call(e,'/signup',{headers:late,cookie})).status,401);
  assert.equal((await call(e,path,{headers,body,method,cookie})).status,401);
});
test('a signed session carries current acceptance across tabs only until the session or revision ends',async()=>{
  const e=env(); await call(e,'/verify');
  const owner=accountFixture(e,'active',true);
  const read=()=>browserCall(e,owner,'/login',{headers:{'X-Lab-Entry':'session'}});
  assert.equal((await read()).status,200);
  e.LAB_EVENTS.engine.exec("UPDATE account_session_revision SET policy_revision='old'");
  assert.equal((await call(e,'/api/session/challenge',{method:'POST',cookie:owner.cookie,headers:{'Content-Type':'application/json'},body:'{}'})).status,401);
});

test('owner monitoring separates lab alerts from examples, grants no guest access or live data while staged',async(t)=>{
  let portfolioCalls=0,guardCalls=0;
  t.mock.method(globalThis,'fetch',async()=>{portfolioCalls++; throw Error('offline fixture');});
  const e=env(),path='/api/review/monitor';
  e.LAB_DMARC_GUARD={fetch(){guardCalls++; throw Error();}};
  await call(e,'/verify');
  const owner=accountFixture(e,'active',true),guest=accountFixture(e,'active');
  assert.equal((await call(e,path,{cookie:owner.cookie})).status,401);
  assert.equal((await browserCall(e,guest,path)).status,403);
  assert.equal((await browserCall(e,guest,'/api/review/device-check')).status,403);
  assert.equal((await browserCall(e,owner,path+'?query=all')).status,400);
  assert.equal(portfolioCalls,0);
  assert.equal(guardCalls,0);
  const result=await browserCall(e,owner,path);
  assert.equal(result.status,200);
  assert.match(result.headers.get('Cache-Control'),/no-store/);
  const data=await result.json();
  assert.deepEqual(data.portfolio,{public:null,siteIssue:'busy',postmark:null,coverage:null,retryable:true});
  assert.equal(portfolioCalls,2);
  assert.equal(data.emailSecurity,null);
  assert.equal(guardCalls,0);
  assert.equal(data.home.source,'synthetic');
  assert.equal(data.home.alerts.length,1);
  assert.ok(data.lab.alerts.some(x=>x.event==='owner_role_changed'));
  assert.equal(data.lab.delivery,'unconfigured');
  assert.equal(JSON.stringify(data).includes(owner.id),false);
  let calls=0;
  Object.assign(e,{LAB_HOME_MODE:'live',LAB_HOME_TOKEN:'a'.repeat(64),LAB_HOME:{fetch(){calls++;throw Error();}}});
  const live=await (await browserCall(e,owner,path)).json();
  assert.equal(live.home.health.status,'disconnected');
  assert.equal(live.home.events.length,0);
  assert.equal(calls,0);
  assert.equal((await call(e,'/api/soc/events?after=0',{cookie:owner.cookie})).status,403);
  assert.equal((await call(e,'/api/soc/events?after=0',{otherHost:'https://example.pages.dev'})).status,403);
});

test('home connector projects only the allowed fields and fails closed on expired data',async()=>{
  const now=Math.floor(Date.now()/1000);
  const read=(data,mode='enforced')=>snapshot({LAB_HOME_MODE:'live',LAB_HOME_TOKEN:'a'.repeat(64),LAB_HOME:{
    fetch:async (url,opts)=>{
      assert.equal(url,'https://home.internal/v1/snapshot');
      assert.equal(opts.method,'GET');assert.equal(opts.redirect,'error');
      assert.equal(opts.headers.Authorization,'Bearer '+'a'.repeat(64));
      return Response.json(data);
    }}},mode,now);
  const source={source:'home',version:1,asOf:now,health:{status:'current',lastSync:now-8,gap:false,more:false},hosts:[],alerts:[],
    events:[{event:'accepted',id:1,at:now-300,outcome:'allowed',severity:'info',route:'admission',ip:'192.0.2.1',
      country:'US',revision:'1234567890abcdef',privateLabel:'must not leave'}]};
  const clean=await read(source);
  assert.equal(clean.events[0].ip,'192.0.2.1');
  assert.ok(!JSON.stringify(clean).includes('must not leave'));
  source.health.lastSync=now-1000;
  assert.equal((await read(source)).health.status,'stale');
  source.events[0].at=now-604800;
  assert.equal((await read(source)).health.status,'disconnected');
});

test('owner approval and replacement bind the limits and session to the exact passkey confirmation',async()=>{
  const e=env();
  await call(e,'/login');
  const db=e.LAB_EVENTS.engine,owner=accountFixture(e,'active',true),guest=accountFixture(e,'pending');
  const decide=proof=>reviewPost(e,owner,'',proof);
  const now=Math.floor(Date.now()/1000), id=guest.id;
  const grant={...standardGrant,mode:'first',activateBy:now+3600,limit:3};
  const approve=await preparedReview(e,owner,id,'approve',1,undefined,grant);
  for(const change of [{limit:21},{limit:0},{limit:1.5},{duration:604801},{activateBy:null},{extra:true}])
    assert.equal((await reviewPost(e,owner,'/options',{...approve,grant:{...grant,...change}})).status,400);
  assert.equal((await decide({...approve,grant:{...grant,limit:20}})).status,409);
  assert.equal((await decide(approve)).status,200);
  const pending=await reviewItem(e,owner,id);
  assert.equal(pending.grant.activatedAt,null);
  assert.equal(pending.grant.expiresAt,grant.activateBy+grant.duration);
  seedSession(e,guest);
  const live=await reviewItem(e,owner,id);
  assert.equal(live.grant.remaining,2);
  assert.match(await (await browserCall(e,guest,'/dashboard')).text(),/2 more sign-ins available/);
  assert.ok(live.session.validUntil<=now+305);
  const staleEnd=await preparedReview(e,owner,id,'end',2);
  db.prepare('DELETE FROM account_sessions WHERE account_id=?').run(id);
  seedSession(e,guest);
  assert.equal((await decide(staleEnd)).status,409);
  assert.equal((await browserCall(e,guest,'/dashboard')).status,200);
  const freshEnd=await preparedReview(e,owner,id,'end',3);
  assert.equal((await decide(freshEnd)).status,200);
  assert.equal((await decide(freshEnd)).status,409);
  const ended=await reviewItem(e,owner,id);
  assert.equal(ended.grant.remaining,1);
  assert.equal(ended.session,null);
  seedSession(e,guest);
  assert.match(await (await browserCall(e,guest,'/dashboard')).text(),/last approved session/);
  const schedule={...standardGrant,mode:'scheduled',startAt:now+600,duration:null,expiresAt:now+3600,limit:20};
  const replace=await preparedReview(e,owner,id,'replace',4,undefined,schedule);
  assert.equal((await decide(replace)).status,200);
  const changed=await reviewItem(e,owner,id);
  assert.equal(changed.grant.remaining,20);
  assert.equal(changed.grant.expiresAt,schedule.expiresAt);
  assert.equal(changed.session,null);
  assert.equal((await decide(replace)).status,409);
  assert.equal((await decide(await preparedReview(e,owner,id,'revoke',5))).status,200);
  assert.equal((await decide(replace)).status,409);
  const timeline=await (await browserCall(e,owner,'/api/review/requests?history='+id)).json();
  assert.deepEqual(timeline.events.map(r=>r.event).sort(),['approve','end','replace','revoke','sign_in','sign_in','sign_in']);
  for(const row of timeline.events) assert.deepEqual(Object.keys(row).sort(),['at','calculated','detail','event']);
  assert.ok(!JSON.stringify(timeline).includes(guest.digest));
});

test('scheduled retention expires guest history independently of sign-in allowance and the owner pause',async()=>{
  const e=env();
  await call(e,'/login');
  const db=e.LAB_EVENTS.engine, owner=accountFixture(e,'active',true), guest=accountFixture(e,'pending');
  const proof=await preparedReview(e,owner,guest.id,'approve',1,undefined,{...standardGrant,limit:3});
  assert.equal((await reviewPost(e,owner,'',proof)).status,200);
  seedSession(e,guest);
  db.exec('UPDATE guest_session_events SET at=unixepoch()-604801; UPDATE guest_login_policy SET enabled=0');
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT * FROM guest_session_events').length,0);
  assert.equal(select(e,'SELECT * FROM guest_review_log').length,1);
  db.exec('UPDATE guest_review_log SET at=unixepoch()-7776001');
  await prune.scheduled(null,e);
  assert.equal(select(e,'SELECT * FROM guest_review_log').length,0);
  assert.equal((await reviewItem(e,owner,guest.id)).grant.remaining,2);
  assert.equal((await browserCall(e,guest,'/dashboard')).status,200);
  assert.equal(select(e,'SELECT enabled FROM guest_login_policy')[0].enabled,0);
});


test('private email guard requires the expected production host and device policy, and validates its bounded contract',async()=>{
  const now=Math.floor(Date.now()/1000);
  const valid={version:1,asOf:now,armed:true,policy:'none',spf:'pass',dkim:'unknown',cleanWeeks:2,
    verifiedPaths:6,failures:0,rollbackReady:true,nextReview:now+3600,state:'ready',incidents:[{at:now,kind:'operator'}]};
  let calls=0, payload=valid;
  const e={LAB_DMARC_GUARD_ENV:'production',LAB_DMARC_GUARD:{fetch:async(url,options)=>{
    calls++; assert.equal(url,'https://guard.internal/v1/status'); assert.equal(options.method,'GET');
    assert.equal(options.redirect,'manual'); assert.equal(options.headers,undefined); assert.ok(options.signal);
    return Response.json(payload);
  }}};
  assert.equal(await emailSnapshot({},'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),null);
  assert.equal(await emailSnapshot(e,'staged',now,'https://owner.lab.nicolasmgioanni.dev'),null);
  assert.equal(await emailSnapshot({...e,LAB_DMARC_GUARD_ENV:'preview'},'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),null);
  assert.equal(await publicEmailSnapshot(e,'staged',now,'https://preview.pages.dev'),null);
  assert.equal(await publicEmailSnapshot({...e,LAB_DMARC_GUARD_ENV:undefined},'staged',now,'https://lab.nicolasmgioanni.dev'),null);
  assert.deepEqual(await publicEmailSnapshot(e,'staged',now,'https://lab.nicolasmgioanni.dev'),valid);
  assert.equal(calls,1);
  calls=0;
  assert.deepEqual(await emailSnapshot(e,'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),valid);
  for (const change of [{asOf:now-2701},{asOf:now+1},{version:2},{verifiedPaths:7},{failures:-1},
    {cleanWeeks:3},{state:'<img>'},{incidents:Array(6).fill({at:now,kind:'operator'})},
    {incidents:[{at:now,kind:'operator',secret:'private'}]},{secret:'private'}]) {
    payload={...valid,...change};
    assert.equal(await emailSnapshot(e,'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),null,JSON.stringify(change));
  }
  payload={...valid,asOf:now-2699};
  assert.deepEqual(await emailSnapshot(e,'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),payload);
  const requests=[];
  e.LAB_DMARC_GUARD.fetch=async(url,options)=>{
    requests.push([url,options.redirect]);
    return Response.json(valid,{status:302,headers:{Location:'https://example.com/status'}});
  };
  assert.equal(await publicEmailSnapshot(e,'staged',now,'https://lab.nicolasmgioanni.dev'),null);
  assert.deepEqual(requests,[['https://guard.internal/v1/status','manual']]);
  e.LAB_DMARC_GUARD.fetch=async()=>new Response('bad',{headers:{'content-type':'application/json'}});
  assert.equal(await emailSnapshot(e,'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),null);
  e.LAB_DMARC_GUARD.fetch=async()=>new Response('x'.repeat(8193),{headers:{'content-type':'application/json'}});
  assert.equal(await emailSnapshot(e,'enforced',now,'https://owner.lab.nicolasmgioanni.dev'),null);
});


function weeklyReportFixture(now) {
  const day=86400;
  const d=new Date(now*1000);
  let periodEnd=Math.floor(now/day)*day-(d.getUTCDay()+6)%7*day;
  const easternHour=Number(new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',hour:'numeric',hourCycle:'h23'})
    .format(new Date((periodEnd+14*3600)*1000)));
  if (now<periodEnd+(23-easternHour)*3600+17*60) periodEnd-=7*day;
  const at=Math.min(periodEnd+15*3600,now);
  return {version:1,periodEnd,at,sourceAt:at-60,status:'insufficient',policy:'none',cleanWeeks:0};
}

test('weekly binding rejects previews, wrong hosts, staged owner devices, missing and malformed data',async()=>{
  const now=Math.floor(Date.now()/1000);
  const current=weeklyReportFixture(now);
  let calls=0;
  const e={LAB_DMARC_GUARD_ENV:'production',LAB_DMARC_GUARD:{fetch:async(url,options)=>{
    calls++;
    assert.equal(url,'https://guard.internal/v1/weekly');
    assert.equal(options.headers,undefined);
    assert.equal(options.redirect,'manual');
    assert.equal(options.method,'GET');
    return Response.json(current);
  }}};
  const owner='https://owner.lab.nicolasmgioanni.dev';
  assert.equal(await weeklyOwner(e,'staged',owner),null);
  assert.equal(await weeklyOwner(e,'enforced',host),null);
  assert.equal(await weeklyPages(e,'enforced',owner),null);
  assert.equal(await weeklyPages(e,'staged','https://preview.pages.dev'),null);
  assert.equal(await weeklyPages({...e,LAB_DMARC_GUARD_ENV:'preview'},'staged',host),null);
  assert.equal(calls,0);
  assert.deepEqual(await weeklyPages(e,'staged',host),current);
  assert.deepEqual(await weeklyOwner(e,'enforced',owner),current);
  assert.equal(calls,2);
  for (const fetch of [async()=>new Response(JSON.stringify(current)),async()=>Response.json(current,{status:201}),
    async()=>Response.json({...current,postmarkToken:'discard'}),async()=>{throw Error('offline');}]) {
    e.LAB_DMARC_GUARD.fetch=fetch;
    assert.equal(await weeklyPages(e,'staged',host),null);
  }
});

function coverageFixture(now) {
  const domain={reports:3,messages:18,failures:1};
  return {version:1,asOf:now,since:now-900000,collected:now-50,reports:5,issues:1,unknown:0,eligibleWeeks:1,
    external:'delivered',externalAt:now-400,gap:'waiting',alertAt:null,inbox:{root:domain,lab:domain,notify:domain}};
}

test('live reporting stays on the production binding and accepts only bounded mail summaries',async()=>{
  const now=Math.floor(Date.now()/1000), valid=coverageFixture(now), owner='https://owner.lab.nicolasmgioanni.dev';
  let payload=valid,calls=0;
  const e={LAB_DMARC_GUARD_ENV:'production',LAB_DMARC_GUARD:{fetch:async(url,options)=>{
    calls++;
    assert.equal(url,'https://guard.internal/v1/coverage');
    assert.equal(options.method,'GET'); assert.equal(options.redirect,'manual');
    assert.equal(options.headers,undefined); assert.ok(options.signal);
    return Response.json(payload);
  }}};
  assert.equal(await coveragePages({...e,LAB_DMARC_GUARD_ENV:'preview'},'staged',host),null);
  assert.equal(await coveragePages(e,'staged','https://preview.pages.dev'),null);
  assert.equal(await coveragePages(e,'enforced',owner),null);
  assert.equal(await coverageOwner(e,'staged',owner),null);
  assert.equal(calls,0);
  assert.deepEqual(await coveragePages(e,'staged',host),valid);
  assert.deepEqual(await coverageOwner(e,'enforced',owner),valid);
  const {inbox}=valid;
  for (const change of [{version:2},{email:'discard'},{asOf:null},{asOf:now-2701},{asOf:now+100},
    {since:now},{collected:now+1},{reports:'5'},{reports:401},{issues:-1},{unknown:5},{eligibleWeeks:3},
    {external:'discard'},{externalAt:0},{gap:'discard'},{alertAt:now+1},{inbox:[]},
    {inbox:{...inbox,other:inbox.root}},{inbox:{...inbox,lab:{...inbox.lab,raw:'discard'}}},
    {inbox:{...inbox,root:{...inbox.root,messages:1e12+1}}},{inbox:{...inbox,notify:{...inbox.notify,failures:19}}}]) {
    payload={...valid,...change};
    assert.equal(await coveragePages(e,'staged',host),null,JSON.stringify(change));
  }
  payload={...valid,collected:null,since:null,reports:null,unknown:null,issues:null,eligibleWeeks:null,
    external:'unavailable',externalAt:null,gap:'unavailable',inbox:null};
  assert.deepEqual(await coveragePages(e,'staged',host),payload);
});

test('owner guard fetch follows signed session, owner role and enforced device verification',async(t)=>{
  t.mock.method(globalThis,'fetch',async()=>{throw Error('offline fixture');});
  const e=env(); await call(e,'/verify');
  const owner=accountFixture(e,'active',true),guest=accountFixture(e,'active');
  const db=e.LAB_EVENTS.engine, fingerprint='a'.repeat(64),network=createHash('sha256').update('192.0.2.10').digest('base64');
  db.prepare("INSERT INTO owner_devices(slot,fingerprint,verified_at) VALUES('mac',?,unixepoch()),('iphone',?,unixepoch())").run(fingerprint,'b'.repeat(64));
  db.prepare("UPDATE owner_device_policy SET mode='enforced'").run();
  owner.digest=createHash('sha256').update('https://owner.lab.nicolasmgioanni.dev/live/'+owner.cookie.split('=')[1]).digest('base64url');
  seedSession(e,owner);
  db.prepare('INSERT INTO owner_session_context(session_digest,fingerprint,network) VALUES(?,?,?)').run(owner.digest,fingerprint,network);
  const origin='https://owner.lab.nicolasmgioanni.dev',path='/api/review/monitor';
  async function request(path,method,cookie,headers={},body) {
    const req=new Request(origin+path,{method,body,headers:{'CF-Connecting-IP':'192.0.2.10',Origin:origin,Cookie:cookie,...headers}});
    Object.defineProperty(req,'cf',{value:{country:'US',tlsClientAuth:{certPresented:'1',certVerified:'SUCCESS',certRevoked:'0',certFingerprintSHA256:fingerprint}}});
    return ownerHandle(req,e);
  }
  async function signed(account) {
    const challenge=await request('/api/session/challenge','POST',account.cookie,{'Content-Type':'application/json'},'{}');
    assert.equal(challenge.status,200);
    const {nonce}=await challenge.json();
    const digest=createHash('sha256').update('').digest('hex');
    const data=JSON.stringify(['lab-session-v1',nonce,'GET',origin+path,digest]);
    const signature=signFixture('sha256',Buffer.from(data),{key:account.browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
    return request(path,'GET',account.cookie,{'X-Lab-Nonce':nonce,'X-Lab-Signature':signature});
  }
  let calls=0;
  const now=Math.floor(Date.now()/1000);
  const status={version:1,asOf:now,armed:false,policy:'none',spf:'unknown',dkim:'unknown',cleanWeeks:null,
    verifiedPaths:null,failures:null,rollbackReady:false,nextReview:null,state:'observing',incidents:[]};
  e.LAB_DMARC_GUARD_ENV='production';
  const weekly=weeklyReportFixture(now),coverage=coverageFixture(now);
  e.LAB_DMARC_GUARD={fetch:async(url,options)=>{
    calls++; assert.equal(options.headers,undefined);
    return Response.json(url==='https://guard.internal/v1/weekly' ? weekly : url==='https://guard.internal/v1/coverage' ? coverage : status);
  }};
  assert.equal((await request(path,'GET',owner.cookie)).status,401);
  assert.equal((await request(path,'GET',guest.cookie)).status,401);
  assert.equal(calls,0);
  const response=await signed(owner);
  assert.equal(response.status,200);
  const data=await response.json();
  assert.deepEqual(data.emailSecurity,status);
  assert.deepEqual(data.portfolio.postmark,weekly);
  assert.deepEqual(data.portfolio.coverage,coverage);
  assert.equal(calls,3);
});


test('production Pages signed owner alone can read guard status through normal staged policy',async(t)=>{
  t.mock.method(globalThis,'fetch',async()=>{throw Error('offline fixture');});
  const e=env(); await call(e,'/verify');
  const owner=accountFixture(e,'active',true),guest=accountFixture(e,'active');
  const now=Math.floor(Date.now()/1000);
  const status={version:1,asOf:now,armed:false,policy:'none',spf:'unknown',dkim:'unknown',cleanWeeks:null,
    verifiedPaths:null,failures:null,rollbackReady:false,nextReview:null,state:'observing',incidents:[]};
  let calls=0;
  e.LAB_DMARC_GUARD_ENV='production';
  const weekly=weeklyReportFixture(now),coverage=coverageFixture(now);
  e.LAB_DMARC_GUARD={fetch:async(url,options)=>{
    calls++; assert.equal(options.method,'GET'); assert.equal(options.redirect,'manual');
    assert.equal(options.headers,undefined); assert.ok(options.signal);
    return Response.json(url==='https://guard.internal/v1/weekly' ? weekly : url==='https://guard.internal/v1/coverage' ? coverage : status);
  }};
  const path='/api/review/monitor';
  assert.equal((await call(e,path,{cookie:owner.cookie})).status,401);
  assert.equal((await browserCall(e,guest,path)).status,403);
  assert.equal(calls,0);
  const result=await browserCall(e,owner,path);
  assert.equal(result.status,200);
  assert.match(result.headers.get('Cache-Control'),/no-store/);
  const data=await result.json();
  assert.deepEqual(data.emailSecurity,status);
  const {reportingDns,...portfolio}=data.portfolio;
  assert.deepEqual(portfolio,{public:null,siteIssue:'busy',retryable:true,postmark:weekly,coverage});
  assert.deepEqual([reportingDns.root,reportingDns.lab,reportingDns.notify],['unknown','unknown','unknown']);
  assert.equal(calls,3);
  const preview=await call(e,path,{cookie:owner.cookie,otherHost:'https://preview.pages.dev'});
  assert.notEqual(preview.status,200);
  assert.equal(calls,3);
  for (const bad of [()=>Response.json({...weekly,unexpected:'private'}),()=>new Response(null,{status:503}),
    ()=>new Response('x'.repeat(8193),{headers:{'content-type':'application/json'}}),
    ()=>Response.json(weekly,{status:302,headers:{Location:'https://example.invalid/'}})]) {
    e.LAB_DMARC_GUARD.fetch=async url=>url.endsWith('/weekly') ? bad() : Response.json(url.endsWith('/coverage') ? coverage : status);
    const partial=await (await browserCall(e,owner,path)).json();
    assert.equal(partial.portfolio.postmark,null);
    assert.deepEqual(partial.portfolio.coverage,coverage);
    assert.deepEqual(partial.emailSecurity,status);
  }
  e.LAB_DMARC_GUARD.fetch=async url=>url.endsWith('/coverage') ? Response.json({...coverage,raw:'discard'}) :
    Response.json(url.endsWith('/weekly') ? weekly : status);
  const independent=await (await browserCall(e,owner,path)).json();
  assert.equal(independent.portfolio.coverage,null);
  assert.equal(Object.hasOwn(independent.portfolio,'reportingDns'),false);
  assert.deepEqual(independent.portfolio.postmark,weekly);
  assert.deepEqual(independent.emailSecurity,status);
  delete e.LAB_DMARC_GUARD;
  assert.equal((await (await browserCall(e,owner,path)).json()).emailSecurity,null);
  e.LAB_DMARC_GUARD={fetch:async()=>{calls++; return Response.json(status);}};
  const db=e.LAB_EVENTS.engine;
  db.prepare("INSERT INTO owner_devices(slot,fingerprint,verified_at) VALUES('mac',?,unixepoch()),('iphone',?,unixepoch())")
    .run('a'.repeat(64),'b'.repeat(64));
  db.prepare("UPDATE owner_device_policy SET mode='enforced'").run();
  seedSession(e,owner); // No approved device context: the existing check must deny it.
  assert.equal((await call(e,'/api/session/challenge',{cookie:owner.cookie,method:'POST',
    headers:{'Content-Type':'application/json'},body:'{}'})).status,401);
  assert.equal(calls,3);
});

test('owner site checks use a private, reusable projection and do not forward browser credentials',async t=>{
  const e=env(),path='/api/review/monitor';
  await call(e,'/verify');
  const owner=accountFixture(e,'active',true);
  const at=Math.floor(Date.now()/1000)-300;
  const run={id:1001,workflow_id:466196683,path:'.github/workflows/observability.yml',
    head_branch:'main',head_repository:{id:1285636508},repository:{id:1285636508,private:false},
    status:'completed',event:'schedule',run_attempt:1,created_at:new Date(at*1000).toISOString()};
  const calls=[];
  t.mock.method(globalThis,'fetch',async(url,init)=>{
    calls.push({url,keys:[...new Headers(init.headers).keys()]});
    if (url.includes('/workflows/')) return Response.json({workflow_runs:[run]});
    return Response.json({total_count:1,jobs:[{name:'public',run_id:run.id,run_attempt:1,
      status:'completed',conclusion:'success',steps:[{name:'SOC v1 public 81 0 0',status:'completed',conclusion:'success'}]}]});
  });
  for (let i=0;i<2;i++) {
    const response=await browserCall(e,owner,path);
    assert.equal(response.status,200);
    assert.match(response.headers.get('Cache-Control'),/no-store/);
    const {portfolio}=await response.json();
    assert.deepEqual(portfolio,{public:{runId:1001,at,status:'pass',passed:81,failed:0,unavailable:0},
      postmark:null,coverage:null});
  }
  assert.equal(calls.length,2);
  for (const {url,keys} of calls) {
    assert.equal(new URL(url).origin,'https://api.github.com');
    assert.deepEqual(keys,['accept','user-agent','x-github-api-version']);
  }
});

test('daily mail reads require an active signed owner throughout and fail independently of weekly reporting',async t=>{
  t.mock.method(globalThis,'fetch',async()=>{throw Error('offline fixture');});
  const e=env(),path='/api/review/monitor';
  await call(e,'/verify');
  const owner=accountFixture(e,'active',true),guest=accountFixture(e,'active');
  const now=Math.floor(Date.now()/1000),weekly=weeklyReportFixture(now),coverage=coverageFixture(now);
  const item={at:now-100,next:now+80000,delivery:'delivered',gap:'waiting',due:now+172700,alertAt:null,problem:'none'};
  const daily={version:1,asOf:now,enabled:true,root:item,lab:item,notify:item};
  const dailyCalls=[];
  e.LAB_DMARC_GUARD_ENV='production';
  e.LAB_DAILY_MAIL={readDaily:async(...args)=>{dailyCalls.push(args);return daily;}};
  assert.equal((await call(e,path,{cookie:owner.cookie})).status,401);
  assert.equal((await browserCall(e,guest,path)).status,403);
  assert.notEqual((await call(e,path,{cookie:owner.cookie,otherHost:'https://preview.pages.dev'})).status,200);
  assert.deepEqual(dailyCalls,[]);
  const result=await browserCall(e,owner,path);
  assert.equal(result.status,200);
  assert.match(result.headers.get('Cache-Control'),/no-store/);
  const {portfolio}=await result.json();
  assert.equal(portfolio.coverage,null);
  assert.deepEqual(portfolio.daily,daily);
  assert.deepEqual(dailyCalls,[[]]);
  e.LAB_DMARC_GUARD={fetch:async url=>Response.json(url.endsWith('/weekly') ? weekly : coverage)};
  for (const readDaily of [async()=>({...daily,raw:'unused'}),async()=>{ throw Error('unavailable'); }]) {
    e.LAB_DAILY_MAIL={readDaily};
    const partial=await (await browserCall(e,owner,path)).json();
    assert.equal(Object.hasOwn(partial.portfolio,'daily'),false);
    assert.deepEqual(partial.portfolio.coverage,coverage);
    assert.deepEqual(partial.portfolio.postmark,weekly);
  }
  e.LAB_DAILY_MAIL={async readDaily(){
    e.LAB_EVENTS.engine.prepare('DELETE FROM account_sessions WHERE digest=?').run(owner.digest);
    return daily;
  }};
  const ended=await browserCall(e,owner,path);
  assert.equal(ended.status,401);
  assert.deepEqual(await ended.json(),{error:'Sign in to continue.'});
});
