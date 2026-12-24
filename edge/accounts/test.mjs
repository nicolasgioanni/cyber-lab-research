import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { Database } from '../local-db.mjs';
import { deviceSignals, accountApi, lookupSessionBinding, pruneAccounts, issueSessionChallenge } from './accounts.mjs';

const host = 'lab.nicolasmgioanni.dev', origin = 'https://' + host;
const ownerOrigin = 'https://owner.' + host;
const revision = 'test.revision';
const bytes = value => Buffer.from(value).toString('base64url');
const sha = value => createHash('sha256').update(value).digest();
const schema = ['account-schema.sql','schema.sql'].map(name =>
  readFileSync(new URL('../' + name,import.meta.url),'utf8')).join('\n');

function browserKey() {
  const pair = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk = pair.publicKey.export({format:'jwk'});
  const raw = Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]);
  return {publicKey:raw.toString('base64'),keyId:sha(raw).toString('hex'),headers(nonce, method, route, body, scope=origin) {
    const message = JSON.stringify(['lab-session-v1',nonce,method,scope + route,sha(body).toString('hex')]);
    return {'X-Lab-Nonce':nonce,'X-Lab-Signature':sign('sha256',Buffer.from(message),
      {key:pair.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')};
  }};
}

function authenticator() {
  const {publicKey,privateKey} = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk = publicKey.export({format:'jwk'}), id = randomBytes(32);
  const cose = isoCBOR.encode(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
  return {
    register(opts, flags = 0x45) {
      const client = JSON.stringify({origin,type:'webauthn.create',challenge:opts.challenge});
      const header = Buffer.concat([sha(host),Buffer.from([flags,0,0,0,0]),Buffer.alloc(16),Buffer.from([0,id.length]),id,cose]);
      const object = isoCBOR.encode(new Map([['fmt','none'],['attStmt',new Map()],['authData',header]]));
      return {id:bytes(id),rawId:bytes(id),type:'public-key',clientExtensionResults:{},
        response:{clientDataJSON:bytes(client),attestationObject:bytes(object),transports:['internal']}};
    },
    login(opts, handle, count = 1, flags = 0x05, scope=origin) {
      const client = JSON.stringify({origin:scope,type:'webauthn.get',challenge:opts.challenge});
      const countBytes = Buffer.alloc(4);
      countBytes.writeUInt32BE(count);
      const header = Buffer.concat([sha(host),Buffer.from([flags]),countBytes]);
      const signature = sign('sha256',Buffer.concat([header,sha(client)]),privateKey);
      return {id:bytes(id),rawId:bytes(id),type:'public-key',clientExtensionResults:{},
        response:{clientDataJSON:bytes(client),authenticatorData:bytes(header),signature:bytes(signature),userHandle:handle}};
    },
  };
}

function harness(onLogout, policy=revision, service={accountApi, lookupSessionBinding, issueSessionChallenge}) {
  const db = new Database(), browser = browserKey();
  db.engine.exec(schema);
  const env = {LAB_EVENTS:db,TURNSTILE_SECRET_KEY:'local-test-secret',testOrigin:origin};
  const provider = async (url, init) => {
    assert.equal(url,'https://challenges.cloudflare.com/turnstile/v0/siteverify');
    assert.equal(init.body.get('secret'),env.TURNSTILE_SECRET_KEY);
    const action = init.body.get('response').split('.')[0];
    return Response.json({success:true,hostname:env.testBotHost ?? new URL(env.testOrigin).hostname,action});
  };
  async function post(route, data, cookies = '', rev = policy, extra = {}) {
    const request = new Request(env.testOrigin + '/api/accounts/' + route,{method:'POST',
      headers:{origin:env.testOrigin,'Content-Type':'application/json',cookie:cookies,...extra},body:JSON.stringify(data)});
    if (env.testDevice) {
      request.cf = structuredClone(env.testDevice.cf);
      request.headers.set('CF-Connecting-IP',env.testDevice.ip);
    }
    const result = await service.accountApi(request,env,provider,rev,onLogout);
    assert.match(result.headers.get('cache-control'),/no-store/);
    const keys = result.headers.getSetCookie().filter(c => !c.includes('Max-Age=0;'));
    for (const key of keys) assert.match(key,/; Secure; HttpOnly; SameSite=Strict$/);
    return {headers:result.headers,status:result.status,body:result.status === 204 ? null : await result.json(),cookie:keys.map(c => c.split(';')[0]).join('; ')};
  }
  function start(kind, other = {}) {
    return post(kind + '/options',{label:'Example Researcher',publicKey:browser.publicKey,policyRevision:policy,token:'lab_' + kind + '.' + randomUUID(),...other});
  }
  const binding = cookie => service.lookupSessionBinding(new Request(env.testOrigin + '/dashboard',{headers:{cookie}}),env,policy);
  async function challenge(cookie) {
    return service.issueSessionChallenge(new Request(env.testOrigin + '/api/session/challenge',{method:'POST',
      headers:{cookie,origin:env.testOrigin,'Content-Type':'application/json'},body:'{}'}),env,policy);
  }
  return {db,env,post,start,binding,challenge,browser};
}
async function makeAccount(h, auth) {
  const start = await h.start('register');
  assert.equal(start.status,200);
  assert.equal(start.body.authenticatorSelection.userVerification,'required');
  assert.equal(start.body.authenticatorSelection.residentKey,'required');
  assert.equal(start.body.rp.id,host);
  const credential = auth.register(start.body);
  const result = await h.post('register/verify',{credential},start.cookie);
  assert.equal(result.status,201,JSON.stringify(result.body));
  assert.equal(result.body.status,'pending');
  assert.match(result.body.requestId,/^[\da-f-]{36}$/);
  assert.equal(result.cookie,'');
  return {id:result.body.requestId,handle:start.body.user.id};
}
async function signIn(h, auth, handle, count, flags) {
  const start = await h.start('login');
  assert.equal(start.status,200);
  assert.equal(start.body.userVerification,'required');
  assert.equal(start.body.rpId,host);
  return h.post('login/verify',{credential:auth.login(start.body,handle,count,flags,h.env.testOrigin)},start.cookie);
}

function approveGuest(db,id,{mode='immediate',starts=0,activate=null,duration=86400,
    deadline=starts+duration,uses=1}={}) {
  db.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(id);
  db.prepare(`INSERT INTO guest_grants(account_id,grant_id,approved_at,mode,starts_at,activate_by,
    duration_seconds,expires_at,max_uses) VALUES (?,?,unixepoch(),?,unixepoch()+?,unixepoch()+?,?,unixepoch()+?,?)`)
    .run(id,randomUUID(),mode,starts,activate,duration,deadline,uses);
}

test('verified registration is pending; only an approved passkey can open a session, revocation is immediate',async () => {
  const h = harness(), auth = authenticator(), {id,handle} = await makeAccount(h,auth);
  assert.equal((await h.binding('')),null);
  const receipt=await signIn(h,auth,handle,0);
  assert.equal(receipt.status,403);
  assert.deepEqual(receipt.body,{code:'pending_review',requestId:id});
  approveGuest(h.db.engine,id);
  const wrongKey = authenticator(), start = await h.start('login');
  const bogus = wrongKey.login(start.body,handle);
  const right = auth.login(start.body,handle);
  bogus.id = bogus.rawId = right.id;
  assert.equal((await h.post('login/verify',{credential:bogus},start.cookie)).status,403);
  assert.equal((await signIn(h,auth,'wrong-user-handle')).status,403);
  assert.equal((await signIn(h,auth,handle,1,1)).status,403);
  const member = await signIn(h,auth,handle);
  assert.equal(member.status,200);
  assert.equal(member.body.status,'active');
  const principal = await h.binding(member.cookie);
  assert.equal(principal.id,id);
  assert.ok(Math.abs(Date.now()/1000 - principal.authenticatedAt) < 5);
  assert.equal(principal.sessionDigest,sha(member.cookie.split('=')[1]).toString('base64url'));
  assert.equal(await h.binding(member.cookie + '; ' + member.cookie),null);
  assert.equal(await lookupSessionBinding(new Request('https://example.org/',{headers:{cookie:member.cookie}}),h.env,revision),null);
  assert.equal((await signIn(h,auth,handle,1)).status,403);
  h.db.engine.prepare("UPDATE account_requests SET status='revoked' WHERE id=?").run(id);
  assert.equal(await h.binding(member.cookie),null);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_sessions').get().n,0);
  assert.throws(() => h.db.engine.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(id));
});

test('a verified pending guest recovers only the existing receipt, without a session or an extended deadline',async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const db=h.db.engine;
  const pending=()=>db.prepare('SELECT status,created_at,expires_at,policy_revision FROM account_requests WHERE id=?').get(id);
  const before=pending();
  const start=await h.start('login');
  const credential=auth.login(start.body,handle,1);
  const recover=()=>h.post('login/verify',{credential},start.cookie);
  const withoutCookie=await h.post('login/verify',{credential});
  assert.equal(withoutCookie.status,403);
  assert.equal(withoutCookie.headers.has('X-Lab-Receipt'),false);
  assert.equal(withoutCookie.body.requestId,undefined);
  const result=await recover();
  assert.equal(result.status,403);
  assert.equal(result.headers.get('X-Lab-Receipt'),'pending');
  assert.deepEqual(result.body,{code:'pending_review',requestId:id});
  assert.equal(result.cookie,'');
  assert.equal(result.headers.getSetCookie().length,1);
  assert.match(result.headers.getSetCookie()[0],/^__Host-lab_pk_.*; Max-Age=0;/);
  assert.equal((await recover()).body.requestId,undefined);
  assert.deepEqual((await signIn(h,auth,handle,1)).body,{error:'Sign-in unavailable.'});
  assert.equal(db.prepare('SELECT counter FROM account_requests WHERE id=?').get(id).counter,1);
  assert.deepEqual(pending(),before);
  for (const table of ['account_sessions','guest_grants','guest_session_events','account_decisions']) {
    assert.equal(db.prepare('SELECT count(*) n FROM '+table).get().n,0);
  }
  approveGuest(db,id,{uses:3});
  assert.equal((await signIn(h,auth,handle,2)).status,200);
  assert.equal(db.prepare('SELECT used FROM guest_grants WHERE account_id=?').get(id).used,1);
});

test('a pending receipt requires the exact verified guest passkey on the public origin',async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const db=h.db.engine, other=authenticator();
  const denied=result=>{
    assert.equal(result.status,403);
    assert.deepEqual(result.body,{error:'Sign-in unavailable.'});
    assert.equal(result.cookie,'');
  };
  denied(await signIn(h,auth,'another-user'));
  denied(await signIn(h,auth,handle,1,1));
  const start=await h.start('login');
  const bogus=other.login(start.body,handle);
  bogus.id=bogus.rawId=auth.login(start.body,handle).id;
  denied(await h.post('login/verify',{credential:bogus},start.cookie));
  db.prepare("INSERT INTO owner_devices(slot,fingerprint) VALUES('mac',?)").run('a'.repeat(64));
  h.env.testOrigin=ownerOrigin;
  h.env.testDevice=device();
  h.env.LAB_OWNER_PREFLIGHT='enabled';
  denied(await signIn(h,auth,handle));
  h.env.testOrigin=origin;
  db.prepare("UPDATE account_requests SET policy_revision='old' WHERE id=?").run(id);
  denied(await signIn(h,auth,handle));
  db.prepare("UPDATE account_requests SET policy_revision=?,status='denied' WHERE id=?").run(revision,id);
  denied(await signIn(h,auth,handle));
  assert.equal(db.prepare('SELECT counter FROM account_requests WHERE id=?').get(id).counter,0);
});

test('a guest state change during passkey verification prevents receipt disclosure',async () => {
  for (const change of [
    "UPDATE account_requests SET status='denied'",
    "UPDATE account_requests SET status='active'",
    'UPDATE account_requests SET expires_at=unixepoch()',
    'UPDATE account_requests SET counter=9',
    "UPDATE account_requests SET policy_revision='changed'",
    'UPDATE account_challenges SET expires_at=unixepoch()',
    'DELETE FROM account_login_keys',
    'INSERT INTO account_owner(account_id,singleton) SELECT id,1 FROM account_requests'
  ]) {
    const h=harness(), auth=authenticator(), {handle}=await makeAccount(h,auth);
    const start=await h.start('login');
    // Interleave a concurrent decision or expiry after lookup, before the final write.
    const prepare=h.db.prepare.bind(h.db);
    let changed=false;
    h.db.prepare=sql=>{
      if (!changed && sql.startsWith('UPDATE account_requests SET counter=')) {
        h.db.engine.exec(change);
        changed=true;
      }
      return prepare(sql);
    };
    const result=await h.post('login/verify',{credential:auth.login(start.body,handle)},start.cookie);
    assert.ok(changed,change);
    assert.equal(result.status,403,change);
    assert.deepEqual(result.body,{error:'Sign-in unavailable.'},change);
    assert.equal(result.cookie,'');
  }
});

test('login and signup advertise the stored passkey deadline and an independent server clock',async () => {
  const h = harness();
  for (const kind of ['login','register']) {
    const before = Date.now();
    const start = await h.start(kind);
    assert.equal(start.status,200);
    const row = h.db.engine.prepare('SELECT expires_at FROM account_challenges WHERE challenge=?').get(start.body.challenge);
    const serverTime = Number(start.headers.get('X-Lab-Server-Time'));
    const expiresAt = Number(start.headers.get('X-Lab-Challenge-Expires-At'));
    assert.ok(serverTime >= before && serverTime <= Date.now());
    assert.equal(expiresAt,row.expires_at * 1000);
    assert.ok(expiresAt > serverTime && expiresAt - serverTime <= 300000);
  }
  h.env.TURNSTILE_SECRET_KEY = '';
  const unavailable = await h.start('login');
  assert.equal(unavailable.status,503);
  assert.equal(unavailable.headers.get('Retry-After'),'10');
});

test('cookie and policy are bound to one challenge; stale, expired, duplicated or foreign checks fail closed',async () => {
  const h = harness(), auth = authenticator();
  assert.equal((await h.start('register',{policyRevision:'older'})).status,409);
  assert.equal((await h.start('register',{token:'lab_login.wrong-action'})).status,403);
  assert.equal((await h.start('register',{label:'<invalid>'})).status,400);
  const duplicate = 'lab_register.' + randomUUID();
  const start = await h.start('register',{token:duplicate});
  const credential = auth.register(start.body), other = await h.start('register');
  assert.equal((await h.post('register/verify',{credential},other.cookie)).status,403);
  assert.equal((await h.post('register/verify',{credential},start.cookie,revision,{origin:'https://elsewhere.test'})).status,403);
  assert.equal((await h.post('register/verify',{credential},start.cookie,revision,{'Sec-Fetch-Site':'same-site'})).status,403);
  assert.equal((await h.post('register/verify',{credential},start.cookie,'updated')).status,409);
  assert.equal((await h.post('register/verify',{credential},start.cookie)).status,403);
  const limited = await h.start('register',{token:duplicate});
  assert.equal(limited.status,429);
  assert.equal(limited.headers.get('Retry-After'),'10');
  const credential2 = auth.register(other.body);
  const attempts = await Promise.all([1,2].map(() => h.post('register/verify',{credential:credential2},other.cookie)));
  assert.deepEqual(attempts.map(r=>r.status).sort(),[201,403]);
  const reused = await h.start('register');
  assert.equal((await h.post('register/verify',{credential:auth.register(reused.body)},reused.cookie)).status,409);
  const exp = await h.start('register');
  h.db.engine.prepare('UPDATE account_challenges SET expires_at=0 WHERE challenge=?').run(exp.body.challenge);
  assert.equal((await h.post('register/verify',{credential:auth.register(exp.body)},exp.cookie)).status,403);
  assert.equal((await h.post('register/options',{label:'A'.repeat(5000)})).status,413);
  assert.equal((await h.post('admin/grant',{})).status,404);
});

test('owner transitions, session expiry, logout and retention',async () => {
  let logouts = 0;
  const h = harness(() => { logouts++; }), auth = authenticator(), {id,handle} = await makeAccount(h,auth);
  h.db.engine.prepare("INSERT INTO account_owner(account_id,singleton) VALUES(?,1)").run(id);
  const first = await signIn(h,auth,handle,1);
  const unsigned = await h.post('logout',{},first.cookie);
  assert.equal(unsigned.status,401);
  assert.deepEqual(unsigned.headers.getSetCookie(),[]);
  const proof = await (await h.challenge(first.cookie)).json();
  assert.equal(proof.keyId,h.browser.keyId);
  const signed = h.browser.headers(proof.nonce,'POST','/api/accounts/logout','{}');
  assert.equal((await h.post('logout',{},first.cookie,revision,signed)).status,204);
  assert.equal(await h.binding(first.cookie),null);
  assert.equal((await h.post('logout',{},first.cookie,revision,signed)).status,401);
  assert.equal((await h.post('logout',{})).status,401);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_used_proofs').get().n,0);
  assert.equal(logouts,1);
  const second = await signIn(h,auth,handle,2);
  assert.ok(await h.binding(second.cookie));
  h.db.engine.exec('UPDATE account_sessions SET expires_at=0');
  assert.equal(await h.binding(second.cookie),null);
  assert.equal((await h.post('logout',{},second.cookie)).status,401);
  assert.equal(logouts,1);
  const pending = await makeAccount(h,authenticator());
  h.db.engine.prepare('UPDATE account_requests SET expires_at=0 WHERE id=?').run(pending.id);
  assert.throws(() => h.db.engine.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(pending.id));
  const denied = await makeAccount(h,authenticator());
  h.db.engine.prepare("UPDATE account_requests SET status='denied' WHERE id=?").run(denied.id);
  assert.throws(() => h.db.engine.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(denied.id));
  await pruneAccounts(h.db,Math.floor(Date.now()/1000) + 14*86400 + 2);
  assert.deepEqual(h.db.engine.prepare('SELECT id FROM account_requests').all().map(r=>r.id),[id]);
  assert.equal(h.db.engine.prepare('SELECT COUNT(*) n FROM account_challenges').get().n,0);
});

test('synchronized passkeys with a zero counter, session rotation, decision audit and recovery retention',async () => {
  const h = harness(), auth = authenticator(), {id,handle} = await makeAccount(h,auth);
  h.db.engine.prepare("INSERT INTO account_owner(account_id,singleton) VALUES(?,1)").run(id);
  const first = await signIn(h,auth,handle,0);
  assert.equal(first.status,200);
  const start = await h.start('login');
  const second = await h.post('login/verify',{credential:auth.login(start.body,handle,0)},start.cookie + '; ' + first.cookie);
  assert.equal(second.status,200);
  assert.notEqual(first.cookie,second.cookie);
  assert.equal(await h.binding(first.cookie),null);
  assert.equal((await h.binding(second.cookie)).id,id);
  h.db.engine.prepare("UPDATE account_requests SET status='revoked' WHERE id=?").run(id);
  assert.deepEqual(h.db.engine.prepare('SELECT decision FROM account_decisions WHERE request_id=? ORDER BY id').all(id).map(r=>r.decision),['active','revoked']);
  await pruneAccounts(h.db,Math.floor(Date.now()/1000) + 15*86400);
  assert.equal(h.db.engine.prepare('SELECT COUNT(*) n FROM account_requests').get().n,0);
  assert.equal(h.db.engine.prepare('SELECT COUNT(*) n FROM account_decisions').get().n,2);
  await pruneAccounts(h.db,Math.floor(Date.now()/1000) + 31*86400);
  assert.equal(h.db.engine.prepare('SELECT COUNT(*) n FROM account_decisions').get().n,0);
});

test('options handle two simultaneous tabs and cap abandoned cookies and cleanup header sizes',async () => {
  const h = harness();
  const names = Array.from({length:32},() => '__Host-lab_pk_' + bytes(randomBytes(32)));
  const cookies = n => names.slice(0,n).map(k=>k + '=' + bytes(randomBytes(32))).join('; ');
  const open = ct => h.post('login/options',{publicKey:h.browser.publicKey,token:'lab_login.' + randomUUID()},cookies(ct));
  const two = await open(1);
  assert.equal(two.status,200);
  assert.equal(two.headers.getSetCookie().length,1);
  const eighth = await open(8);
  assert.equal(eighth.status,200);
  assert.equal(eighth.headers.getSetCookie().length,2);
  assert.match(eighth.headers.getSetCookie()[0],new RegExp('^' + names[0] + '=;'));
  const overflow = await open(32);
  assert.equal(overflow.status,429);
  const clears = overflow.headers.getSetCookie();
  assert.equal(clears.length,16);
  assert.ok(clears.every(c=>c.includes('Max-Age=0;')));
  assert.ok(Buffer.byteLength(clears.join('\n')) < 2048);
});

test('a concurrent sign-in that loses a counter race preserves the other active sessions', {timeout:5000}, async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  h.db.engine.prepare("INSERT INTO account_owner(account_id,singleton) VALUES(?,1)").run(id);
  for (let count=1; count<=10; count++) assert.equal((await signIn(h,auth,handle,count)).status,200);
  const logins=await Promise.all([h.start('login'),h.start('login')]);
  // Both genuine assertions read the same previous counter. Commit their independent
  // login transactions together to check the normal response to concurrent sign-ins.
  let arrivals=0, release;
  const ready=new Promise(resolve => { release=resolve; });
  const commit=h.db.batch.bind(h.db);
  h.db.batch=async statements => {
    if (++arrivals===2) release();
    await ready;
    return commit(statements);
  };
  const responses=await Promise.all(logins.map((login,i) => h.post('login/verify',
    {credential:auth.login(login.body,handle,11+i)},login.cookie)));
  assert.deepEqual(responses.map(r=>r.status).sort(),[200,403]);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_sessions WHERE account_id=?').get(id).n,10);
});

test('only the key submitted before the passkey ceremony can bind a session; older and malformed ceremonies fail closed',async () => {
  const h = harness(), auth = authenticator(), {id,handle} = await makeAccount(h,auth);
  approveGuest(h.db.engine,id);
  for (const publicKey of [null,'',h.browser.keyId,Buffer.alloc(65).toString('base64')]) {
    assert.equal((await h.start('login',{publicKey})).status,400);
  }
  const old = await h.start('login');
  h.db.engine.prepare('DELETE FROM account_login_keys WHERE challenge=?').run(old.body.challenge);
  assert.equal((await h.post('login/verify',{credential:auth.login(old.body,handle)},old.cookie)).status,403);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_sessions').get().n,0);
  const start = await h.start('login'), other = browserKey();
  const session = await h.post('login/verify',{publicKey:other.publicKey,credential:auth.login(start.body,handle)},start.cookie);
  assert.equal(session.status,200);
  const proof = await (await h.challenge(session.cookie)).json();
  assert.deepEqual(Object.keys(proof).sort(),['keyId','nonce']);
  assert.equal(proof.keyId,h.browser.keyId);
  const route = '/api/accounts/logout';
  assert.equal((await h.post('logout',{},session.cookie,revision,other.headers(proof.nonce,'POST',route,'{}'))).status,401);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_used_proofs').get().n,0);
  assert.equal((await h.post('logout',{},session.cookie,revision,h.browser.headers(proof.nonce,'POST',route,'{}'))).status,204);
});

test('a different approved account signing in cannot revoke a session via its cookie',async () => {
  const h = harness(), left = authenticator(), right = authenticator();
  const a = await makeAccount(h,left), b = await makeAccount(h,right);
  approveGuest(h.db.engine,a.id);
  approveGuest(h.db.engine,b.id);
  const first = await signIn(h,left,a.handle,0), challenge = await h.start('login');
  const second = await h.post('login/verify',{credential:right.login(challenge.body,b.handle,0)},challenge.cookie + '; ' + first.cookie);
  assert.equal(second.status,200);
  assert.equal((await h.binding(first.cookie)).id,a.id);
  assert.equal((await h.binding(second.cookie)).id,b.id);
});

test('bound sessions use original sign-in until activity and passive challenges cannot postpone either deadline',async t => {
  let now=Math.floor(Date.now()/1000);
  t.mock.method(Date,'now',()=>now*1000);
  const h=harness(), auth=authenticator();
  h.db.engine.function('unixepoch',()=>now);
  const {id,handle}=await makeAccount(h,auth);
  h.db.engine.prepare("INSERT INTO account_owner(account_id,singleton) VALUES(?,1)").run(id);
  const first=await signIn(h,auth,handle,1);
  const firstBinding=await h.binding(first.cookie);
  assert.equal(firstBinding.authenticatedAt,now);
  now+=299;
  const challenge=await h.challenge(first.cookie);
  assert.equal(challenge.status,200);
  const proof=h.browser.headers((await challenge.json()).nonce,'POST','/api/accounts/logout','{}');
  now++;
  assert.equal(await h.binding(first.cookie),null);
  assert.equal((await h.challenge(first.cookie)).status,401);
  assert.equal((await h.post('logout',{},first.cookie,revision,proof)).status,401);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_session_activity').get().n,0);
  const second=await signIn(h,auth,handle,2);
  const next=await h.binding(second.cookie);
  assert.equal(next.authenticatedAt,now);
  assert.equal(await h.binding(first.cookie),null);
  now+=3599;
  h.db.engine.prepare('INSERT INTO account_session_activity(session_digest,last_active_at) VALUES(?,?)')
    .run(next.sessionDigest,now);
  assert.equal((await h.challenge(second.cookie)).status,200);
  now++;
  assert.equal((await h.challenge(second.cookie)).status,401);
  await pruneAccounts(h.db);
  assert.equal(h.db.engine.prepare('SELECT count(*) n FROM account_session_activity').get().n,0);
});

test('one guest approval survives failure, admits a single session, then permits a fresh review',async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const sql=h.db.engine;
  const approve = () => approveGuest(sql,id);
  const status = () => sql.prepare("SELECT status FROM account_requests WHERE id=?").get(id).status;
  const tickets = () => sql.prepare('SELECT COUNT(*) n FROM guest_grants WHERE used<max_uses').get().n;
  approve();
  assert.equal((await signIn(h,auth,handle,0,1)).status,403);
  assert.equal(tickets(),1);
  const pair=await Promise.all([signIn(h,auth,handle,0),signIn(h,auth,handle,0)]);
  assert.deepEqual(pair.map(r=>r.status).sort(),[200,403]);
  assert.equal(tickets(),0);
  assert.equal(status(),'active');
  const guest=pair.find(r=>r.status===200);
  const binding=await h.binding(guest.cookie);
  assert.ok(binding);
  assert.equal((await signIn(h,auth,handle,0)).status,403);
  assert.equal((await h.binding(guest.cookie)).sessionDigest,binding.sessionDigest);
  // A stale browser registration must get a new approval after either deadline.
  sql.prepare('UPDATE account_sessions SET authenticated_at=unixepoch()-301 WHERE digest=?').run(binding.sessionDigest);
  assert.equal((await signIn(h,auth,handle,0,1)).status,403);
  assert.equal(status(),'active');
  const queue=await signIn(h,auth,handle,0);
  assert.equal(queue.status,403);
  assert.equal(queue.body.code,'renewal_requested');
  assert.equal(queue.cookie,'');
  assert.equal(status(),'pending');
  assert.equal((await signIn(h,auth,handle,0)).status,403);
  approve();
  const next=await signIn(h,auth,handle,0);
  assert.equal(next.status,200);
  assert.equal(await h.binding(guest.cookie),null);
  const proof = await (await h.challenge(next.cookie)).json();
  const signed=h.browser.headers(proof.nonce,'POST','/api/accounts/logout','{}');
  assert.equal((await h.post('logout',{},next.cookie,revision,signed)).status,204);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
  assert.equal(status(),'pending');
  sql.prepare("UPDATE account_requests SET status='denied' WHERE id=?").run(id);
  assert.equal((await signIn(h,auth,handle,0)).status,403);
  assert.equal(status(),'denied');
});

test('historical active guests, unbound sessions and stale policy challenges require new approval or admission',async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const db=h.db.engine;
  db.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(id);
  db.exec('DELETE FROM guest_session_tickets');
  db.exec(schema);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
  approveGuest(db,id);
  const start=await h.start('login');
  const stale=await h.post('login/verify',{credential:auth.login(start.body,handle,0)},start.cookie,'changed');
  assert.equal(stale.status,409);
  const login=await signIn(h,auth,handle,0);
  const request=new Request(origin+'/dashboard',{headers:{cookie:login.cookie}});
  assert.ok(await lookupSessionBinding(request,h.env,revision));
  assert.equal(await lookupSessionBinding(request,h.env,'changed'),null);
  assert.equal(await lookupSessionBinding(request,h.env),null);
  db.exec('DELETE FROM account_session_revision');
  assert.equal(await h.binding(login.cookie),null);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
});

function device(letter='a',ip='192.0.2.1') {
  return {ip,cf:{tlsClientAuth:{certPresented:'1',certVerified:'SUCCESS',certRevoked:'0',
    certFingerprintSHA256:letter.repeat(64)}}};
}

test('only edge-verified TLS identities and usable network signals qualify',async () => {
  const mac=device(), req=new Request(origin+'/login',{headers:{
    'CF-Connecting-IP':mac.ip,'X-Client-Cert':mac.cf.tlsClientAuth.certFingerprintSHA256,
    'CF-Client-Cert-Sha256':mac.cf.tlsClientAuth.certFingerprintSHA256}});
  assert.equal((await deviceSignals(req)).fingerprint,null);
  req.cf=mac.cf;
  assert.equal((await deviceSignals(req)).fingerprint,'a'.repeat(64));
  for (const [field,bad] of [['certPresented','0'],['certVerified','NONE'],['certRevoked','1'],
      ['certFingerprintSHA256','abc'],['certRevoked',undefined]]) {
    req.cf={tlsClientAuth:{...mac.cf.tlsClientAuth,[field]:bad}};
    assert.equal((await deviceSignals(req)).fingerprint,null);
  }
  req.cf=mac.cf;
  for (const ip of ['unknown','1.2.3','::z','192.0.2.1, 192.0.2.2','256.0.2.3','']) {
    req.headers.set('CF-Connecting-IP',ip);
    assert.equal((await deviceSignals(req)).network,null);
  }
  req.headers.set('CF-Connecting-IP','2001:db8::123');
  assert.ok((await deviceSignals(req)).network);
  req.headers.set('CF-Worker','service.example');
  assert.equal((await deviceSignals(req)).fingerprint,null);
});

test('owner preflight needs explicit enablement, exact origin, matching device, network and current user verification',async () => {
  const h=harness(), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const db=h.db.engine, env=h.env;
  const verified=()=>db.prepare("SELECT verified_at FROM owner_devices WHERE slot='mac'").get().verified_at;
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(id);
  db.prepare("INSERT INTO owner_devices(slot,fingerprint) VALUES('mac',?),('iphone',?)")
    .run('a'.repeat(64),'b'.repeat(64));
  const existing=await signIn(h,auth,handle,0);
  assert.equal(existing.status,200);
  const issuedPublic=await h.start('login');
  env.testOrigin=ownerOrigin;
  env.testDevice=device();
  assert.equal(await h.binding(existing.cookie),null);
  assert.equal((await h.start('login')).status,403);
  env.LAB_OWNER_PREFLIGHT='enabled';
  assert.equal((await h.start('register')).status,403);
  assert.equal((await h.post('register/verify',{})).status,403);
  env.testBotHost=host;
  assert.equal((await h.start('login')).status,403);
  delete env.testBotHost;
  for (const invalid of [null,device('c'),device('a','bad')]) {
    env.testDevice=invalid;
    assert.equal((await h.start('login')).status,403);
  }
  env.testDevice=device();
  const verify=(start,scope=ownerOrigin,flags=5)=>h.post('login/verify',
    {credential:auth.login(start.body,handle,1,flags,scope)},start.cookie);
  assert.equal((await verify(issuedPublic)).status,403);
  const wrongOrigin=await h.start('login');
  assert.equal((await verify(wrongOrigin,origin)).status,403);
  assert.equal((await verify(wrongOrigin,'https://other.'+host)).status,403);
  assert.equal((await verify(wrongOrigin,ownerOrigin,1)).status,403);
  for (const changed of [device('b'),device('a','192.0.2.8')]) {
    const start=await h.start('login');
    env.testDevice=changed;
    assert.equal((await verify(start)).status,403);
    env.testDevice=device();
  }
  const bound=await h.start('login');
  env.testOrigin=origin;
  assert.equal((await verify(bound,origin)).status,403);
  env.testOrigin=ownerOrigin;
  delete env.LAB_OWNER_PREFLIGHT;
  assert.equal((await verify(bound)).status,403);
  assert.equal(verified(),null);
  env.LAB_OWNER_PREFLIGHT='enabled';
  const result=await verify(bound);
  assert.equal(result.status,200);
  assert.deepEqual(result.body,{preflight:true});
  assert.equal(result.headers.get('X-Lab-Preflight'),'1');
  assert.equal(result.cookie,'');
  assert.ok(verified());
  assert.equal(db.prepare('SELECT counter FROM account_requests WHERE id=?').get(id).counter,1);
  assert.equal((await verify(bound)).status,403);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM account_sessions').get().n,1);
  assert.throws(()=>db.exec("UPDATE owner_device_policy SET mode='enforced'"));
  env.testOrigin=origin;
  assert.ok(await h.binding(existing.cookie));
});

test('public and owner hosts reject each other’s sign-ins and issued sessions after cutover',async () => {
  const h=harness(), owner=authenticator(), guest=authenticator();
  const a=await makeAccount(h,owner), b=await makeAccount(h,guest);
  const db=h.db.engine, env=h.env;
  approveGuest(db,a.id);
  approveGuest(db,b.id);
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(a.id);
  db.prepare("INSERT INTO owner_devices(slot,fingerprint) VALUES('mac',?),('iphone',?)")
    .run('a'.repeat(64),'b'.repeat(64));
  env.testOrigin=ownerOrigin;
  env.LAB_OWNER_PREFLIGHT='enabled';
  for (const slot of ['a','b']) {
    env.testDevice=device(slot);
    assert.deepEqual((await signIn(h,owner,a.handle,0)).body,{preflight:true});
  }
  assert.equal((await signIn(h,guest,b.handle,0)).status,403);
  const late=await h.start('login');
  db.exec("UPDATE owner_device_policy SET mode='enforced'");
  assert.equal((await h.post('login/verify',{credential:owner.login(late.body,a.handle,0,5,ownerOrigin)},late.cookie)).status,403);
  assert.equal((await signIn(h,guest,b.handle,0)).status,403);
  assert.equal(db.prepare('SELECT count(*) n FROM guest_grants WHERE used<max_uses').get().n,1);
  const session=await signIn(h,owner,a.handle,0);
  assert.equal(session.status,200);
  assert.equal((await h.binding(session.cookie)).id,a.id);
  env.testOrigin=origin;
  assert.equal(await h.binding(session.cookie),null);
  assert.equal((await h.challenge(session.cookie)).status,401);
  assert.equal((await signIn(h,owner,a.handle,0)).status,403);
  const member=await signIn(h,guest,b.handle,0);
  assert.equal(member.status,200);
  assert.equal((await h.binding(member.cookie)).id,b.id);
  env.testOrigin=ownerOrigin;
  assert.equal(await h.binding(member.cookie),null);
  assert.equal((await h.challenge(member.cookie)).status,401);
  assert.equal((await h.binding(session.cookie)).id,a.id);
  db.exec("UPDATE owner_device_policy SET mode='staged'");
  assert.equal(await h.binding(session.cookie),null);
  env.testOrigin=origin;
  assert.equal((await signIn(h,owner,a.handle,0)).status,200);
});

test('packaged worker stages two enrollments, rejects third device and network handoff, then revokes atomically',async t => {
  const {mkdtempSync,writeFileSync,rmSync}=await import('node:fs');
  const {join}=await import('node:path'), {tmpdir}=await import('node:os');
  const {pathToFileURL,fileURLToPath}=await import('node:url');
  const {execFileSync}=await import('node:child_process');
  const {localAdmissionLimiter}=await import('../local-limiter.mjs');
  const temp=mkdtempSync(join(tmpdir(),'lab-owner-'));
  t.after(()=>rmSync(temp,{recursive:true,force:true}));
  async function packaged(owner=false) {
    const out=join(temp,owner?'owner':'public');
    execFileSync('python3',['edge/package.py',out,...(owner?['--owner']:[])],{cwd:fileURLToPath(new URL('../../',import.meta.url))});
    writeFileSync(join(out,'worker.mjs'),readFileSync(join(out,owner?'owner.mjs':'_worker.js'),'utf8')+'\nexport {handle,POLICY_REVISION,LabAccounts};');
    return import(pathToFileURL(join(out,'worker.mjs')));
  }
  const {handle:request, POLICY_REVISION:rev, LabAccounts}=await packaged();
  const {handle:ownerRequest}=await packaged(true);
  const h=harness(undefined,rev,LabAccounts), auth=authenticator(), {id,handle}=await makeAccount(h,auth);
  const db=h.db.engine, env=h.env;
  env.LAB_ADMISSION_LIMITER=localAdmissionLimiter();
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(id);
  const enroll=(slot,letter)=>db.prepare('INSERT INTO owner_devices(slot,fingerprint) VALUES(?,?)').run(slot,letter.repeat(64));
  const enforce=()=>db.exec("UPDATE owner_device_policy SET mode='enforced'");
  const check='/api/review/device-check', revoke='/api/review/devices/revoke', queue='/api/review/requests';
  const send=async(session,path,value)=>{
    const challenge=await (await h.challenge(session.cookie)).json();
    const method=value?'POST':'GET',body=value?JSON.stringify(value):undefined;
    const headers={'CF-Connecting-IP':env.testDevice.ip,Origin:env.testOrigin,Cookie:session.cookie,
      'Content-Type':'application/json',...h.browser.headers(challenge.nonce,method,path,body||'',env.testOrigin)};
    const req=new Request(env.testOrigin+path,{method,body,headers});
    req.cf=env.testDevice.cf;
    return env.testOrigin===origin ? request(req,env) : ownerRequest(req,env);
  };
  const denied=async letter=>{
    env.testDevice=device(letter);
    assert.equal((await h.start('login')).status,403);
  };
  const ready=async letter=>{
    env.testDevice=device(letter);
    const session=await signIn(h,auth,handle,0);
    assert.equal(session.status,200);
    return session;
  };
  assert.throws(enforce);
  enroll('mac','a'); enroll('iphone','b');
  assert.throws(()=>enroll('other','c'));
  assert.throws(()=>enroll('mac','c'));
  const staged=await ready('a');
  assert.deepEqual(await (await send(staged,check)).json(),
    {mode:'staged',network:true,current:'mac',devices:['iphone','mac'],signal:'verified'});
  assert.throws(enforce);
  assert.equal((await send(staged,revoke,{slot:'iphone'})).status,409);
  const phoneBefore=await ready('b');
  assert.equal((await (await send(phoneBefore,check)).json()).current,'iphone');
  // The public diagnostics cannot qualify a device for the owner-host cutover.
  assert.throws(enforce);
  env.testOrigin=ownerOrigin;
  env.LAB_OWNER_PREFLIGHT='enabled';
  for (const letter of ['a','b']) assert.deepEqual((await ready(letter)).body,{preflight:true});
  enforce();
  assert.equal((await h.challenge(staged.cookie)).status,401);
  assert.equal((await h.challenge(phoneBefore.cookie)).status,401);
  await denied('c');
  env.testDevice=device('b');
  const stale=await h.start('login');
  env.testDevice.ip='192.0.2.2';
  assert.equal((await h.post('login/verify',{credential:auth.login(stale.body,handle,0,5,ownerOrigin)},stale.cookie)).status,403);
  const moved=await ready('b'), otherProfile=await ready('b'), late=await h.start('login');
  assert.equal((await send(moved,queue)).status,200);
  env.testDevice.ip='2001:db8::100';
  assert.equal((await send(moved,queue)).status,401);
  assert.equal((await h.challenge(moved.cookie)).status,401);
  assert.equal((await h.challenge(otherProfile.cookie)).status,401);
  assert.equal(db.prepare("SELECT count(*) n FROM access_events WHERE event='owner_network_changed' AND ip='2001:db8::100'").get().n,1);
  env.testDevice=device('b');
  assert.equal((await h.post('login/verify',{credential:auth.login(late.body,handle,0,5,ownerOrigin)},late.cookie)).status,403);
  const mismatch=await ready('b');
  env.testDevice=device('a');
  assert.equal((await send(mismatch,'/api/session/activity',{})).status,401);
  const phone=await ready('b'), mac=await ready('a');
  assert.equal((await send(mac,revoke,{slot:'mac'})).status,409);
  const opts=await (await send(mac,revoke,{slot:'iphone'})).json();
  assert.equal(opts.userVerification,'required');
  const confirmation={slot:'iphone',challenge:opts.challenge,credential:auth.login(opts,handle,0,5,ownerOrigin)};
  assert.equal((await send(mac,revoke,{...confirmation,credential:auth.login(opts,handle,0,5,origin)})).status,400);
  assert.equal((await send(mac,revoke,{...confirmation,credential:auth.login(opts,handle,0,1,ownerOrigin)})).status,400);
  assert.equal((await send(mac,revoke,confirmation)).status,200);
  assert.equal((await send(mac,revoke,confirmation)).status,409);
  assert.equal((await h.challenge(phone.cookie)).status,401);
  assert.equal((await send(mac,queue)).status,200);
  await denied('b');
  await denied('c');
  enroll('iphone','c');
  await ready('c');
});

test('grant and session cleanup follows assignment, transfer and removal of the owner seat', async () => {
  const h=harness(), left=authenticator(), right=authenticator();
  const a=await makeAccount(h,left), b=await makeAccount(h,right);
  const db=h.db.engine;
  approveGuest(db,a.id);
  approveGuest(db,b.id);
  const tickets=()=>db.prepare('SELECT account_id FROM guest_grants WHERE used<max_uses').all().map(r=>r.account_id);
  assert.equal(tickets().length,2);
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(a.id);
  assert.deepEqual(tickets(),[b.id]);
  const old=await signIn(h,left,a.handle,0);
  db.prepare('UPDATE account_owner SET account_id=? WHERE singleton=1').run(b.id);
  assert.equal(await h.binding(old.cookie),null);
  assert.deepEqual(tickets(),[]);
  assert.equal((await signIn(h,left,a.handle,0)).body.code,'renewal_requested');
  const current=await signIn(h,right,b.handle,0);
  assert.equal(current.status,200);
  db.exec('DELETE FROM account_owner');
  assert.equal(await h.binding(current.cookie),null);
  assert.equal((await signIn(h,right,b.handle,0)).body.code,'renewal_requested');
  assert.deepEqual(tickets(),[]);
});

test('device verification must be recent, never in the future, and from the current owner',async () => {
  const h=harness(), apple=authenticator(), backup=authenticator();
  const primary=await makeAccount(h,apple), recovery=await makeAccount(h,backup);
  const db=h.db.engine, env=h.env;
  db.exec("UPDATE account_requests SET status='active'");
  db.prepare("INSERT INTO owner_devices(slot,fingerprint) VALUES('mac',?),('iphone',?)")
    .run('a'.repeat(64),'b'.repeat(64));
  const seen=()=>db.prepare('SELECT count(*) n FROM owner_devices WHERE verified_at IS NOT NULL').get().n;
  const resetClock=()=>db.exec('UPDATE owner_devices SET verified_at=unixepoch()');
  const activate=()=>db.exec("UPDATE owner_device_policy SET mode='enforced'");
  const assign=db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)');
  resetClock();
  assign.run(primary.id);
  assert.equal(seen(),0);
  resetClock();
  db.exec(schema);
  assert.equal(seen(),2);
  for (const timestamp of ['unixepoch()-3600','unixepoch()+3600',"'invalid'"]) {
    db.exec("UPDATE owner_devices SET verified_at="+timestamp+" WHERE slot='iphone'");
    assert.throws(activate,/Verify both devices/);
  }
  resetClock();
  env.LAB_OWNER_PREFLIGHT='enabled';
  env.testOrigin=ownerOrigin;
  env.testDevice=device();
  const pending=await h.start('login');
  assert.equal(pending.status,200);
  db.prepare('UPDATE account_owner SET account_id=? WHERE singleton=1').run(recovery.id);
  assert.equal(seen(),0);
  assert.throws(activate,/Verify both devices/);
  const credential=backup.login(pending.body,recovery.handle,0,5,ownerOrigin);
  assert.equal((await h.post('login/verify',{credential},pending.cookie)).status,403);
  assert.equal(seen(),0);
  assert.deepEqual((await signIn(h,backup,recovery.handle,0)).body,{preflight:true});
  assert.equal(seen(),1);
  db.exec('DELETE FROM account_owner');
  assert.equal(seen(),0);
  assert.equal(db.prepare('SELECT count(*) n FROM owner_devices').get().n,2);
});

function clockedGuest(t) {
  let clock=Math.floor(Date.now()/1000);
  t.mock.method(Date,'now',()=>clock*1000);
  const h=harness(), db=h.db.engine, auth=authenticator();
  db.function('unixepoch',()=>clock);
  const grant = () => db.prepare('SELECT * FROM guest_grants').get();
  const events = () => db.prepare('SELECT event FROM guest_session_events ORDER BY id').all().map(row=>row.event);
  return {h,db,auth,grant,events,now:clock,advance:seconds=>{clock+=seconds;}};
}

async function signOut(h,session) {
  const proof=await (await h.challenge(session.cookie)).json();
  const result=await h.post('logout',{},session.cookie,revision,
    h.browser.headers(proof.nonce,'POST','/api/accounts/logout','{}'));
  assert.equal(result.status,204);
  assert.equal(await h.binding(session.cookie),null);
}

test('guest caps survive racing sign-ins, session reuse, idle expiry and logout',async t=>{
  const {h,db,auth,grant,events,advance}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{uses:3});
  const browsers=[h.browser,browserKey()];
  const attempts=await Promise.all(browsers.map(browser=>h.start('login',{publicKey:browser.publicKey})));
  const completed=await Promise.all(attempts.map(start=>h.post('login/verify',
    {credential:auth.login(start.body,handle,0)},start.cookie)));
  assert.deepEqual(completed.map(item=>item.status).sort(),[200,403]);
  const winner=completed.findIndex(item=>item.status===200);
  const first=completed[winner];
  assert.equal((await h.binding(first.cookie)).keyId,browsers[winner].keyId);
  assert.equal((await h.challenge(first.cookie)).status,200);
  assert.equal(grant().used,1);
  assert.equal((await signIn(h,auth,handle,0)).status,403);
  assert.ok(await h.binding(first.cookie));
  assert.equal(grant().used,1);
  advance(300);
  assert.equal(await h.binding(first.cookie),null);
  assert.equal((await signIn(h,auth,handle,0,1)).status,403);
  assert.equal(grant().used,1);
  const second=await signIn(h,auth,handle,0);
  assert.equal(second.status,200);
  await signOut(h,second);
  assert.equal(grant().used,2);
  const third=await signIn(h,auth,handle,0);
  assert.equal(third.status,200);
  assert.equal(grant().used,3);
  assert.equal((await signIn(h,auth,handle,0)).body.code,undefined);
  assert.ok(await h.binding(third.cookie));
  await signOut(h,third);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
  assert.equal(grant(),undefined);
  assert.deepEqual(events(),['sign_in','sign_in','sign_out','sign_in','sign_out','idle_expiry']);
  advance(604800);
  await pruneAccounts(h.db);
  assert.deepEqual(events(),[]);
});

test('same-second approvals, replacements, sign-ins and session ends invalidate earlier prompts only for that guest',async t=>{
  const {h,db,auth,grant}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  const other=authenticator(), independent=await makeAccount(h,other);
  approveGuest(db,independent.id);
  const prompt=()=>h.start('login');
  const finish=start=>h.post('login/verify',{credential:auth.login(start.body,handle,0)},start.cookie);
  const another=await prompt(), before=await prompt();
  approveGuest(db,id,{uses:3});
  assert.equal((await finish(before)).status,403);
  const replacing=await prompt();
  db.prepare('DELETE FROM guest_grants WHERE account_id=?').run(id);
  approveGuest(db,id,{uses:3});
  assert.equal((await finish(replacing)).status,403);
  const earlier=await prompt(), first=await signIn(h,auth,handle,0), during=await prompt();
  await signOut(h,first);
  assert.equal((await finish(earlier)).status,403);
  assert.equal((await finish(during)).status,403);
  const second=await signIn(h,auth,handle,0);
  assert.equal(second.status,200);
  const ending=await prompt();
  db.prepare('DELETE FROM account_sessions WHERE account_id=?').run(id);
  assert.equal((await finish(ending)).status,403);
  assert.equal((await finish(ending)).status,403);
  assert.equal(db.prepare('SELECT used FROM guest_grants WHERE account_id=?').get(id).used,2);
  const last=await signIn(h,auth,handle,0);
  const spent=await prompt();
  await signOut(h,last);
  assert.equal((await finish(spent)).body.code,undefined);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
  assert.equal(grant().account_id,independent.id);
  assert.equal((await h.post('login/verify',
    {credential:other.login(another.body,independent.handle,0)},another.cookie)).status,200);
});

test('a prompt issued while signed in cannot start another session after idle expiry, even after cleanup',async t=>{
  const {h,db,auth,grant,advance}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{uses:2});
  assert.equal((await signIn(h,auth,handle,0)).status,200);
  advance(150);
  const prompts=[await h.start('login'),await h.start('login')];
  const finish=start=>h.post('login/verify',{credential:auth.login(start.body,handle,0)},start.cookie);
  advance(150);
  assert.equal((await finish(prompts[0])).status,403);
  const fresh=await h.start('login');
  db.exec('DELETE FROM account_sessions');
  assert.equal((await finish(prompts[1])).status,403);
  assert.equal(grant().used,1);
  assert.equal((await finish(fresh)).status,200);
});

test('scheduled guests cannot start early or extend a grant by logging in near expiry',async t=>{
  const {h,db,auth,now,grant,events,advance}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{mode:'scheduled',starts:60,duration:120,uses:2});
  const login=()=>signIn(h,auth,handle,0);
  assert.equal((await login()).status,403);
  assert.equal(grant().used,0);
  advance(60);
  const first=await login();
  await signOut(h,first);
  advance(119);
  const last=await login();
  assert.equal(last.status,200);
  assert.equal(db.prepare('SELECT expires_at FROM account_sessions').get().expires_at,now+180);
  advance(1);
  assert.equal(await h.binding(last.cookie),null);
  assert.equal((await login()).body.code,'renewal_requested');
  assert.deepEqual(events(),['sign_in','sign_out','sign_in','grant_expiry']);
});

test('first-use activation occurs only on a committed login, with a fixed deadline and no sliding renewal',async t=>{
  const {h,db,auth,now,advance,grant}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{mode:'first',starts:null,activate:300,duration:120,deadline:604800,uses:3});
  const login=()=>signIn(h,auth,handle,0);
  assert.equal((await signIn(h,auth,handle,0,1)).status,403);
  assert.equal(grant().starts_at,null);
  db.exec("CREATE TRIGGER fail_key BEFORE INSERT ON account_session_keys BEGIN SELECT RAISE(ABORT,'test rollback'); END;");
  assert.equal((await login()).status,503);
  db.exec('DROP TRIGGER fail_key');
  assert.equal(grant().used,0);
  assert.equal(grant().starts_at,null);
  advance(240);
  const first=await login();
  assert.equal(first.status,200);
  assert.equal(grant().starts_at,now+240);
  assert.equal(grant().expires_at,now+360);
  await signOut(h,first);
  advance(100); // Activation deadline passed. An activated grant remains usable.
  const next=await login();
  assert.equal(next.status,200);
  assert.equal(grant().expires_at,now+360);
  advance(20);
  assert.equal(await h.binding(next.cookie),null);
  assert.equal((await login()).body.code,'renewal_requested');
});

test('missed activation requests a new review and the seven-day ceiling includes waiting time',async t=>{
  const {h,db,auth,now,advance,grant}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{mode:'first',starts:null,activate:60,duration:3600,deadline:604800,uses:20});
  const login=()=>signIn(h,auth,handle,0);
  advance(60);
  assert.equal((await login()).body.code,'renewal_requested');
  assert.equal(grant(),undefined);
  approveGuest(db,id,{mode:'first',starts:null,activate:604790,duration:604800,deadline:604800,uses:20});
  for(const value of ['max_uses=21','max_uses=0','duration_seconds=604801','expires_at=expires_at+1']) {
    assert.throws(()=>db.exec('UPDATE guest_grants SET '+value),/CHECK/);
  }
  advance(604740);
  const late=await login();
  assert.equal(late.status,200);
  assert.equal(grant().expires_at,now+60+604800);
  advance(60);
  assert.equal(await h.binding(late.cookie),null);
  assert.equal((await login()).body.code,'renewal_requested');
});

test('legacy migration preserves only recent unused tickets confirmed by owner receipts, exactly once',async t=>{
  const {h,db,auth,now,advance,grant}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  // Recreate the old ticket inventory before the first policy initialization.
  db.exec('DROP TRIGGER prevent_legacy_guest_tickets; DELETE FROM guest_login_policy;');
  const seed=(key,at,ticket,receipt)=>{
    db.prepare("UPDATE account_requests SET status='active' WHERE id=?").run(key);
    db.prepare('UPDATE account_requests SET decided_at=? WHERE id=?').run(at,key);
    if (ticket) db.prepare('INSERT INTO guest_session_tickets VALUES(?)').run(key);
    if (receipt) db.prepare("INSERT INTO account_review_log VALUES(?,?,'owner',?,'approve')").run(randomUUID(),at,key);
  };
  seed(id,now-123,true,true);
  seed((await makeAccount(h,authenticator())).id,now-604800,true,true);
  seed((await makeAccount(h,authenticator())).id,now-123,true,false);
  seed((await makeAccount(h,authenticator())).id,now-123,false,true);
  seed((await makeAccount(h,authenticator())).id,now+1,true,true);
  db.exec(schema);
  assert.equal(db.prepare('SELECT count(*) n FROM guest_grants').get().n,1);
  assert.equal(grant().account_id,id);
  assert.equal(grant().max_uses,1);
  assert.equal(grant().expires_at,now-123+604800);
  assert.equal(db.prepare('SELECT count(*) n FROM guest_session_tickets').get().n,0);
  const first=await signIn(h,auth,handle,0);
  assert.equal(first.status,200);
  db.prepare('INSERT INTO guest_session_tickets VALUES(?)').run(id);
  db.exec(schema);
  assert.equal(db.prepare('SELECT count(*) n FROM guest_session_tickets').get().n,0);
  assert.equal(grant().used,1);
  advance(300);
  assert.equal((await signIn(h,auth,handle,0)).body.code,'renewal_requested');
});

test('rollback switch blocks all new guest sign-ins across schema restarts without touching owner access',async t=>{
  const {h,db,auth,grant}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  const owner=authenticator(), admin=await makeAccount(h,owner);
  db.prepare('INSERT INTO account_owner(account_id,singleton) VALUES(?,1)').run(admin.id);
  approveGuest(db,id,{uses:2});
  const login=()=>signIn(h,auth,handle,0);
  db.exec('UPDATE guest_login_policy SET enabled=0');
  db.exec(schema);
  assert.equal((await login()).status,403);
  assert.equal(grant().used,0);
  assert.equal((await signIn(h,owner,admin.handle,0)).status,200);
  db.exec('UPDATE guest_login_policy SET enabled=1');
  const first=await login();
  assert.equal(first.status,200);
  db.prepare("UPDATE account_requests SET status='revoked' WHERE id=?").run(id);
  assert.equal(await h.binding(first.cookie),null);
  assert.equal(grant(),undefined);
  db.exec('UPDATE guest_login_policy SET enabled=0');
  db.exec(schema);
  db.exec('UPDATE guest_login_policy SET enabled=1');
  assert.equal((await login()).status,403);
});

test('the twentieth sign-in works until the one-hour ceiling and deleting history does not restore uses',async t=>{
  const {h,db,auth,advance,grant,now,events}=clockedGuest(t);
  const {id,handle}=await makeAccount(h,auth);
  approveGuest(db,id,{uses:20,duration:604800});
  const login=()=>signIn(h,auth,handle,0);
  for (let n=1;n<20;n++) {
    const session=await login();
    assert.equal(session.status,200);
    assert.equal(grant().used,n);
    await signOut(h,session);
  }
  db.exec('DELETE FROM guest_session_events');
  const last=await login();
  assert.equal(last.status,200);
  assert.equal(grant().used,20);
  const binding=await h.binding(last.cookie);
  db.prepare('INSERT INTO account_session_activity VALUES(?,?)').run(binding.sessionDigest,now+3599);
  advance(3599);
  assert.ok(await h.binding(last.cookie));
  assert.equal((await login()).status,403);
  advance(1);
  assert.equal(await h.binding(last.cookie),null);
  assert.equal((await login()).body.code,'renewal_requested');
  assert.deepEqual(events(),['sign_in','session_expiry']);
});
