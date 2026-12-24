// Pages serves allowlisted presentation assets. The Worker returns the documents.
const DOCUMENTS = /* PACK:DOCUMENTS */ null;
const PUBLIC_POLICIES = new Set(/* PACK:POLICY_ROUTES */ null);
const POLICY_REVISION = /* PACK:REVISION */ null;
const SCHEMA = /* PACK:SCHEMA */ null;
const ASSET_URLS = /* PACK:ASSETS */ null;
const OWNER_PORTAL = /* PACK:OWNER_PORTAL */ null;
const HOST = OWNER_PORTAL ? 'owner.lab.nicolasmgioanni.dev' : 'lab.nicolasmgioanni.dev';
const ORIGIN = 'https://' + HOST;
const ACCEPT = '/access/accept';
const VERIFY = '/access/verify';
const DECLINE = '/access/decline';
const POST_PATHS = [ACCEPT, VERIFY, DECLINE];
const ACCOUNT_POSTS = new Set(['/api/accounts/register/options', '/api/accounts/register/verify',
  '/api/accounts/login/options', '/api/accounts/login/verify', '/api/accounts/logout']);
const ACCOUNT_OUTCOMES = {
  '/api/accounts/login/options': ['login_started','login_start_denied'],
  '/api/accounts/login/verify': ['signed_in','login_denied'],
  '/api/accounts/register/options': ['registration_started','registration_start_denied'],
  '/api/accounts/register/verify': ['registration_requested','registration_denied']
};
const ACCOUNT_PAGES = new Set(['/login', '/signup', '/dashboard', '/review']);
const SESSION_CHALLENGE = '/api/session/challenge';
const SESSION_ACTIVITY = '/api/session/activity';
const REVIEW_LIST = '/api/review/requests';
const REVIEW_SUMMARY = '/api/review/security-summary';
const REVIEW_DECISION = '/api/review/decision';
const REVIEW_OPTIONS = REVIEW_DECISION + '/options';
const COOKIE_PREFIX = '__Host-lab_visit_';
const WEEK = 7 * 86400;
/* PACK:ENTRY_CODE */
const NOTICE_TTL = 600;
const text = new TextEncoder();
const schemas = new WeakMap();
const sampleWindows = new WeakMap();
const BASE_CSP = "default-src 'none'; style-src 'self'; connect-src 'self'; font-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const CSP = BASE_CSP + "; script-src 'self'; frame-src 'none'";
const TURNSTILE_CSP = BASE_CSP + "; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com";

function response(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: {
    'Content-Type': 'text/plain; charset=utf-8', 'Content-Security-Policy': CSP,
    'Cache-Control': 'private, no-store', 'Cloudflare-CDN-Cache-Control': 'no-store',
    'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY', 'Strict-Transport-Security': 'max-age=31536000',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)', ...headers
  } });
}
function redirect(location) { return response(null, 303, {Location: location}); }
function documentResponse(html, method, headers) {
  return response(method === 'HEAD' ? null : html, 200, {'Content-Type': 'text/html; charset=utf-8', ...headers});
}
function cookie(keyId, value) {
  return COOKIE_PREFIX + keyId + '=' + value + '; Path=/; Secure; HttpOnly; SameSite=Strict' +
    (value === '' ? '; Max-Age=0' : '');
}
// Cookie names are tab-specific so two first visits cannot overwrite one another.
// Browsers send same-path cookies in creation order. Retire the oldest abandoned
// handles once twelve concurrently pending notices would otherwise be exceeded.
function limitPendingCookies(request, result) {
  const names = new Set();
  for (const part of (request.headers.get('Cookie') || '').split(';')) {
    const match = /^__Host-lab_visit_([a-f0-9]{64})=/.exec(part.trim());
    if (match) names.add(match[1]);
  }
  for (const name of Array.from(names).slice(0, Math.max(0, names.size - 11))) {
    result.headers.append('Set-Cookie', cookie(name, ''));
  }
  return result;
}
function cookieValue(request, keyId) {
  const prefix = COOKIE_PREFIX + keyId + '=';
  const values = (request.headers.get('Cookie') || '').split(';').map(value => value.trim())
    .filter(value => value.startsWith(prefix)).map(value => value.slice(prefix.length));
  return values.length === 1 && /^[a-f0-9]{64}$/.test(values[0]) ? values[0] : null;
}
function hex(data) { return Array.from(new Uint8Array(data), byte => byte.toString(16).padStart(2, '0')).join(''); }
function random() { return hex(crypto.getRandomValues(new Uint8Array(32))); }
async function digest(data) { return hex(await crypto.subtle.digest('SHA-256', data)); }
function fromBase64(value) { return Uint8Array.from(atob(value), character => character.charCodeAt(0)); }
const algorithm = {name: 'ECDSA', namedCurve: 'P-256'};

async function initializeDatabase(db) {
  // Avoid replacing session views and triggers on every Worker cold start.
  // The v3 marker commits atomically with the account migration.
  const upgraded=await db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='guest_access_v3'").first();
  for (const migration of SCHEMA.slice(upgraded ? 1 : 0))
    await db.batch(migration.map(statement => db.prepare(statement)));
  // Existing deployments already have access_events. Old rows retain a null revision.
  const hasColumn = () => db.prepare('SELECT policy_revision FROM access_events LIMIT 1').first();
  try {
    await hasColumn();
  } catch {
    try {
      await db.prepare('ALTER TABLE access_events ADD COLUMN policy_revision TEXT').run();
    } catch {
      // Another isolate can finish the same migration between the check and the ALTER.
      await hasColumn();
    }
  }
}
async function prepareDatabase(db) {
  if (!schemas.has(db)) {
    const pending = initializeDatabase(db).catch(error => {
      schemas.delete(db);
      throw error;
    });
    schemas.set(db, pending);
  }
  await schemas.get(db);
}
function eventFields(request, event, path, now) {
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const country = request.cf?.country || '';
  const ua = (request.headers.get('User-Agent') || '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 240);
  return [now, event, path, /^[0-9a-f.:]{2,45}$/i.test(ip) ? ip : null,
    /^[A-Z]{2}$/.test(country) ? country : null, ua || null];
}
const eventInsert = 'INSERT INTO access_events(at,event,path,ip,country,user_agent) ';
function eventStatement(db, request, event, path, now) {
  return db.prepare(eventInsert + 'VALUES(?,?,?,?,?,?)').bind(...eventFields(request,event,path,now));
}
function trimAccessEvents(db, now) {
  return [
    db.prepare('DELETE FROM access_events WHERE at<=?').bind(now - WEEK),
    db.prepare('DELETE FROM access_events WHERE id <= (SELECT max(id)-25000 FROM access_events)'),
  ];
}
function maintenance(db, now) {
  // Proofs expire with their parent grants, including when the independent hourly job runs.
  return [
    ...trimAccessEvents(db, now),
    db.prepare('DELETE FROM admission_grants WHERE expires<=?').bind(now),
    db.prepare('DELETE FROM admission_grants WHERE id <= (SELECT max(id)-25000 FROM admission_grants)'),
    db.prepare('DELETE FROM account_review_log WHERE at<=?').bind(now - 90*86400),
    db.prepare('DELETE FROM account_review_challenges WHERE expires_at<=?').bind(now),
  ];
}
async function record(db, request, event, path, now) {
  await db.batch([eventStatement(db, request, event, path, now), ...maintenance(db, now)]);
}
function routeCategory(path) {
  if (ACCOUNT_POSTS.has(path)) return path.split('/')[3];
  if (OWNER_READS.has(path) || path===REVOKE_DEVICE || [REVIEW_LIST,REVIEW_OPTIONS,REVIEW_DECISION,REVIEW_SUMMARY,'/review'].includes(path)) return 'review';
  if (POST_PATHS.includes(path) || path === '/verify') return 'admission';
  return ACCOUNT_PAGES.has(path) ? path.slice(1) : 'site';
}
async function sampleSecurity(env, event, path) {
  const route = routeCategory(path);
  const at = Math.floor(Date.now()/60000)*60;
  // A fixed vocabulary bounds memory. Concurrent requests in a warm isolate share
  // the attempt; the D1 primary key deduplicates observations across locations.
  if (!sampleWindows.has(env)) sampleWindows.set(env,new Map());
  const windows = sampleWindows.get(env);
  const key = event + ':' + route;
  if (windows.get(key) === at) return;
  windows.set(key,at);
  try {
    await env.LAB_EVENTS.prepare('INSERT OR IGNORE INTO security_samples(at,event,route) VALUES(?,?,?)')
      .bind(at,event,route).run();
  } catch {
    // D1 failure or a rollout before schema initialization. Keep error details private.
    console.warn('Lab security observation unavailable', event, route);
  }
}
async function recordAccountEvent(db,request,event,path,now,env) {
  try {
    await db.batch([eventStatement(db,request,event,path,now), ...trimAccessEvents(db,now)]);
  } catch {
    if (env) await sampleSecurity(env,'telemetry_unavailable',path);
    console.warn('Lab account telemetry unavailable.');
  }
}
async function verificationInput(request) {
  if (!request.body || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const {value, done} = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 4096) { await reader.cancel(); return null; }
    chunks.push(value);
  }
  try {
    const {token, publicKey} = JSON.parse(await new Blob(chunks).text());
    if (typeof token !== 'string' || token.length < 1 || token.length > 2048 ||
        typeof publicKey !== 'string' || !/^[A-Za-z0-9+/]{87}=$/.test(publicKey)) return null;
    const rawKey = fromBase64(publicKey);
    if (rawKey.length !== 65 || rawKey[0] !== 4) return null;
    await crypto.subtle.importKey('raw', rawKey, algorithm, false, ['verify']);
    return {token, publicKey, keyId: await digest(rawKey)};
  } catch { return null; }
}
async function verifyBot(request, secret, input, fetcher) {
  const data = await LabAccounts.siteverify(request, secret, input.token, fetcher);
  return data.success === true && data.hostname === HOST && data.action === 'lab_admission' &&
    data.cdata === input.keyId;
}
// A pending challenge may be redeemed only against the edition displayed when it was issued.
function noticeDigest(nonce) { return digest(text.encode(POLICY_REVISION + ':' + nonce)); }
async function issueNotice(db, request, input, now) {
  const secret = random();
  const cookieHash = await admissionDigest(request,secret);
  const nonce = random();
  const pendingNonce = await noticeDigest(nonce);
  const results = await db.batch([
    // A key is bound to one verified page. D1 serializes concurrent token redemptions.
    db.prepare("INSERT INTO admission_grants(digest,stage,expires) SELECT ?,'notice',? WHERE NOT EXISTS (SELECT 1 FROM admission_proofs WHERE key_id=?)")
      .bind(cookieHash, now + NOTICE_TTL, input.keyId),
    db.prepare('INSERT INTO admission_proofs(grant_digest,key_id,public_key,nonce) SELECT digest,?,?,? FROM admission_grants WHERE digest=?')
      .bind(input.keyId, input.publicKey, pendingNonce, cookieHash),
    db.prepare(eventInsert + 'SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM admission_proofs WHERE grant_digest=?)')
      .bind(...eventFields(request,'notice',VERIFY,now), cookieHash), ...maintenance(db, now)
  ]);
  if (results[0].meta.changes !== 1) return response('Verification already used. Reopen the lab.', 409);
  return limitPendingCookies(request, response(JSON.stringify({keyId: input.keyId, nonce, policyRevision: POLICY_REVISION, target: ORIGIN + ACCEPT}), 200, {
    'Content-Type': 'application/json', 'Set-Cookie': cookie(input.keyId, secret)
  }));
}

// RFC 9421 profile: fixed method/target components, one key per page and a single-use server nonce.
const signatureInput = /^lab=\("@method" "@target-uri" "x-lab-policy-revision"\);keyid="([a-f0-9]{64})";nonce="([a-f0-9]{64})";alg="ecdsa-p256-sha256"$/;
async function accept(db, request, now) {
  const header = request.headers.get('Signature-Input') || '';
  const params = signatureInput.exec(header);
  const signature = /^lab=:([A-Za-z0-9+/]{86}==):$/.exec(request.headers.get('Signature') || '');
  if (!params || !signature) return null;
  const revision = request.headers.get('X-Lab-Policy-Revision');
  if (revision !== POLICY_REVISION)
    return response('The policies have changed. Reopen verification to review the current notice.', 409);
  const [,keyId,nonce] = params;
  const pendingNonce = await noticeDigest(nonce);
  const secret = cookieValue(request, keyId);
  if (!secret) return null;
  const cookieHash = await admissionDigest(request,secret);
  const row = await db.prepare(`SELECT p.public_key FROM admission_proofs p JOIN admission_grants g ON p.grant_digest=g.digest
    WHERE g.digest=? AND g.stage='notice' AND g.expires>unixepoch() AND p.key_id=? AND p.nonce=?`)
    .bind(cookieHash, keyId, pendingNonce).first();
  if (!row) return null;
  const publicKey = await crypto.subtle.importKey('raw', fromBase64(row.public_key), algorithm, false, ['verify']);
  const signed = '"@method": POST\n"@target-uri": ' + request.url +
    '\n"x-lab-policy-revision": ' + revision + '\n"@signature-params": ' + header.slice(4);
  const valid = await crypto.subtle.verify({name:'ECDSA', hash:'SHA-256'}, publicKey,
    fromBase64(signature[1]), text.encode(signed));
  if (!valid) return null;
  const receipt = random();
  const entrySecret = random();
  const newDigest = await admissionDigest(request,entrySecret);
  const challengeKey = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  const results = await db.batch([
    db.prepare(`UPDATE admission_proofs SET nonce=? WHERE grant_digest=? AND nonce=? AND EXISTS
      (SELECT 1 FROM admission_grants WHERE digest=? AND stage='notice' AND expires>unixepoch())`).bind(receipt,cookieHash,pendingNonce,cookieHash),
    db.prepare(`UPDATE admission_grants SET stage='accepted', expires=? WHERE digest=? AND EXISTS
      (SELECT 1 FROM admission_proofs WHERE grant_digest=? AND nonce=?)`).bind(now + VISIT_TTL,cookieHash,cookieHash,receipt),
    db.prepare(`INSERT INTO visit_bindings(grant_digest,secret_hash,revision,challenge_key)
      SELECT grant_digest,?,?,? FROM admission_proofs WHERE grant_digest=? AND nonce=?`)
      .bind(newDigest,POLICY_REVISION,challengeKey,cookieHash,receipt),
    db.prepare('INSERT INTO access_events(at,event,path,ip,country,user_agent,policy_revision) SELECT ?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM admission_proofs WHERE grant_digest=? AND nonce=?)')
      .bind(...eventFields(request,'accepted',ACCEPT,now),POLICY_REVISION,cookieHash,receipt), ...maintenance(db,now)
  ]);
  if (results[0].meta.changes !== 1) return null;
  // Owner forms are released only by the subsequent signed GET.
  const result = documentResponse(OWNER_PORTAL ? '' : DOCUMENTS['/'], 'POST', {'Set-Cookie': cookie(keyId, ''),
    'X-Lab-Session-Seconds': String(VISIT_TTL)});
  result.headers.append('Set-Cookie',entryCookie(entrySecret));
  return result;
}
async function decline(db, request, now) {
  const keyId = request.headers.get('X-Lab-Visit') || '';
  const secret = /^[a-f0-9]{64}$/.test(keyId) && cookieValue(request, keyId);
  if (!secret) return response(null, 204);
  const cookieHash = await admissionDigest(request,secret);
  const pending = "SELECT 1 FROM admission_grants g JOIN admission_proofs p ON p.grant_digest=g.digest WHERE g.digest=? AND p.key_id=? AND g.stage='notice'";
  await db.batch([
    db.prepare(eventInsert + 'SELECT ?,?,?,?,?,? WHERE EXISTS (' + pending + ')')
      .bind(...eventFields(request,'declined',DECLINE,now),cookieHash,keyId),
    db.prepare('DELETE FROM admission_grants WHERE digest=? AND EXISTS (' + pending + ')').bind(cookieHash,cookieHash,keyId)
  ]);
  return response(null, 204, {'Set-Cookie':cookie(keyId,'')});
}
// Each route group has its own lab-only budget. Only Cloudflare's edge-supplied address
// identifies the client; the private limiter receives a digest and no request data.
async function rateStatus(limiter, value) {
  if (!limiter) return 503;
  const key = await digest(text.encode(value));
  return limiter.fetch('https://lab-limiter.internal/check', {
    method: 'POST', headers: {'X-Lab-Client': key}, redirect: 'manual'
  }).then(result => result.status, () => 503);
}
async function checkAdmissionRate(request, limiter, partition = '') {
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const status = /^[0-9a-f.:]{2,45}$/i.test(ip) ?
    await rateStatus(limiter,partition + ip.toLowerCase()) : 503;
  if (status === 204) return null;
  if (status === 429) {
    return response('Too many admission requests. Try again in 10 seconds.', 429, {'Retry-After': '10'});
  }
  return response('Lab admission is temporarily unavailable.', 503, {'Retry-After': '10'});
}

async function serve(request, env, fetcher) {
  const url = new URL(request.url);
  const {method} = request;
  const path = url.pathname;
  const read = method === 'GET' || method === 'HEAD';
  if (OWNER_PORTAL && (url.origin !== ORIGIN || path === '/signup' ||
      path.startsWith('/api/accounts/register/') || path.startsWith('/api/soc/')))
    return response('Not found',404);
  if (url.origin !== ORIGIN) {
    if (path.startsWith('/api/')) return response('Forbidden',403);
    const destination = PUBLIC_POLICIES.has(path) || ACCOUNT_PAGES.has(path) ? path : '/verify';
    return read ? redirect(ORIGIN + destination) : response('Forbidden',403);
  }
  if (path === '/api/soc/events') return labFeed(request,env);
  const accountPost = ACCOUNT_POSTS.has(path);
  const visitChallenge = path === VISIT_CHALLENGE;
  const sessionChallenge = path === SESSION_CHALLENGE;
  const sessionActivity = path === SESSION_ACTIVITY;
  const reviewPost = path === REVOKE_DEVICE || path === REVIEW_DECISION || path === REVIEW_OPTIONS;
  const postOnly = visitChallenge || POST_PATHS.includes(path) || accountPost || reviewPost || sessionChallenge || sessionActivity;
  const logout = path === '/api/accounts/logout';
  const reviewRead = OWNER_READS.has(path) || path === REVIEW_LIST || path === REVIEW_SUMMARY;
  if (path.startsWith('/api/') && !accountPost && !reviewPost && !reviewRead && !sessionChallenge && !sessionActivity)
    return response('Not found',404);
  if (postOnly ? method !== 'POST' : !read)
    return response('Method not allowed',405,{Allow:postOnly ? 'POST' : 'GET, HEAD'});
  if (method === 'POST' && (url.search || request.headers.get('Origin') !== ORIGIN ||
      (request.headers.has('Sec-Fetch-Site') && request.headers.get('Sec-Fetch-Site') !== 'same-origin')))
    return response('Forbidden',403);
  if (method === 'POST' && (path === VERIFY || path === ACCEPT || (accountPost && path !== '/api/accounts/logout') || reviewPost)) {
    const limited = await checkAdmissionRate(request, env.LAB_ADMISSION_LIMITER, reviewPost ? 'review:' : accountPost ? 'accounts:' : '');
    if (limited) {
      await sampleSecurity(env, limited.status === 429 ? 'rate_limited' : 'limiter_unavailable', path);
      return limited;
    }
  }
  if (read) {
    // Old documents can request a previous fingerprint; only immutable, current bytes are cached.
    const source = path.replace(/\.[0-9a-f]{16}(?=\.[^./]+$)/, '');
    if (Object.hasOwn(ASSET_URLS, source)) {
      const current = ASSET_URLS[source];
      if (path !== current) return redirect(current);
      const result = await env.ASSETS.fetch(request);
      if (!result.ok || path === source) return result;
      const headers = new Headers(result.headers);
      headers.set('Cache-Control', 'public, max-age=31536000, immutable');
      return new Response(result.body, {status:result.status, headers});
    }
    if (path === '/exit' || PUBLIC_POLICIES.has(path)) return documentResponse(DOCUMENTS[path], method);
    if (path.startsWith('/assets/') || path.startsWith('/_')) return response('Not found',404);
    if (OWNER_PORTAL && !reviewRead && !ACCOUNT_PAGES.has(path)) return redirect('/dashboard');
    if (path === '/verify' && url.searchParams.has('view')) return redirect('/verify');
    if (path !== '/verify' && !ACCOUNT_PAGES.has(path) && !reviewRead) return redirect('/verify');
  }
  const db = env.LAB_EVENTS;
  const requiresBotConfig = ['/login','/signup','/verify',VERIFY,ACCEPT,DECLINE].includes(path) || (accountPost && !logout);
  if (!db || (requiresBotConfig && (env.BOT_CONTROL !== 'turnstile' ||
      !/^[A-Za-z0-9_-]{8,120}$/.test(env.TURNSTILE_SITE_KEY || '') || !env.TURNSTILE_SECRET_KEY))) {
    await sampleSecurity(env,'service_unavailable',path);
    return response('Lab admission is temporarily unavailable.',503,{'Retry-After':'120'});
  }
  await prepareDatabase(db);
  if (OWNER_PORTAL && (requiresBotConfig || visitChallenge)) {
    const {fingerprint,network} = await LabAccounts.deviceSignals(request);
    // Staged enrollment verifies one known key at a time. It cannot create
    // a session. Admin enrollment requires independently verified hardware.
    const approved = fingerprint && network && await db.prepare(`SELECT 1 AS ok FROM owner_devices d
      JOIN owner_device_policy p ON p.singleton=1 WHERE d.fingerprint=?
      AND (p.mode='enforced' OR (p.mode='staged' AND ?=1))`)
      .bind(fingerprint,Number(env.LAB_OWNER_PREFLIGHT==='enabled')).first();
    if (!approved) {
      await sampleSecurity(env,'private_access_denied',path);
      return response('Forbidden',403);
    }
  }
  const now = Math.floor(Date.now()/1000);
  const deny = async (message, status, headers = {}) => {
    await record(db,request,'request_denied',POST_PATHS.includes(path) ? path : '/unknown',now);
    return response(message,status,headers);
  };
  if (visitChallenge) {
    const binding = await visitBinding(request,env);
    if (!binding) {
      if (request.headers.get('Cookie')?.includes(ENTRY_COOKIE+'=')) await sampleSecurity(env,'admission_expired',path);
      return needsAdmission();
    }
    return reviewJson(await LabAccounts.sessionChallenge(binding));
  }
  if (sessionChallenge) {
    const result = await LabAccounts.issueSessionChallenge(request,env,POLICY_REVISION);
    return response(result.body,result.status,{'Content-Type':'application/json; charset=utf-8','Vary':'Cookie'});
  }
  if (accountPost) {
    if (!logout) {
      const proof = await admissionProof(request,env);
      if (!proof) {
        await sampleSecurity(env,'admission_denied',path);
        return needsAdmission();
      }
      // Use only the bytes the browser signed. Preserve the original edge metadata.
      const verified = new Request(request.url,{method:'POST',headers:request.headers,body:proof.body,cf:request.cf});
      if (!verified.cf && request.cf) Object.defineProperty(verified,'cf',{value:request.cf});
      request = verified;
    }
    const onLogout = () => recordAccountEvent(db,request,'signed_out',path,now);
    let failure = 'service_unavailable';
    const result = await LabAccounts.accountApi(request,env,fetcher,POLICY_REVISION,onLogout,
      () => { failure = 'provider_unavailable'; });
    if (result.status >= 500 || result.status === 429) {
      await sampleSecurity(env,result.status === 429 ? 'rate_limited' : failure,path);
    } else if (!logout) {
      const outcomes = ACCOUNT_OUTCOMES[path];
      const event = result.ok && result.headers.get('X-Lab-Preflight') === '1' ? 'owner_device_checked' :
        result.status === 403 && result.headers.get('X-Lab-Receipt') === 'pending' ? 'registration_receipt' :
        result.ok ? outcomes[0] :
        path === '/api/accounts/login/verify' && result.status !== 403 ? 'login_input_rejected' : outcomes[1];
      // This separate per-location budget bounds detailed records even across
      // many source addresses. The underlying authentication decision is final.
      if (result.ok || event === 'registration_receipt' ||
          await rateStatus(env.LAB_ADMISSION_LIMITER,'denial-log:'+event).catch(() => 503) === 204) {
        await recordAccountEvent(db,request,event,path,now,env);
      } else {
        await sampleSecurity(env,'denial_log_limited',path);
      }
    }
    // Preserve each individual cookie returned by the ceremony and add the site headers.
    const secured = response(result.body, result.status);
    for (const [key,value] of result.headers) {
      if (key !== 'set-cookie') secured.headers.set(key,value);
    }
    for (const value of result.headers.getSetCookie()) secured.headers.append('Set-Cookie',value);
    if (result.ok && (logout || path === '/api/accounts/login/verify')) {
      await forgetVisit(request,db);
      secured.headers.append('Set-Cookie',entryCookie(''));
    }
    return secured;
  }
  if (['/login','/signup','/verify'].includes(path) && request.headers.has('X-Lab-Entry')) {
    if (url.search) return response('Invalid destination',400);
    return admittedPage(request,env,path,now);
  }
  if (path === '/dashboard' || path === '/review' || sessionActivity || reviewRead || reviewPost) {
    return privateRoute(request,env,path);
  }
  if (path === VERIFY) {
    const input = await verificationInput(request);
    if (!input || !await verifyBot(request, env.TURNSTILE_SECRET_KEY, input, fetcher)) {
      await record(db,request,'bot_denied',VERIFY,now);
      return response('Browser verification failed. Restart verification.',403);
    }
    return issueNotice(db,request,input,now);
  }
  if (path === ACCEPT) return await accept(db,request,now) || deny('Admission expired or proof invalid. Restart verification.',403);
  if (path === DECLINE) return decline(db,request,now);
  if (['/login','/signup','/verify'].includes(path)) {
    // Separate the visit log budget from admission. Refreshing never consumes a verification attempt.
    if (method === 'GET') {
      const logAllowed = await checkAdmissionRate(request, env.LAB_ADMISSION_LIMITER, 'visit-log:')
        .then(limited => limited === null, () => false);
      if (logAllowed) await record(db,request,'verification_opened',path,now);
      else await sampleSecurity(env,'visit_unavailable',path);
    }
    const jar = request.headers.get('Cookie') || '';
    const visitor = jar.includes(ENTRY_COOKIE+'=');
    const resume = OWNER_PORTAL ? '' : jar.includes('__Host-lab_account=') ?
      (visitor ? 'both' : 'session') : (visitor ? 'visit' : '');
    const html = DOCUMENTS['/entry'].replace('__TURNSTILE_SITEKEY__',env.TURNSTILE_SITE_KEY)
      .replace('<body ', '<body data-resume="'+resume+'" ');
    // The retired one-hour cookie from the previous site can never authorize a request here.
    const clear = /(?:^|;\s*)__Host-lab_access=/.test(request.headers.get('Cookie') || '');
    const headers = {'Content-Security-Policy':TURNSTILE_CSP};
    if (clear) headers['Set-Cookie'] = '__Host-lab_access=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0';
    return documentResponse(html,method,headers);
  }
  return response('Not found',404);
}
/* PACK:ACCOUNTS_CODE */
/* PACK:REVIEW_CODE */
/* PACK:MONITOR_CODE */
/* PACK:DASHBOARD_CODE */
async function handle(request, env, fetcher = fetch) {
  try { return await serve(request,env,fetcher); }
  catch (error) {
    await sampleSecurity(env,error instanceof LabAccounts.TurnstileUnavailable ? 'provider_unavailable' :
      'service_unavailable',new URL(request.url).pathname);
    return response('Lab admission is temporarily unavailable.',503,{'Retry-After':'120'});
  }
}
export default {fetch: (request, env) => handle(request,env)};
