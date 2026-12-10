// The Pages package exposes only presentation assets. Research and policy documents live in the Worker.
const DOCUMENTS = /* PACK:DOCUMENTS */ null;
const PUBLIC_POLICIES = new Set(/* PACK:POLICY_ROUTES */ null);
const POLICY_REVISION = /* PACK:REVISION */ null;
const TRACKS = new Set(['/agents', '/validation', '/retrieval']);
const SCHEMA = /* PACK:SCHEMA */ null;
const ASSET_URLS = /* PACK:ASSETS */ null;
const HOST = 'lab.nicolasmgioanni.dev';
const ORIGIN = 'https://' + HOST;
const ACCEPT = '/access/accept';
const VERIFY = '/access/verify';
const DECLINE = '/access/decline';
const POST_PATHS = [ACCEPT, VERIFY, DECLINE];
const ACCOUNT_POSTS = new Set(['/api/accounts/register/options', '/api/accounts/register/verify',
  '/api/accounts/login/options', '/api/accounts/login/verify', '/api/accounts/logout']);
const ACCOUNT_PAGES = new Set(['/login', '/signup', '/dashboard', '/review']);
const REVIEW_LIST = '/api/review/requests';
const REVIEW_DECISION = '/api/review/decision';
const REVIEW_OPTIONS = REVIEW_DECISION + '/options';
const COOKIE_PREFIX = '__Host-lab_visit_';
const WEEK = 7 * 86400;
const HOUR = 3600;
const NOTICE_TTL = 600;
const text = new TextEncoder();
const schemas = new WeakMap();
const CSP = "default-src 'none'; style-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self'; font-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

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
function gateFor(path) { return TRACKS.has(path) ? '/verify?view=' + path.slice(1) : '/verify'; }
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
  await db.batch(SCHEMA.map(statement => db.prepare(statement)));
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
function maintenance(db, now) {
  // Proofs expire with their parent grants, including when the independent hourly job runs.
  return [
    db.prepare('DELETE FROM access_events WHERE at<=?').bind(now - WEEK),
    db.prepare('DELETE FROM access_events WHERE id <= (SELECT max(id)-25000 FROM access_events)'),
    db.prepare('DELETE FROM admission_grants WHERE expires<=?').bind(now),
    db.prepare('DELETE FROM admission_grants WHERE id <= (SELECT max(id)-25000 FROM admission_grants)'),
    db.prepare('DELETE FROM account_review_log WHERE at<=?').bind(now - 90*86400),
    db.prepare('DELETE FROM account_review_challenges WHERE expires_at<=?').bind(now),
  ];
}
async function record(db, request, event, path, now) {
  await db.batch([eventStatement(db, request, event, path, now), ...maintenance(db, now)]);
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
  const body = new URLSearchParams({secret, response: input.token});
  const ip = request.headers.get('CF-Connecting-IP');
  if (ip) body.set('remoteip', ip);
  const result = await fetcher('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST', body, redirect: 'manual', signal: AbortSignal.timeout(8000)
  });
  if (!result.ok) throw Error('Verification provider unavailable');
  const data = await result.json();
  return data.success === true && data.hostname === HOST && data.action === 'lab_admission' &&
    data.cdata === input.keyId;
}
// A pending challenge may be redeemed only against the edition displayed when it was issued.
function noticeDigest(nonce) { return digest(text.encode(POLICY_REVISION + ':' + nonce)); }
async function issueNotice(db, request, input, now) {
  const secret = random();
  const cookieHash = await digest(text.encode(secret));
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
  const cookieHash = await digest(text.encode(secret));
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
  const results = await db.batch([
    db.prepare(`UPDATE admission_proofs SET nonce=? WHERE grant_digest=? AND nonce=? AND EXISTS
      (SELECT 1 FROM admission_grants WHERE digest=? AND stage='notice' AND expires>unixepoch())`).bind(receipt,cookieHash,pendingNonce,cookieHash),
    db.prepare(`UPDATE admission_grants SET stage='accepted', expires=? WHERE digest=? AND EXISTS
      (SELECT 1 FROM admission_proofs WHERE grant_digest=? AND nonce=?)`).bind(now + HOUR,cookieHash,cookieHash,receipt),
    db.prepare('INSERT INTO access_events(at,event,path,ip,country,user_agent,policy_revision) SELECT ?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM admission_proofs WHERE grant_digest=? AND nonce=?)')
      .bind(...eventFields(request,'accepted',ACCEPT,now),POLICY_REVISION,cookieHash,receipt), ...maintenance(db,now)
  ]);
  if (results[0].meta.changes !== 1) return null;
  // No bearer grant survives acceptance. The reviewed document is delivered in this response only.
  return documentResponse(DOCUMENTS['/'], 'POST', {'Set-Cookie': cookie(keyId, ''), 'X-Lab-Session-Seconds': String(HOUR)});
}
async function decline(db, request, now) {
  const keyId = request.headers.get('X-Lab-Visit') || '';
  const secret = /^[a-f0-9]{64}$/.test(keyId) && cookieValue(request, keyId);
  if (!secret) return response(null, 204);
  const cookieHash = await digest(text.encode(secret));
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
async function checkAdmissionRate(request, limiter, partition = '') {
  const ip = request.headers.get('CF-Connecting-IP') || '';
  if (!limiter || !/^[0-9a-f.:]{2,45}$/i.test(ip)) {
    return response('Lab admission is temporarily unavailable.', 503, {'Retry-After': '10'});
  }
  const key = await digest(text.encode(partition + ip.toLowerCase()));
  const decision = await limiter.fetch('https://lab-limiter.internal/check', {
    method: 'POST', headers: {'X-Lab-Client': key}, redirect: 'manual'
  });
  if (decision.status === 204) return null;
  if (decision.status === 429) {
    return response('Too many admission requests. Try again in 10 seconds.', 429, {'Retry-After': '10'});
  }
  return response('Lab admission is temporarily unavailable.', 503, {'Retry-After': '10'});
}

async function serve(request, env, fetcher) {
  const url = new URL(request.url);
  const {method} = request;
  const path = url.pathname;
  const read = method === 'GET' || method === 'HEAD';
  if (url.origin !== ORIGIN) {
    if (path.startsWith('/api/')) return response('Forbidden',403);
    const destination = PUBLIC_POLICIES.has(path) || ACCOUNT_PAGES.has(path) ? path : gateFor(path);
    return read ? redirect(ORIGIN + destination) : response('Forbidden',403);
  }
  const accountPost = ACCOUNT_POSTS.has(path);
  const reviewPost = path === REVIEW_DECISION || path === REVIEW_OPTIONS;
  const postOnly = POST_PATHS.includes(path) || accountPost || reviewPost;
  const logout = path === '/api/accounts/logout';
  if (path.startsWith('/api/') && !accountPost && !reviewPost && path !== REVIEW_LIST)
    return response('Not found',404);
  if (postOnly ? method !== 'POST' : !read)
    return response('Method not allowed',405,{Allow:postOnly ? 'POST' : 'GET, HEAD'});
  if (method === 'POST' && (url.search || request.headers.get('Origin') !== ORIGIN ||
      (request.headers.has('Sec-Fetch-Site') && request.headers.get('Sec-Fetch-Site') !== 'same-origin')))
    return response('Forbidden',403);
  if (method === 'POST' && (path === VERIFY || path === ACCEPT || (accountPost && path !== '/api/accounts/logout') || reviewPost)) {
    const limited = await checkAdmissionRate(request, env.LAB_ADMISSION_LIMITER, reviewPost ? 'review:' : accountPost ? 'accounts:' : '');
    if (limited) return limited;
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
    if (path !== '/verify' && !ACCOUNT_PAGES.has(path) && path !== REVIEW_LIST) return redirect(gateFor(path));
  }
  const db = env.LAB_EVENTS;
  if (!db || (!logout && (env.BOT_CONTROL !== 'turnstile' ||
      !/^[A-Za-z0-9_-]{8,120}$/.test(env.TURNSTILE_SITE_KEY || '') || !env.TURNSTILE_SECRET_KEY)))
    return response('Lab admission is temporarily unavailable.',503,{'Retry-After':'120'});
  await prepareDatabase(db);
  const now = Math.floor(Date.now()/1000);
  const deny = async (message, status, headers = {}) => {
    await record(db,request,'request_denied',POST_PATHS.includes(path) ? path : '/unknown',now);
    return response(message,status,headers);
  };
  if (accountPost) {
    const onLogout = () => record(db,request,'account_completed',path,now);
    const result = await LabAccounts.accountApi(request,env,fetcher,POLICY_REVISION,onLogout);
    // Keep credential data out of the security log. A telemetry outage must not hide a completed sign-up.
    const event = result.ok ? 'account_completed' : 'account_denied';
    if (!logout) await record(db,request,event,path,now).catch(() => console.error('Account event could not be recorded.'));
    // Preserve each individual cookie returned by the ceremony and add the site headers.
    const secured = response(result.body, result.status);
    for (const [key,value] of result.headers) {
      if (key !== 'set-cookie') secured.headers.set(key,value);
    }
    for (const value of result.headers.getSetCookie()) secured.headers.append('Set-Cookie',value);
    return secured;
  }
  if (path === '/login' || path === '/signup') {
    return documentResponse(DOCUMENTS[path].replace('__TURNSTILE_SITEKEY__',env.TURNSTILE_SITE_KEY),method);
  }
  if (path === '/dashboard' || path === '/review' || path === REVIEW_LIST || reviewPost) {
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
  if (path === '/verify') {
    // Separate the visit log budget from admission. Refreshing never consumes a verification attempt.
    if (method === 'GET') {
      const logAllowed = await checkAdmissionRate(request, env.LAB_ADMISSION_LIMITER, 'visit-log:')
        .then(limited => limited === null, () => false);
      if (logAllowed) await record(db,request,'verification_opened','/verify',now);
    }
    const html = DOCUMENTS['/entry'].replace('__TURNSTILE_SITEKEY__',env.TURNSTILE_SITE_KEY);
    // The retired one-hour cookie from the previous site can never authorize a request here.
    const clear = /(?:^|;\s*)__Host-lab_access=/.test(request.headers.get('Cookie') || '');
    return documentResponse(html,method,clear ? {'Set-Cookie':'__Host-lab_access=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'} : {});
  }
  return response('Not found',404);
}
/* PACK:ACCOUNTS_CODE */
/* PACK:REVIEW_CODE */
async function handle(request, env, fetcher = fetch) {
  try { return await serve(request,env,fetcher); }
  catch { return response('Lab admission is temporarily unavailable.',503,{'Retry-After':'120'}); }
}
export default {fetch: (request, env) => handle(request,env)};
