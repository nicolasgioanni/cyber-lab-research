// Reuse the same browser proof protocol, with a separate namespace for visits.
// No signature, cookie or nonce alone can fetch a protected form.
const ENTRY_COOKIE = '__Host-lab_entry';
const VISIT_TTL = 300;
const VISIT_CHALLENGE = '/access/challenge';
const OWNER_READS = new Set(['/api/review/monitor','/api/review/device-check']);
const REVOKE_DEVICE = '/api/review/devices/revoke';

function entryCookie(value) {
  return ENTRY_COOKIE + '=' + value + '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' +
    (value ? VISIT_TTL : 0);
}

// Separate the two origins even when they share the same lab database.
// Bind pending notices and accepted visits to the exact owner device and network.
async function admissionDigest(request, secret) {
  if (!OWNER_PORTAL) return digest(text.encode(secret));
  const {fingerprint,network} = await LabAccounts.deviceSignals(request);
  if (!fingerprint || !network) return null;
  return digest(text.encode([ORIGIN,fingerprint,network,secret].join(':')));
}

async function entryDigest(request) {
  const cookies = (request.headers.get('Cookie') || '').split(';').map(v => v.trim())
    .filter(v => v.startsWith(ENTRY_COOKIE + '='));
  const secret = cookies.length === 1 && cookies[0].slice(ENTRY_COOKIE.length + 1);
  return /^[a-f0-9]{64}$/.test(secret) ? admissionDigest(request,secret) : null;
}

async function visitBinding(request,env) {
  const id = await entryDigest(request);
  if (!id) return null;
  return env.LAB_EVENTS.prepare(`SELECT g.digest AS sessionDigest,p.public_key AS publicKey,
      p.key_id AS keyId,v.challenge_key AS challengeKey,g.expires-unixepoch() AS remaining
    FROM visit_bindings v JOIN admission_grants g ON g.digest=v.grant_digest
    JOIN admission_proofs p ON p.grant_digest=g.digest
    WHERE v.secret_hash=? AND g.stage='accepted' AND g.expires>unixepoch() AND v.revision=?`)
    .bind(id,POLICY_REVISION).first();
}

async function forgetVisit(request,db) {
  const id = await entryDigest(request);
  if (id) await db.prepare("DELETE FROM admission_grants WHERE digest=(SELECT grant_digest FROM visit_bindings WHERE secret_hash=?) AND stage='accepted'").bind(id).run();
}

async function admissionProof(request,env) {
  const kind = request.headers.get('X-Lab-Entry');
  if (kind !== 'visit' && kind !== 'session') return null;
  const session = kind === 'session';
  if (OWNER_PORTAL && session) return null;
  const binding = session ? await LabAccounts.lookupSessionBinding(request,env,POLICY_REVISION)
                          : await visitBinding(request,env);
  if (!binding) return null;
  const body = await LabAccounts.consumeSessionProof(request,env.LAB_EVENTS,binding,session ? undefined : POLICY_REVISION);
  if (!body || (session && !await LabAccounts.checkOwnerDevice(request,env.LAB_EVENTS,binding))) return null;
  const remaining = session ? (await env.LAB_EVENTS.prepare(
    'SELECT remaining FROM active_browser_sessions WHERE digest=?').bind(binding.sessionDigest).first())?.remaining
    : binding.remaining;
  if (!(remaining > 0)) return null;
  // An owner acceptance can start only one session. Two signed callbacks
  // racing with the same visit must not both proceed to authentication.
  if (OWNER_PORTAL && new URL(request.url).pathname === '/api/accounts/login/verify') {
    const used = await env.LAB_EVENTS.prepare(`DELETE FROM admission_grants
      WHERE digest=? AND stage='accepted' AND expires>unixepoch() RETURNING digest`)
      .bind(binding.sessionDigest).first();
    if (used?.digest !== binding.sessionDigest) return null;
  }
  return {remaining,body,kind};
}

function needsAdmission() {
  return response(JSON.stringify({error:'Review the access notice to continue.',code:'admission_required'}),401,
    {'Content-Type':'application/json','X-Lab-Admission':'required'});
}

async function admittedPage(request, env, path, now) {
  const proof = await admissionProof(request,env);
  if (!proof) {
    await sampleSecurity(env,'admission_denied',path);
    return needsAdmission();
  }
  if (!await checkAdmissionRate(request,env.LAB_ADMISSION_LIMITER,'visit-reuse:')) {
    await recordAccountEvent(env.LAB_EVENTS,request,'admission_reused',path,now,env);
  } else await sampleSecurity(env,'reuse_log_limited',path);
  const form = path === '/login' || path === '/signup';
  const html = form ? DOCUMENTS[path].replace('__TURNSTILE_SITEKEY__',env.TURNSTILE_SITE_KEY) : DOCUMENTS['/'];
  return documentResponse(html,request.method,{'Content-Security-Policy':form ? TURNSTILE_CSP : CSP,
    'X-Lab-Session-Seconds': String(proof.remaining),'X-Lab-Entry':proof.kind,'Vary':'Cookie'});
}
