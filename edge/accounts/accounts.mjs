import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { decodeAttestationObject, isoBase64URL } from '@simplewebauthn/server/helpers';
import { browserKeyId, consumeSessionProof, sessionChallenge } from './session.mjs';
import { deviceSignals } from './device.mjs';
export { checkOwnerDevice, deviceSignals } from './device.mjs';
export { consumeSessionProof, sessionChallenge };

const RP = 'lab.nicolasmgioanni.dev';
const ORIGIN = 'https://' + RP;
const OWNER_ORIGIN = 'https://owner.' + RP;
const allowedOrigin = value => value === ORIGIN || value === OWNER_ORIGIN;

const COOKIE = '__Host-lab_account';
const CHALLENGE_COOKIE = '__Host-lab_pk_';
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const CHALLENGE_AGE = 300;
const SESSION_AGE = 3600;
const REQUEST_AGE = 14 * 86400;
const PREFIX = '/api/accounts/';
const ENDPOINTS = new Set(['register/options','register/verify','login/options','login/verify','logout']);
const ALGORITHMS = [-7, -257];
const seconds = () => Math.floor(Date.now() / 1000);
const opaque = () => isoBase64URL.fromBuffer(crypto.getRandomValues(new Uint8Array(32)));
const hash = async value => isoBase64URL.fromBuffer(
  new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))),
);

// The existing public digests stay valid during staging. Separate namespaces
// bind cookies to the issuer even if a client copies them across hosts.
const cookieHash = (secret, origin, preflight=false) => origin === ORIGIN ? hash(secret)
  : hash(OWNER_ORIGIN + (preflight ? '/preflight/' : '/live/') + secret);

class Rejection extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
function reject(status, message) { throw new Rejection(status, message); }
function reply(status, data, cookies = []) {
  const headers = new Headers({'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
  if (status === 429 || status === 503) headers.set('Retry-After','10');
  if (data !== null) headers.set('Content-Type', 'application/json; charset=utf-8');
  for (const value of cookies) headers.append('Set-Cookie', value);
  return new Response(data === null ? null : JSON.stringify(data), {status,headers});
}
function cookie(name, value, age) {
  return name + '=' + value + '; Path=/; Max-Age=' + age + '; Secure; HttpOnly; SameSite=Strict';
}
// Same-path cookies are normally sent oldest first. Keep seven outstanding tabs
// alongside this new ceremony; response headers remain bounded for malformed clients.
function abandonedCookies(request) {
  const names = new Set();
  for (const part of (request.headers.get('Cookie') || '').split(';')) {
    const match = /^(__Host-lab_pk_[A-Za-z0-9_-]{43})=/.exec(part.trim());
    if (match) names.add(match[1]);
  }
  return Array.from(names).slice(0,Math.max(0,names.size - 7));
}
function readCookie(request, name) {
  const values = (request.headers.get('Cookie') || '').split(';').map(part => part.trim())
    .filter(part => part.startsWith(name + '='));
  if (values.length !== 1) return null;
  const value = values[0].slice(name.length + 1);
  return NONCE.test(value) ? value : null;
}
async function input(request, maxBytes) {
  if (request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json')
    reject(415, 'Send a JSON request.');
  if (Number(request.headers.get('Content-Length')) > maxBytes) reject(413, 'Request too large.');
  if (!request.body) reject(400, 'Request body required.');
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  let length = 0, body = '';
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBytes) { await reader.cancel(); reject(413, 'Request too large.'); }
      body += decoder.decode(value, {stream:true});
    }
    const result = JSON.parse(body + decoder.decode());
    if (!result || Array.isArray(result) || typeof result !== 'object') throw new Error();
    return result;
  } catch (e) {
    if (e instanceof Rejection) throw e;
    reject(400, 'Invalid JSON request.');
  }
}
export class TurnstileUnavailable extends Error {}

export async function siteverify(request, secret, token, fetcher) {
  const params = new URLSearchParams({secret, response:token});
  const ip = request.headers.get('CF-Connecting-IP');
  if (ip) params.set('remoteip', ip);
  try {
    const response = await fetcher('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method:'POST', body:params, redirect:'manual', signal:AbortSignal.timeout(8000),
    });
    if (!response.ok) throw new TurnstileUnavailable();
    const data = await response.json();
    if (typeof data?.success !== 'boolean' || data['error-codes']?.some(code =>
      ['internal-error','bad-request','missing-input-secret','invalid-input-secret'].includes(code))) {
      throw new TurnstileUnavailable();
    }
    return data;
  } catch { throw new TurnstileUnavailable(); }
}
async function botCheck(request, env, token, kind, fetcher) {
  if (!env.TURNSTILE_SECRET_KEY) throw new TurnstileUnavailable();
  if (typeof token !== 'string' || !token || token.length > 2048) reject(403, 'Browser check required.');
  const data = await siteverify(request, env.TURNSTILE_SECRET_KEY, token, fetcher);
  if (data?.success !== true || data.hostname !== new URL(request.url).hostname || data.action !== 'lab_' + kind)
    reject(403, 'Browser check required.');
}

export function pruneAccounts(db, now = seconds()) {
  return db.batch([
    db.prepare('DELETE FROM account_decisions WHERE at <= ?').bind(now - 30 * 86400),
    db.prepare('DELETE FROM guest_session_events WHERE at <= ?').bind(now - 7 * 86400),
    db.prepare('DELETE FROM account_challenges WHERE expires_at <= ?').bind(now),
    db.prepare('DELETE FROM account_sessions WHERE expires_at <= ?').bind(now),
    db.prepare("DELETE FROM account_requests WHERE status='pending' AND expires_at <= ?").bind(now),
    db.prepare("DELETE FROM account_requests WHERE status IN ('denied','revoked') AND decided_at <= ?").bind(now - REQUEST_AGE),
  ]);
}

// A staged owner ceremony can only confirm enrollment. Read the mode at both
// ends and recheck it in the same transaction that records a proof or session.
async function ownerCeremony(request,env) {
  const signals = await deviceSignals(request);
  const policy = signals.fingerprint && await env.LAB_EVENTS.prepare(
    'SELECT mode FROM owner_device_policy WHERE singleton=1 AND EXISTS ' +
    '(SELECT 1 FROM owner_devices WHERE fingerprint=?)').bind(signals.fingerprint).first();
  const preflight = policy?.mode === 'staged' && env.LAB_OWNER_PREFLIGHT === 'enabled';
  if (!preflight && policy?.mode !== 'enforced') reject(403, 'Sign-in unavailable.');
  return {preflight,signals};
}

async function options(request, env, data, kind, fetcher, revision, portal) {
  let label = null;
  if (kind === 'register') {
    if (!revision || data.policyRevision !== revision) reject(409, 'Review the current terms and try again.');
    label = typeof data.label === 'string' ? data.label.trim() : '';
    if (!/^[\p{L}\p{N}][\p{L}\p{N} ._'’-]{1,63}$/u.test(label))
      reject(400, 'Use a request name of 2 to 64 letters, numbers, spaces, or simple punctuation.');
  }
  const keyId = kind === 'login' ? await browserKeyId(data.publicKey) : null;
  if (kind === 'login' && !keyId) reject(400, 'A valid browser session key is required.');
  const abandoned = abandonedCookies(request);
  const clear = abandoned.slice(0,16).map(name => cookie(name,'',0));
  if (abandoned.length > 16) return reply(429,{error:'Too many unfinished checks. Try again.'},clear);
  await botCheck(request, env, data.token, kind, fetcher);
  const db = env.LAB_EVENTS;
  const now = seconds();
  await pruneAccounts(db, now);
  const config = kind === 'register'
    ? await generateRegistrationOptions({rpID:RP, rpName:'Cyber Lab', userName:label, userDisplayName:label,
        timeout:120000, attestationType:'none', supportedAlgorithmIDs:ALGORITHMS,
        authenticatorSelection:{residentKey:'required', userVerification:'required'}})
    : await generateAuthenticationOptions({rpID:RP, userVerification:'required', timeout:120000});
  const secret = opaque();
  const cookieDigest = await cookieHash(secret,new URL(request.url).origin,portal?.preflight);
  const expiresAt = now + CHALLENGE_AGE;
  const signals = kind === 'login' ? (portal?.signals ?? await deviceSignals(request)) : null;
  const insert = db.prepare(
    'INSERT OR IGNORE INTO account_challenges(challenge,cookie_hash,token_hash,kind,label,user_handle,policy_revision,expires_at)' +
    ' SELECT ?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM account_challenges WHERE kind=?) < 1500'
  ).bind(config.challenge,cookieDigest,await hash(data.token),kind,label,config.user?.id || null,
    revision,expiresAt,kind);
  const result = kind === 'register' ? await insert.run() : (await db.batch([
    insert,
    db.prepare('INSERT INTO account_login_keys(challenge,public_key,key_id)' +
      ' SELECT challenge,?,? FROM account_challenges WHERE challenge=? AND cookie_hash=?')
      .bind(data.publicKey,keyId,config.challenge,cookieDigest),
    db.prepare(`INSERT INTO account_login_context(challenge,fingerprint,network)
      SELECT k.challenge,d.fingerprint,CASE WHEN d.fingerprint IS NOT NULL THEN ? END
      FROM account_login_keys k LEFT JOIN owner_devices d ON d.fingerprint=? WHERE k.challenge=?`)
      .bind(signals.network,signals.fingerprint,config.challenge),
  ]))[0];
  if (!result.meta.changes) reject(429, 'Request another browser check and try again shortly.');
  const response = reply(200, config, [...clear, cookie(CHALLENGE_COOKIE + config.challenge, secret, CHALLENGE_AGE)]);
  response.headers.set('X-Lab-Challenge-Expires-At', String(expiresAt * 1000));
  response.headers.set('X-Lab-Server-Time', String(Date.now()));
  return response;
}

function readChallenge(credential, kind, expectedOrigin) {
  try {
    if (credential.type !== 'public-key' || typeof credential.id !== 'string' || !/^[\w-]{1,1364}$/.test(credential.id) ||
        credential.id !== credential.rawId) throw new Error();
    const client = JSON.parse(isoBase64URL.toUTF8String(credential.response.clientDataJSON));
    if (typeof client.challenge !== 'string' || !NONCE.test(client.challenge) || client.origin !== expectedOrigin ||
        (client.crossOrigin !== undefined && client.crossOrigin !== false) ||
        client.topOrigin !== undefined || client.type !== (kind === 'register' ? 'webauthn.create' : 'webauthn.get'))
      throw new Error();
    return client.challenge;
  } catch { reject(403, 'Passkey verification failed.'); }
}

async function register(db, row, credential, revision) {
  if (!revision || row.policy_revision !== revision) reject(409, 'Review the current terms and try again.');
  let info;
  try {
    // Only anonymous (none) attestation was requested. Do not process device certificates.
    if (decodeAttestationObject(isoBase64URL.toBuffer(credential.response.attestationObject)).get('fmt') !== 'none')
      throw new Error();
    const verified = await verifyRegistrationResponse({response:credential, expectedRPID:RP,
      expectedOrigin:ORIGIN, expectedChallenge:row.challenge, requireUserVerification:true,
      requireUserPresence:true, supportedAlgorithmIDs:ALGORITHMS});
    if (!verified.verified || verified.registrationInfo.credential.id !== credential.id) throw new Error();
    info = verified.registrationInfo.credential;
  } catch { reject(403, 'Passkey verification failed.'); }
  const id = crypto.randomUUID(), now = seconds();
  const result = await db.prepare(
    'INSERT OR IGNORE INTO account_requests(id,label,user_handle,credential_id,public_key,counter,policy_revision,created_at,expires_at)' +
    " SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM account_requests WHERE status='pending' AND expires_at>?) < 500"
  ).bind(id,row.label,row.user_handle,info.id,isoBase64URL.fromBuffer(info.publicKey),info.counter,
    revision,now,now + REQUEST_AGE,now).run();
  if (!result.meta.changes) reject(409, 'Unable to create this access request.');
  return {status:'pending',requestId:id};
}

async function assertionCounter(account, credential, challenge, expectedOrigin) {
  try {
    const verified = await verifyAuthenticationResponse({response:credential, expectedOrigin,
      expectedRPID:RP, expectedChallenge:challenge, requireUserVerification:true,
      credential:{id:account.credential_id, publicKey:isoBase64URL.toBuffer(account.public_key), counter:account.counter}});
    return verified.verified ? verified.authenticationInfo.newCounter : null;
  } catch { return null; }
}

export function ownerDecisionOptions(credentialId) {
  return generateAuthenticationOptions({rpID:RP, allowCredentials:[{id:credentialId}],
    userVerification:'required', timeout:120000});
}

export async function ownerDecisionCounter(account, credential, challenge, expectedOrigin=ORIGIN) {
  try {
    if (!allowedOrigin(expectedOrigin) || readChallenge(credential,'login',expectedOrigin) !== challenge || account.credential_id !== credential.id) return null;
    const handle = credential.response.userHandle;
    if (handle != null && handle !== account.user_handle) return null;
    return await assertionCounter(account, credential, challenge, expectedOrigin);
  } catch { return null; }
}

// Mark this single-use login challenge only if every requirement still holds.
// The two writes depend on that marker and commit in one D1 transaction.
// A successful preflight never allocates a session or returns owner details.
async function confirmPreflight(db, row, account, newCounter, signals) {
  const validated = 'EXISTS(SELECT 1 FROM account_challenges WHERE challenge=? AND user_handle=?)';
  const results = await db.batch([
    db.prepare(`UPDATE account_challenges SET user_handle=? WHERE challenge=? AND user_handle IS NULL
      AND kind='login' AND consumed=1 AND expires_at>unixepoch() AND policy_revision=?
      AND EXISTS (SELECT 1 FROM account_requests r JOIN account_owner o ON o.account_id=r.id
        WHERE r.id=? AND r.status='active' AND r.counter=? AND r.credential_id=?)
      AND EXISTS (SELECT 1 FROM owner_device_policy WHERE singleton=1 AND mode='staged')
      AND EXISTS (SELECT 1 FROM account_login_context ctx JOIN owner_devices d ON d.fingerprint=ctx.fingerprint
        JOIN account_login_keys k ON k.challenge=ctx.challenge
        WHERE ctx.challenge=? AND d.fingerprint=? AND ctx.network=?)`)
      .bind(account.user_handle,row.challenge,row.policy_revision,account.id,account.counter,
        account.credential_id,row.challenge,signals.fingerprint,signals.network),
    db.prepare('UPDATE account_requests SET counter=? WHERE id=? AND ' + validated)
      .bind(newCounter,account.id,row.challenge,account.user_handle),
    db.prepare('UPDATE owner_devices SET verified_at=unixepoch() WHERE fingerprint=? AND ' + validated)
      .bind(signals.fingerprint,row.challenge,account.user_handle),
  ]);
  if (results.some(r=>!r.meta.changes)) reject(403, 'Sign-in unavailable.');
}

// Evaluate against the current grant inside the write transaction, even for
// requests to renew. A session that expired since options were issued also
// requires a fresh attempt, whether or not the old session has been pruned.
const FRESH_GUEST_ATTEMPT = `EXISTS(SELECT 1 FROM guest_login_attempts a
  JOIN guest_login_cutoffs b ON b.grant_id=g.grant_id
  WHERE a.challenge=c.challenge AND a.seq>b.after_seq AND a.issued_at>=b.ended_at
    AND NOT EXISTS(SELECT 1 FROM guest_session_deadlines d
      JOIN account_session_revision v ON v.session_digest=d.digest
      WHERE d.account_id=g.account_id AND d.valid_until>a.issued_at))`;

async function login(request, db, row, credential, revision, portal) {
  if (!revision || row.policy_revision !== revision) reject(409, 'Review the current terms and try again.');
  const account = await db.prepare(
    `SELECT id,credential_id,user_handle,public_key,counter,status,
       (SELECT grant_id FROM guest_grants WHERE account_id=r.id) AS grant_id,
       EXISTS(SELECT 1 FROM account_owner WHERE account_id=r.id) AS owner
     FROM account_requests r WHERE credential_id=? AND (status='active' OR
       (status='pending' AND policy_revision=? AND expires_at>unixepoch()))`
  ).bind(credential.id,revision).first();
  if (!account || (portal && !account.owner) || credential.response.userHandle !== account.user_handle) reject(403, 'Sign-in unavailable.');
  const origin = new URL(request.url).origin;
  const newCounter = await assertionCounter(account, credential, row.challenge, origin);
  if (newCounter === null) reject(403, 'Sign-in unavailable.');
  if (account.status === 'pending') {
    // A lost receipt can be recovered with its passkey, never by label. Confirm
    // the request is still pending at the counter write, without granting access.
    if (portal || origin !== ORIGIN || account.owner) reject(403, 'Sign-in unavailable.');
    const receipt = await db.prepare(`UPDATE account_requests SET counter=?
      WHERE id=? AND status='pending' AND expires_at>unixepoch() AND policy_revision=?
        AND counter=? AND credential_id=? AND user_handle=? AND public_key=?
        AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=account_requests.id)
        AND EXISTS(SELECT 1 FROM account_challenges c JOIN account_login_keys k ON k.challenge=c.challenge
          WHERE c.challenge=? AND c.kind='login' AND c.consumed=1 AND c.expires_at>unixepoch()
          AND c.policy_revision=? AND c.cookie_hash=?)
      RETURNING id`).bind(newCounter,account.id,revision,account.counter,account.credential_id,
        account.user_handle,account.public_key,row.challenge,revision,row.cookie_hash).first();
    if (!receipt) reject(403, 'Sign-in unavailable.');
    return {code:'pending_review',requestId:receipt.id};
  }
  if (portal?.preflight) {
    await confirmPreflight(db,row,account,newCounter,portal.signals);
    return;
  }
  const secret = opaque(), digest = await cookieHash(secret,origin);
  const old = readCookie(request, COOKIE);
  const {fingerprint,network,ip} = portal?.signals ?? await deviceSignals(request);
  // Require the enrolled certificate and the same network at both ends
  // of the WebAuthn ceremony. Recheck the role in the transaction itself.
  const results = await db.batch([
    db.prepare(`INSERT INTO account_sessions(digest,account_id,authenticated_at,expires_at)
      SELECT ?,r.id,unixepoch(),unixepoch()+? FROM account_requests r
      JOIN account_challenges c ON c.challenge=? AND c.kind='login' AND c.consumed=1 AND c.expires_at>unixepoch()
      JOIN account_login_keys k ON k.challenge=c.challenge
      JOIN account_login_context ctx ON ctx.challenge=c.challenge
      JOIN owner_device_policy p ON p.singleton=1
      LEFT JOIN account_owner o ON o.account_id=r.id
      LEFT JOIN guest_grants g ON g.account_id=r.id
      WHERE r.id=? AND r.status='active' AND r.counter=? AND c.policy_revision=?
      AND (o.account_id IS NOT NULL)=?
      AND ((?=0 AND ((o.account_id IS NULL AND g.grant_id=? AND ${FRESH_GUEST_ATTEMPT}
        AND EXISTS(SELECT 1 FROM guest_login_policy WHERE enabled=1)
        AND g.used<g.max_uses AND g.expires_at>unixepoch() AND g.approved_at<=unixepoch()
        AND (g.starts_at<=unixepoch() OR (g.starts_at IS NULL AND g.activate_by>unixepoch()))
        AND NOT EXISTS(SELECT 1 FROM active_browser_sessions WHERE account_id=r.id))
        OR (o.account_id IS NOT NULL AND p.mode='staged')))
        OR (?=1 AND o.account_id IS NOT NULL AND p.mode='enforced'
          AND ctx.fingerprint=? AND ctx.network=? AND EXISTS(
            SELECT 1 FROM owner_devices d WHERE d.fingerprint=ctx.fingerprint)))`)
      .bind(digest,SESSION_AGE,row.challenge,account.id,account.counter,revision,account.owner,
        Number(!!portal),account.grant_id,Number(!!portal),fingerprint,network),
    db.prepare('INSERT INTO account_session_revision(session_digest,policy_revision)' +
      ' SELECT digest,? FROM account_sessions WHERE digest=?').bind(revision,digest),
    db.prepare(`INSERT INTO owner_session_context(session_digest,fingerprint,network)
      SELECT s.digest,ctx.fingerprint,ctx.network FROM account_sessions s
      JOIN account_owner o ON o.account_id=s.account_id
      JOIN account_login_context ctx ON ctx.challenge=?
      JOIN owner_devices d ON d.fingerprint=ctx.fingerprint
      WHERE s.digest=? AND ctx.fingerprint=? AND ctx.network=?`).bind(row.challenge,digest,fingerprint,network),
    db.prepare('INSERT INTO account_session_keys(session_digest,public_key,key_id,challenge_key)' +
      ' SELECT ?,public_key,key_id,? FROM account_login_keys WHERE challenge=?' +
      ' AND EXISTS(SELECT 1 FROM account_sessions WHERE digest=?)')
      .bind(digest,opaque(),row.challenge,digest),
    db.prepare("UPDATE account_requests SET counter=? WHERE id=? AND counter=? AND status='active'" +
      ' AND EXISTS(SELECT 1 FROM account_session_keys WHERE session_digest=?)')
      .bind(newCounter,account.id,account.counter,digest),
    db.prepare('DELETE FROM account_sessions WHERE digest=? AND account_id=? AND EXISTS(SELECT 1 FROM account_session_keys WHERE session_digest=?)')
      .bind(old ? await cookieHash(old,origin) : '',account.id,digest),
    db.prepare('DELETE FROM account_sessions WHERE EXISTS(SELECT 1 FROM account_sessions WHERE digest=?)' +
      ' AND digest IN (SELECT digest FROM account_sessions WHERE account_id=? AND digest<>?' +
      ' ORDER BY authenticated_at DESC,rowid DESC LIMIT -1 OFFSET 9)').bind(digest,account.id,digest),
  ]);
  if (!results[0].meta.changes) {
    if (account.owner) {
      await db.prepare(`INSERT INTO access_events(at,event,path,ip) SELECT unixepoch(),'owner_device_denied','/owner-device',?
        WHERE EXISTS(SELECT 1 FROM owner_device_policy WHERE mode='enforced')`).bind(ip).run();
    } else {
      // Queue a new request only after proving possession and user verification.
      // A losing concurrent login must leave the winning session untouched.
      const renewed = await db.prepare(`UPDATE account_requests SET status='pending',decided_at=NULL,
        created_at=unixepoch(),expires_at=unixepoch()+?,counter=?,policy_revision=?
        WHERE id=? AND counter=? AND status='active'
        AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=?)
        AND EXISTS(SELECT 1 FROM guest_login_policy WHERE enabled=1)
        AND (SELECT grant_id FROM guest_grants WHERE account_id=?) IS ?
        AND NOT EXISTS(SELECT 1 FROM guest_grants WHERE account_id=? AND used<max_uses
          AND expires_at>unixepoch() AND (starts_at IS NOT NULL OR activate_by>unixepoch()))
        AND NOT EXISTS(SELECT 1 FROM active_browser_sessions WHERE account_id=?)
        AND EXISTS(SELECT 1 FROM account_login_keys k JOIN account_challenges c ON c.challenge=k.challenge
          LEFT JOIN guest_grants g ON g.account_id=account_requests.id
          WHERE k.challenge=? AND c.expires_at>unixepoch() AND (g.grant_id IS NULL OR ${FRESH_GUEST_ATTEMPT}))
        AND (SELECT count(*) FROM account_requests WHERE status='pending' AND expires_at>unixepoch())<500`)
        .bind(REQUEST_AGE,newCounter,revision,account.id,account.counter,account.id,account.id,
          account.grant_id,account.id,account.id,row.challenge).run();
      if (renewed.meta.changes) return null;
    }
    reject(403, 'Sign-in unavailable.');
  }
  return {sessionCookie:cookie(COOKIE, secret, SESSION_AGE)};
}

async function verify(request, env, data, kind, revision, portal) {
  const origin = new URL(request.url).origin;
  const challenge = readChallenge(data.credential, kind, origin);
  const name = CHALLENGE_COOKIE + challenge;
  const secret = readCookie(request, name);
  if (!secret) reject(403, 'Start a new passkey check.');
  const db = env.LAB_EVENTS;
  const row = await db.prepare('UPDATE account_challenges SET consumed=1 ' +
    'WHERE challenge=? AND cookie_hash=? AND kind=? AND expires_at>unixepoch() AND consumed=0 RETURNING *')
    .bind(challenge, await cookieHash(secret,origin,portal?.preflight), kind).first();
  const cookies = [cookie(name,'',0)];
  if (!row) return reply(403,{error:'Start a new passkey check.'},cookies);
  try {
    if (kind === 'register') return reply(201, await register(db,row,data.credential,revision),cookies);
    const outcome = await login(request,db,row,data.credential,revision,portal);
    if (outcome?.code === 'pending_review') {
      const result = reply(403,outcome,cookies);
      // Separate a verified receipt lookup from a failed sign-in in the security log.
      result.headers.set('X-Lab-Receipt','pending');
      return result;
    }
    if (portal?.preflight) {
      const result = reply(200,{preflight:true},cookies);
      result.headers.set('X-Lab-Preflight','1');
      return result;
    }
    if (!outcome) return reply(403,{code:'renewal_requested',error:'A new session was requested. Wait for owner approval.'},cookies);
    cookies.push(outcome.sessionCookie);
    return reply(200,{status:'active'},cookies);
  } catch (e) {
    if (!(e instanceof Rejection)) throw e;
    return reply(e.status,{error:e.message},cookies);
  }
}

// A cookie locates an unverified binding; possession of it does not authorize private reads.
export async function lookupSessionBinding(request, env, revision) {
  const {origin} = new URL(request.url);
  if (!allowedOrigin(origin)) return null;
  const secret = readCookie(request, COOKIE);
  if (!secret || !revision) return null;
  const scope = origin === OWNER_ORIGIN
    ? "o.account_id IS NOT NULL AND p.mode='enforced' AND EXISTS (SELECT 1 FROM owner_session_context WHERE session_digest=s.digest)"
    : "o.account_id IS NULL OR p.mode='staged'";
  return env.LAB_EVENTS.prepare(`SELECT s.account_id AS id,s.authenticated_at AS authenticatedAt,s.digest AS sessionDigest,
    s.public_key AS publicKey,s.key_id AS keyId,s.challenge_key AS challengeKey FROM active_browser_sessions s
    JOIN account_session_revision v ON v.session_digest=s.digest
    JOIN owner_device_policy p ON p.singleton=1
    LEFT JOIN account_owner o ON o.account_id=s.account_id
    WHERE s.digest=? AND v.policy_revision=? AND (${scope})`)
    .bind(await cookieHash(secret,origin),revision).first();
}

export async function issueSessionChallenge(request,env,revision) {
  try {
    await input(request,256);
    const binding = await lookupSessionBinding(request,env,revision);
    return binding ? reply(200,await sessionChallenge(binding)) : reply(401,{error:'Sign in to continue.'});
  } catch (error) {
    if (error instanceof Rejection) return reply(error.status,{error:error.message});
    throw error;
  }
}

export async function accountApi(request, env, fetcher = fetch, policyRevision, onLogout, onProviderFailure) {
  const url = new URL(request.url);
  if (!allowedOrigin(url.origin) || !url.pathname.startsWith(PREFIX) || !ENDPOINTS.has(url.pathname.slice(PREFIX.length)))
    return reply(404,{error:'Unavailable.'});
  if (request.method !== 'POST') return reply(405,{error:'POST required.'});
  const site = request.headers.get('Sec-Fetch-Site');
  if (request.headers.get('Origin') !== url.origin || (site && site !== 'same-origin'))
    return reply(403,{error:'A same-origin request is required.'});
  const [kind,stage] = url.pathname.slice(PREFIX.length).split('/');
  try {
    if (kind !== 'logout') {
      if (kind === 'register' && url.origin === OWNER_ORIGIN) reject(403, 'Registration unavailable.');
      const portal = url.origin === OWNER_ORIGIN ? await ownerCeremony(request,env) : null;
      const data = await input(request,stage === 'verify' ? 32768 : 4096);
      if (stage === 'options') return await options(request,env,data,kind,fetcher,policyRevision,portal);
      return await verify(request,env,data,kind,policyRevision,portal);
    }
    const binding = await lookupSessionBinding(request,env,policyRevision);
    const proof = binding && await consumeSessionProof(request,env.LAB_EVENTS,binding);
    if (!proof) return reply(401,{error:'Confirm this browser session to sign out.'});
    await input(new Request(request.url,{method:'POST',headers:request.headers,body:proof}),4096);
    // Distinguish an explicit logout from an owner ending or replacing
    // access. The delete trigger records the event in the same transaction.
    const db = env.LAB_EVENTS;
    const [,revoked] = await db.batch([
      db.prepare('UPDATE guest_session_bindings SET signing_out=1 WHERE digest=?').bind(binding.sessionDigest),
      db.prepare('DELETE FROM account_sessions WHERE digest IN' +
        ' (SELECT digest FROM active_browser_sessions WHERE digest=?)').bind(binding.sessionDigest),
    ]);
    if (!revoked.meta.changes) return reply(401,{error:'Sign in to continue.'});
    if (onLogout) {
      // Session revocation has committed. A telemetry outage must not block the browser cookie deletion.
      try { await onLogout(); } catch { console.error('Logout event could not be recorded.'); }
    }
    return reply(204,null,[cookie(COOKIE,'',0)]);
  } catch (e) {
    if (e instanceof TurnstileUnavailable) {
      onProviderFailure?.();
      return reply(503,{error:'Verification temporarily unavailable.'});
    }
    if (e instanceof Rejection) return reply(e.status,{error:e.message});
    return reply(503,{error:'Account service temporarily unavailable.'});
  }
}
