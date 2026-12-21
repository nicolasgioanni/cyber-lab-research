import { isoBase64URL } from '@simplewebauthn/server/helpers';

const encoder = new TextEncoder();
const signingAlgorithm = {name:'ECDSA',namedCurve:'P-256'};
const challengeAge = 60;
const hex = buffer => Array.from(new Uint8Array(buffer), n => n.toString(16).padStart(2,'0')).join('');
const raw64 = value => Uint8Array.from(atob(value),c => c.charCodeAt(0));

export async function browserKeyId(publicKey) {
  if (typeof publicKey !== 'string' || !/^[A-Za-z0-9+/]{87}=$/.test(publicKey)) return null;
  try {
    const raw = raw64(publicKey);
    if (raw.length !== 65 || raw[0] !== 4 || btoa(String.fromCharCode(...raw)) !== publicKey) return null;
    await crypto.subtle.importKey('raw',raw,signingAlgorithm,false,['verify']);
    return hex(await crypto.subtle.digest('SHA-256',raw));
  } catch { return null; }
}

function macKey(binding) {
  return crypto.subtle.importKey('raw',isoBase64URL.toBuffer(binding.challengeKey),
    {name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}

// Each session has an independent random MAC key. Issuing challenges is read-only.
// Only a caller with a valid browser signature can reserve a nonce in D1.
export async function sessionChallenge(binding) {
  const expiry = Math.floor(Date.now()/1000) + challengeAge;
  const salt = isoBase64URL.fromBuffer(crypto.getRandomValues(new Uint8Array(32)));
  const prefix = expiry + '.' + salt;
  const tag = await crypto.subtle.sign('HMAC',await macKey(binding),encoder.encode(prefix));
  return {keyId:binding.keyId,nonce:prefix + '.' + isoBase64URL.fromBuffer(new Uint8Array(tag))};
}

async function requestBody(request) {
  if (!request.body) return new Uint8Array();
  const limit = 32768;
  if (Number(request.headers.get('Content-Length')) > limit) return null;
  const reader = request.body.getReader(), chunks = [];
  let size = 0;
  for (;;) {
    const {done,value} = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) { await reader.cancel(); return null; }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk,offset); offset += chunk.byteLength; }
  return body;
}

// Returns the authenticated body bytes for the handler. Never let a parsed body,
// normalized query or a different request method substitute for the signed bytes.
export async function consumeSessionProof(request, db, binding, visitRevision) {
  const nonce = request.headers.get('X-Lab-Nonce') || '';
  const signature = request.headers.get('X-Lab-Signature') || '';
  const fields = /^(\d{10})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/.exec(nonce);
  if (!fields || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return null;
  const expiry = Number(fields[1]);
  const now = Math.floor(Date.now()/1000);
  if (expiry <= now || expiry > now + challengeAge) return null;
  const tag = isoBase64URL.toBuffer(fields[3]);
  // Reject alternative base64 spellings before using the nonce as its replay identifier.
  if (isoBase64URL.fromBuffer(tag) !== fields[3] ||
      !await crypto.subtle.verify('HMAC',await macKey(binding),tag,encoder.encode(fields[1] + '.' + fields[2]))) return null;
  const body = await requestBody(request);
  if (body === null) return null;
  const bodyDigest = hex(await crypto.subtle.digest('SHA-256',body));
  const message = JSON.stringify([visitRevision === undefined ? 'lab-session-v1' : 'lab-visit-v1',nonce,request.method,request.url,bodyDigest]);
  const key = await crypto.subtle.importKey('raw',raw64(binding.publicKey),signingAlgorithm,false,['verify']);
  if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,raw64(signature),encoder.encode(message))) return null;
  if (visitRevision !== undefined) {
    if (!visitRevision) return null;
    const result = await db.prepare(`INSERT OR IGNORE INTO visit_used_proofs(grant_digest,nonce,expires_at)
      SELECT v.grant_digest,?,? FROM visit_bindings v
      JOIN admission_grants g ON v.grant_digest=g.digest
      JOIN admission_proofs p ON p.grant_digest=g.digest
      WHERE g.digest=? AND p.key_id=? AND v.revision=?
        AND g.stage='accepted' AND g.expires>unixepoch() AND ?>unixepoch()`)
      .bind(nonce,expiry,binding.sessionDigest,binding.keyId,visitRevision,expiry).run();
    return result.meta.changes === 1 ? body : null;
  }
  const results = await db.batch([
    db.prepare('DELETE FROM account_used_proofs WHERE session_digest=? AND expires_at<=unixepoch()').bind(binding.sessionDigest),
    db.prepare('INSERT OR IGNORE INTO account_used_proofs(session_digest,nonce,expires_at)' +
      ' SELECT digest,?,? FROM active_browser_sessions WHERE digest=? AND key_id=? AND ?>unixepoch()')
      .bind(nonce,expiry,binding.sessionDigest,binding.keyId,expiry)
  ]);
  return results[1].meta.changes === 1 ? body : null;
}
