// Packaged in the same Worker as the session verifier. The owner is enrolled through D1.
const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const OWNER_SESSION = `SELECT 1 FROM account_owner o
  JOIN account_requests r ON r.id=o.account_id AND r.status='active'
  JOIN account_sessions s ON s.account_id=r.id
  WHERE o.singleton=1 AND o.account_id=? AND s.digest=? AND s.expires_at>?`;
const DECISIONS = new Map([['approve',['pending','active']], ['deny',['pending','denied']],
  ['revoke',['active','revoked']]]);
function reviewJson(data, status = 200) {
  return response(JSON.stringify(data),status,{'Content-Type':'application/json; charset=utf-8','Vary':'Cookie'});
}

async function reviewInput(request) {
  if (!request.body || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let bytes = 0;
  for (;;) {
    const {done,value} = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > 512) { await reader.cancel(); return null; }
    chunks.push(value);
  }
  try {
    const input = JSON.parse(await new Blob(chunks).text());
    return typeof input?.id === 'string' && REQUEST_ID.test(input.id) && DECISIONS.has(input.action) ? input : null;
  } catch { return null; }
}

async function privateRoute(request,env,path,now) {
  const doc = path === '/dashboard' || path === '/review';
  const principal = await LabAccounts.sessionPrincipal(request,env);
  if (!principal) return doc ? redirect('/login') : reviewJson({error:'Sign in to continue.'},401);
  const db = env.LAB_EVENTS;
  const ownerArgs = [principal.id,principal.sessionDigest,now];
  const owner = await db.prepare(OWNER_SESSION).bind(...ownerArgs).first();
  if (path === '/dashboard') {
    const review = owner ? '<a class="lab-title-link" href="/review">Review access requests</a>' : '';
    return documentResponse(DOCUMENTS[path].replace('<!--OWNER_REVIEW_LINK-->',review),request.method,{'Vary':'Cookie'});
  }
  if (!owner) return response('Forbidden',403,{'Vary':'Cookie'});
  if (path === '/review') return documentResponse(DOCUMENTS[path],request.method,{'Vary':'Cookie'});
  if (path === REVIEW_LIST) {
    const params = new URL(request.url).searchParams;
    const status = params.get('status') || 'pending', after = params.get('after') || '';
    if (!['pending','active'].includes(status) || (after && !REQUEST_ID.test(after)))
      return reviewJson({error:'Invalid review filter.'},400);
    if (request.method === 'HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
    const page = await db.prepare(`SELECT id,label,status,created_at FROM account_requests
      WHERE status=? AND (status='active' OR expires_at>?) AND id>? AND id<>?
      AND EXISTS (${OWNER_SESSION}) ORDER BY id LIMIT 51`)
      .bind(status,now,after,principal.id,...ownerArgs).all();
    const items = page.results.slice(0,50);
    return reviewJson({items,after:page.results.length>50 ? items.at(-1).id : null});
  }
  if (now-principal.authenticatedAt >= 600)
    return reviewJson({error:'Sign in again before changing access.',reauthenticate:true},401);
  const input = await reviewInput(request);
  if (!input || input.id === principal.id) return reviewJson({error:'Invalid access decision.'},400);
  const [previous,next] = DECISIONS.get(input.action);
  const receipt = crypto.randomUUID();
  // D1 serializes this batch. A stale screen, logout or a competing decision cannot create an audit-only grant.
  const change = await db.batch([
    db.prepare(`INSERT INTO account_review_log(id,at,actor,target,decision)
      SELECT ?,?,?,id,? FROM account_requests WHERE id=? AND status=? AND (status='active' OR expires_at>?)
      AND EXISTS (${OWNER_SESSION} AND s.authenticated_at>?)`)
      .bind(receipt,now,principal.id,input.action,input.id,previous,now,...ownerArgs,now-600),
    db.prepare(`UPDATE account_requests SET status=? WHERE id=? AND status=?
      AND EXISTS (SELECT 1 FROM account_review_log WHERE id=?)`).bind(next,input.id,previous,receipt),
    db.prepare('DELETE FROM account_review_log WHERE at<=?').bind(now-90*86400)
  ]);
  return change[1].meta.changes === 1 ? reviewJson({status:next}) :
    reviewJson({error:'Access changed or the request expired. Reload the queue.'},409);
}
