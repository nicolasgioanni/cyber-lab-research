// Packaged in the same Worker as the session verifier. The owner is enrolled through D1.
const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// Evaluate deadlines in D1 at the statement that reads or changes the protected data.
const FRESH_OWNER_SIGN_IN = 's.authenticated_at > unixepoch()-600';
const OWNER_SESSION = `SELECT ${FRESH_OWNER_SIGN_IN} AS fresh FROM account_owner o
  JOIN account_requests r ON r.id=o.account_id AND r.status='active'
  JOIN account_sessions s ON s.account_id=r.id
  WHERE o.singleton=1 AND o.account_id=? AND s.digest=? AND s.expires_at>unixepoch()`;
const DECISIONS = new Map([['approve',['pending','active']], ['deny',['pending','denied']],
  ['revoke',['active','revoked']]]);
function reviewJson(data, status = 200) {
  return response(JSON.stringify(data),status,{'Content-Type':'application/json; charset=utf-8','Vary':'Cookie'});
}
async function securitySummary(db,ownerArgs) {
  // Legacy account_denied rows did not distinguish the reason. Only the final
  // login verification path belongs in the rolling sign-in investigation.
  const row = await db.prepare(`SELECT unixepoch() AS asOf,
    (SELECT count(*) FROM (
      SELECT ip FROM access_events
      WHERE at>unixepoch()-900 AND path='/api/accounts/login/verify'
      AND event IN ('login_denied','account_denied') AND ip IS NOT NULL AND ip<>''
      GROUP BY ip HAVING count(*)>=5
    )) AS repeatedSignInSources,
    (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_confirmation_failed') AS failedOwnerConfirmations,
    ((SELECT count(*) FROM account_decisions WHERE at>unixepoch()-86400) +
     (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_role_changed')) AS permissionChanges,
    (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_queue_read') AS queueReads,
    (SELECT count(*) FROM security_samples WHERE at>unixepoch()-86400 AND event IN
      ('limiter_unavailable','provider_unavailable','service_unavailable')) AS serviceFailureSamples,
    (SELECT count(*) FROM security_samples WHERE at>unixepoch()-86400 AND event='rate_limited') AS rateLimitSamples,
    (SELECT last_success FROM retention_health WHERE singleton=1) AS lastCleanup
    WHERE EXISTS (${OWNER_SESSION})`).bind(...ownerArgs).first();
  if (!row) return reviewJson({error:'Sign in to continue.'},401);
  const cleanupStatus = row.lastCleanup === null ? 'unknown' : row.asOf-row.lastCleanup >= 7200 ? 'stale' : 'current';
  return reviewJson({...row,cleanupStatus});
}

function reviewInput(request, bytes, maxBytes) {
  if (!bytes.length || bytes.length > maxBytes || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) return null;
  try {
    const input = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    return typeof input?.id === 'string' && REQUEST_ID.test(input.id) && DECISIONS.has(input.action) ? input : null;
  } catch { return null; }
}

async function privateRoute(request,env,path) {
  const doc = path === '/dashboard' || path === '/review';
  const principal = await LabAccounts.lookupSessionBinding(request,env);
  if (!principal) {
    if (!doc && request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return doc ? redirect('/login') : reviewJson({error:'Sign in to continue.'},401);
  }
  const db = env.LAB_EVENTS;
  if (doc && request.method === 'GET' && !request.headers.has('X-Lab-Nonce') && !request.headers.has('X-Lab-Signature')) {
    return documentResponse(DOCUMENTS['/private-shell'],request.method,{'Vary':'Cookie, X-Lab-Nonce, X-Lab-Signature'});
  }
  const verifiedBody = await LabAccounts.consumeSessionProof(request,db,principal);
  if (!verifiedBody) {
    if (request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return reviewJson({error:'Confirm this browser session to continue.'},401);
  }
  const viewHeaders = {'Vary':'Cookie, X-Lab-Nonce, X-Lab-Signature','X-Lab-View':'verified'};
  const ownerArgs = [principal.id,principal.sessionDigest];
  const owner = await db.prepare(OWNER_SESSION).bind(...ownerArgs).first();
  if (path === '/dashboard') {
    const review = owner ? '<a class="lab-title-link" href="/review">Review access requests</a>' : '';
    return documentResponse(DOCUMENTS[path].replace('<!--OWNER_REVIEW_LINK-->',review),request.method,viewHeaders);
  }
  if (!owner) {
    if (request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return response('Forbidden',403,{'Vary':'Cookie'});
  }
  if (path === '/review') return documentResponse(DOCUMENTS[path],request.method,viewHeaders);
  if (path === REVIEW_SUMMARY) {
    if (new URL(request.url).search) return reviewJson({error:'Invalid summary request.'},400);
    if (request.method === 'HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
    return securitySummary(db,ownerArgs);
  }
  if (path === REVIEW_LIST) {
    const params = new URL(request.url).searchParams;
    const status = params.get('status') || 'pending', after = params.get('after') || '';
    if (!['pending','active'].includes(status) || (after && !REQUEST_ID.test(after)))
      return reviewJson({error:'Invalid review filter.'},400);
    if (request.method === 'HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
    const page = await db.prepare(`SELECT id,label,status,created_at FROM account_requests
      WHERE status=? AND (status='active' OR expires_at>unixepoch()) AND id>? AND id<>?
      AND EXISTS (${OWNER_SESSION}) ORDER BY id LIMIT 51`)
      .bind(status,after,principal.id,...ownerArgs).all();
    const items = page.results.slice(0,50);
    await recordAccountEvent(db,request,'owner_queue_read',path,Math.floor(Date.now()/1000));
    return reviewJson({items,after:page.results.length>50 ? items.at(-1).id : null});
  }
  const result = await ownerDecision(request,db,path,principal,owner,ownerArgs,verifiedBody);
  if (path === REVIEW_DECISION && result.status >= 400 && result.status < 500) {
    await recordAccountEvent(db,request,'owner_confirmation_failed',path,Math.floor(Date.now()/1000));
  }
  return result;
}

async function ownerDecision(request,db,path,principal,owner,ownerArgs,verifiedBody) {
  const reauthenticate = () => reviewJson({error:'Sign in again before changing access.',reauthenticate:true},401);
  if (!owner.fresh) return reauthenticate();
  const issuing = path === REVIEW_OPTIONS;
  const input = reviewInput(request,verifiedBody, issuing ? 512 : 32768);
  if (!input || input.id === principal.id) return reviewJson({error:'Invalid access decision.'},400);
  const [previous,next] = DECISIONS.get(input.action);
  const account = await db.prepare("SELECT credential_id,user_handle,public_key,counter FROM account_requests WHERE id=? AND status='active'")
    .bind(principal.id).first();
  if (!account) return reauthenticate();
  const args = [principal.sessionDigest,principal.id,input.id,input.action];
  if (issuing) {
    const options = await LabAccounts.ownerDecisionOptions(account.credential_id);
    const inserted = await db.batch([
      db.prepare('DELETE FROM account_review_challenges WHERE expires_at<=unixepoch()'),
      db.prepare(`INSERT INTO account_review_challenges(challenge,session_digest,actor,target,decision,expires_at)
        SELECT ?,?,?,?,?,unixepoch()+120 WHERE EXISTS (${OWNER_SESSION} AND ${FRESH_OWNER_SIGN_IN})
        AND EXISTS (SELECT 1 FROM account_requests WHERE id=? AND status=? AND (status='active' OR expires_at>unixepoch()))
        AND (SELECT COUNT(*) FROM account_review_challenges WHERE session_digest=?)<24`)
        .bind(options.challenge,...args,...ownerArgs,input.id,previous,principal.sessionDigest)
    ]);
    if (inserted[1].meta.changes === 1) return reviewJson(options);
    return reviewJson({error:'Refresh the queue or wait for unfinished confirmations to expire.'},409);
  }

  if (typeof input.challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge) || !input.credential)
    return reviewJson({error:'Confirm this decision with your passkey.'},400);
  const proofArgs = [input.challenge,...args];
  const proofSelect = 'SELECT 1 FROM account_review_challenges WHERE challenge=? AND session_digest=? AND actor=? AND target=? AND decision=? AND expires_at>unixepoch()';
  const stale = () => reviewJson({error:'This confirmation expired or the request changed. Review the request again.'},409);
  if (!await db.prepare(proofSelect).bind(...proofArgs).first()) return stale();
  const newCounter = await LabAccounts.ownerDecisionCounter(account,input.credential,input.challenge);
  if (newCounter === null) return reviewJson({error:'The passkey did not verify this decision.'},400);
  const receipt = crypto.randomUUID();
  // A unique audit receipt authorizes the related updates in this single D1 transaction.
  // Recheck session, target, owner key, signature counter and unused proof at write time.
  const change = await db.batch([
    db.prepare(`INSERT INTO account_review_log(id,at,actor,target,decision)
      SELECT ?,unixepoch(),?,id,? FROM account_requests WHERE id=? AND status=? AND (status='active' OR expires_at>unixepoch())
      AND EXISTS (${OWNER_SESSION} AND ${FRESH_OWNER_SIGN_IN} AND r.credential_id=? AND r.public_key=? AND r.counter=?)
      AND EXISTS (${proofSelect})`)
      .bind(receipt,principal.id,input.action,input.id,previous,...ownerArgs,
        account.credential_id,account.public_key,account.counter,...proofArgs),
    db.prepare(`UPDATE account_requests SET status=? WHERE id=? AND status=?
      AND EXISTS (SELECT 1 FROM account_review_log WHERE id=?)`).bind(next,input.id,previous,receipt),
    db.prepare('UPDATE account_requests SET counter=? WHERE id=? AND EXISTS (SELECT 1 FROM account_review_log WHERE id=?)')
      .bind(newCounter,principal.id,receipt),
    db.prepare('DELETE FROM account_review_challenges WHERE challenge=? AND session_digest=? AND actor=? AND target=? AND decision=?')
      .bind(...proofArgs),
    db.prepare('DELETE FROM account_review_log WHERE at<=unixepoch()-90*86400')
  ]);
  if (change[1].meta.changes === 1) return reviewJson({status:next});
  const current = await db.prepare(OWNER_SESSION).bind(...ownerArgs).first();
  if (!current?.fresh) return reauthenticate();
  return reviewJson({error:'Access changed or the request expired. Reload the queue.'},409);
}
