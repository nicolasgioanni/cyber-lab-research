// Packaged in the same Worker as the session verifier. The owner is enrolled through D1.
const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// Evaluate deadlines in D1 at the statement that reads or changes the protected data.
const FRESH_OWNER_SIGN_IN = 's.authenticated_at > unixepoch()-600';
const OWNER_SESSION = `SELECT ${FRESH_OWNER_SIGN_IN} AS fresh FROM account_owner o
  JOIN account_requests r ON r.id=o.account_id AND r.status='active'
  JOIN active_browser_sessions s ON s.account_id=r.id
  WHERE o.singleton=1 AND o.account_id=? AND s.digest=?`;
const DECISIONS = new Map([['approve',['pending','active']], ['deny',['pending','denied']],
  ['revoke',['active','revoked']], ['end',['active','active']], ['replace',['active','active']]]);
function reviewJson(data, status = 200) {
  return response(JSON.stringify(data),status,{'Content-Type':'application/json; charset=utf-8','Vary':'Cookie'});
}
async function securitySummary(db,ownerArgs) {
  // Keep the chart and the existing summary on the same owner-guarded snapshot.
  // Each rolling hour is (start, start+3600]. A sampled minute can overlap two
  // hours. Legacy final denials have ambiguous causes, so mark their hours as
  // partial without changing the existing 15-minute investigation rule.
  const row = await db.prepare(`SELECT unixepoch() AS asOf,
    (WITH RECURSIVE hours(start) AS (
      SELECT unixepoch()-86400 UNION ALL
      SELECT start+3600 FROM hours WHERE start+3600<unixepoch()
    ), hourly AS (
      SELECT h.start, count(CASE WHEN a.event='login_denied' THEN 1 END) AS n,
        count(CASE WHEN a.event='account_denied' THEN 1 END)>0 OR EXISTS(
          SELECT 1 FROM security_samples
          WHERE at>h.start-59 AND at<=h.start+3600 AND route='login'
            AND event IN ('telemetry_unavailable','denial_log_limited')
        ) AS partial
      FROM hours h LEFT JOIN access_events a INDEXED BY access_events_at
        ON a.at>h.start AND a.at<=h.start+3600
        AND a.path='/api/accounts/login/verify' AND a.event IN ('login_denied','account_denied')
      GROUP BY h.start
    ) SELECT json_group_array(json_array(start,n,partial)) FROM hourly) AS buckets,
    (SELECT at FROM access_events WHERE id=(SELECT min(id) FROM access_events)
      AND id>1 AND (SELECT max(id) FROM access_events)-id>=24999) AS retainedFrom,
    (SELECT count(*) FROM (
      SELECT ip FROM access_events
      WHERE at>unixepoch()-900 AND path='/api/accounts/login/verify'
      AND event IN ('login_denied','account_denied') AND ip IS NOT NULL AND ip<>''
      GROUP BY ip HAVING count(*)>=5
    )) AS repeatedSignInSources,
    (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_confirmation_failed') AS failedOwnerConfirmations,
    ((SELECT count(*) FROM account_decisions WHERE at>unixepoch()-86400) +
     (SELECT count(*) FROM guest_review_log WHERE at>unixepoch()-86400 AND decision IN ('replace','end')) +
     (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_role_changed')) AS permissionChanges,
    (SELECT count(*) FROM access_events WHERE at>unixepoch()-86400 AND event='owner_queue_read') AS queueReads,
    (SELECT count(*) FROM security_samples WHERE at>unixepoch()-86400 AND event IN
      ('limiter_unavailable','provider_unavailable','service_unavailable')) AS serviceFailureSamples,
    (SELECT count(*) FROM security_samples WHERE at>unixepoch()-86400 AND event='rate_limited') AS rateLimitSamples,
    (SELECT last_success FROM retention_health WHERE singleton=1) AS lastCleanup
    WHERE EXISTS (${OWNER_SESSION})`).bind(...ownerArgs).first();
  if (!row) return reviewJson({error:'Sign in to continue.'},401);
  const cleanupStatus = row.lastCleanup === null ? 'unknown' : row.asOf-row.lastCleanup >= 7200 ? 'stale' : 'current';
  // The 25,000-ID limit spans all routes. Hours before the oldest retained
  // event can be truncated even though they are younger than seven days.
  const {buckets,retainedFrom,...summary} = row;
  const hourlyDenials = JSON.parse(buckets).map(([start,count,partial]) => ({
    start,count,partial:Boolean(partial) || (retainedFrom !== null && start<retainedFrom)
  })).sort((a,b)=>a.start-b.start);
  return reviewJson({...summary,cleanupStatus,hourlyDenials});
}

function reviewInput(request, bytes, maxBytes) {
  if (!bytes.length || bytes.length > maxBytes || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) return null;
  try {
    const input = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    return typeof input?.id === 'string' && REQUEST_ID.test(input.id) && DECISIONS.has(input.action) ? input : null;
  } catch { return null; }
}

function sessionEnded() {
  return reviewJson({error:'Sign in to continue.'},401);
}

async function registerActivity(request,db,binding,body) {
  if (body.length > 256 || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '') ||
      !/^\s*\{\s*\}\s*$/.test(new TextDecoder().decode(body))) return reviewJson({error:'Invalid activity request.'},400);
  // The signature has won single-use consumption. Check both deadlines again
  // at the write itself, so a late activity cannot revive a locked session.
  const values = [binding.sessionDigest,binding.keyId];
  const update = await db.prepare(`INSERT INTO account_session_activity(session_digest,last_active_at)
    SELECT digest,unixepoch() FROM active_browser_sessions WHERE digest=? AND key_id=?
    ON CONFLICT(session_digest) DO UPDATE SET last_active_at=max(last_active_at,excluded.last_active_at)`)
    .bind(...values).run();
  if (!update.meta.changes) return sessionEnded();
  const state = await db.prepare('SELECT remaining FROM active_browser_sessions WHERE digest=? AND key_id=?')
    .bind(...values).first();
  return state ? response(null,204,{'X-Lab-Idle-Remaining':String(state.remaining)}) : sessionEnded();
}

async function privateRoute(request,env,path) {
  const doc = path === '/dashboard' || path === '/review';
  const bareDocument = doc && !request.headers.has('X-Lab-Nonce') && !request.headers.has('X-Lab-Signature');
  const principal = await LabAccounts.lookupSessionBinding(request,env,POLICY_REVISION);
  if (!principal) {
    if (!doc && path !== SESSION_ACTIVITY && request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return bareDocument ? redirect(path === '/review' ? '/login#review' : '/login') : sessionEnded();
  }
  const db = env.LAB_EVENTS;
  if (bareDocument && request.method === 'GET') {
    return documentResponse(DOCUMENTS['/private-shell'],request.method,{'Vary':'Cookie, X-Lab-Nonce, X-Lab-Signature'});
  }
  const verifiedBody = await LabAccounts.consumeSessionProof(request,db,principal);
  if (!verifiedBody) {
    if (path !== SESSION_ACTIVITY && request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return reviewJson({error:'Confirm this browser session to continue.'},401);
  }
  if (!await LabAccounts.checkOwnerDevice(request,db,principal)) return sessionEnded();
  if (path === SESSION_ACTIVITY) return registerActivity(request,db,principal,verifiedBody);
  const ownerArgs = [principal.id,principal.sessionDigest];
  const session = await db.prepare(`SELECT s.remaining,${FRESH_OWNER_SIGN_IN} AS fresh,
    EXISTS(SELECT 1 FROM account_owner o WHERE o.singleton=1 AND o.account_id=s.account_id) AS owner,
    g.max_uses-g.used AS signInsLeft,g.expires_at AS grantEnd
    FROM active_browser_sessions s LEFT JOIN guest_grants g ON g.account_id=s.account_id
    WHERE s.account_id=? AND s.digest=?`).bind(...ownerArgs).first();
  if (!session) return sessionEnded();
  const viewHeaders = {'Vary':'Cookie, X-Lab-Nonce, X-Lab-Signature','X-Lab-View':'verified',
    'X-Lab-Idle-Remaining':String(session.remaining)};
  if (path === '/dashboard') {
    const review = session.owner ? '<a class="lab-title-link" href="/review">Review access requests</a>' : '';
    const left = session.signInsLeft;
    const summary = session.owner ? '' : left === 0 ? 'This is your last approved session.' :
      `${left} more sign-in${left===1?'':'s'} available until ${new Date(session.grantEnd*1000).toISOString().slice(0,16).replace('T',' ')} UTC.`;
    const allowance = !summary ? '' : `<p class="page-description">${summary} Home keeps this session open.
      Signing out or leaving the dashboard idle for five minutes ends it.</p>`;
    return documentResponse(DOCUMENTS[path].replace('<!--OWNER_REVIEW_LINK-->',review)
      .replace('<!--GUEST_ALLOWANCE-->',allowance),request.method,viewHeaders);
  }
  if (!session.owner) {
    if (request.method !== 'HEAD') await sampleSecurity(env,'private_access_denied',path);
    return response('Forbidden',403,{'Vary':'Cookie'});
  }
  if (path === '/review') return documentResponse(DOCUMENTS[path],request.method,viewHeaders);
  if (path === '/api/review/monitor') return ownerMonitor(request,env,ownerArgs);
  if (path === '/api/review/device-check') {
    if (new URL(request.url).search) return reviewJson({error:'Invalid diagnostic request.'},400);
    if (request.method === 'HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
    return ownerDeviceCheck(request,db,ownerArgs);
  }
  if (path === REVOKE_DEVICE) {
    const result = await revokeOwnerDevice(request,db,ownerArgs,session,verifiedBody);
    if (result.status >= 400 && result.status < 500)
      await recordAccountEvent(db,request,'owner_confirmation_failed',path,Math.floor(Date.now()/1000));
    return result;
  }
  if (path === REVIEW_SUMMARY) {
    if (new URL(request.url).search) return reviewJson({error:'Invalid summary request.'},400);
    if (request.method === 'HEAD') return response(null,200,{'Vary':'Cookie','Content-Type':'application/json'});
    return securitySummary(db,ownerArgs);
  }
  if (path === REVIEW_LIST) {
    const result = await guestList(request,db,ownerArgs);
    if (request.method==='GET' && result.ok)
      await recordAccountEvent(db,request,'owner_queue_read',path,Math.floor(Date.now()/1000));
    return result;
  }
  const result = await ownerDecision(request,db,path,principal,session,ownerArgs,verifiedBody);
  if (path === REVIEW_DECISION && result.status >= 400 && result.status < 500) {
    await recordAccountEvent(db,request,'owner_confirmation_failed',path,Math.floor(Date.now()/1000));
  }
  return result;
}

// The browser receives a fingerprint, never a session digest or credential.
// Compare the full snapshot again inside the approval transaction. An old
// confirmation must not end a different session or replace a newer grant.
const GUEST_STATE = `SELECT r.id,r.label,r.status,r.created_at,r.expires_at AS request_end,
    g.mode,g.starts_at,g.activate_by,g.duration_seconds,g.expires_at,g.max_uses,g.used,
    s.authenticated_at,s.valid_until,
    json_array(r.id,r.status,r.created_at,r.expires_at,g.grant_id,g.used,s.digest,
      (SELECT id FROM guest_review_log WHERE target=r.id ORDER BY at DESC,rowid DESC LIMIT 1)) AS snapshot
  FROM account_requests r
  LEFT JOIN guest_grants g ON g.account_id=r.id
  LEFT JOIN (SELECT live.* FROM active_browser_sessions live
    JOIN account_session_revision rev ON rev.session_digest=live.digest
    WHERE rev.policy_revision=?) s ON s.account_id=r.id
  WHERE NOT EXISTS (SELECT 1 FROM account_owner WHERE account_id=r.id)`;

async function guestItem(row) {
  const {id,label,status,created_at} = row;
  const grant = row.mode ? {mode:row.mode,startAt:row.mode==='scheduled' ? row.starts_at : null,
    activateBy:row.activate_by,duration:row.duration_seconds,expiresAt:row.expires_at,
    activatedAt:row.starts_at,limit:row.max_uses,remaining:row.max_uses-row.used} : null;
  const session = row.authenticated_at ? {startedAt:row.authenticated_at,validUntil:row.valid_until} : null;
  return {id,label,status,created_at,grant,session,version:await digest(text.encode(row.snapshot))};
}

async function guestHistory(db,args,id) {
  // Include old receipts without inferring account identities from connection logs.
  const result = await db.prepare(`SELECT unixepoch() as asOf,
    (SELECT installed_at FROM guest_access_v3 WHERE singleton=1) AS trackedSince,h.* FROM (${OWNER_SESSION}) owner
    LEFT JOIN (
      SELECT at,decision AS event,terms FROM guest_review_log WHERE target=? AND at>unixepoch()-7776000
      UNION ALL SELECT at,decision,NULL FROM account_review_log WHERE target=? AND at>unixepoch()-7776000
      UNION ALL SELECT at,event,NULL FROM guest_session_events WHERE account_id=? AND at>unixepoch()-604800
      UNION ALL SELECT valid_until,event,NULL FROM guest_session_deadlines
        WHERE account_id=? AND valid_until<=unixepoch() AND valid_until>unixepoch()-604800
    ) h ON 1=1
    WHERE NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=?)
    ORDER BY at DESC LIMIT 101`).bind(...args,id,id,id,id,id).all();
  if (!result.results.length) return sessionEnded();
  const events=result.results.filter(row=>row.event).slice(0,100).map(({at,event,terms})=>{
    const grant=terms && JSON.parse(terms);
    const detail=grant ? [grant.mode,grant.limit+' sign-in'+(grant.limit===1?'':'s'),
      grant.startAt ? 'starts '+new Date(grant.startAt*1000).toISOString() : '',
      grant.activateBy ? 'activate by '+new Date(grant.activateBy*1000).toISOString() : '',
      grant.duration ? grant.duration/60+' min' : 'expires '+new Date(grant.expiresAt*1000).toISOString()
    ].filter(Boolean).join(' · ') : '';
    return {at,event,calculated:event.endsWith('_expiry'),detail};
  });
  const {asOf,trackedSince}=result.results[0];
  return reviewJson({asOf,trackedSince,events,more:result.results.length>100});
}

async function guestList(request,db,ownerArgs) {
  const params=new URL(request.url).searchParams;
  const history=params.get('history');
  const status=params.get('status') ?? 'pending', after=params.get('after') ?? '';
  if (history!==null ? params.size!==1 || !REQUEST_ID.test(history) :
      [...params.keys()].some(k=>!['status','after'].includes(k) || params.getAll(k).length!==1) ||
      !['pending','active','denied','revoked'].includes(status) || (after && !REQUEST_ID.test(after)))
    return reviewJson({error:'Invalid review filter.'},400);
  if (request.method==='HEAD') return response(null,200,{'Vary':'Cookie'});
  if (history) return guestHistory(db,ownerArgs,history);
  // A valid owner and empty queue yields one null row. Expiry returns no rows.
  const {results}=await db.prepare(`SELECT a.*,unixepoch() AS asOf
    FROM (${OWNER_SESSION}) owner LEFT JOIN (
      SELECT * FROM (${GUEST_STATE}) WHERE status=? AND (status<>'pending' OR request_end>unixepoch())
        AND id>? ORDER BY id LIMIT 51
    ) a ON 1=1 ORDER BY a.id`).bind(...ownerArgs,POLICY_REVISION,status,after).all();
  if (!results.length) return sessionEnded();
  const items=results[0].id ? await Promise.all(results.slice(0,50).map(guestItem)) : [];
  return reviewJson({asOf:results[0].asOf,items,after:results.length>50 ? items.at(-1).id : null});
}

// Normalize times once for comparison with the terms saved at challenge issuance.
// A late first sign-in may shorten the requested duration, never the hard stop.
function reviewTerms(input) {
  const g=input.grant;
  if (!['approve','replace'].includes(input.action)) return g===undefined ? 'null' : null;
  if (!g || !['immediate','scheduled','first'].includes(g.mode) ||
      Object.keys(g).some(k=>!['mode','startAt','activateBy','duration','expiresAt','limit'].includes(k))) return null;
  const {mode,startAt,activateBy,duration,expiresAt,limit}=g;
  if (!Number.isSafeInteger(limit) || limit<1 || limit>20) return null;
  const stamp=n=>Number.isSafeInteger(n) && n>0 && n<1e11;
  if (mode==='scheduled' ? !stamp(startAt) : startAt!==null) return null;
  if (mode==='first' ? !stamp(activateBy) : activateBy!==null) return null;
  if (duration===null ? !stamp(expiresAt) : expiresAt!==null || !Number.isSafeInteger(duration) ||
      duration<60 || duration>WEEK) return null;
  if (expiresAt && expiresAt<=(startAt ?? activateBy ?? 0)) return null;
  return JSON.stringify({mode,startAt,activateBy,duration,expiresAt,limit});
}

async function ownerDecision(request,db,path,principal,owner,ownerArgs,verifiedBody) {
  const reauthenticate=()=>reviewJson({error:'Sign in again before changing access.',reauthenticate:true},401);
  const stale=()=>reviewJson({error:'The request, session or deadline changed. Refresh and review it again.'},409);
  if (!owner.fresh) return reauthenticate();
  const issuing=path===REVIEW_OPTIONS;
  const input=reviewInput(request,verifiedBody,issuing ? 1024 : 32768);
  if (!input || input.id===principal.id || typeof input.version!=='string' || !/^[a-f0-9]{64}$/.test(input.version))
    return reviewJson({error:'Refresh the guest list before changing access.'},400);
  const {id,action,version,challenge,credential}=input;
  if (!issuing && (typeof challenge!=='string' || !/^[A-Za-z0-9_-]{43}$/.test(challenge) || !credential))
    return reviewJson({error:'Confirm this decision with your passkey.'},400);
  const [previous,next]=DECISIONS.get(action);
  const terms=reviewTerms(input);
  if (!terms) return reviewJson({error:'Choose valid start, expiry and sign-in limits.'},400);
  const g=JSON.parse(terms);
  const eligible=`SELECT snapshot FROM (${GUEST_STATE}) WHERE id=? AND status=?
    AND (status<>'pending' OR request_end>unixepoch()) AND (?<>'end' OR valid_until>unixepoch())
    AND (? IS NULL OR ? > unixepoch()) AND (? IS NULL OR ? <= unixepoch()+604800)
    AND (? IS NULL OR ? < unixepoch()+604800)`;
  const earliest=g?.startAt ?? g?.activateBy ?? g?.expiresAt ?? null;
  const latest=g?.expiresAt ?? null, delayed=g?.startAt ?? g?.activateBy ?? null;
  const filter=[POLICY_REVISION,id,previous,action,earliest,earliest,latest,latest,delayed,delayed];
  const state=await db.prepare(eligible).bind(...filter).first();
  if (!state || await digest(text.encode(state.snapshot))!==version) return stale();
  const account=await db.prepare("SELECT credential_id,user_handle,public_key,counter FROM account_requests WHERE id=? AND status='active'")
    .bind(principal.id).first();
  if (!account) return reauthenticate();
  const args=[principal.sessionDigest,principal.id,id,action,state.snapshot,terms];
  if (issuing) {
    const options=await LabAccounts.ownerDecisionOptions(account.credential_id);
    const inserted=await db.batch([
      db.prepare('DELETE FROM guest_review_challenges WHERE expires_at<=unixepoch()'),
      db.prepare(`INSERT INTO guest_review_challenges(challenge,session_digest,actor,target,decision,snapshot,terms,expires_at)
        SELECT ?,?,?,?,?,?,?,unixepoch()+120 WHERE EXISTS (${OWNER_SESSION} AND ${FRESH_OWNER_SIGN_IN})
        AND (${eligible})=? AND (SELECT count(*) FROM guest_review_challenges WHERE session_digest=?)<24
        RETURNING challenge`).bind(options.challenge,...args,...ownerArgs,...filter,state.snapshot,principal.sessionDigest)
    ]);
    if (inserted[1].results[0]?.challenge===options.challenge) return reviewJson(options);
    return (await db.prepare(OWNER_SESSION).bind(...ownerArgs).first())?.fresh ? stale() : reauthenticate();
  }
  const proofArgs=[challenge,...args];
  const proof=`SELECT 1 FROM guest_review_challenges WHERE challenge=? AND session_digest=? AND actor=?
    AND target=? AND decision=? AND snapshot=? AND terms=? AND expires_at>unixepoch()`;
  if (!await db.prepare(proof).bind(...proofArgs).first()) return stale();
  const counter=await LabAccounts.ownerDecisionCounter(account,credential,challenge,ORIGIN);
  if (counter===null) return reviewJson({error:'The passkey did not verify this decision.'},400);
  // Every mutation is conditional on a new receipt in this same D1 transaction.
  // RETURNING identifies that exact write even when triggers update other rows.
  const receipt=crypto.randomUUID();
  const saved='EXISTS (SELECT 1 FROM guest_review_log WHERE id=?)';
  const statements=[db.prepare(`INSERT INTO guest_review_log(id,at,actor,target,decision,terms)
    SELECT ?,unixepoch(),?,?,?,? WHERE EXISTS (${OWNER_SESSION} AND ${FRESH_OWNER_SIGN_IN}
      AND r.credential_id=? AND r.public_key=? AND r.counter=?)
      AND EXISTS (${proof}) AND (${eligible})=? RETURNING id`)
    .bind(receipt,principal.id,id,action,terms,...ownerArgs,account.credential_id,account.public_key,account.counter,
      ...proofArgs,...filter,state.snapshot)];
  if (previous!==next) {
    statements.push(db.prepare(`UPDATE account_requests SET status=? WHERE id=? AND status=? AND ${saved}`)
      .bind(next,id,previous,receipt));
  } else {
    statements.push(db.prepare(`DELETE FROM account_sessions WHERE account_id=? AND ${saved}`).bind(id,receipt));
  }
  if (g) {
    if (action==='replace')
      statements.push(db.prepare(`DELETE FROM guest_grants WHERE account_id=? AND ${saved}`).bind(id,receipt));
    statements.push(db.prepare(`INSERT INTO guest_grants(account_id,grant_id,approved_at,mode,starts_at,activate_by,
        duration_seconds,expires_at,max_uses)
      SELECT target,id,at,?,CASE WHEN ?='first' THEN NULL ELSE coalesce(?,at) END,?,?,
        min(at+604800,coalesce(?,coalesce(?,at)+?)),? FROM guest_review_log WHERE id=?`)
      .bind(g.mode,g.mode,g.startAt,g.activateBy,g.duration ?? WEEK,g.expiresAt,delayed,
        g.duration ?? WEEK,g.limit,receipt));
  }
  statements.push(
    db.prepare(`UPDATE account_requests SET counter=? WHERE id=? AND ${saved}`).bind(counter,principal.id,receipt),
    db.prepare('DELETE FROM guest_review_challenges WHERE challenge=? AND session_digest=?').bind(challenge,principal.sessionDigest));
  const change=await db.batch(statements);
  if (change[0].results[0]?.id===receipt) return reviewJson({status:next});
  return (await db.prepare(OWNER_SESSION).bind(...ownerArgs).first())?.fresh ? stale() : reauthenticate();
}

// Only the owner sees this readiness report. Certification requires a fresh
// login bound to the same enrollment and network. Return no raw identifiers.
async function ownerDeviceCheck(request,db,ownerArgs) {
  const {fingerprint,network} = await LabAccounts.deviceSignals(request);
  // Reading a dashboard never qualifies a device for activation. Only
  // a successful owner-host passkey preflight can set the readiness time.
  const {results} = await db.prepare(`SELECT p.mode,d.slot,
      (d.fingerprint=ctx.fingerprint AND d.fingerprint=? AND ctx.network=?) AS current
    FROM owner_device_policy p LEFT JOIN owner_devices d ON 1
    LEFT JOIN owner_session_context ctx ON ctx.session_digest=?
    WHERE p.singleton=1 AND EXISTS (${OWNER_SESSION}) ORDER BY d.slot`)
    .bind(fingerprint,network,ownerArgs[1],...ownerArgs).all();
  if (!results.length) return sessionEnded();
  return reviewJson({mode:results[0].mode,current:results.find(r=>r.current)?.slot || null,
    signal:fingerprint ? 'verified' : 'unavailable',network:Boolean(network),
    devices:results.map(r=>r.slot).filter(Boolean)});
}

async function revokeOwnerDevice(request,db,ownerArgs,session,body) {
  const invalid = () => reviewJson({error:'Invalid device confirmation.'},400);
  const stale = () => reviewJson({error:'Check your devices and try again.'},409);
  if (!session.fresh) return reviewJson({error:'Sign in again before revoking access.',reauthenticate:true},401);
  if (!body.length || body.length>32768 || !/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || ''))
    return invalid();
  let input;
  try { input = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body)); } catch { return invalid(); }
  if (!['mac','iphone'].includes(input?.slot)) return invalid();
  const [actor,digest] = ownerArgs;
  const allowed = `${OWNER_SESSION} AND ${FRESH_OWNER_SIGN_IN} AND EXISTS (
    SELECT 1 FROM owner_session_context ctx JOIN owner_device_policy p ON p.mode='enforced'
    JOIN owner_devices caller ON caller.fingerprint=ctx.fingerprint
    WHERE ctx.session_digest=s.digest AND caller.slot<>?)`;
  const args = [...ownerArgs,input.slot];
  const key = await db.prepare(`SELECT credential_id,user_handle,public_key,counter FROM account_requests
    WHERE id=? AND EXISTS (${allowed})`).bind(actor,...args).first();
  if (!key) return stale();
  if (!Object.hasOwn(input,'challenge') && !Object.hasOwn(input,'credential')) {
    const options = await LabAccounts.ownerDecisionOptions(key.credential_id);
    const result = await db.batch([
      db.prepare('DELETE FROM owner_revoke_challenges WHERE expires_at<=unixepoch()'),
      db.prepare(`INSERT INTO owner_revoke_challenges(challenge,session_digest,target,expires_at)
        SELECT ?,?,fingerprint,unixepoch()+120 FROM owner_devices WHERE slot=?
        AND EXISTS (${allowed}) AND (SELECT count(*) FROM owner_revoke_challenges WHERE session_digest=?)<8`)
        .bind(options.challenge,digest,input.slot,...args,digest)
    ]);
    return result[1].meta.changes ? reviewJson(options) : stale();
  }
  if (typeof input.challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge) || !input.credential)
    return invalid();
  const counter = await LabAccounts.ownerDecisionCounter(key,input.credential,input.challenge,ORIGIN);
  if (counter === null) return invalid();
  // A successful deletion invalidates pending proofs for that fingerprint
  // and every session bound to it, including in other tabs.
  const result = await db.batch([
    db.prepare(`DELETE FROM owner_devices WHERE slot=?
      AND fingerprint IN (SELECT target FROM owner_revoke_challenges
        WHERE challenge=? AND session_digest=? AND expires_at>unixepoch())
      AND EXISTS (${allowed} AND r.credential_id=? AND r.public_key=? AND r.counter=?)`)
      .bind(input.slot,input.challenge,digest,...args,key.credential_id,key.public_key,key.counter),
    db.prepare('UPDATE account_requests SET counter=? WHERE id=? AND credential_id=? AND counter=?')
      .bind(counter,actor,key.credential_id,key.counter),
  ]);
  return result[0].meta.changes ? reviewJson({revoked:input.slot}) : stale();
}
