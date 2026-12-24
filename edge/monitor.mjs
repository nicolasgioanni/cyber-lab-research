// Included in the Pages Worker. The caller checks owner session and device proof
// around labAlerts. The feed deliberately has a different, read-only identity.
async function labAlerts(env) {
  const db = env.LAB_EVENTS;
  const {results:alerts} = await db.prepare(
    "SELECT event,severity,at,count FROM monitor_signals ORDER BY severity,at DESC,event").all();
  const {results:recovered} = await db.prepare(
    "SELECT event,resolved AS at FROM monitor_incidents WHERE resolved>unixepoch()-86400 ORDER BY resolved DESC").all();
  const state = await db.prepare('SELECT *,unixepoch() AS now FROM monitor_delivery WHERE singleton=1').first();
  const delivery = !state ? 'unconfigured' : state.now-state.checked_at>=900 ? 'stale' :
    !state.configured ? 'unconfigured' : state.last_failure && (state.last_sent||0)<=state.last_failure ? 'failed' :
    !state.last_sent ? 'unknown' : state.last_failure>state.now-86400 ? 'recovered' : 'healthy';
  return {alerts,recovered,delivery,lastCheck:state?.checked_at ?? null};
}

const monitorEvents = {
  verification_opened:'observed', notice:'observed', accepted:'allowed', declined:'denied',
  request_denied:'denied', bot_denied:'denied', admission_reused:'allowed', admission_expired:'denied',
  admission_denied:'denied', login_started:'observed', login_input_rejected:'denied', login_start_denied:'denied',
  login_denied:'denied', signed_in:'allowed', signed_out:'observed', account_denied:'denied',
  registration_started:'observed', registration_start_denied:'denied', registration_requested:'observed',
  registration_denied:'denied', registration_receipt:'observed', owner_queue_read:'allowed', private_access_denied:'denied',
  owner_role_changed:'changed', owner_confirmation_failed:'failed', owner_device_enrolled:'changed', owner_device_checked:'observed',
  owner_device_revoked:'changed', owner_network_changed:'changed', owner_device_policy_changed:'changed',
  owner_device_denied:'denied', rate_limited:'denied', service_unavailable:'failed',
  denial_log_limited:'failed', visit_unavailable:'failed', telemetry_unavailable:'failed',
  limiter_unavailable:'failed', provider_unavailable:'failed'
};
function monitorRoute(path) {
  if (['review','dashboard','login','signup','session','admission','owner'].includes(path)) return path;
  if (path === 'register' || path === '/signup' || path.startsWith('/api/accounts/register/')) return 'signup';
  if (path === '/login' || path.startsWith('/api/accounts/login/')) return 'login';
  if (path === '/verify' || path.startsWith('/access/')) return 'admission';
  if (path === '/owner-role' || path === '/owner-device') return 'owner';
  if (path === '/review' || path.startsWith('/api/review/')) return 'review';
  if (path === '/dashboard') return 'dashboard';
  if (path === '/api/accounts/logout' || path === 'logout' || path.startsWith('/api/session/')) return 'session';
  return 'site';
}
function monitorIP(ip) {
  if (!ip || !/^[a-fA-F0-9:.]{2,45}$/.test(ip)) return null;
  try {
    const v6 = ip.includes(':');
    const url = new URL(v6 ? 'https://['+ip+']' : 'https://'+ip);
    return v6 || (/^[0-9.]+$/.test(ip) && url.hostname === ip) ? ip : null;
  } catch { return null; }
}
function monitorEvent(row) {
  const event = Object.hasOwn(monitorEvents,row.event) ? row.event : 'unknown';
  const outcome = row.sample ? 'sampled' : monitorEvents[event] || 'observed';
  const severity = event.startsWith('owner_') && (outcome==='changed' || outcome==='denied') ? 'critical' :
    ['denied','failed'].includes(monitorEvents[event]) || event==='unknown' ? 'warning' : 'info';
  return {id:row.id,at:row.at,event,route:monitorRoute(row.path),outcome,severity,
    ip:monitorIP(row.ip),country:/^[A-Z]{2}$/.test(row.country) ? row.country : null,
    revision:/^[a-f0-9]{16}$/.test(row.revision) ? row.revision : null};
}

async function labFeed(request,env) {
  const deny = () => response('Forbidden',403);
  const url = new URL(request.url);
  const params = /^\?after=(0|[1-9][0-9]{0,15})$/.exec(url.search);
  const token = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.get('Authorization') || '');
  if (env.LAB_SOC_FEED !== 'live' || !env.LAB_SOC_TOKEN_SHA256 ||
      url.origin !== ORIGIN || url.pathname !== '/api/soc/events' || request.method!=='GET' ||
      request.headers.has('Origin') || request.headers.has('Cookie') || !token ||
      !params || !Number.isSafeInteger(Number(params[1]))) return deny();
  const hash = await digest(text.encode(token[1]));
  if (hash !== env.LAB_SOC_TOKEN_SHA256) return deny();
  const after = Number(params[1]);
  // Authorize in the same read as the page, including when there are no events.
  // The digest can be withdrawn in D1 without waiting for a Pages deployment.
  const {results} = await env.LAB_EVENTS.prepare(`
    SELECT grant_row.high,batch.* FROM (
      SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='monitor_stream'),0) AS high
      FROM monitor_collector WHERE singleton=1 AND expires_at>unixepoch() AND token_hash=?
    ) grant_row LEFT JOIN (
      SELECT s.id,coalesce(a.at,t.at) AS at,coalesce(a.event,t.event) AS event,
        coalesce(a.path,t.route) AS path,s.sample_at IS NOT NULL AS sample,
        a.ip,a.country,a.policy_revision AS revision
      FROM monitor_stream s
      LEFT JOIN access_events a ON a.id=s.detail
      LEFT JOIN security_samples t ON t.at=s.sample_at AND t.event=s.sample_event AND t.route=s.sample_route
      WHERE s.id>? AND coalesce(a.at,t.at)>unixepoch()-604800 AND coalesce(a.at,t.at)<=unixepoch()
      ORDER BY s.id LIMIT 101
    ) batch ON 1=1 ORDER BY batch.id`).bind(hash,after).all();
  if (!results.length) return deny();
  const high = results[0].high;
  if (after>high) return response('Invalid collector cursor',409);
  const events = results[0].id === null ? [] : results.slice(0,100).map(monitorEvent);
  const next = events.at(-1)?.id ?? high;
  return response(JSON.stringify({events,next,gap:next-after!==events.length,more:next<high}),200,
    {'Content-Type':'application/json; charset=utf-8','Vary':'Authorization'});
}
