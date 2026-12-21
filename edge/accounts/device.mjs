// Trust the edge's TLS result, never a fingerprint, slot or certificate supplied
// in a browser header. This adapter remains staged pending physical device tests.
export async function deviceSignals(request) {
  const tls = request.cf?.tlsClientAuth;
  const fingerprint = typeof tls?.certFingerprintSHA256 === 'string' ? tls.certFingerprintSHA256.toLowerCase() : '';
  const verified = tls?.certPresented === '1' && tls.certVerified === 'SUCCESS' &&
    tls.certRevoked === '0' && /^[a-f0-9]{64}$/.test(fingerprint);
  let host = null;
  const ip = request.headers.get('CF-Connecting-IP') || '';
  if (!request.headers.has('CF-Worker') && /^[a-f0-9.:]{2,45}$/i.test(ip)) {
    try {
      if (ip.includes(':')) host = new URL('https://[' + ip + ']/').hostname;
      else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip) && new URL('https://' + ip).hostname === ip) host = ip;
    } catch { /* A missing or malformed address cannot attest a network. */ }
  }
  const network = host && await crypto.subtle.digest('SHA-256',new TextEncoder().encode(host));
  return {fingerprint:verified && host ? fingerprint : null,ip:host ? ip : null,
    network:network ? btoa(String.fromCharCode(...new Uint8Array(network))) : null};
}

// Call only after verifying the browser signature. A copied cookie or forged
// header must never let someone lock out the owner or generate a change alert.
export async function checkOwnerDevice(request, db, binding) {
  const id = binding.sessionDigest;
  const row = await db.prepare(`SELECT p.mode, o.account_id AS owner, d.fingerprint, ctx.network
    FROM active_browser_sessions s JOIN owner_device_policy p ON p.singleton=1
    LEFT JOIN account_owner o ON o.account_id=s.account_id
    LEFT JOIN owner_session_context ctx ON ctx.session_digest=s.digest
    LEFT JOIN owner_devices d ON d.fingerprint=ctx.fingerprint
    WHERE s.digest=?`).bind(id).first();
  if (!row) return false;
  if (!row.owner || row.mode === 'staged') return true;
  const now = await deviceSignals(request);
  const known = now.fingerprint && row.fingerprint === now.fingerprint;
  if (known && row.network === now.network && row.mode === 'enforced') return true;
  const event = known ? 'owner_network_changed' : 'owner_device_denied';
  // Event and revocation are atomic. Two tabs produce at most one alert.
  const changes = [
    db.prepare(`INSERT INTO access_events(at,event,path,ip)
      SELECT unixepoch(),?, '/owner-device',? FROM account_sessions WHERE digest=?`).bind(event,now.ip,id),
  ];
  if (known) {
    // A late callback from the old network must not restore that device's access.
    changes.push(
      db.prepare(`DELETE FROM account_login_context WHERE fingerprint=? AND network=?
        AND EXISTS (SELECT 1 FROM account_sessions WHERE digest=?)`).bind(row.fingerprint,row.network,id),
      db.prepare(`DELETE FROM account_sessions WHERE digest IN
        (SELECT session_digest FROM owner_session_context WHERE fingerprint=? AND network=?)
        AND EXISTS (SELECT 1 FROM account_sessions WHERE digest=?)`).bind(row.fingerprint,row.network,id)
    );
  } else changes.push(db.prepare('DELETE FROM account_sessions WHERE digest=?').bind(id));
  await db.batch(changes);
  return false;
}
