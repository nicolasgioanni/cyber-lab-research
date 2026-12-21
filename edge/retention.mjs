// Bind the private D1 database as LAB_EVENTS and schedule "7 * * * *" (UTC).
// Disable workers.dev and preview URLs. This module exposes no HTTP handler.
export default {
  async scheduled(_event, env) {
    const db = env.LAB_EVENTS;
    const now = Math.floor(Date.now() / 1000);
    await db.batch([
      db.prepare('DELETE FROM access_events WHERE at<=?').bind(now - 7 * 86400),
      db.prepare('DELETE FROM admission_grants WHERE expires<=?').bind(now)
    ]);
    // The scheduler can be deployed before the Pages migration runs on the first visit.
    const migrated = await db.prepare("SELECT 1 AS ready FROM sqlite_master WHERE type='table' AND name='account_review_log'").first();
    if (migrated) await db.batch([
      db.prepare('DELETE FROM account_challenges WHERE expires_at<=?').bind(now),
      db.prepare('DELETE FROM account_sessions WHERE expires_at<=?').bind(now),
      db.prepare("DELETE FROM account_requests WHERE status='pending' AND expires_at<=?").bind(now),
      db.prepare("DELETE FROM account_requests WHERE status IN ('denied','revoked') AND decided_at<=?").bind(now - 14 * 86400),
      db.prepare('DELETE FROM account_decisions WHERE at<=?').bind(now - 30 * 86400),
      db.prepare('DELETE FROM account_review_log WHERE at<=?').bind(now - 90 * 86400)
    ]);
    const monitoring = await db.prepare("SELECT 1 AS ready FROM sqlite_master WHERE type='table' AND name='monitor_collector'").first();
    if (monitoring) await db.batch([
      // Access and sample purges also remove stream pointers through foreign keys.
      db.prepare('DELETE FROM monitor_collector WHERE expires_at<=?').bind(now),
      db.prepare('DELETE FROM monitor_incidents WHERE resolved<=?').bind(now - 7 * 86400),
      db.prepare('DELETE FROM monitor_test WHERE requested_at<=?').bind(now - 900)
    ]);
    // Only the scheduler writes this marker, after every enabled cleanup has succeeded.
    // An older Pages release may not have installed the observability tables yet.
    const telemetry = await db.prepare("SELECT 1 AS ready FROM sqlite_master WHERE type='table' AND name='retention_health'").first();
    if (telemetry) await db.batch([
      db.prepare('DELETE FROM security_samples WHERE at<=?').bind(now - 7 * 86400),
      db.prepare('INSERT INTO retention_health(singleton,last_success) VALUES(1,unixepoch()) ' +
        'ON CONFLICT(singleton) DO UPDATE SET last_success=excluded.last_success')
    ]);
  }
};
