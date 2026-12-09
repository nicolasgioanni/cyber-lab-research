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
  }
};
