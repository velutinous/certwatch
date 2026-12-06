// Turn an expiry date into a status an MSP can act on. Pure, browser-safe:
// no clock of its own, no I/O — you pass the "now" you want to measure from,
// so the same input always gives the same answer (and tests stay honest).

const DAY = 86400000; // ms in a day

/**
 * Whole days from `now` until `when` (negative once `when` is in the past).
 * Measured in UTC calendar days so a probe at 23:59 and one at 00:01 the next
 * morning don't disagree about how many days are left.
 */
export function daysRemaining(when, now = new Date()) {
  const a = Date.UTC(when.getUTCFullYear(), when.getUTCMonth(), when.getUTCDate());
  const b = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((a - b) / DAY);
}

export const DEFAULT_THRESHOLDS = { warning: 30, critical: 7 };

/**
 * Classify days-left into one of: "expired", "critical", "warning", "ok".
 * Thresholds are inclusive: exactly `critical` days left is still critical.
 */
export function classify(days, thresholds = DEFAULT_THRESHOLDS) {
  const { warning, critical } = thresholds;
  if (days < 0) return "expired";
  if (days <= critical) return "critical";
  if (days <= warning) return "warning";
  return "ok";
}

/** The worst status wins when a target has both a cert and a domain expiry. */
const RANK = { ok: 0, warning: 1, critical: 2, expired: 3 };
export function worst(...statuses) {
  return statuses.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), "ok");
}

/**
 * Build a check result for one dated thing (a cert, a domain registration).
 * Returns { label, expires, days, status } — the shape the CLI and demo render.
 */
export function check(label, expires, now = new Date(), thresholds = DEFAULT_THRESHOLDS) {
  const days = daysRemaining(expires, now);
  return { label, expires, days, status: classify(days, thresholds) };
}
