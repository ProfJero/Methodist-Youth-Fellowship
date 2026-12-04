// Date helpers for scheduled content and repeating SMS. Shared by the server and the admin portal
// (admin/js/schedule.js must stay an identical copy; a unit test checks this).
//
// Times are handled in UTC, which is also Ghana time (GMT, no daylight saving).

export const REPEATS = ['none', 'daily', 'weekly', 'monthly', 'yearly'];
export const REPEAT_LABELS = { none: 'Once', daily: 'Every day', weekly: 'Every week', monthly: 'Every month', yearly: 'Every year' };

const DAY = 86400000;

function daysInMonth(y, m) {
  return new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
}

/** The k-th occurrence (k = 0 is the start itself), in milliseconds. */
export function occurrenceAt(startMs, repeat, k) {
  if (k === 0 || repeat === 'none') return startMs;
  if (repeat === 'daily') return startMs + k * DAY;
  if (repeat === 'weekly') return startMs + k * 7 * DAY;
  const d = new Date(startMs);
  const months = repeat === 'monthly' ? k : 12 * k;
  const y = d.getUTCFullYear() + Math.floor((d.getUTCMonth() + months) / 12);
  const m = (d.getUTCMonth() + months) % 12;
  const day = Math.min(d.getUTCDate(), daysInMonth(y, m)); // 31st -> last day of shorter months; 29 Feb -> 28 Feb
  return Date.UTC(y, m, day, d.getUTCHours(), d.getUTCMinutes(), 0, 0);
}

/**
 * Upcoming occurrences strictly after `after`, at most `max`, none later than `until` (or `endMs`).
 * Always returns at least the very next occurrence when there is one before `endMs`, even past `until`.
 */
export function upcomingOccurrences({ startMs, repeat = 'none', endMs = null }, { after = Date.now(), until = Infinity, max = 5 } = {}) {
  if (!Number.isFinite(startMs) || !REPEATS.includes(repeat)) return [];
  const out = [];
  let k = 0;
  if (repeat === 'daily' || repeat === 'weekly') {
    const step = repeat === 'daily' ? DAY : 7 * DAY;
    k = Math.max(0, Math.floor((after - startMs) / step));
  } else if (repeat === 'monthly' || repeat === 'yearly') {
    const s = new Date(startMs), a = new Date(after);
    const diff = (a.getUTCFullYear() - s.getUTCFullYear()) * 12 + a.getUTCMonth() - s.getUTCMonth();
    k = Math.max(0, Math.floor((repeat === 'monthly' ? diff : diff / 12)) - 1);
  }
  for (let guard = 0; guard < 2000 && out.length < max; guard++, k++) {
    const t = occurrenceAt(startMs, repeat, k);
    if (endMs != null && t > endMs) break;
    if (t > after) {
      if (out.length && t > until) break;
      out.push(t);
    }
    if (repeat === 'none') break;
  }
  return out;
}

/** "2026-12-25" for a time (UTC / Ghana date). */
export function dayKey(ms = Date.now()) {
  return new Date(ms).toISOString().slice(0, 10);
}

/** Midnight UTC (Ghana) of a "YYYY-MM-DD" key, or NaN. */
export function dayStart(key) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(key))) return NaN;
  const t = Date.parse(`${key}T00:00:00Z`);
  return Number.isFinite(t) && dayKey(t) === key ? t : NaN;
}

export function addDays(key, n) {
  return dayKey(dayStart(key) + n * DAY);
}
