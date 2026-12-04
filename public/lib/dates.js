const UNITS = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };

/**
 * Turns user text into a NumericDate (integer seconds since the epoch), or null if invalid.
 * Accepts: integer seconds, "now", relative "+1h" / "-30m" / "+2d" / "+10s" / "+1w", and ISO dates.
 * @param {string} text - what the user typed
 * @param {number} nowSeconds - current time as NumericDate, the base for "now" and relative values
 * @returns {number|null} the NumericDate, or null when the text is not a valid date
 */
export function parseDateInput(text, nowSeconds) {
  const t = String(text ?? '').trim();
  if (t === '') return null;
  if (t === 'now') return nowSeconds;
  if (/^\d+$/.test(t)) return Number(t);
  const rel = /^([+-])(\d+)([smhdw])$/.exec(t);
  if (rel) return nowSeconds + (rel[1] === '-' ? -1 : 1) * Number(rel[2]) * UNITS[rel[3]];
  if (/^\d{4}-\d{2}-\d{2}/.test(t)) {
    const ms = Date.parse(t);
    return Number.isNaN(ms) ? null : Math.floor(ms / 1000);
  }
  return null;
}

/**
 * Human-readable form of a NumericDate for display next to the input.
 * @param {number} seconds - NumericDate
 * @returns {string} local time followed by the ISO UTC time
 */
export function describeDate(seconds) {
  const d = new Date(seconds * 1000);
  return `${d.toLocaleString()} (${d.toISOString()})`;
}
