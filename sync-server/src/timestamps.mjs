// Timestamp normalization.
//
// Termix rows carry `updatedAt` in two different shapes depending on how the
// row was last written:
//
//   - SQLite's `CURRENT_TIMESTAMP` column default -> "2026-01-15 10:00:00"
//     (space separator, no fractional seconds, no zone -- but it IS UTC)
//   - application code calling `new Date().toISOString()`
//     -> "2026-01-15T10:00:00.000Z"
//
// A plain lexicographic comparison between those two is wrong: ' ' (0x20)
// sorts before 'T' (0x54), so every CURRENT_TIMESTAMP value compares as older
// than every ISO value on the same date. A `since` filter built on string
// comparison would therefore leak or drop rows depending on which side last
// touched them.
//
// So the server never compares the raw strings. It parses each timestamp into
// epoch milliseconds once, on write, and stores that alongside the original
// string. Filtering and last-write-wins both use the integer; the original
// string is handed back to the client verbatim so nothing is lost in a
// round-trip.

const TIMESTAMP_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})?$/;

/**
 * Parse a Termix timestamp into epoch milliseconds.
 *
 * A value with no explicit zone is treated as UTC, which is what SQLite's
 * CURRENT_TIMESTAMP actually produces. (Note that `new Date("2026-01-15
 * 10:00:00")` would instead read it as *local* time -- that discrepancy is
 * exactly the bug this function exists to avoid.)
 *
 * @param {unknown} value
 * @returns {number | null} milliseconds, or null if unparseable
 */
export function parseTimestampMs(value) {
  if (typeof value !== "string") return null;

  const trimmed = value.trim();
  if (!trimmed) return null;

  const match = TIMESTAMP_PATTERN.exec(trimmed);
  if (match) {
    const [, year, month, day, hour, minute, second, fraction, zone] = match;

    // JS only honours millisecond precision; pad or truncate to exactly 3.
    const millis = fraction ? fraction.padEnd(3, "0").slice(0, 3) : "000";

    // Normalize "+0900" to "+09:00"; absent zone means UTC.
    let suffix = "Z";
    if (zone && zone !== "Z" && zone !== "z") {
      suffix = zone.includes(":") ? zone : `${zone.slice(0, 3)}:${zone.slice(3)}`;
    }

    const parsed = Date.parse(
      `${year}-${month}-${day}T${hour}:${minute}:${second}.${millis}${suffix}`,
    );
    return Number.isFinite(parsed) ? parsed : null;
  }

  const fallback = Date.parse(trimmed);
  return Number.isFinite(fallback) ? fallback : null;
}

/**
 * Parse a `?since=` query parameter.
 *
 * An absent parameter means "everything" and is represented as -Infinity's
 * integer stand-in, 0 is not usable because a client could legitimately send
 * the epoch. Returns `undefined` when the caller supplied something we cannot
 * make sense of, so the route can reject it rather than silently resyncing the
 * entire dataset.
 *
 * @param {string | null} raw
 * @returns {number | undefined} milliseconds, or undefined if malformed
 */
export function parseSinceMs(raw) {
  if (raw === null || raw === undefined || raw === "") {
    return Number.MIN_SAFE_INTEGER;
  }
  const parsed = parseTimestampMs(raw);
  return parsed === null ? undefined : parsed;
}

/** Current time as a canonical ISO-8601 UTC string. */
export function nowIso() {
  return new Date().toISOString();
}
