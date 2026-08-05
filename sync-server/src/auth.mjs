// Bearer-token authentication.
//
// This server holds one user's replicated vault, so there is no account model
// and no session lifecycle -- a single high-entropy shared token is both
// sufficient and simpler to reason about than JWT issuance and refresh.
//
// Two properties matter: the comparison must not leak the token through
// timing, and a token guess must not be cheap to repeat.

import crypto from "node:crypto";

const BEARER_PATTERN = /^Bearer\s+(.+)$/i;

// Failures tolerated before an address is made to wait.
const FAILURE_THRESHOLD = 10;
const BASE_BLOCK_MS = 60_000;
const MAX_BLOCK_MS = 15 * 60_000;
const FAILURE_WINDOW_MS = 15 * 60_000;

/**
 * Compare two secrets without revealing their contents (or their lengths)
 * through timing. Hashing first gives both sides a fixed 32-byte width, which
 * is what timingSafeEqual requires.
 */
function secretsMatch(presented, expected) {
  const a = crypto.createHash("sha256").update(presented, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

export class TokenAuthenticator {
  #token;
  #failures = new Map();

  constructor(token) {
    this.#token = token;
  }

  /**
   * @param {import("node:http").IncomingMessage} req
   * @param {string} clientKey stable identifier for the caller (remote address)
   * @returns {{ok: true} | {ok: false, status: number, code: string, message: string, retryAfterSeconds?: number}}
   */
  check(req, clientKey) {
    const blocked = this.#blockedFor(clientKey);
    if (blocked > 0) {
      return {
        ok: false,
        status: 429,
        code: "too_many_attempts",
        message: "Too many failed authentication attempts.",
        retryAfterSeconds: Math.ceil(blocked / 1000),
      };
    }

    const header = req.headers.authorization;
    const match = typeof header === "string" ? BEARER_PATTERN.exec(header) : null;

    if (!match) {
      this.#recordFailure(clientKey);
      return {
        ok: false,
        status: 401,
        code: "missing_token",
        message: "Authorization: Bearer <token> is required.",
      };
    }

    if (!secretsMatch(match[1].trim(), this.#token)) {
      this.#recordFailure(clientKey);
      return {
        ok: false,
        status: 401,
        code: "invalid_token",
        message: "Token rejected.",
      };
    }

    this.#failures.delete(clientKey);
    return { ok: true };
  }

  /** Milliseconds the caller must wait, or 0 if it may proceed. */
  #blockedFor(clientKey) {
    const entry = this.#failures.get(clientKey);
    if (!entry) return 0;

    const remaining = entry.blockedUntil - Date.now();
    return remaining > 0 ? remaining : 0;
  }

  #recordFailure(clientKey) {
    const now = Date.now();
    const entry = this.#failures.get(clientKey);

    if (!entry || now - entry.lastFailureAt > FAILURE_WINDOW_MS) {
      this.#failures.set(clientKey, {
        count: 1,
        lastFailureAt: now,
        blockedUntil: 0,
      });
      return;
    }

    entry.count += 1;
    entry.lastFailureAt = now;

    if (entry.count >= FAILURE_THRESHOLD) {
      const overage = entry.count - FAILURE_THRESHOLD;
      const backoff = Math.min(BASE_BLOCK_MS * 2 ** overage, MAX_BLOCK_MS);
      entry.blockedUntil = now + backoff;
    }
  }

  /** Drop entries that have aged out, so the map cannot grow without bound. */
  sweep() {
    const now = Date.now();
    for (const [key, entry] of this.#failures) {
      if (
        now - entry.lastFailureAt > FAILURE_WINDOW_MS &&
        entry.blockedUntil < now
      ) {
        this.#failures.delete(key);
      }
    }
  }
}
