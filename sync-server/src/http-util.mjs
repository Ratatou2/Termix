// Minimal HTTP helpers over node:http. No framework, because the surface is
// seven routes and every dependency here would sit in the trust path of a
// process that holds an entire SSH vault.

/** Thrown by readJsonBody; carries the status the caller should return. */
export class BadRequestError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "BadRequestError";
    this.code = code;
  }
}

export class PayloadTooLargeError extends Error {
  constructor(limit) {
    super(`Request body exceeds ${limit} bytes.`);
    this.name = "PayloadTooLargeError";
    this.code = "payload_too_large";
  }
}

/**
 * Read and parse a JSON request body, refusing to buffer more than `limit`
 * bytes. The limit is enforced as chunks arrive rather than trusting
 * Content-Length, which a client is free to misreport.
 */
export function readJsonBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    const fail = (error) => {
      if (settled) return;
      settled = true;
      req.destroy();
      reject(error);
    };

    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limit) {
        fail(new PayloadTooLargeError(limit));
        return;
      }
      chunks.push(chunk);
    });

    req.on("error", fail);

    req.on("end", () => {
      if (settled) return;
      settled = true;

      if (size === 0) {
        resolve({});
        return;
      }

      const text = Buffer.concat(chunks).toString("utf8");
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        reject(new BadRequestError("invalid_json", "Request body is not valid JSON."));
        return;
      }

      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        reject(
          new BadRequestError("invalid_json", "Request body must be a JSON object."),
        );
        return;
      }

      resolve(parsed);
    });
  });
}

export function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    // The client's fetchJson treats an HTML response as "a reverse proxy ate
    // this request". Declaring nosniff keeps intermediaries from reinterpreting
    // these bodies as anything else.
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

export function sendError(res, status, code, message, extraHeaders = {}) {
  sendJson(res, status, { error: code, message }, extraHeaders);
}

/**
 * Identify the caller for rate-limiting purposes.
 *
 * Proxy headers are ignored on purpose: this server is meant to sit on a
 * private network or behind a tunnel, and honouring X-Forwarded-For from an
 * untrusted peer would let an attacker mint a fresh identity per guess and
 * bypass the backoff entirely.
 */
export function clientKeyFor(req) {
  return req.socket?.remoteAddress || "unknown";
}
