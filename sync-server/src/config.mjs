// Runtime configuration, resolved once at boot.
//
// Everything is fail-closed: a missing or weak shared token aborts startup
// rather than quietly running an open sync endpoint.

import fs from "node:fs";
import path from "node:path";

const MIN_TOKEN_LENGTH = 32;

class ConfigError extends Error {}

function readSecret(inlineName, fileName) {
  const filePath = process.env[fileName];
  if (filePath) {
    try {
      return fs.readFileSync(filePath, "utf8").trim();
    } catch (error) {
      throw new ConfigError(
        `${fileName} points at ${filePath}, which could not be read: ${error.message}`,
      );
    }
  }
  const inline = process.env[inlineName];
  return inline ? inline.trim() : "";
}

function readInt(name, fallback, { min, max } = {}) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;

  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) {
    throw new ConfigError(`${name} must be an integer, got "${raw}"`);
  }
  if (min !== undefined && parsed < min) {
    throw new ConfigError(`${name} must be >= ${min}, got ${parsed}`);
  }
  if (max !== undefined && parsed > max) {
    throw new ConfigError(`${name} must be <= ${max}, got ${parsed}`);
  }
  return parsed;
}

export function loadConfig(env = process.env) {
  const token = readSecret("SYNC_TOKEN", "SYNC_TOKEN_FILE");

  if (!token) {
    throw new ConfigError(
      "No shared token configured. Set SYNC_TOKEN (or SYNC_TOKEN_FILE) to a " +
        `random string of at least ${MIN_TOKEN_LENGTH} characters. ` +
        "Generate one with: openssl rand -hex 32",
    );
  }
  if (token.length < MIN_TOKEN_LENGTH) {
    throw new ConfigError(
      `SYNC_TOKEN is ${token.length} characters; at least ${MIN_TOKEN_LENGTH} are required. ` +
        "Generate one with: openssl rand -hex 32",
    );
  }

  const dataDir = env.DATA_DIR || "/data";

  const tlsCertPath = env.TLS_CERT_PATH || "";
  const tlsKeyPath = env.TLS_KEY_PATH || "";
  if (Boolean(tlsCertPath) !== Boolean(tlsKeyPath)) {
    throw new ConfigError(
      "TLS_CERT_PATH and TLS_KEY_PATH must be set together (or both omitted).",
    );
  }

  return {
    port: readInt("PORT", 3000, { min: 1, max: 65535 }),
    host: env.BIND_ADDRESS || "0.0.0.0",
    dataDir,
    databasePath: path.join(dataDir, "sync.db"),
    token,

    // A sealed row is base64 ciphertext of one Termix record. The largest
    // realistic payload is an SSH credential holding a 16 KB private key, so
    // 1 MB is already generous; the cap exists to stop a malformed or hostile
    // client from forcing unbounded buffering.
    maxBodyBytes: readInt("MAX_BODY_BYTES", 1024 * 1024, { min: 4096 }),

    // Tombstones are how deletions propagate. Pruning them lets a device that
    // was offline longer than the retention window silently resurrect deleted
    // rows, so the default is to keep them forever -- they are tiny.
    tombstoneRetentionDays: readInt("TOMBSTONE_RETENTION_DAYS", 0, { min: 0 }),

    tls: tlsCertPath ? { certPath: tlsCertPath, keyPath: tlsKeyPath } : null,

    logRequests: env.LOG_REQUESTS !== "false",
  };
}

export { ConfigError, MIN_TOKEN_LENGTH };
