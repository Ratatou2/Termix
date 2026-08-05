// termix-sync -- an end-to-end encrypted replication endpoint for Termix.
//
// What this is: a dumb, durable meeting point for devices that each run their
// own full Termix backend. It stores sealed blobs keyed by (entityType,
// syncId) and hands them back. It cannot read them.
//
// What this is not: a Termix server. It never opens an SSH connection, never
// holds a credential in the clear, and has no web UI. If it is offline every
// device keeps working from its own local database; the only thing lost is
// propagation, which resumes on its own when the server returns.

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import process from "node:process";

import { TokenAuthenticator } from "./auth.mjs";
import { ConfigError, loadConfig } from "./config.mjs";
import { SyncStore } from "./db.mjs";
import {
  BadRequestError,
  PayloadTooLargeError,
  clientKeyFor,
  sendError,
} from "./http-util.mjs";
import { createRoutes } from "./routes.mjs";

const SWEEP_INTERVAL_MS = 5 * 60_000;
const PRUNE_INTERVAL_MS = 24 * 60 * 60_000;
const SHUTDOWN_GRACE_MS = 10_000;

function log(level, message, fields = {}) {
  const entry = { ts: new Date().toISOString(), level, message, ...fields };
  const line = JSON.stringify(entry);
  if (level === "error") process.stderr.write(`${line}\n`);
  else process.stdout.write(`${line}\n`);
}

function main() {
  let config;
  try {
    config = loadConfig();
  } catch (error) {
    if (error instanceof ConfigError) {
      log("error", "Configuration rejected", { detail: error.message });
      process.exit(78); // EX_CONFIG
    }
    throw error;
  }

  const store = new SyncStore(config.databasePath);
  const authenticator = new TokenAuthenticator(config.token);
  const route = createRoutes({ store, config });

  const handleRequest = async (req, res) => {
    const startedAt = process.hrtime.bigint();
    let url;
    try {
      url = new URL(req.url || "/", "http://placeholder");
    } catch {
      sendError(res, 400, "invalid_url", "Malformed request target.");
      return;
    }

    const finish = () => {
      if (!config.logRequests) return;
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
      // Deliberately minimal: method, path, status, duration. Query strings and
      // bodies are omitted so operational logs never accumulate vault contents.
      log("info", "request", {
        method: req.method,
        path: url.pathname,
        status: res.statusCode,
        durationMs: Math.round(durationMs * 100) / 100,
      });
    };
    res.on("finish", finish);

    const matched = route(req, res, url);

    if (matched.notFound) {
      sendError(res, 404, "not_found", "No such endpoint.");
      return;
    }
    if (matched.methodNotAllowed) {
      sendError(res, 405, "method_not_allowed", `Allowed: ${matched.methodNotAllowed}`, {
        Allow: matched.methodNotAllowed,
      });
      return;
    }

    if (!matched.public) {
      const auth = authenticator.check(req, clientKeyFor(req));
      if (!auth.ok) {
        const headers = auth.retryAfterSeconds
          ? { "Retry-After": String(auth.retryAfterSeconds) }
          : {};
        sendError(res, auth.status, auth.code, auth.message, headers);
        return;
      }
    }

    // Path-shape errors are reported only after authentication, so an
    // unauthenticated caller learns nothing about which routes exist.
    if (matched.badRequest) {
      sendError(res, 400, matched.badRequest.code, matched.badRequest.message);
      return;
    }

    try {
      await matched.handler(req, res, matched.args);
    } catch (error) {
      if (error instanceof PayloadTooLargeError) {
        sendError(res, 413, error.code, error.message);
        return;
      }
      if (error instanceof BadRequestError) {
        sendError(res, 400, error.code, error.message);
        return;
      }

      log("error", "Unhandled error while serving request", {
        method: req.method,
        path: url.pathname,
        detail: error instanceof Error ? error.message : String(error),
      });

      if (!res.headersSent) {
        sendError(res, 500, "internal_error", "The server failed to handle this request.");
      } else {
        res.destroy();
      }
    }
  };

  const server = config.tls
    ? https.createServer(
        {
          cert: fs.readFileSync(config.tls.certPath),
          key: fs.readFileSync(config.tls.keyPath),
          minVersion: "TLSv1.2",
        },
        handleRequest,
      )
    : http.createServer(handleRequest);

  // A sync round is a handful of small requests; anything holding a socket
  // open far longer than that is not this client.
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 20_000;

  server.on("error", (error) => {
    log("error", "Server error", { detail: error.message });
    process.exit(1);
  });

  const sweepTimer = setInterval(() => authenticator.sweep(), SWEEP_INTERVAL_MS);
  sweepTimer.unref();

  let pruneTimer = null;
  if (config.tombstoneRetentionDays > 0) {
    const prune = () => {
      const { removed } = store.pruneTombstones(config.tombstoneRetentionDays);
      if (removed > 0) {
        log("info", "Pruned expired tombstones", {
          removed,
          retentionDays: config.tombstoneRetentionDays,
        });
      }
    };
    prune();
    pruneTimer = setInterval(prune, PRUNE_INTERVAL_MS);
    pruneTimer.unref();
  }

  server.listen(config.port, config.host, () => {
    const { rows, tombstones } = store.stats();
    log("info", "termix-sync listening", {
      port: config.port,
      host: config.host,
      tls: Boolean(config.tls),
      database: config.databasePath,
      rows,
      tombstones,
      vaultInitialized: store.getVaultMeta() !== null,
      tombstoneRetentionDays: config.tombstoneRetentionDays || "never",
    });
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log("info", "Shutting down", { signal });

    clearInterval(sweepTimer);
    if (pruneTimer) clearInterval(pruneTimer);

    const force = setTimeout(() => {
      log("error", "Graceful shutdown timed out; exiting anyway");
      try {
        store.close();
      } catch {
        // nothing further to do
      }
      process.exit(1);
    }, SHUTDOWN_GRACE_MS);
    force.unref();

    server.close(() => {
      clearTimeout(force);
      store.close();
      log("info", "Stopped cleanly");
      process.exit(0);
    });
    server.closeIdleConnections?.();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  process.on("uncaughtException", (error) => {
    log("error", "Uncaught exception", { detail: error?.message, stack: error?.stack });
    shutdown("uncaughtException");
  });
  process.on("unhandledRejection", (reason) => {
    log("error", "Unhandled rejection", { detail: String(reason) });
  });
}

main();
