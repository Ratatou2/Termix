// Route handlers.
//
// The wire format is dictated by the desktop client's existing sync engine
// (electron/remote-sync.cjs), so the shapes below are not free choices:
//
//   GET  /sync/:entityType?since=            -> { rows: [...] }
//   GET  /sync/:entityType/tombstones?since= -> { tombstones: [...] }
//   POST /sync/:entityType                   <- { row }
//   POST /sync/tombstones                    <- { entityType, syncId }
//
// Two endpoints are additions, used by the encryption adapter on the client:
//
//   GET  /vault-meta                         -> { meta }
//   PUT  /vault-meta                         <- { meta }
//
// And one for operators:
//
//   GET  /health                             -> { status, rows, tombstones }

import { isValidEntityType, ENTITY_TYPES } from "./db.mjs";
import { parseSinceMs } from "./timestamps.mjs";
import { readJsonBody, sendError, sendJson } from "./http-util.mjs";

const MAX_SYNC_ID_LENGTH = 128;

function validateSyncId(value) {
  if (typeof value !== "string" || value.length === 0) {
    return "syncId must be a non-empty string.";
  }
  if (value.length > MAX_SYNC_ID_LENGTH) {
    return `syncId must be at most ${MAX_SYNC_ID_LENGTH} characters.`;
  }
  return null;
}

export function createRoutes({ store, config }) {
  function handleHealth(req, res) {
    const { rows, tombstones } = store.stats();
    sendJson(res, 200, { status: "ok", rows, tombstones });
  }

  function handlePullRows(req, res, { entityType, searchParams }) {
    const sinceMs = parseSinceMs(searchParams.get("since"));
    if (sinceMs === undefined) {
      sendError(res, 400, "invalid_since", "The `since` parameter is not a valid timestamp.");
      return;
    }
    sendJson(res, 200, { rows: store.listRows(entityType, sinceMs) });
  }

  function handlePullTombstones(req, res, { entityType, searchParams }) {
    const sinceMs = parseSinceMs(searchParams.get("since"));
    if (sinceMs === undefined) {
      sendError(res, 400, "invalid_since", "The `since` parameter is not a valid timestamp.");
      return;
    }
    sendJson(res, 200, { tombstones: store.listTombstones(entityType, sinceMs) });
  }

  async function handlePushRow(req, res, { entityType }) {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const row = body.row;

    if (row === null || typeof row !== "object" || Array.isArray(row)) {
      sendError(res, 400, "invalid_row", "Body must contain a `row` object.");
      return;
    }

    const syncIdProblem = validateSyncId(row.syncId);
    if (syncIdProblem) {
      sendError(res, 400, "invalid_row", syncIdProblem);
      return;
    }

    if (typeof row.blob !== "string" || row.blob.length === 0) {
      sendError(
        res,
        400,
        "invalid_row",
        "row.blob must be a non-empty string. This server stores sealed payloads only; " +
          "the client is expected to encrypt before pushing.",
      );
      return;
    }

    let outcome;
    try {
      outcome = store.upsertRow({
        entityType,
        syncId: row.syncId,
        updatedAt: row.updatedAt,
        blob: row.blob,
      });
    } catch (error) {
      if (error instanceof TypeError) {
        sendError(res, 400, "invalid_row", "row.updatedAt is missing or unparseable.");
        return;
      }
      throw error;
    }

    // A stale or already-deleted push is a normal outcome of two devices
    // converging, not a failure. Reporting it as 2xx keeps the client's sync
    // cycle intact -- it treats any non-2xx as an aborted round.
    sendJson(res, 200, { success: true, ...outcome });
  }

  async function handlePushTombstone(req, res) {
    const body = await readJsonBody(req, config.maxBodyBytes);

    if (!isValidEntityType(body.entityType)) {
      sendError(
        res,
        400,
        "unknown_entity_type",
        `entityType must be one of: ${ENTITY_TYPES.join(", ")}`,
      );
      return;
    }

    const syncIdProblem = validateSyncId(body.syncId);
    if (syncIdProblem) {
      sendError(res, 400, "invalid_sync_id", syncIdProblem);
      return;
    }

    const { deletedAt } = store.recordTombstone({
      entityType: body.entityType,
      syncId: body.syncId,
    });

    sendJson(res, 200, { success: true, deletedAt });
  }

  function handleGetVaultMeta(req, res) {
    sendJson(res, 200, { meta: store.getVaultMeta() });
  }

  async function handlePutVaultMeta(req, res) {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const meta = body.meta;

    if (meta === null || typeof meta !== "object" || Array.isArray(meta)) {
      sendError(res, 400, "invalid_meta", "Body must contain a `meta` object.");
      return;
    }
    if (typeof meta.salt !== "string" || meta.salt.length === 0) {
      sendError(res, 400, "invalid_meta", "meta.salt is required.");
      return;
    }

    const { stored, meta: effective } = store.putVaultMeta(meta);

    if (stored) {
      sendJson(res, 201, { stored: true, meta: effective });
      return;
    }

    // Already initialized. If the caller is simply re-publishing what is
    // already there, that is a harmless retry. If it differs, the caller
    // derived a different key and must be told loudly -- writing under it
    // would strand every row sealed with the original.
    const identical = JSON.stringify(effective) === JSON.stringify(meta);
    if (identical) {
      sendJson(res, 200, { stored: false, meta: effective });
      return;
    }

    sendJson(res, 409, {
      error: "vault_already_initialized",
      message:
        "This vault was initialized with different key parameters. Existing rows " +
        "can only be read with the original passphrase and salt. To start over, " +
        "delete the server's data volume.",
      meta: effective,
    });
  }

  /**
   * Resolve a request to a handler.
   *
   * `POST /sync/tombstones` has to be matched before the `/sync/:entityType`
   * pattern, or "tombstones" would be read as an entity type.
   */
  return function route(req, res, url) {
    const method = req.method || "GET";
    const segments = url.pathname.split("/").filter(Boolean);

    if (method === "GET" && segments.length === 1 && segments[0] === "health") {
      return { handler: handleHealth, args: {}, public: true };
    }

    if (segments[0] === "vault-meta" && segments.length === 1) {
      if (method === "GET") return { handler: handleGetVaultMeta, args: {} };
      if (method === "PUT") return { handler: handlePutVaultMeta, args: {} };
      return { methodNotAllowed: "GET, PUT" };
    }

    if (segments[0] === "sync") {
      if (method === "POST" && segments.length === 2 && segments[1] === "tombstones") {
        return { handler: handlePushTombstone, args: {} };
      }

      const entityType = segments[1];
      if (!isValidEntityType(entityType)) {
        return {
          badRequest: {
            code: "unknown_entity_type",
            message: `Unknown entity type. Expected one of: ${ENTITY_TYPES.join(", ")}`,
          },
        };
      }

      const args = { entityType, searchParams: url.searchParams };

      if (segments.length === 2) {
        if (method === "GET") return { handler: handlePullRows, args };
        if (method === "POST") return { handler: handlePushRow, args };
        return { methodNotAllowed: "GET, POST" };
      }

      if (segments.length === 3 && segments[2] === "tombstones") {
        if (method === "GET") return { handler: handlePullTombstones, args };
        return { methodNotAllowed: "GET" };
      }
    }

    return { notFound: true };
  };
}
