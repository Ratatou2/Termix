// Storage layer, built on Node's built-in SQLite (`node:sqlite`, stable as of
// Node 24). Using the runtime's own driver instead of better-sqlite3 is what
// lets this image ship with zero npm dependencies and no native build step.
//
// The server is deliberately incurious about what it stores. A row is
// (entity_type, sync_id, updated_at, blob) where `blob` is opaque ciphertext
// sealed by the client. Only the timestamp is legible, because reconciling two
// devices requires knowing which write came last.

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { nowIso, parseTimestampMs } from "./timestamps.mjs";

// Mirrors SYNCED_ENTITY_TYPES in electron/remote-sync.cjs. Kept as an
// allowlist so an unknown path segment is a 400 rather than a new table.
export const ENTITY_TYPES = Object.freeze([
  "hosts",
  "sshCredentials",
  "sshFolders",
  "snippets",
  "snippetFolders",
  "vaultProfiles",
  "dashboardServiceLinks",
  "homepageItems",
]);

const ENTITY_TYPE_SET = new Set(ENTITY_TYPES);

export function isValidEntityType(value) {
  return typeof value === "string" && ENTITY_TYPE_SET.has(value);
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS entity_rows (
  entity_type   TEXT    NOT NULL,
  sync_id       TEXT    NOT NULL,
  updated_at    TEXT    NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  blob          TEXT    NOT NULL,
  received_at   TEXT    NOT NULL,
  PRIMARY KEY (entity_type, sync_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_entity_rows_window
  ON entity_rows (entity_type, updated_at_ms);

CREATE TABLE IF NOT EXISTS tombstones (
  entity_type   TEXT    NOT NULL,
  sync_id       TEXT    NOT NULL,
  deleted_at    TEXT    NOT NULL,
  deleted_at_ms INTEGER NOT NULL,
  PRIMARY KEY (entity_type, sync_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_tombstones_window
  ON tombstones (entity_type, deleted_at_ms);

-- Single row (id = 1). Holds the KDF salt and parameters every device needs
-- to derive the same vault key. The passphrase itself never leaves a device.
CREATE TABLE IF NOT EXISTS vault_meta (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  meta       TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`;

export class SyncStore {
  #db;
  #statements;

  constructor(databasePath) {
    fs.mkdirSync(path.dirname(databasePath), { recursive: true });

    this.#db = new DatabaseSync(databasePath);

    // WAL keeps readers from blocking the writer; NORMAL trades a fsync per
    // commit for one per checkpoint, which is the right call for data that is
    // itself a replica of every device's local database.
    this.#db.exec("PRAGMA journal_mode = WAL");
    this.#db.exec("PRAGMA synchronous = NORMAL");
    this.#db.exec("PRAGMA foreign_keys = ON");
    this.#db.exec(SCHEMA);

    this.#statements = this.#prepareStatements();
  }

  #prepareStatements() {
    const db = this.#db;
    return {
      listRows: db.prepare(`
        SELECT sync_id AS syncId, updated_at AS updatedAt, blob
        FROM entity_rows
        WHERE entity_type = ? AND updated_at_ms > ?
        ORDER BY updated_at_ms ASC
      `),

      listTombstones: db.prepare(`
        SELECT sync_id AS syncId, deleted_at AS deletedAt
        FROM tombstones
        WHERE entity_type = ? AND deleted_at_ms > ?
        ORDER BY deleted_at_ms ASC
      `),

      // The WHERE clause on the conflict branch is the server-side
      // last-write-wins guard: a push carrying an older timestamp than what is
      // already stored changes nothing and reports 0 rows affected.
      upsertRow: db.prepare(`
        INSERT INTO entity_rows
          (entity_type, sync_id, updated_at, updated_at_ms, blob, received_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (entity_type, sync_id) DO UPDATE SET
          updated_at    = excluded.updated_at,
          updated_at_ms = excluded.updated_at_ms,
          blob          = excluded.blob,
          received_at   = excluded.received_at
        WHERE excluded.updated_at_ms >= entity_rows.updated_at_ms
      `),

      findTombstone: db.prepare(`
        SELECT 1 AS present FROM tombstones WHERE entity_type = ? AND sync_id = ?
      `),

      insertTombstone: db.prepare(`
        INSERT INTO tombstones (entity_type, sync_id, deleted_at, deleted_at_ms)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (entity_type, sync_id) DO NOTHING
      `),

      deleteRow: db.prepare(`
        DELETE FROM entity_rows WHERE entity_type = ? AND sync_id = ?
      `),

      pruneTombstones: db.prepare(`
        DELETE FROM tombstones WHERE deleted_at_ms < ?
      `),

      getVaultMeta: db.prepare(`SELECT meta FROM vault_meta WHERE id = 1`),

      insertVaultMeta: db.prepare(`
        INSERT INTO vault_meta (id, meta, created_at) VALUES (1, ?, ?)
        ON CONFLICT (id) DO NOTHING
      `),

      countRows: db.prepare(`SELECT COUNT(*) AS n FROM entity_rows`),
      countTombstones: db.prepare(`SELECT COUNT(*) AS n FROM tombstones`),
    };
  }

  listRows(entityType, sinceMs) {
    return this.#statements.listRows.all(entityType, sinceMs);
  }

  listTombstones(entityType, sinceMs) {
    return this.#statements.listTombstones.all(entityType, sinceMs);
  }

  /**
   * Store a sealed row.
   *
   * Two conditions make this a no-op rather than an error, because both are
   * normal during convergence and the client treats any non-2xx as a failed
   * sync cycle:
   *
   *   - the row was deleted elsewhere (a tombstone exists) -- deletion wins,
   *     and since syncIds are per-creation, a genuine re-creation arrives
   *     under a new id and is unaffected;
   *   - the push is older than what is stored -- last-write-wins already
   *     settled it, and the client will pull the newer copy next round.
   *
   * @returns {{applied: boolean, reason?: string}}
   */
  upsertRow({ entityType, syncId, updatedAt, blob }) {
    const updatedAtMs = parseTimestampMs(updatedAt);
    if (updatedAtMs === null) {
      throw new TypeError(`Unparseable updatedAt: ${JSON.stringify(updatedAt)}`);
    }

    if (this.#statements.findTombstone.get(entityType, syncId)) {
      return { applied: false, reason: "deleted" };
    }

    const result = this.#statements.upsertRow.run(
      entityType,
      syncId,
      updatedAt,
      updatedAtMs,
      blob,
      nowIso(),
    );

    return result.changes > 0
      ? { applied: true }
      : { applied: false, reason: "stale" };
  }

  /**
   * Record a deletion and drop the row it refers to, atomically.
   * Idempotent: replaying the same tombstone is a no-op.
   */
  recordTombstone({ entityType, syncId }) {
    const deletedAt = nowIso();
    const deletedAtMs = parseTimestampMs(deletedAt);

    this.#db.exec("BEGIN IMMEDIATE");
    try {
      this.#statements.insertTombstone.run(
        entityType,
        syncId,
        deletedAt,
        deletedAtMs,
      );
      this.#statements.deleteRow.run(entityType, syncId);
      this.#db.exec("COMMIT");
    } catch (error) {
      this.#db.exec("ROLLBACK");
      throw error;
    }

    return { deletedAt };
  }

  getVaultMeta() {
    const row = this.#statements.getVaultMeta.get();
    return row ? JSON.parse(row.meta) : null;
  }

  /**
   * Publish the vault metadata, first writer wins.
   *
   * This is deliberately immutable. The salt in here is what every device
   * feeds into the KDF; letting a second device overwrite it would derive a
   * different key and render every previously sealed row permanently
   * unreadable. A conflicting write is reported, never applied.
   *
   * @returns {{stored: boolean, meta: object}} the metadata now in force
   */
  putVaultMeta(meta) {
    const serialized = JSON.stringify(meta);
    const result = this.#statements.insertVaultMeta.run(serialized, nowIso());

    if (result.changes > 0) return { stored: true, meta };
    return { stored: false, meta: this.getVaultMeta() };
  }

  pruneTombstones(retentionDays) {
    if (!retentionDays) return { removed: 0 };
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    const result = this.#statements.pruneTombstones.run(cutoff);
    return { removed: result.changes };
  }

  stats() {
    return {
      rows: this.#statements.countRows.get().n,
      tombstones: this.#statements.countTombstones.get().n,
    };
  }

  close() {
    try {
      // Fold the WAL back into the main database so a backup of sync.db alone
      // is complete.
      this.#db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    } catch {
      // Best effort; a checkpoint failure must not block shutdown.
    }
    this.#db.close();
  }
}
