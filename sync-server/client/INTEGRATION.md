# Wiring the desktop app to termix-sync

The desktop app already has everything needed to sync: an engine that
reconciles by `syncId`, resolves conflicts by `updatedAt`, and propagates
deletions in both directions. It lives in
[`electron/remote-sync.cjs`](../../electron/remote-sync.cjs).

None of that changes. The only edit is to wrap the two functions that talk to
the remote side so rows are sealed on the way out and opened on the way back
in. The reconciliation logic in `syncEntity()` — the part that is actually
tricky — is untouched.

## What you do not have to change

**The token.** The engine stores the remote credential as a JWT and checks its
expiry before each round. `decodeJwtExpiry()` returns `null` for anything that
is not a JWT, and `isJwtExpiredOrExpiringSoon()` treats `null` as "never
expires". A plain hex token from `openssl rand -hex 32` therefore flows through
the existing code path unmodified — no changes to the auth handling, the
`needsReauth` state, or the settings UI that stores it.

**The entity list.** `SYNCED_ENTITY_TYPES` matches the server's allowlist
exactly.

**The interval, status reporting, and IPC.** All unchanged.

## Step 1 — hold the vault key

Add to the top of `remote-sync.cjs`:

```js
const vault = require("../sync-server/client/envelope.cjs");
```

Then, inside `RemoteSyncEngine`, add the key alongside the existing `localJwt`
field:

```js
  constructor(getMainWindow) {
    this.getMainWindow = getMainWindow;
    this.localJwt = null;
    this.vaultKey = null;     // <-- add
    // ...unchanged
  }

  // The derived key lives in memory only. It is never written to disk in this
  // form and never sent to the renderer, matching how localJwt is handled.
  setVaultKey(key) {
    this.vaultKey = key || null;
  }
```

## Step 2 — seal on push, open on pull

Replace `pullSide()` and `pushRow()`. Both keep their existing behaviour when
talking to the embedded local backend at `EMBEDDED_BASE_URL`, which stores
plaintext in its own encrypted database and needs no envelope.

```js
  async pullSide(baseUrl, token, entityType, since) {
    const url = `${baseUrl}/sync/${entityType}${since ? `?since=${encodeURIComponent(since)}` : ""}`;
    const data = await this.fetchJson(url, token);
    const rows = data.rows || [];

    // The embedded backend is on this machine and already encrypts at rest.
    if (baseUrl === EMBEDDED_BASE_URL) return rows;

    if (!this.vaultKey) throw new Error("Vault is locked");

    // One unreadable row must not stall every other row forever, so a failure
    // here is reported and skipped rather than thrown. In practice this means
    // a row sealed under a different passphrase, which no retry will fix.
    const opened = [];
    let unreadable = 0;
    for (const stored of rows) {
      try {
        opened.push(vault.openRow(entityType, stored.syncId, stored.blob, this.vaultKey));
      } catch {
        unreadable += 1;
      }
    }
    if (unreadable > 0) {
      console.warn(`[sync] skipped ${unreadable} unreadable ${entityType} row(s)`);
    }
    return opened;
  }

  async pushRow(baseUrl, token, entityType, row) {
    let payload = row;

    if (baseUrl !== EMBEDDED_BASE_URL) {
      if (!this.vaultKey) throw new Error("Vault is locked");
      payload = {
        syncId: row.syncId,
        // Sent in the clear only so the server can answer `?since=` queries.
        // The authoritative copy is inside the envelope.
        updatedAt: row.updatedAt,
        blob: vault.sealRow(entityType, row, this.vaultKey),
      };
    }

    await this.fetchJson(`${baseUrl}/sync/${entityType}`, token, {
      method: "POST",
      body: JSON.stringify({ row: payload }),
    });
  }
```

`pullTombstones()` and `pushTombstone()` need no changes — a tombstone is a
`syncId` and a timestamp, with no payload to seal.

> **Why `openRow()` returns the whole row, including `updatedAt`:** the
> reconciliation in `syncEntity()` compares `localRow.updatedAt` against
> `remoteRow.updatedAt`. Because the remote row now comes from inside the
> envelope, that comparison runs on authenticated data — a server that edited
> the plaintext timestamp column cannot make a stale row win.

## Step 3 — refuse to sync while locked

`syncNow()` already bails out with a friendly status when the local session
has not arrived yet. Add the same treatment for a locked vault, right after
that check:

```js
    if (!this.vaultKey) {
      this.updateStatus({
        connected: true,
        syncing: false,
        needsUnlock: true,
        lastError: "Vault is locked",
      });
      return this.status;
    }
```

Add `needsUnlock: false` to the initial `this.status` object so the renderer
always receives the field.

## Step 4 — unlock

Derive the key once per launch and hand it to the engine. Somewhere in your
IPC setup in `main.cjs`:

```js
ipcMain.handle("unlock-vault", async (_event, passphrase) => {
  const config = getRemoteSyncConfig();
  if (!config?.serverUrl) return { success: false, error: "No sync server configured" };

  const base = config.serverUrl.replace(/\/$/, "");
  const token = getRemoteSyncJwt();
  const headers = { "Content-Type": "application/json", Authorization: `Bearer ${token}` };

  const existing = await fetch(`${base}/vault-meta`, { headers }).then((r) => r.json());

  try {
    if (existing.meta) {
      // Joining a vault that already exists.
      getRemoteSyncEngine().setVaultKey(await vault.deriveKey(passphrase, existing.meta));
    } else {
      // First device: mint the salt and publish it. The server refuses to
      // replace it later, so this happens exactly once per vault.
      const { meta, key } = await vault.createVaultMeta(passphrase);
      const res = await fetch(`${base}/vault-meta`, {
        method: "PUT",
        headers,
        body: JSON.stringify({ meta }),
      });
      if (res.status === 409) {
        // Another device won the race. Derive against what is actually stored.
        const winner = await res.json();
        getRemoteSyncEngine().setVaultKey(await vault.deriveKey(passphrase, winner.meta));
      } else if (!res.ok) {
        return { success: false, error: `Server rejected vault setup (${res.status})` };
      } else {
        getRemoteSyncEngine().setVaultKey(key);
      }
    }
    return { success: true };
  } catch (error) {
    // VaultError codes: weak_passphrase, wrong_passphrase, unsupported_vault
    return { success: false, error: error.message, code: error.code };
  }
});
```

Note that scrypt at these parameters takes roughly a second and allocates
~134 MB. That is deliberate — it is what makes an offline guess against a
stolen vault expensive. It runs asynchronously and only at unlock, so it never
blocks the UI thread during a sync round.

### Remembering the passphrase between launches

Prompting on every launch is the most conservative option. If you would rather
not, store the *derived key* — never the passphrase — with `safeStorage`, using
the same pattern the file already uses for the remote token in
`saveRemoteSyncJwt()`:

```js
function saveVaultKey(key) {
  if (!getSafeStorageAvailable()) return { success: false };
  writeJson(dataPath("vault-key.json"), {
    encrypted: true,
    value: safeStorage.encryptString(key.toString("base64")).toString("base64"),
  });
  return { success: true };
}
```

This puts the vault key under the OS keychain, which is the same protection
class as the existing remote JWT. The tradeoff is explicit: anyone with your
unlocked desktop session can read it.

## Order of operations for a new setup

1. Start the server, generate the token.
2. On device A: configure the server URL and token in the existing remote-sync
   settings UI, then unlock with a new passphrase. Device A mints the salt.
3. Let one sync round run. Device A's local database is pushed up, sealed.
4. On device B: same URL and token, **same passphrase**. It fetches the salt,
   derives the same key, and pulls everything down.

No migration script is involved — seeding is just the first sync round.
