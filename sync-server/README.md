# termix-sync

An end-to-end encrypted replication endpoint for Termix desktop installs.

Each device keeps running its own full Termix backend and its own database.
This server is only a meeting point: it stores sealed blobs and hands them
back. **If it is offline, every device keeps working from local data** — the
only thing lost is propagation, and that resumes by itself when the server
returns.

It cannot read what it stores. Hosts, credentials, and private keys are
encrypted on the device with a key derived from a passphrase that never leaves
it.

## Why not just run Termix on the server?

You can — the full backend is not heavy (measured: 95–168 MB idle, ~0% CPU).
The difference is what each one is able to do with your keys.

|  | Full Termix | termix-sync |
|---|---|---|
| Image | 677 MB | 248 MB |
| Idle memory | 95–168 MB | **20.8 MB** |
| npm dependencies | ~30 + 3 native | **0** |
| Open ports | 12 | **1** |
| Backend code | ~91,000 lines | **~1,100 lines** |
| `read_only` rootfs, `cap_drop: ALL` | not possible | **yes** |
| Can the server decrypt your SSH keys? | **yes** | **no** |

The last row is the point. A full Termix server has to decrypt credentials
because it opens the SSH connections itself. This one never does, so a
compromise of the box — or of its backups — yields ciphertext.

The tradeoff: because this server cannot decrypt anything, **it cannot serve
mobile clients**. Phones have no local backend, so SSH from a phone requires a
server that can read the credential. If you need mobile access, run a full
Termix instance alongside this one and register only the few hosts you actually
use from your phone there.

## Quick start

```bash
cd sync-server
openssl rand -hex 32 > ./sync_token     # keep this; every device needs it
docker compose up -d --build
```

The compose file binds to `127.0.0.1:30443` on purpose. Reach it from your
other devices over Tailscale, WireGuard, or a reverse proxy that terminates
TLS — the shared token is the only thing between a caller and your sealed
vault. (For direct TLS without a proxy, set `TLS_CERT_PATH` and `TLS_KEY_PATH`.)

Then wire up the desktop app: see [`client/INTEGRATION.md`](client/INTEGRATION.md).

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `SYNC_TOKEN` / `SYNC_TOKEN_FILE` | — | **Required.** Minimum 32 characters; startup aborts otherwise. |
| `PORT` | `3000` | |
| `BIND_ADDRESS` | `0.0.0.0` | |
| `DATA_DIR` | `/data` | Holds `sync.db`. |
| `MAX_BODY_BYTES` | `1048576` | One sealed row. The largest real payload is a 16 KB private key. |
| `TOMBSTONE_RETENTION_DAYS` | `0` (never) | See the warning under *Deletions*. |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | — | Set together to serve HTTPS directly. |
| `LOG_REQUESTS` | `true` | Logs method, path, status, duration. Never query strings or bodies. |

## API

Authentication is `Authorization: Bearer <SYNC_TOKEN>` on everything except
`/health`.

```
GET  /health                             -> { status, rows, tombstones }
GET  /sync/:entityType?since=<ts>        -> { rows: [{ syncId, updatedAt, blob }] }
GET  /sync/:entityType/tombstones?since= -> { tombstones: [{ syncId, deletedAt }] }
POST /sync/:entityType                   <- { row: { syncId, updatedAt, blob } }
POST /sync/tombstones                    <- { entityType, syncId }
GET  /vault-meta                         -> { meta }
PUT  /vault-meta                         <- { meta }
```

The first four are the protocol the desktop client's existing sync engine
already speaks ([`electron/remote-sync.cjs`](../electron/remote-sync.cjs)); the
shapes are fixed by it. `/vault-meta` is an addition used by the encryption
adapter.

Valid entity types: `hosts`, `sshCredentials`, `sshFolders`, `snippets`,
`snippetFolders`, `vaultProfiles`, `dashboardServiceLinks`, `homepageItems`.

### Pushes that intentionally do nothing

A push returns `200 { success: true, applied: false, reason }` — not an
error — in two cases:

- `"stale"` — the incoming `updatedAt` is older than what is stored.
- `"deleted"` — a tombstone exists for that `syncId`; deletion wins.

Both are normal outcomes of two devices converging. They are 2xx because the
client treats any non-2xx as an aborted sync round, and aborting on a benign
no-op would stall the cycle.

## How it stays correct

**Last write wins, twice.** The client reconciles by `updatedAt`, and the
server independently refuses a write older than what it holds. The client's
comparison uses the timestamp recovered *from inside the envelope*, so a server
that tampered with the plaintext copy cannot make an old row win.

**Mixed timestamp formats.** Termix rows carry `updatedAt` in two shapes: SQLite's
`CURRENT_TIMESTAMP` column default yields `2026-01-15 10:00:00`, while
application writes yield `2026-01-15T10:00:00.000Z`. Compared as strings the
space sorts before the `T`, so every `CURRENT_TIMESTAMP` value looks older than
every ISO value on the same day. This server never compares the raw strings —
it parses each into epoch milliseconds on write (treating a missing zone as
UTC, which is what SQLite produces) and filters on the integer. See
[`src/timestamps.mjs`](src/timestamps.mjs).

**Deletions.** A tombstone removes the row and blocks later pushes of the same
`syncId` forever. That is safe because a syncId is minted per creation — a
genuinely re-created host arrives under a new one. Pruning tombstones lets a
device that was offline longer than the retention window resurrect deleted
rows, which is why the default is to keep them forever. They are a few dozen
bytes each.

## Security model

Rows are sealed with AES-256-GCM. The key is scrypt (N=2^17, r=8, p=1 — roughly
134 MB per derivation) over your passphrase and a random 32-byte salt, derived
once per process.

The GCM additional-authenticated-data binds each blob to its `entityType` and
`syncId`, so a blob cannot be moved between rows — swapping the credential
attached to a host, for instance — without decryption failing.

`/vault-meta` is write-once. The salt in it is what every device feeds into the
KDF; letting a second device overwrite it would derive a different key and
permanently orphan everything sealed under the original. A conflicting write
returns 409 and changes nothing.

**What an attacker who takes the server gets:** the number of rows, their
entity types, their sync ids, and when each was last modified. Not their
contents.

**What they can still do:** withhold or delay rows, and roll a row back to an
earlier sealed version they have seen. Neither yields plaintext, and a full
resync (`since` omitted) recovers from the first.

**What is not protected:** anything on a device where the passphrase has been
entered. This replaces trust in the server, not device security.

## Operations

The whole state is one SQLite file at `/data/sync.db`. Back it up with anything
— and because its contents are sealed, **a leaked backup is not a breach**.

```bash
docker compose exec termix-sync \
  node -e "const{DatabaseSync}=require('node:sqlite');new DatabaseSync('/data/sync.db').exec(\"VACUUM INTO '/data/backup.db'\")"
```

Seeding a new server needs no migration: point one desktop at it and let a sync
round push its local database up.

## Tests

With a container running (see the header of the file for the exact invocation):

```bash
node test/e2e.mjs ./sync_token
```

39 checks covering auth and rate limiting, vault-meta immutability, round-trip
fidelity, plaintext leakage in both responses and the on-disk database,
last-write-wins in both directions, the mixed-timestamp case above, tombstone
semantics, blob relocation and bit-flip rejection, and input limits.

## Design notes

Plain ESM JavaScript, no build step, no dependencies. HTTP, TLS, SQLite
(`node:sqlite`, stable since Node 24), and AES-GCM all ship inside the Node
runtime. For a process holding an entire SSH vault, a dependency tree is
attack surface, and a build step is a place for something to go wrong
unobserved.
