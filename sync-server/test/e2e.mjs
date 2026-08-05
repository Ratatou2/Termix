// End-to-end check of termix-sync against a running container.
//
//   docker run -d --name termix-sync-test -p 13000:3000 \
//     -e SYNC_TOKEN="$(cat ./sync_token)" termix-sync:local
//   node test/e2e.mjs ./sync_token
//
// Override the target with SYNC_BASE_URL and the container name (used for the
// on-disk leak check) with SYNC_CONTAINER.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const vault = require(path.join(here, "..", "client", "envelope.cjs"));

const BASE = process.env.SYNC_BASE_URL || "http://127.0.0.1:13000";
const CONTAINER = process.env.SYNC_CONTAINER || "termix-sync-test";
const TOKEN = (
  process.env.SYNC_TOKEN || fs.readFileSync(process.argv[2], "utf8")
).trim();

let pass = 0;
let fail = 0;
function check(name, condition, detail = "") {
  if (condition) {
    pass++;
    console.log(`  PASS  ${name}`);
  } else {
    fail++;
    console.log(`  FAIL  ${name} ${detail}`);
  }
}
function section(t) {
  console.log(`\n── ${t}`);
}

async function call(path, { method = "GET", body, token = TOKEN } = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* non-JSON */
  }
  return { status: res.status, json, text };
}

section("health + auth");
{
  const h = await call("/health", { token: null });
  check("health needs no auth", h.status === 200 && h.json.status === "ok");

  const noTok = await call("/sync/hosts", { token: null });
  check("missing token -> 401", noTok.status === 401, `got ${noTok.status}`);

  const badTok = await call("/sync/hosts", { token: "x".repeat(64) });
  check("wrong token -> 401", badTok.status === 401, `got ${badTok.status}`);

  const ok = await call("/sync/hosts");
  check("valid token -> 200", ok.status === 200, `got ${ok.status}`);

  const bogus = await call("/sync/notAThing");
  check("unknown entity type -> 400", bogus.status === 400, `got ${bogus.status}`);

  const html = h.text.includes("<html") || h.text.includes("<!DOCTYPE");
  check("responses are never HTML (client proxy-detection)", !html);
}

section("vault metadata");
let key;
{
  const created = await vault.createVaultMeta("correct horse battery staple");
  key = created.key;

  const put = await call("/vault-meta", { method: "PUT", body: { meta: created.meta } });
  check("first publish -> 201", put.status === 201, `got ${put.status}`);

  const get = await call("/vault-meta");
  check("meta reads back", get.json.meta?.salt === created.meta.salt);

  const replay = await call("/vault-meta", { method: "PUT", body: { meta: created.meta } });
  check("identical re-publish is tolerated", replay.status === 200, `got ${replay.status}`);

  const other = await vault.createVaultMeta("a completely different passphrase");
  const clash = await call("/vault-meta", { method: "PUT", body: { meta: other.meta } });
  check("conflicting meta -> 409 (salt is immutable)", clash.status === 409, `got ${clash.status}`);

  const still = await call("/vault-meta");
  check("original meta survived the clash", still.json.meta?.salt === created.meta.salt);

  const rederived = await vault.deriveKey("correct horse battery staple", created.meta);
  check("re-derived key matches", rederived.equals(key));

  let wrongRejected = false;
  try {
    await vault.deriveKey("wrong passphrase entirely", created.meta);
  } catch (e) {
    wrongRejected = e.code === "wrong_passphrase";
  }
  check("wrong passphrase rejected up front", wrongRejected);
}

section("row push / pull");
{
  const row = {
    syncId: "host-alpha",
    updatedAt: "2026-03-01T10:00:00.000Z",
    name: "nas",
    ip: "10.0.0.9",
    password: "hunter2",
    key: "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END-----",
  };
  const blob = vault.sealRow("hosts", row, key);

  const push = await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: row.syncId, updatedAt: row.updatedAt, blob } },
  });
  check("push accepted", push.status === 200 && push.json.applied === true);

  const pull = await call("/sync/hosts");
  check("pull returns one row", pull.json.rows.length === 1);

  const stored = pull.json.rows[0];
  const opened = vault.openRow("hosts", stored.syncId, stored.blob, key);
  check("round-trip is lossless", opened.password === "hunter2" && opened.ip === "10.0.0.9");

  const serverSeesPlaintext =
    JSON.stringify(pull.json).includes("hunter2") ||
    JSON.stringify(pull.json).includes("10.0.0.9") ||
    JSON.stringify(pull.json).includes("BEGIN OPENSSH");
  check("server response leaks no plaintext", !serverSeesPlaintext);

  const dump = await new Promise((resolve) => {
    import("node:child_process").then(({ execFile }) => {
      execFile(
        "docker",
        ["exec", CONTAINER, "node", "-e",
         "const{DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('/data/sync.db');console.log(JSON.stringify(d.prepare('SELECT * FROM entity_rows').all()))"],
        (err, stdout) => resolve(stdout || ""),
      );
    });
  });
  const dbLeaks =
    dump.includes("hunter2") || dump.includes("10.0.0.9") || dump.includes("BEGIN OPENSSH");
  check("on-disk database leaks no plaintext", !dbLeaks);
}

section("last-write-wins");
{
  const older = {
    syncId: "host-alpha",
    updatedAt: "2026-01-01T00:00:00.000Z",
    name: "STALE",
  };
  const push = await call("/sync/hosts", {
    method: "POST",
    body: {
      row: { syncId: older.syncId, updatedAt: older.updatedAt, blob: vault.sealRow("hosts", older, key) },
    },
  });
  check("stale push -> 200 applied:false", push.status === 200 && push.json.applied === false, JSON.stringify(push.json));
  check("stale push reason is 'stale'", push.json.reason === "stale");

  const pull = await call("/sync/hosts");
  const opened = vault.openRow("hosts", "host-alpha", pull.json.rows[0].blob, key);
  check("stored row was not clobbered", opened.name === "nas");

  const newer = { syncId: "host-alpha", updatedAt: "2026-06-01T00:00:00.000Z", name: "nas-renamed" };
  await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: newer.syncId, updatedAt: newer.updatedAt, blob: vault.sealRow("hosts", newer, key) } },
  });
  const after = await call("/sync/hosts");
  check("newer push wins", vault.openRow("hosts", "host-alpha", after.json.rows[0].blob, key).name === "nas-renamed");
}

section("mixed timestamp formats (CURRENT_TIMESTAMP vs toISOString)");
{
  // SQLite's column default produces "2026-07-01 12:00:00"; app code produces
  // "2026-07-01T12:00:00.000Z". Lexicographically the former sorts BEFORE the
  // latter on the same day, so a naive string `since` filter would misbehave.
  const sqliteStyle = { syncId: "host-beta", updatedAt: "2026-07-01 12:00:00", name: "beta" };
  await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: sqliteStyle.syncId, updatedAt: sqliteStyle.updatedAt, blob: vault.sealRow("hosts", sqliteStyle, key) } },
  });

  const before = await call("/sync/hosts?since=2026-07-01T11:00:00.000Z");
  const ids = before.json.rows.map((r) => r.syncId);
  check("space-separated ts is seen as NEWER than 11:00Z", ids.includes("host-beta"), JSON.stringify(ids));

  const after = await call("/sync/hosts?since=2026-07-01T13:00:00.000Z");
  check("and as OLDER than 13:00Z", !after.json.rows.map((r) => r.syncId).includes("host-beta"));

  const bad = await call("/sync/hosts?since=not-a-timestamp");
  check("malformed since -> 400 (no silent full resync)", bad.status === 400, `got ${bad.status}`);
}

section("tombstones");
{
  const del = await call("/sync/tombstones", {
    method: "POST",
    body: { entityType: "hosts", syncId: "host-beta" },
  });
  check("tombstone accepted", del.status === 200);

  const rows = await call("/sync/hosts");
  check("row removed", !rows.json.rows.map((r) => r.syncId).includes("host-beta"));

  const ts = await call("/sync/hosts/tombstones");
  check("tombstone listed", ts.json.tombstones.some((t) => t.syncId === "host-beta"));

  const resurrect = { syncId: "host-beta", updatedAt: "2027-01-01T00:00:00.000Z", name: "zombie" };
  const push = await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: resurrect.syncId, updatedAt: resurrect.updatedAt, blob: vault.sealRow("hosts", resurrect, key) } },
  });
  check("deletion beats a later push", push.status === 200 && push.json.reason === "deleted", JSON.stringify(push.json));

  const replay = await call("/sync/tombstones", {
    method: "POST",
    body: { entityType: "hosts", syncId: "host-beta" },
  });
  check("tombstone replay is idempotent", replay.status === 200);
}

section("tamper resistance");
{
  const row = { syncId: "cred-1", updatedAt: "2026-05-01T00:00:00.000Z", privateKey: "TOP SECRET" };
  const blob = vault.sealRow("sshCredentials", row, key);

  let movedRejected = false;
  try {
    vault.openRow("hosts", "cred-1", blob, key);
  } catch (e) {
    movedRejected = e.code === "decryption_failed";
  }
  check("blob moved to another entity type is rejected", movedRejected);

  let renamedRejected = false;
  try {
    vault.openRow("sshCredentials", "cred-2", blob, key);
  } catch (e) {
    renamedRejected = e.code === "decryption_failed";
  }
  check("blob refiled under another syncId is rejected", renamedRejected);

  const env = JSON.parse(blob);
  const ct = Buffer.from(env.ct, "base64");
  ct[0] ^= 0xff;
  env.ct = ct.toString("base64");
  let flippedRejected = false;
  try {
    vault.openRow("sshCredentials", "cred-1", JSON.stringify(env), key);
  } catch (e) {
    flippedRejected = e.code === "decryption_failed";
  }
  check("flipped ciphertext bit is rejected", flippedRejected);

  const otherKey = (await vault.createVaultMeta("some other passphrase here")).key;
  let wrongKeyRejected = false;
  try {
    vault.openRow("sshCredentials", "cred-1", blob, otherKey);
  } catch (e) {
    wrongKeyRejected = e.code === "decryption_failed";
  }
  check("wrong key is rejected", wrongKeyRejected);
}

section("input limits");
{
  const huge = "A".repeat(2 * 1024 * 1024);
  const res = await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: "big", updatedAt: "2026-01-01T00:00:00.000Z", blob: huge } },
  }).catch((e) => ({ status: "network:" + e.message, json: null }));
  check("oversized body rejected (413 or dropped)", res.status === 413 || String(res.status).startsWith("network"), `got ${res.status}`);

  const noBlob = await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: "x", updatedAt: "2026-01-01T00:00:00.000Z" } },
  });
  check("row without blob -> 400 (plaintext push refused)", noBlob.status === 400, `got ${noBlob.status}`);

  const badTs = await call("/sync/hosts", {
    method: "POST",
    body: { row: { syncId: "x", updatedAt: "whenever", blob: "e30=" } },
  });
  check("unparseable updatedAt -> 400", badTs.status === 400, `got ${badTs.status}`);

  const notJson = await fetch(BASE + "/sync/hosts", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
    body: "{not json",
  });
  check("malformed JSON -> 400", notJson.status === 400, `got ${notJson.status}`);

  const wrongMethod = await call("/sync/hosts", { method: "DELETE" });
  check("unsupported method -> 405", wrongMethod.status === 405, `got ${wrongMethod.status}`);
}

console.log(`\n${"=".repeat(46)}`);
console.log(`통과 ${pass} / 실패 ${fail}`);
process.exit(fail === 0 ? 0 : 1);
