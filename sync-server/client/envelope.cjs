// Client-side vault crypto for termix-sync.
//
// This runs in the Electron main process, alongside remote-sync.cjs. It is the
// only place a Termix row exists in both cleartext and ciphertext: rows are
// sealed on their way out to the sync server and opened on their way back in.
// The server sees nothing but base64.
//
// Key derivation is scrypt over a passphrase the user supplies, with a salt
// published once to the server so every device derives the same key. The
// passphrase itself is never transmitted, never written to disk, and is held
// only as a derived key in memory for the life of the process.
//
// CommonJS on purpose: electron/ is .cjs, and this is meant to be required
// directly from remote-sync.cjs.

const crypto = require("node:crypto");

const VAULT_VERSION = 1;
const ENVELOPE_VERSION = 1;

const CIPHER = "aes-256-gcm";
const KEY_LENGTH = 32;
const IV_LENGTH = 12;
const SALT_LENGTH = 32;

// 128 * N * r = 128 * 131072 * 8 = ~134 MB of memory per derivation, which is
// what makes an offline guess against a stolen vault expensive. Derivation
// happens once per process, so the ~1s cost on modest hardware is paid at
// unlock time and never again.
const SCRYPT_PARAMS = Object.freeze({ N: 131072, r: 8, p: 1 });
const SCRYPT_MAXMEM = 256 * 1024 * 1024;

const VERIFIER_LABEL = "termix-sync/vault-verifier/v1";
const AAD_PREFIX = "termix-sync/v1";

class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

function scrypt(passphrase, salt, params) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      Buffer.from(passphrase, "utf8"),
      salt,
      KEY_LENGTH,
      { ...params, maxmem: SCRYPT_MAXMEM },
      (error, derived) => (error ? reject(error) : resolve(derived)),
    );
  });
}

/**
 * Bind a sealed payload to the identity it was stored under.
 *
 * Without this, a server (or anyone who can write to it) could move a blob
 * from one row to another -- swapping the credential attached to a host, for
 * instance -- and the ciphertext would still authenticate. With it, decryption
 * fails unless the blob is being read back under exactly the entity type and
 * syncId it was written under.
 */
function additionalData(entityType, syncId) {
  return Buffer.from(`${AAD_PREFIX}|${entityType}|${syncId}`, "utf8");
}

/**
 * Generate the parameters a new vault will use forever.
 *
 * Publish the returned `meta` to the server exactly once (PUT /vault-meta).
 * The server refuses to replace it, because changing the salt would orphan
 * every row already sealed under the old one.
 *
 * @param {string} passphrase
 * @returns {Promise<{meta: object, key: Buffer}>}
 */
async function createVaultMeta(passphrase) {
  assertUsablePassphrase(passphrase);

  const salt = crypto.randomBytes(SALT_LENGTH);
  const meta = {
    v: VAULT_VERSION,
    kdf: "scrypt",
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    keyLen: KEY_LENGTH,
    salt: salt.toString("base64"),
  };

  const key = await scrypt(passphrase, salt, SCRYPT_PARAMS);
  meta.verifier = verifierFor(key).toString("base64");

  return { meta, key };
}

function verifierFor(key) {
  return crypto.createHmac("sha256", key).update(VERIFIER_LABEL).digest();
}

/**
 * Derive the vault key for an existing vault.
 *
 * Throws `wrong_passphrase` rather than returning a key that would later
 * produce a wall of decryption failures.
 *
 * @param {string} passphrase
 * @param {object} meta as published by createVaultMeta / fetched from the server
 * @returns {Promise<Buffer>}
 */
async function deriveKey(passphrase, meta) {
  assertUsablePassphrase(passphrase);

  if (!meta || typeof meta !== "object") {
    throw new VaultError("missing_meta", "Vault metadata is required to derive a key.");
  }
  if (meta.v !== VAULT_VERSION || meta.kdf !== "scrypt") {
    throw new VaultError(
      "unsupported_vault",
      `Unsupported vault format (v=${meta.v}, kdf=${meta.kdf}).`,
    );
  }

  const salt = Buffer.from(meta.salt, "base64");
  const key = await scrypt(passphrase, salt, {
    N: meta.N,
    r: meta.r,
    p: meta.p,
  });

  if (typeof meta.verifier === "string") {
    const expected = Buffer.from(meta.verifier, "base64");
    const actual = verifierFor(key);
    if (
      expected.length !== actual.length ||
      !crypto.timingSafeEqual(expected, actual)
    ) {
      throw new VaultError(
        "wrong_passphrase",
        "That passphrase does not match this vault.",
      );
    }
  }

  return key;
}

/**
 * Seal one Termix row.
 *
 * The whole row goes inside, including its own `updatedAt`. The copy sent to
 * the server alongside the blob is only there so the server can answer
 * `?since=` queries; reconciliation on the client must use the authenticated
 * value recovered from inside the envelope, never the server's copy.
 *
 * @returns {string} base64-free JSON envelope, safe to hand to the server
 */
function sealRow(entityType, row, key) {
  if (!row || typeof row !== "object") {
    throw new VaultError("invalid_row", "sealRow expects a row object.");
  }
  if (!row.syncId) {
    throw new VaultError("invalid_row", "Cannot seal a row without a syncId.");
  }

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(CIPHER, key, iv);
  cipher.setAAD(additionalData(entityType, row.syncId));

  const plaintext = Buffer.from(JSON.stringify(row), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);

  return JSON.stringify({
    v: ENVELOPE_VERSION,
    iv: iv.toString("base64"),
    ct: ciphertext.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  });
}

/**
 * Open a sealed row.
 *
 * @param {string} entityType
 * @param {string} syncId the id the server returned this blob under
 * @param {string} blob
 * @param {Buffer} key
 * @returns {object} the original row
 */
function openRow(entityType, syncId, blob, key) {
  let envelope;
  try {
    envelope = JSON.parse(blob);
  } catch {
    throw new VaultError("corrupt_envelope", "Sealed payload is not valid JSON.");
  }

  if (envelope.v !== ENVELOPE_VERSION) {
    throw new VaultError(
      "unsupported_envelope",
      `Unsupported envelope version ${envelope.v}.`,
    );
  }

  const decipher = crypto.createDecipheriv(
    CIPHER,
    key,
    Buffer.from(envelope.iv, "base64"),
  );
  decipher.setAAD(additionalData(entityType, syncId));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));

  let plaintext;
  try {
    plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ct, "base64")),
      decipher.final(),
    ]);
  } catch {
    // GCM authentication covers both a wrong key and any tampering with the
    // ciphertext, the IV, or the (entityType, syncId) it was filed under.
    throw new VaultError(
      "decryption_failed",
      `Could not open ${entityType}/${syncId}: wrong vault key, or the payload was altered.`,
    );
  }

  const row = JSON.parse(plaintext.toString("utf8"));

  // The server told us which syncId this was stored under and the AAD already
  // proves the two agree; this catches the remaining case where the row's own
  // copy disagrees with both, which would mean a client wrote it wrong.
  if (row.syncId !== syncId) {
    throw new VaultError(
      "sync_id_mismatch",
      `Sealed row claims syncId ${row.syncId} but was stored as ${syncId}.`,
    );
  }

  return row;
}

function assertUsablePassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length < 12) {
    throw new VaultError(
      "weak_passphrase",
      "The vault passphrase must be at least 12 characters. It is the only thing " +
        "protecting your SSH keys on the sync server.",
    );
  }
}

module.exports = {
  createVaultMeta,
  deriveKey,
  sealRow,
  openRow,
  VaultError,
  VAULT_VERSION,
  ENVELOPE_VERSION,
};
