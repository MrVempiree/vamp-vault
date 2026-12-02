import { test } from "node:test";
import assert from "node:assert/strict";
import {
  deriveKey,
  encryptNote,
  decryptNote,
  serializeVault,
  deserializeVault,
  bytesToBase64,
  base64ToBytes,
  ciphertextFingerprint,
  changePassphrase,
} from "../app.js";

test("encrypt -> decrypt round-trip restores the plaintext", async () => {
  const payload = await encryptNote("meet me at midnight", "correct horse");
  assert.equal(typeof payload.salt, "string");
  assert.equal(typeof payload.iv, "string");
  assert.equal(typeof payload.ciphertext, "string");
  const plain = await decryptNote(payload, "correct horse");
  assert.equal(plain, "meet me at midnight");
});

test("round-trip preserves unicode and empty strings", async () => {
  for (const text of ["", "🦇 crimson moon — café", "line one\nline two"]) {
    const payload = await encryptNote(text, "pw");
    assert.equal(await decryptNote(payload, "pw"), text);
  }
});

test("wrong passphrase fails to decrypt", async () => {
  const payload = await encryptNote("secret", "right-passphrase");
  await assert.rejects(() => decryptNote(payload, "wrong-passphrase"), {
    message: /Decryption failed/,
  });
});

test("tampered ciphertext fails to decrypt", async () => {
  const payload = await encryptNote("secret", "pw");
  const bytes = base64ToBytes(payload.ciphertext);
  bytes[0] ^= 0xff;
  const tampered = { ...payload, ciphertext: bytesToBase64(bytes) };
  await assert.rejects(() => decryptNote(tampered, "pw"), {
    message: /Decryption failed/,
  });
});

test("same plaintext encrypts differently each time (random salt and iv)", async () => {
  const first = await encryptNote("same", "pw");
  const second = await encryptNote("same", "pw");
  assert.notEqual(first.salt, second.salt);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("deriveKey returns a usable AES-GCM key and rejects empty passphrase", async () => {
  const salt = new Uint8Array(16).fill(7);
  const key = await deriveKey("pw", salt);
  assert.equal(key.algorithm.name, "AES-GCM");
  assert.equal(key.algorithm.length, 256);
  await assert.rejects(() => deriveKey("", salt), TypeError);
});

test("decryptNote accepts a JSON string payload", async () => {
  const payload = await encryptNote("stringy", "pw");
  assert.equal(await decryptNote(JSON.stringify(payload), "pw"), "stringy");
});

test("serializeVault -> deserializeVault round-trip keeps notes decryptable", async () => {
  const first = await encryptNote("first note", "pw");
  const second = await encryptNote("second note", "pw");
  const json = serializeVault([first, second]);
  const vault = deserializeVault(json);
  assert.equal(vault.app, "vamp-vault");
  assert.equal(vault.notes.length, 2);
  assert.equal(await decryptNote(vault.notes[0], "pw"), "first note");
  assert.equal(await decryptNote(vault.notes[1], "pw"), "second note");
});

test("deserializeVault rejects malformed vault data", () => {
  assert.throws(() => deserializeVault("{}"), TypeError);
  assert.throws(() => deserializeVault('{"notes":[{"nope":true}]}'), TypeError);
  assert.throws(() => serializeVault([{ nope: true }]), TypeError);
});

test("base64 helpers round-trip arbitrary bytes", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 255, 42]);
  assert.deepEqual(base64ToBytes(bytesToBase64(bytes)), bytes);
});

test("note titles are NOT recoverable from stored data without the passphrase", async () => {
  const { migrateLegacyEntries, normalizeEntry, validatePayload } = await import("../app.js");
  const payload = await encryptNote(
    JSON.stringify({ title: "My secret holiday plan", body: "Book the red-eye flight." }),
    "vault passphrase",
  );
  const entry = {
    id: "00000000-0000-4000-8000-000000000001",
    createdAt: "2026-11-30T00:00:00.000Z",
    payload,
  };
  const stored = serializeVault([entry]);
  // The stored JSON must not contain the title (or the body) anywhere.
  assert.equal(stored.includes("My secret holiday plan"), false);
  assert.equal(stored.includes("red-eye flight"), false);
  assert.equal(stored.includes("secret holiday"), false);
  // ...but the title is still inside the encrypted payload once decrypted.
  const vault = deserializeVault(stored);
  assert.equal(vault.notes[0].title, undefined);
  const parsed = JSON.parse(await decryptNote(vault.notes[0].payload, "vault passphrase"));
  assert.equal(parsed.title, "My secret holiday plan");
  assert.equal(parsed.body, "Book the red-eye flight.");
  // And the normalized entry carries no title field at all.
  assert.equal("title" in normalizeEntry(entry), false);
  assert.equal(validatePayload(payload).version, 2);
  void migrateLegacyEntries;
});

test("legacy migration drops plaintext titles without losing the note", async () => {
  const { migrateLegacyEntries } = await import("../app.js");
  const payload = await encryptNote(
    JSON.stringify({ title: "Old title", body: "Old body" }),
    "pw",
  );
  // A pre-v2 entry: title stored in plaintext next to the payload.
  const legacy = [
    { id: "id-1", title: "Old title", createdAt: "2026-01-01T00:00:00.000Z", payload },
    { id: "id-2", createdAt: "2026-01-02T00:00:00.000Z", payload },
  ];
  const { entries, migrated } = migrateLegacyEntries(legacy);
  assert.equal(migrated, 1);
  assert.equal(entries.length, 2);
  assert.equal("title" in entries[0], false);
  assert.equal("title" in entries[1], false);
  // The migrated vault still decrypts, title intact inside the payload.
  const parsed = JSON.parse(await decryptNote(entries[0].payload, "pw"));
  assert.equal(parsed.title, "Old title");
  // serializeVault also strips titles, so a migrated vault never re-leaks one.
  const stored = serializeVault(legacy);
  assert.equal(stored.includes("Old title"), false);
  const roundTripped = deserializeVault(stored);
  assert.equal(JSON.parse(await decryptNote(roundTripped.notes[0].payload, "pw")).title, "Old title");
});

test("v1 legacy payloads (100k iterations, no AAD) still decrypt", async () => {
  // Build a v1 payload exactly the way the old code sealed notes.
  const subtle = globalThis.crypto.subtle;
  const encoder = new TextEncoder();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey("legacy pw", salt, 100000);
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode("sealed before the v2 upgrade"),
  );
  const legacyPayload = {
    version: 1,
    algorithm: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: 100000,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
  assert.equal(await decryptNote(legacyPayload, "legacy pw"), "sealed before the v2 upgrade");
  await assert.rejects(() => decryptNote(legacyPayload, "wrong pw"), /Decryption failed/);
});

test("new notes are v2: 310,000 iterations with AAD binding", async () => {
  const payload = await encryptNote("v2 note", "pw");
  assert.equal(payload.version, 2);
  assert.equal(payload.iterations, 310000);
  // Tampering with any AAD-bound field breaks decryption.
  const flip = (value) => (value[0] === "A" ? "B" : "A") + value.slice(1);
  await assert.rejects(() => decryptNote({ ...payload, salt: flip(payload.salt) }, "pw"), /Decryption failed/);
  await assert.rejects(() => decryptNote({ ...payload, iv: flip(payload.iv) }, "pw"), /Decryption failed/);
  await assert.rejects(() => decryptNote({ ...payload, iterations: 100000 }, "pw"), TypeError);
});

test("payload validation rejects weak-KDF, unknown-version, and malformed payloads", async () => {
  const { validatePayload } = await import("../app.js");
  const payload = await encryptNote("secret", "pw");
  // A weak-KDF payload (iterations: 1) must never be accepted.
  assert.throws(() => validatePayload({ ...payload, version: 1, iterations: 1 }), TypeError);
  assert.throws(() => validatePayload({ ...payload, version: 2, iterations: 100000 }), TypeError);
  assert.throws(() => validatePayload({ ...payload, version: 99 }), TypeError);
  assert.throws(() => validatePayload({ ...payload, algorithm: "AES-CBC" }), TypeError);
  assert.throws(() => validatePayload({ ...payload, kdf: "scrypt" }), TypeError);
  assert.throws(() => validatePayload({ ...payload, iterations: 310000.5 }), TypeError);
  assert.throws(() => validatePayload({ ...payload, salt: "AA==" }), TypeError);
  assert.throws(() => validatePayload({ ...payload, iv: "AA==" }), TypeError);
  assert.throws(() => validatePayload({ ...payload, ciphertext: "AA==" }), TypeError);
  assert.throws(() => validatePayload({ ...payload, salt: "not base64!!!" }), TypeError);
  assert.throws(() => validatePayload(null), TypeError);
  assert.throws(() => validatePayload("not json"), SyntaxError);
  await assert.rejects(() => decryptNote({ ...payload, version: 1, iterations: 1 }, "pw"), TypeError);
});

test("base64ToBytes rejects malformed input instead of throwing raw errors", () => {
  assert.throws(() => base64ToBytes(123), TypeError);
  assert.throws(() => base64ToBytes("!!!"), TypeError);
  assert.throws(() => base64ToBytes("abc"), TypeError); // bad length (not a multiple of 4)
  assert.throws(() => base64ToBytes("ab=c"), TypeError);
  assert.deepEqual(base64ToBytes("aGVsbG8="), new TextEncoder().encode("hello"));
});

test("deriveKey validates iteration counts", async () => {
  const salt = new Uint8Array(16).fill(7);
  await assert.rejects(() => deriveKey("pw", salt, 1), TypeError);
  await assert.rejects(() => deriveKey("pw", salt, 99_999), TypeError);
  await assert.rejects(() => deriveKey("pw", salt, 2_000_001), TypeError);
  const key = await deriveKey("pw", salt, 100000);
  assert.equal(key.algorithm.name, "AES-GCM");
});

test("ciphertextFingerprint identifies a note without decrypting it", async () => {
  const text = "meet me at midnight";
  const first = await encryptNote(text, "pw");
  const second = await encryptNote(text, "pw");
  const fp1 = ciphertextFingerprint(first);
  const fp2 = ciphertextFingerprint(second);
  // Same plaintext, different random salt/IV: different fingerprints.
  assert.notEqual(fp1.prefix, fp2.prefix);
  // Stable for the same payload, and the size is plaintext + 16-byte tag.
  assert.deepEqual(ciphertextFingerprint(first), fp1);
  assert.equal(fp1.prefix.length, 12);
  assert.equal(fp1.bytes, new TextEncoder().encode(text).length + 16);
  // Works on a wrapped entry too, and rejects garbage.
  assert.deepEqual(ciphertextFingerprint({ payload: first }), fp1);
  assert.throws(() => ciphertextFingerprint({ ciphertext: "AA==" }), TypeError);
});

test("changePassphrase re-seals notes under the new passphrase", async () => {
  const entries = [
    { id: "note-1", createdAt: "2026-11-26T00:00:00.000Z", payload: await encryptNote(JSON.stringify({ title: "One", body: "first" }), "old pw") },
    { id: "note-2", createdAt: "2026-11-27T00:00:00.000Z", payload: await encryptNote(JSON.stringify({ title: "Two", body: "second" }), "old pw") },
  ];
  const changed = await changePassphrase(entries, "old pw", "new pw");
  assert.equal(changed.length, 2);
  // Order, ids and dates are preserved; payloads are fresh v2 seals.
  assert.deepEqual(changed.map((e) => e.id), ["note-1", "note-2"]);
  assert.deepEqual(changed.map((e) => e.createdAt), ["2026-11-26T00:00:00.000Z", "2026-11-27T00:00:00.000Z"]);
  for (const entry of changed) {
    assert.equal(entry.payload.version, 2);
    assert.equal(entry.payload.iterations, 310000);
  }
  assert.equal(await decryptNote(changed[0].payload, "new pw"), JSON.stringify({ title: "One", body: "first" }));
  assert.equal(await decryptNote(changed[1].payload, "new pw"), JSON.stringify({ title: "Two", body: "second" }));
  await assert.rejects(() => decryptNote(changed[0].payload, "old pw"), /Decryption failed/);
  // The original entries are untouched.
  assert.equal(await decryptNote(entries[0].payload, "old pw"), JSON.stringify({ title: "One", body: "first" }));
});

test("changePassphrase upgrades a v1 note to v2", async () => {
  const subtle = globalThis.crypto.subtle;
  const encoder = new TextEncoder();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey("legacy pw", salt, 100000);
  const ciphertext = await subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode("sealed before the v2 upgrade"));
  const legacyPayload = {
    version: 1, algorithm: "AES-GCM", kdf: "PBKDF2-SHA256", iterations: 100000,
    salt: bytesToBase64(salt), iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
  const entries = [{ id: "legacy-1", createdAt: "2026-01-01T00:00:00.000Z", payload: legacyPayload }];
  const changed = await changePassphrase(entries, "legacy pw", "new pw");
  assert.equal(changed[0].payload.version, 2);
  assert.equal(changed[0].id, "legacy-1");
  assert.equal(changed[0].createdAt, "2026-01-01T00:00:00.000Z");
  assert.equal(await decryptNote(changed[0].payload, "new pw"), "sealed before the v2 upgrade");
});

test("changePassphrase fails atomically on a wrong current passphrase", async () => {
  const entries = [
    { id: "a", payload: await encryptNote("first", "old pw") },
    { id: "b", payload: await encryptNote("second", "old pw") },
  ];
  await assert.rejects(() => changePassphrase(entries, "wrong pw", "new pw"), /Decryption failed/);
  // Nothing was re-encrypted: the originals still open with the old passphrase.
  assert.equal(await decryptNote(entries[0].payload, "old pw"), "first");
  assert.equal(await decryptNote(entries[1].payload, "old pw"), "second");
  await assert.rejects(() => changePassphrase(entries, "old pw", "old pw"), /must differ/);
  await assert.rejects(() => changePassphrase(entries, "", "new pw"), /current passphrase is required/);
  await assert.rejects(() => changePassphrase(entries, "old pw", ""), /new passphrase is required/);
  await assert.rejects(() => changePassphrase("not an array", "old pw", "new pw"), /must be an array/);
});
