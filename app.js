// vamp-vault — client-side encrypted notes vault
// Pure crypto logic (works in browsers and Node >= 20 via WebCrypto).
// UI wiring at the bottom is guarded so this module is importable in tests.

const PBKDF2_ITERATIONS = 310000;
const LEGACY_PBKDF2_ITERATIONS = 100000;
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 2000000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const VAULT_APP = "vamp-vault";
const VAULT_VERSION = 1;
// Payload versions: v1 = the original format (100k iterations, no AAD);
// v2 = current format (310k iterations, AAD binding salt/iv/iterations).
// v1 payloads still decrypt; new notes are always sealed as v2.
const PAYLOAD_VERSION = 2;
const LEGACY_PAYLOAD_VERSION = 1;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto is not available in this environment");
  }
  return subtle;
}

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < view.length; i += chunk) {
    binary += String.fromCharCode(...view.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(base64) {
  if (typeof base64 !== "string") {
    throw new TypeError("base64 input must be a string");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64) || base64.length % 4 !== 0) {
    throw new TypeError("base64 input is malformed");
  }
  let binary;
  try {
    binary = atob(base64);
  } catch {
    throw new TypeError("base64 input is malformed");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function normalizeSalt(salt) {
  if (typeof salt === "string") return base64ToBytes(salt);
  if (salt instanceof Uint8Array) return salt;
  if (salt instanceof ArrayBuffer) return new Uint8Array(salt);
  if (ArrayBuffer.isView(salt)) {
    return new Uint8Array(salt.buffer, salt.byteOffset, salt.byteLength);
  }
  throw new TypeError("salt must be a Uint8Array, ArrayBuffer, or base64 string");
}

export async function deriveKey(passphrase, salt, iterations = PBKDF2_ITERATIONS) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new TypeError("passphrase must be a non-empty string");
  }
  if (!Number.isSafeInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new TypeError(`PBKDF2 iterations must be an integer between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`);
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: normalizeSalt(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function additionalData(payload) {
  return encoder.encode(
    `vamp-vault:v${payload.version}:PBKDF2-SHA256:${payload.iterations}:${payload.salt}:${payload.iv}`,
  );
}

/**
 * Validate an encryptNote payload (v1 legacy or v2 current) and return a
 * normalized copy. Rejects unknown versions/algorithms, out-of-range
 * iteration counts, and malformed or wrong-length salt/IV/ciphertext.
 */
export function validatePayload(data) {
  const payload = typeof data === "string" ? JSON.parse(data) : data;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new TypeError("payload must be an object");
  }
  if (payload.version !== PAYLOAD_VERSION && payload.version !== LEGACY_PAYLOAD_VERSION) {
    throw new TypeError(`unsupported vamp-vault payload version: ${payload.version}`);
  }
  if (payload.algorithm !== "AES-GCM") {
    throw new TypeError(`unsupported algorithm: ${payload.algorithm}`);
  }
  if (payload.kdf !== "PBKDF2-SHA256") {
    throw new TypeError(`unsupported key derivation function: ${payload.kdf}`);
  }
  if (!Number.isSafeInteger(payload.iterations)) {
    throw new TypeError("PBKDF2 iterations must be an integer");
  }
  // Each version pins its iteration count, so a weak-KDF payload (e.g.
  // iterations: 1) can never be smuggled in.
  const expected = payload.version === PAYLOAD_VERSION ? PBKDF2_ITERATIONS : LEGACY_PBKDF2_ITERATIONS;
  if (payload.iterations !== expected) {
    throw new TypeError(
      `PBKDF2 iterations must be ${expected} for payload version ${payload.version}`,
    );
  }
  if (typeof payload.salt !== "string" || typeof payload.iv !== "string" || typeof payload.ciphertext !== "string") {
    throw new TypeError("payload must include salt, iv, and ciphertext strings");
  }
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  if (salt.length !== SALT_BYTES) throw new TypeError(`payload salt must be ${SALT_BYTES} bytes`);
  if (iv.length !== IV_BYTES) throw new TypeError(`payload IV must be ${IV_BYTES} bytes`);
  if (ciphertext.length < 16) throw new TypeError("payload ciphertext is too short");
  return {
    version: payload.version,
    algorithm: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: payload.iterations,
    salt: payload.salt,
    iv: payload.iv,
    ciphertext: payload.ciphertext,
  };
}

/**
 * A stable, non-secret identifier for a sealed note, derived from its
 * ciphertext only: the first 12 base64 characters of the ciphertext plus
 * its length in bytes. It reveals nothing about the plaintext — the
 * ciphertext is already visible to anyone holding the vault file, and a
 * random salt/IV makes every note's prefix effectively unique — but it
 * lets the note list tell sealed notes apart without decrypting them.
 * (Titles live inside the encrypted payload, so the list cannot show
 * them; before this, every note looked identical: "Sealed note N".)
 */
export function ciphertextFingerprint(payload) {
  const data = validatePayload(notePayload(payload) ?? payload);
  return {
    prefix: data.ciphertext.slice(0, 12),
    bytes: base64ToBytes(data.ciphertext).length,
  };
}

/**
 * Re-encrypt every entry under a new passphrase. Each note is decrypted
 * with the old passphrase (v1 and v2 payloads both decrypt) and sealed
 * again as v2 with the new one; id and createdAt are preserved and the
 * order is unchanged, so existing vaults keep working — a v1 note is
 * silently upgraded to v2 in the process. All notes are decrypted first:
 * if any one fails with the old passphrase, nothing is re-encrypted and
 * the original entries are left untouched.
 */
export async function changePassphrase(entries, oldPassphrase, newPassphrase) {
  if (!Array.isArray(entries)) {
    throw new TypeError("entries must be an array");
  }
  if (typeof oldPassphrase !== "string" || oldPassphrase.length === 0) {
    throw new TypeError("current passphrase is required");
  }
  if (typeof newPassphrase !== "string" || newPassphrase.length === 0) {
    throw new TypeError("new passphrase is required");
  }
  if (oldPassphrase === newPassphrase) {
    throw new Error("new passphrase must differ from the current one");
  }
  const decrypted = [];
  for (const entry of entries) {
    const normalized = normalizeEntry(entry);
    const payload = notePayload(normalized);
    decrypted.push({
      id: normalized.id,
      createdAt: normalized.createdAt,
      plaintext: await decryptNote(payload, oldPassphrase),
    });
  }
  const reencrypted = [];
  for (const { id, createdAt, plaintext } of decrypted) {
    const next = { payload: await encryptNote(plaintext, newPassphrase) };
    if (typeof id === "string" && id.length > 0) next.id = id;
    if (typeof createdAt === "string" && createdAt.length > 0) next.createdAt = createdAt;
    reencrypted.push(next);
  }
  return reencrypted;
}

export async function encryptNote(plaintext, passphrase) {
  if (typeof plaintext !== "string") {
    throw new TypeError("plaintext must be a string");
  }
  const subtle = getSubtle();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(passphrase, salt);
  const payloadWithoutCiphertext = {
    version: PAYLOAD_VERSION,
    algorithm: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
  };
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: additionalData(payloadWithoutCiphertext) },
    key,
    encoder.encode(plaintext),
  );
  return {
    ...payloadWithoutCiphertext,
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

export async function decryptNote(payload, passphrase) {
  const data = validatePayload(payload);
  const subtle = getSubtle();
  const key = await deriveKey(passphrase, base64ToBytes(data.salt), data.iterations);
  let plaintext;
  try {
    plaintext = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64ToBytes(data.iv),
        // v1 payloads were sealed without AAD; v2 payloads bind the AAD.
        ...(data.version === PAYLOAD_VERSION ? { additionalData: additionalData(data) } : {}),
      },
      key,
      base64ToBytes(data.ciphertext),
    );
  } catch {
    throw new Error("Decryption failed: wrong passphrase or corrupted data");
  }
  return decoder.decode(plaintext);
}

function isEncryptedNote(note) {
  return (
    note !== null &&
    typeof note === "object" &&
    typeof note.salt === "string" &&
    typeof note.iv === "string" &&
    typeof note.ciphertext === "string"
  );
}

function notePayload(note) {
  // Accept either a bare encryptNote payload or a vault entry wrapping one.
  if (isEncryptedNote(note)) return note;
  if (note && typeof note === "object" && isEncryptedNote(note.payload)) {
    return note.payload;
  }
  return null;
}

/**
 * Normalize one stored entry to the current shape: { id, createdAt, payload }.
 * Titles are NEVER stored in plaintext — the title lives inside the encrypted
 * payload only (see the migration note in README/CHANGELOG). A legacy entry
 * that still carries a plaintext `title` has it dropped here; the encrypted
 * copy of the title inside the payload is unaffected.
 */
export function normalizeEntry(note) {
  const payload = notePayload(note);
  if (!payload) {
    throw new TypeError("every vault note must be an encrypted payload");
  }
  const validPayload = validatePayload(payload);
  if (isEncryptedNote(note)) return validPayload; // bare payload, kept as-is
  const entry = { payload: validPayload };
  if (typeof note.id === "string" && note.id.length > 0) entry.id = note.id;
  if (typeof note.createdAt === "string" && note.createdAt.length > 0) entry.createdAt = note.createdAt;
  return entry;
}

/**
 * Migrate stored entries to the current shape, dropping any plaintext
 * `title` fields left over from pre-v2 vaults. Returns
 * { entries, migrated } where `migrated` counts entries that lost a
 * plaintext title. No passphrase is needed: the title also exists inside
 * the encrypted payload, so dropping the plaintext copy loses nothing.
 */
export function migrateLegacyEntries(notes) {
  const list = Array.isArray(notes) ? notes : notes?.notes;
  if (!Array.isArray(list)) {
    throw new TypeError("migrateLegacyEntries expects an array of notes or a vault object");
  }
  let migrated = 0;
  const entries = list.map((note) => {
    if (note && typeof note === "object" && typeof note.title === "string") migrated += 1;
    return normalizeEntry(note);
  });
  return { entries, migrated };
}

export function serializeVault(notes) {
  const list = Array.isArray(notes) ? notes : notes?.notes;
  if (!Array.isArray(list)) {
    throw new TypeError("serializeVault expects an array of notes or a vault object");
  }
  const normalized = list.map((note) => normalizeEntry(note));
  return JSON.stringify(
    {
      app: VAULT_APP,
      version: VAULT_VERSION,
      exportedAt: new Date().toISOString(),
      notes: normalized,
    },
    null,
    2,
  );
}

export function deserializeVault(data) {
  const vault = typeof data === "string" ? JSON.parse(data) : data;
  if (!vault || typeof vault !== "object" || !Array.isArray(vault.notes)) {
    throw new TypeError("vault data must be an object with a notes array");
  }
  // Legacy entries are normalized on the way in (plaintext titles dropped).
  const { entries } = migrateLegacyEntries(vault.notes);
  return {
    app: VAULT_APP,
    version: VAULT_VERSION,
    notes: entries,
  };
}

// ---------------------------------------------------------------------------
// Browser UI wiring (skipped under Node / tests)
// ---------------------------------------------------------------------------

if (typeof document !== "undefined") {
  const STORAGE_KEY = "vamp-vault:entries";

  const passphraseInput = document.querySelector("#passphrase");
  const titleInput = document.querySelector("#note-title");
  const bodyInput = document.querySelector("#note-body");
  const saveButton = document.querySelector("#save-note");
  const listEl = document.querySelector("#note-list");
  const statusEl = document.querySelector("#status");
  const exportButton = document.querySelector("#export-vault");
  const importInput = document.querySelector("#import-vault");
  const currentPassphraseInput = document.querySelector("#current-passphrase");
  const newPassphraseInput = document.querySelector("#new-passphrase");
  const confirmNewPassphraseInput = document.querySelector("#confirm-new-passphrase");
  const changePassphraseButton = document.querySelector("#change-passphrase");

  let entries = loadEntries();
  render();

  function loadEntries() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.notes)) return [];
      // Migration: pre-v2 vaults stored note titles in plaintext next to the
      // encrypted payload. The title also lives inside the encrypted payload,
      // so dropping the plaintext copy loses nothing — see CHANGELOG.md.
      const { entries: migratedEntries, migrated } = migrateLegacyEntries(parsed.notes);
      if (migrated > 0) {
        localStorage.setItem(STORAGE_KEY, serializeVault(migratedEntries));
      }
      return migratedEntries;
    } catch {
      return [];
    }
  }

  function persist() {
    localStorage.setItem(STORAGE_KEY, serializeVault(entries));
  }

  function setStatus(message, isError = false) {
    statusEl.textContent = message;
    statusEl.classList.toggle("error", isError);
  }

  function render() {
    listEl.innerHTML = "";
    if (entries.length === 0) {
      const empty = document.createElement("li");
      empty.className = "empty";
      empty.textContent = "The vault is empty. Seal your first note above.";
      listEl.append(empty);
      return;
    }
    entries.forEach((entry, index) => {
      const item = document.createElement("li");
      item.className = "note-card";

      const heading = document.createElement("h3");
      // Titles are encrypted: the list shows only a generic label until the
      // note is decrypted with the passphrase.
      heading.textContent = `Sealed note ${index + 1}`;

      const meta = document.createElement("p");
      meta.className = "meta";
      // Titles are encrypted, so the list identifies each note by its
      // ciphertext fingerprint (first 12 base64 chars + size) and the
      // date it was sealed — enough to tell notes apart, nothing that
      // weakens the encryption.
      const fingerprint = ciphertextFingerprint(entry);
      const fingerprintText = `ciphertext ${fingerprint.prefix}… · ${fingerprint.bytes} B`;
      meta.textContent = entry.createdAt
        ? `Sealed ${new Date(entry.createdAt).toLocaleString()} · ${fingerprintText}`
        : `Sealed note · ${fingerprintText}`;

      const body = document.createElement("p");
      body.className = "note-body";
      body.textContent = "Encrypted — decrypt with your passphrase to read.";

      const actions = document.createElement("div");
      actions.className = "actions";

      const decryptButton = document.createElement("button");
      decryptButton.type = "button";
      decryptButton.textContent = "Decrypt";
      decryptButton.addEventListener("click", async () => {
        try {
          const plain = await decryptNote(
            notePayload(entry),
            passphraseInput.value,
          );
          const parsed = JSON.parse(plain);
          heading.textContent = parsed.title || heading.textContent;
          body.textContent = parsed.body ?? "";
          setStatus("Note decrypted.");
        } catch (error) {
          setStatus(error.message, true);
        }
      });

      const deleteButton = document.createElement("button");
      deleteButton.type = "button";
      deleteButton.className = "ghost";
      deleteButton.textContent = "Delete";
      deleteButton.addEventListener("click", () => {
        entries.splice(index, 1);
        persist();
        render();
        setStatus("Note deleted.");
      });

      actions.append(decryptButton, deleteButton);
      item.append(heading, meta, body, actions);
      listEl.append(item);
    });
  }

  saveButton.addEventListener("click", async () => {
    const passphrase = passphraseInput.value;
    const title = titleInput.value.trim();
    const body = bodyInput.value;
    if (!passphrase) {
      setStatus("Enter a passphrase first.", true);
      return;
    }
    if (!body.trim()) {
      setStatus("Write something to seal.", true);
      return;
    }
    try {
      const payload = await encryptNote(
        JSON.stringify({ title, body }),
        passphrase,
      );
      entries.unshift({
        id: globalThis.crypto.randomUUID(),
        createdAt: new Date().toISOString(),
        payload,
      });
      persist();
      titleInput.value = "";
      bodyInput.value = "";
      render();
      setStatus("Note sealed in the vault.");
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  exportButton.addEventListener("click", () => {
    const blob = new Blob([serializeVault(entries)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "vamp-vault.json";
    link.click();
    URL.revokeObjectURL(url);
    setStatus("Encrypted vault exported.");
  });

  importInput.addEventListener("change", async () => {
    const [file] = importInput.files;
    if (!file) return;
    try {
      const vault = deserializeVault(await file.text());
      entries = vault.notes;
      persist();
      render();
      setStatus(`Imported ${entries.length} sealed note(s).`);
    } catch (error) {
      setStatus(`Import failed: ${error.message}`, true);
    } finally {
      importInput.value = "";
    }
  });

  changePassphraseButton.addEventListener("click", async () => {
    const current = currentPassphraseInput.value;
    const next = newPassphraseInput.value;
    const confirm = confirmNewPassphraseInput.value;
    if (!current || !next) {
      setStatus("Enter the current passphrase and a new one.", true);
      return;
    }
    if (next !== confirm) {
      setStatus("The new passphrases do not match.", true);
      return;
    }
    try {
      entries = await changePassphrase(entries, current, next);
      persist();
      render();
      currentPassphraseInput.value = "";
      newPassphraseInput.value = "";
      confirmNewPassphraseInput.value = "";
      setStatus(`Passphrase changed — ${entries.length} note(s) re-sealed.`);
    } catch (error) {
      setStatus(error.message, true);
    }
  });
}
