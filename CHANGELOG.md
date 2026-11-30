# Changelog — vamp-vault

## 2026-11-30 — Encrypted titles, stronger KDF, payload validation

### Fixed: note titles are now encrypted

Previously, each stored entry kept the note title in **plaintext** next to the
encrypted payload (`{ id, title, createdAt, payload }` in `localStorage` and
in exported JSON), while the README claimed storage was "ciphertext only".
That claim was false — anyone reading `localStorage` learned every note title.

Now the title lives **only inside the encrypted payload** (the note body is
sealed as `JSON.stringify({ title, body })`). Stored entries are
`{ id, createdAt, payload }`, and the list shows a generic "Sealed note N"
label until a note is decrypted with the passphrase. The README's
"ciphertext only" claim is now true for note content: the only plaintext in
storage is the entry id and the sealed timestamp.

### Migration (automatic, no passphrase needed)

Vaults created before this change still open. On load, `migrateLegacyEntries()`
drops any plaintext `title` field from stored entries and re-saves the vault.
Nothing is lost: the title also exists inside the encrypted payload, so
dropping the plaintext copy only removes the leak. Exported JSON from older
versions is normalized the same way on import (`deserializeVault`).

### Stronger crypto

- PBKDF2-SHA256 raised from 100,000 to **310,000 iterations** for new notes
  (matching crypt-share). Old v1 payloads (100,000 iterations, no AAD) still
  decrypt; new notes are sealed as payload version 2.
- New payloads bind **AAD** (version, KDF, iterations, salt, IV) to the
  AES-GCM authentication tag, so tampering with any of those fields breaks
  decryption.
- `validatePayload()` now rejects unknown versions/algorithms, out-of-range
  iteration counts (a payload claiming `iterations: 1` is refused), and
  malformed or wrong-length salt/IV/ciphertext. `base64ToBytes()` rejects
  malformed Base64 instead of throwing a raw `TypeError` from `atob`.

### Tests

17 tests (`node --test`): round-trip, wrong-passphrase/tamper failures,
per-note randomness, vault serialization, a test proving titles are not
recoverable from stored JSON without the passphrase, legacy migration,
v1 backward compatibility, v2 AAD binding, and payload-validation rejection
cases.
