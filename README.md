![banner](assets/banner.svg)

# vamp-vault

A client-side encrypted notes vault — seal notes with a passphrase using WebCrypto (PBKDF2 + AES-GCM), with encrypted JSON export/import.

## Features

- Encrypt and decrypt notes entirely in the browser; plaintext never leaves your device
- PBKDF2-SHA256 key derivation (310,000 iterations) feeding AES-GCM-256, with the payload parameters bound by AAD
- Random salt and IV per note, so identical notes produce different ciphertext
- Note titles are encrypted too — they live only inside the encrypted payload, never in plaintext next to it. The list therefore identifies each sealed note by its ciphertext fingerprint (first 12 base64 characters of the ciphertext plus its size) and the date it was sealed — enough to tell notes apart, nothing that weakens the encryption.
- Change passphrase: re-seals every note under a new passphrase (`changePassphrase` in `app.js`), preserving ids, sealed dates and order; a v1 note is upgraded to v2 in the process. If any note fails to open with the current passphrase, nothing is changed.
- Export the whole vault as encrypted JSON and import it on another device
- Sealed notes persist locally in `localStorage` (ciphertext only — the only plaintext stored per entry is its id and sealed timestamp)
- Wrong passphrases and tampered ciphertext fail authentication cleanly
- Strict payload validation on decrypt: unknown versions/algorithms and weak-KDF payloads (e.g. `iterations: 1`) are refused

## Migration note (2026-11-30)

Vaults created before this change stored note titles in plaintext next to the encrypted payload, even though the README said storage was "ciphertext only". That is fixed: on load, plaintext `title` fields are dropped automatically and the vault is re-saved without them — no passphrase needed, because the title also exists inside the encrypted payload. Old v1 payloads (100,000 PBKDF2 iterations, no AAD) still decrypt. See [CHANGELOG.md](CHANGELOG.md).

## Usage

Serve the folder with any static file server, then open it in a browser:

```sh
npx serve .
# or
python3 -m http.server 8000
```

Enter a passphrase, write a note, and choose **Encrypt & save**. Use **Decrypt** on a sealed note to read it again, **Export vault JSON** to download a backup, and **Import vault** to restore one. **Change passphrase** re-seals the whole vault under a new passphrase.

The crypto logic is also importable as a module:

```js
import { encryptNote, decryptNote, serializeVault, deserializeVault } from "./app.js";

const payload = await encryptNote("meet me at midnight", "my passphrase");
const plain = await decryptNote(payload, "my passphrase"); // "meet me at midnight"

const backup = serializeVault([payload]);   // encrypted JSON string
const vault = deserializeVault(backup);     // { app, version, notes }
```

## Tests

```sh
node --test
```

Tests (21) cover the encrypt/decrypt round-trip, wrong-passphrase and tamper failures, per-note randomness, vault serialization, a test proving note titles are not recoverable from stored JSON without the passphrase, legacy migration (plaintext titles dropped, notes still decrypt), v1 backward compatibility, v2 AAD binding, payload-validation rejection cases, the ciphertext fingerprint, and passphrase change (re-seal, v1 upgrade, atomic failure on a wrong current passphrase). Requires Node 20 or newer (for WebCrypto).

## License

MIT © Lavish Gangwar. See [LICENSE](LICENSE).
