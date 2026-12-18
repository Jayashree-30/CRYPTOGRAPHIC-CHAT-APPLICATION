# crypchat: Project Report

## 1. Abstract
crypchat is a real-time, multi-user chat application with **end-to-end encryption (E2EE)**. Messages are encrypted in the sender's browser and decrypted only in the recipient's browser. The server is a *blind relay*: it routes ciphertext but can never read, modify or forge it. The project demonstrates modern applied cryptography (ECDH, HKDF, AES-GCM) using only the standard Web Crypto API and Node.js, with no third-party dependencies.

## 2. Problem statement
Conventional chat servers can read every message, so a breach, a malicious admin or a legal request exposes all conversations. The goal is a chat system where the server is untrusted and confidentiality, integrity and authenticity are enforced by cryptography on the endpoints.

## 3. Objectives
1. Confidentiality: only the two participants can read a message.
2. Integrity: any modification in transit is detected.
3. Authenticity and anti-replay: messages cannot be forged, replayed or reflected.
4. Key trust: detect key substitution (man-in-the-middle) attempts.
5. Usable, polished interface and a tested, reproducible codebase.

## 4. Technology stack
| Layer | Choice | Reason |
|---|---|---|
| Runtime | Node.js 20+ | Built-in HTTP server and test runner, so zero dependencies |
| Transport | HTTP POST + Server-Sent Events | Simple real-time push without extra libraries |
| Crypto | Web Crypto API (`crypto.subtle`) | Audited native implementation, no hand-rolled crypto |
| Frontend | Vanilla JS (ES modules), CSS | No build step, easy to review |
| Tests | `node:test` | 11 automated tests |

## 5. System architecture
```
Browser A                          Relay server                       Browser B
─────────                          ────────────                       ─────────
generate ECDH key pair
send public key ───────────────▶   roster {user → public key}  ◀─────  send public key
ECDH(privA, pubB) ─▶ HKDF ─▶ AES key          │             AES key ◀─ HKDF ◀─ ECDH(privB, pubA)
encrypt(msg, AAD) ──▶ {n, iv, ct} ──▶ queue/forward ──▶ {n, iv, ct} ──▶ verify + decrypt
```

### Modules
| File | Responsibility |
|---|---|
| `server.js` | Registration with bearer tokens, public-key roster, SSE push, offline queue (max 100 per user), static hosting, security headers (CSP, nosniff, no-referrer), input validation, path-traversal protection |
| `public/crypto.js` | Identity generation, fingerprints, safety numbers, session-key derivation, message encryption and decryption, counter generation |
| `public/app.js` | Login and identity persistence, key pinning (TOFU), session cache, replay checks, rendering (built with `textContent` to prevent XSS) |
| `public/index.html`, `style.css` | Interface: glass-style dark theme, avatars, presence, animated bubbles, "How it works" panel |
| `test/` | Unit tests for crypto and integration tests for the server |

## 6. Cryptographic protocol
1. **Identity:** each user generates an ECDH P-256 key pair in the browser. The private key is stored locally; the public key is registered with the server.
2. **Key agreement:** `secret = ECDH(myPrivate, theirPublic)`. Both parties compute the same secret without transmitting it.
3. **Key derivation:** `key = HKDF-SHA256(secret, salt = SHA-256(sorted public keys), info = "crypchat-v2")` yields an AES-256-GCM key bound to this pair of users.
4. **Encryption:** `AES-256-GCM(key, iv = 96 random bits, AAD = sender|recipient|counter)`. The packet sent is `{n, iv, ct}`.
5. **Decryption and checks:** the receiver rejects the message if the counter is not greater than the last one seen, or if GCM authentication fails.
6. **Verification:** a *safety number* (digits derived from both public keys) is identical for both users and is compared out-of-band. Contacts' keys are pinned on first sight (TOFU) and a banner warns if one changes.

## 7. Threat model and mitigations
| Threat | Mitigation |
|---|---|
| Eavesdropper on the network or server reads messages | AES-256-GCM; the server only sees ciphertext |
| Attacker modifies a message | GCM authentication tag fails, message discarded |
| Replay of an old message | Strictly increasing counter, last-seen value persisted |
| Reflection (message sent back to its author) | Direction (sender|recipient) is part of the AAD |
| Impersonating another user to the server | Sender identity comes from the bearer token, not the request body; usernames can only be reclaimed with their token |
| Server swaps a contact's public key (MITM) | TOFU key pinning, change warning, safety-number verification |
| XSS through message content | Messages rendered with `textContent`; strict CSP |
| Path traversal / oversized requests | Path normalisation check; 32 KB body cap and payload validation |

## 8. Testing
`npm test` runs 11 tests, all passing:
- Both sides derive the same key; round-trip encryption works.
- Ciphertext hides plaintext; IVs are unique.
- Tampered ciphertext is rejected.
- Altering counter, sender or recipient breaks authentication (including reflection).
- A third party with a different key cannot decrypt.
- Safety numbers are symmetric; counters strictly increase.
- Server: registration, duplicate-name rejection, token enforcement, offline queue delivered byte-for-byte, static serving and traversal blocking.

## 9. How to run
```bash
npm start    # http://localhost:3000
npm test
```
Open two different browsers (or a normal and a private window), join with two usernames and chat. Expand **"ciphertext on the wire"** under a message to see exactly what the server relayed.

## 10. Limitations and future work
- **Forward secrecy:** add the Double Ratchet (Signal protocol) with ephemeral keys.
- **Key storage:** use non-extractable keys in IndexedDB or passphrase-wrapped keys instead of `localStorage`.
- **Transport:** deploy behind HTTPS; move to WebSockets with a first-message handshake instead of a token in the query string.
- **Persistence:** store encrypted history and queue in a database; support multiple devices.
- **Group chat:** sender keys or per-group key agreement.
- **Signatures:** add ECDSA identity signatures and signed pre-keys for stronger first-contact authentication.

## 11. Likely viva questions
- *Why ECDH instead of RSA?* Smaller keys, fast, and a clean fit for deriving a symmetric key.
- *Why GCM?* It is authenticated encryption, so confidentiality and integrity come together; AAD lets us bind metadata.
- *Can the server read messages?* No: it never has any private key or derived session key.
- *What if the server lies about a public key?* That is the MITM case; pinning and safety numbers detect it.
- *Why a counter?* To stop replays, since GCM alone does not prevent a valid packet being resent.
