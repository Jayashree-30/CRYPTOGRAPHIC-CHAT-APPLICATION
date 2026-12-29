Intern ID: CIS959

CRYPCHAT

A working **end-to-end encrypted chat application**. Messages are encrypted in the sender's browser and decrypted only in the recipient's browser. The server is an untrusted relay that never sees plaintext or private keys.

Zero dependencies: just Node.js 20+ and the browser's built-in Web Crypto API.

> 📘 Full write-up (architecture, protocol, threat model, viva questions): [`docs/PROJECT_REPORT.md`](docs/PROJECT_REPORT.md)

## Features

- Multi-user chat with online presence and offline message queueing
- ECDH (P-256) key agreement, HKDF-SHA256 key derivation, AES-256-GCM encryption
- Authenticated metadata (sender, recipient, counter) to stop tampering, reflection and replay
- Trust-on-first-use key pinning with a warning banner if a contact's key changes
- Safety numbers for out-of-band verification (defence against man-in-the-middle)
- "Ciphertext on the wire" view under each message, handy for demos
- Polished dark glass UI with avatars, presence, unread badges, animated bubbles and an in-app "How it works" panel
- Automated tests (`node:test`) for the crypto layer and the server

## Quick start

bash
git clone https://github.com/Jayashree-30/CRYPTOGRAPHIC-CHAT-APPLICATION && cd crypchat
npm start            # http://localhost:3000
npm test             # runs 11 tests


Open the app in two different browsers (or one normal and one private window, since keys are stored per browser profile), join as `alice` and `bob`, and chat.

## Architecture


 Browser (Alice)                     Server (relay)                    Browser (Bob)
 ───────────────                     ──────────────                    ─────────────
 identity keypair  ── public key ──▶ roster (username → public key)
 private key stays local             token auth, SSE push                identity keypair
 ECDH(privA, pubB)                                                       ECDH(privB, pubA)
        │                                                                      │
   shared secret ─▶ HKDF ─▶ AES-256-GCM key  (identical on both sides, never sent)
        │                                                                      │
 encrypt(msg, AAD = from|to|n) ──▶ {n, iv, ciphertext} ──relay──▶ decrypt + verify AAD


| File | Purpose |
|---|---|
| `server.js` | HTTP + Server-Sent Events relay, registration, token auth, offline queue, static hosting |
| `public/crypto.js` | All cryptography (shared by browser and tests) |
| `public/app.js` | UI logic, key pinning, session management, replay checks |
| `test/*.test.js` | Crypto and server tests |

## Security design

1. **Key agreement:** each user has a long-term ECDH P-256 identity key. Private keys are generated in the browser and stored in `localStorage`; only the public key is registered with the server.
2. **Key derivation:** the ECDH shared secret goes through HKDF-SHA256 (salt = hash of both public keys, info = `crypchat-v2`) to produce an AES-256-GCM key.
3. **Encryption:** every message uses a fresh random 96-bit IV. GCM provides confidentiality and integrity.
4. **AAD binding:** `sender|recipient|counter` is authenticated, so changing any of these, or reflecting a message back to its sender, fails decryption.
5. **Replay protection:** counters are timestamp-based and strictly increasing; receivers drop any message whose counter is not greater than the last one seen (persisted across reloads).
6. **Server authentication:** registering returns a random bearer token. The sender identity is taken from the token, never from the request body, so users cannot impersonate each other. A username can only be re-claimed with its token.
7. **MITM defence:** the server could swap public keys. TOFU pinning detects later changes, and safety numbers let two users confirm out-of-band that they see the same keys.

## Known limitations (good "future work" for the write-up)

- No forward secrecy: a compromised identity key exposes past messages. Fix: Double Ratchet (Signal protocol) with ephemeral keys.
- Private keys live in `localStorage`; use non-extractable keys in IndexedDB or a passphrase-wrapped key.
- First contact relies on trusting the server's public-key directory (mitigated by safety numbers).
- Messages are not persisted; the server queue is in memory (max 100 per user) and resets on restart.
- Token is passed in the SSE query string; use cookies or WebSockets with a first-message handshake in production.
- Single instance only, no TLS (put it behind HTTPS in production, e.g. a reverse proxy).
- Direct 1:1 chats only. Group chats need per-group keys or sender keys.

## API

| Method | Path | Description |
|---|---|---|
| POST | `/api/register` | `{username, publicKey, token?}` → `{token}` |
| GET | `/api/users` | Public roster with online status |
| POST | `/api/send` | `{token, to, payload:{n,iv,ct}}` → `202` |
| GET | `/api/events?token=` | SSE stream: `users` and `message` events |

