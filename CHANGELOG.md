# Changelog

All notable changes to this project are documented here.

## [0.3.0] — 2027-01-01

Consolidated transport core + NIP-44 v2 encryption.

### Added

- `deaddrop/nip44.py`: independent NIP-44 v2 implementation (secp256k1 ECDH,
  HKDF-SHA256 conversation/message keys, 2/6-byte length padding, ChaCha20,
  HMAC-SHA256, versioned base64 payload). Verified against the official inline
  vector and the 65535/65536/65537-byte extended-prefix checksum vectors.
- `deaddrop/crypto.py` now seals/unseals with NIP-44 v2 (no more NIP-04-style
  AES-CBC).
- `deaddrop/relay.py`: shared `RelayPool` transport core — persistent websocket
  links, subscription filters, fan-out publishing with bounded outboxes,
  optional OK summary (confirmed/rejected/unconfirmed), cross-relay event-id
  dedupe, author pinning, signature verification, expiring quarantine.
- `deaddrop/identity.py`: shared strict key loading (`load_or_create_key`,
  `require_pubkey`).
- `deaddrop/stream.py`: reliable ordered flow-controlled stream moved here from
  Janus so the library owns transport reliability (tests included).
- End-to-end integration test over an in-process NIP-01 WebSocket relay with
  NIP-44 payloads.

### Changed

- `DeadDropServer` / `DeadDropClient` use `RelayPool` and shared identity
  helpers instead of bespoke websocket loops and local key parsing.
- `deaddrop.storage` gained `parse_int_env` and `mark_bad`/`mark_good`
  aliases used by the shared pool.
- Hermes/Mercury and Janus now depend on this package for verification,
  cryptography, identity, storage, relay pooling and (Janus) stream reliability.

## [0.2.0] — 2027-01-01

Security and reliability follow-up from an independent review.

### Changed

- Envelope format now carries an explicit protocol version:
  `v1|uuid|short_key|payload_b64`.
- Retries reuse the same logical `uuid` with a fresh `short_key`; the server
  caches and replays the sealed reply payload per `uuid` without re-running
  the handler (idempotent retries). `processed_events` is now a
  timestamp-pruned map instead of a capped list.
- `DEADDROP_ENCRYPT` is fail-closed: unrecognized values abort startup;
  valid booleans are accepted case-insensitively.
- Malformed existing key values abort startup instead of being silently
  replaced; key generation happens only when the value is missing/empty.
- Decrypted reply payloads are not retained in `client_data.json` by default;
  opt in with `DEADDROP_RETAIN_REPLIES=true`.
- Relay quarantine now expires automatically with exponential backoff
  (`DEADDROP_RELAY_QUARANTINE_SECONDS`, default 900s, capped at 3600s).
- `server_data.json` and `client_data.json` fail closed when corrupt; local
  client metadata is bounded.
- `scripts/sanitize_check.py` now scans git history, checks commit author /
  committer emails, covers all RFC1918 ranges and more credential formats,
  and redacts detected values.
- Added `SECURITY.md` threat model, `pyproject.toml` with console scripts
  (`deaddrop-server`, `deaddrop-client`), and `deaddrop/cli.py`.

## [0.1.0] — 2027-01-01

Initial public release. Two-party dead-drop request/reply messaging over
public Nostr relays with pinned peer public keys, Schnorr signature
verification, optional sealed payloads, atomic state files, replay/burn
tracking and relay health quarantine.
