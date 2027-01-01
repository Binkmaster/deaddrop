# Changelog

All notable changes to this project are documented here.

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
