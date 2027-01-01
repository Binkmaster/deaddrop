# Security Policy

## Scope

This repository is a small two-party dead-drop messaging library. It is
personal research code and has **not** been audited. The threat model and
guarantees are summarised below; see `README.md` for usage.

## Threat model

- **Untrusted relays.** Relays are assumed honest-but-curious or actively
  malicious. They may drop, delay, reorder or forge frames. Forged events are
  rejected by Schnorr signature verification and event-ID recomputation.
- **Pinned peers.** Each endpoint trusts exactly one peer public key. There is
  no directory, key discovery or group messaging. Key rotation is manual
  (update the peer key in `.env` on both sides).
- **What is protected:** payload contents (encrypted to the peer key by
  default, fail-closed), authenticity of both directions (event signatures),
  reply-to-request binding (`e` tag, UUID and one-time short key), replay
  resistance within the freshness window (`DEADDROP_MAX_REQUEST_AGE`, default
  2 hours), and idempotent retry handling (cached reply per logical UUID).
- **What is not protected:** metadata (public keys, source IPs, timing,
  message size). No forward secrecy: a compromised long-lived key exposes
  previously recorded ciphertexts. No anonymity or traffic analysis
  resistance. No protection against a compromised endpoint or malicious
  handler code.

## Configuration failure modes

- `DEADDROP_ENCRYPT` is parsed strictly. Any value other than a recognized
  boolean (true/false/yes/no/on/off/1/0, case-insensitive) aborts startup.
  Encryption defaults to on when the variable is unset.
- Malformed existing key values in `.env` abort startup; keys are generated
  only when the value is missing/empty, so a typo cannot silently rotate an
  identity.
- Corrupt `server_data.json` / `client_data.json` aborts startup rather than
  resetting replay/idempotency state.
- Decrypted replies are not written to `client_data.json` unless
  `DEADDROP_RETAIN_REPLIES=true`.

## Known limitations

- Payload encryption uses the NIP-44 v2 scheme implemented in
  `deaddrop/nip44.py` (verified against official test vectors). There is no
  forward secrecy: long-lived identity keys protect all messages, so a
  compromised key exposes recorded ciphertexts.
- Handlers with external side effects are at-least-once if the process
  crashes mid-handler before the reply is cached; handlers should treat
  `meta["uuid"]` as an idempotency key.
- The declared dependencies (`nostr`, `python-dotenv`, `websockets`) are
  pinned but not audited here.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
"Security" tab → "Report a vulnerability" on this repository, or email the
maintainer listed on the GitHub profile. Include reproduction steps and the
affected commit.

## Pre-publish checks

Before making changes public run:

```bash
./venv/bin/python -m unittest discover -s tests -v
./venv/bin/python scripts/sanitize_check.py
```
