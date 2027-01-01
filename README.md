# deaddrop — two-party dead-drop messaging over public Nostr relays

A small, self-contained messaging system where two endpoints exchange
one-shot request/reply messages through public [Nostr](https://github.com/nostr-protocol/nostr)
relays, without trusting the relays and without exposing either endpoint to
the other.

It is the generic "clean messaging" half of the Hermes/Mercury experiment: the
original project ([Binkmaster/hermes](https://github.com/Binkmaster/hermes))
used exactly this dead-drop pattern to let a network-isolated payment frontend
ask a Bitcoin node for payment addresses. This repository strips out the
payment logic and leaves a reusable two-party messaging library and CLI;
Hermes is the reference application built on the same pattern.

- **Server** (`server.py`, `deaddrop/server.py`) listens for signed kind-1
  events from the pinned client public key, passes the decoded payload to
  your handler, and publishes a signed reply back to the request.
- **Client** (`client.py`, `deaddrop/client.py`) sends one message per
  request with a fresh one-time envelope and waits for the signed reply.

```
   Client (pinned key)                    public Nostr relays               Server (pinned key)
   -------------------                    -------------------               -------------------
   v1|uuid|short_key|payload     --->   kind-1 event, signed by client   ---> verify author + sig
                                                                                 freshness + idempotency
                                                                                 decode payload -> handler
   verify sig + e-tag + token     <---   kind-1 reply, signed by server   <---  v1|uuid|short_key|payload
```

## Wire format

All envelopes are plain text with `|` separators (no spaces):

```
v1|uuid|short_key|payload_b64
```

- `v1`: envelope protocol version
- `uuid`: stable logical message identifier chosen by the client; reused on
  retries so the server can replay the cached reply idempotently
- `short_key`: 8–64 chars of `[A-Za-z0-9_-]`, fresh on every attempt; echoed in
  the reply and verified, so a reply cannot be matched to another request
- `payload_b64`: URL-safe base64 (unpadded) of the payload bytes

With `DEADDROP_ENCRYPT=true` (the default), the payload bytes are the ASCII
UTF-8 payload from **NIP-44 v2** encryption (`deaddrop/crypto.py` ->
`deaddrop/nip44.py`: secp256k1 ECDH, HKDF-SHA256, padded plaintext, ChaCha20,
HMAC-SHA256, per-message 32-byte nonce). The implementation is verified
against the official NIP-44 v2 inline and extended-prefix test vectors; with
encryption off the payload bytes are raw UTF-8. Both endpoints must agree on
the setting. The variable is parsed strictly: an unrecognized value aborts
startup rather than silently falling back to plaintext.

Replies are kind-1 Nostr events signed by the server key, carry an
`["e", <request_event_id>]` tag linking them to the request, and reuse the
request's UUID and `short_key`. Both sides verify the event ID and Schnorr
signature before doing anything else.

## What's in the box

| Path | Purpose |
|---|---|
| `deaddrop/protocol.py` | DeadDrop envelope parsing/formatting/validation (stdlib only) |
| `deaddrop/nip44.py` | standalone NIP-44 v2 implementation (offline test vectors) |
| `deaddrop/crypto.py` | `seal`/`unseal` wrappers over NIP-44 v2 |
| `deaddrop/nostr_verify.py` | event ID + Schnorr signature verification |
| `deaddrop/identity.py` | shared strict keypair loading/persisting helpers |
| `deaddrop/storage.py` | atomic JSON/`.env` helpers, `JsonStore`, expiring `RelayHealth` |
| `deaddrop/relay.py` | shared `RelayPool`: persistent relay links, fan-out publish, OK tracking, dedupe, quarantine |
| `deaddrop/stream.py` | shared reliable ordered byte stream (`StreamEndpoint`) used by Janus |
| `deaddrop/server.py` | `DeadDropServer` daemon |
| `deaddrop/cli.py` | server CLI entry point |
| `deaddrop/client.py` | synchronous `DeadDropClient` API + CLI |
| `server.py`, `client.py` | root CLI entry points |
| `config.json` | relay list |
| `tests/` | stdlib `unittest` suite (no network needed) |
| `examples/echo_handler.py` | example custom handler |
| `scripts/sanitize_check.py` | pre-publish secret/identifier scanner |

## Setup

Requires Python 3.10+.

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
```

### Keys

Each side auto-generates its keypair into `.env` when missing, then requires
the peer's public key:

1. Run `./venv/bin/python server.py` once. It writes
   `SERVER_PRIVATE_KEY` / `SERVER_PUBLIC_KEY` into `.env` and exits with an
   error about `CLIENT_PUBLIC_KEY` if the client key is not known yet.
2. Run `./venv/bin/python client.py -m hi` once. It writes
   `CLIENT_PRIVATE_KEY` / `CLIENT_PUBLIC_KEY` into `.env` and exits with an
   error about `SERVER_PUBLIC_KEY` if it is missing.
3. Put the server's public key in `.env` as `SERVER_PUBLIC_KEY` (the client
   uses it to verify replies) and the client's public key as
   `CLIENT_PUBLIC_KEY` (the server uses it to accept requests). In a real
   deployment each side keeps only its own `.env` file on its own machine,
   holding its own private key plus the peer's public key.
4. `chmod 600 .env`; never commit it.

## Writing a handler

The server passes each decoded payload and a metadata dict to a handler:

```python
def handle(payload: str, meta: dict):
    # meta: uuid, short_key, author, event_id, created_at
    return f"got {len(payload)} bytes from {meta['uuid']}"
```

Return `str` or `bytes` to reply, or `None` to send no reply. Sync handlers
run in a worker thread (`asyncio.to_thread`) so blocking work cannot stall
the event loop; async handlers are awaited directly.

**Retries and idempotency:** the client keeps the same logical `uuid` across
retry attempts and only rotates `short_key`/the event. The server caches the
sealed reply payload per `uuid` in `server_data.json` and replays it for a
duplicate without re-running the handler, so a lost reply does not duplicate
the operation. A handler that touches external state should still key on
`meta["uuid"]`; if the process crashes mid-handler before completion is
recorded, a retry can execute the handler again (at-least-once delivery).

Run with a custom handler:

```bash
./venv/bin/python server.py --handler examples.echo_handler:handle
```

## Running

```bash
# server (default handler echoes the payload back)
./venv/bin/python server.py

# client (one-shot message; prints the reply)
./venv/bin/python client.py --message "hello" --retry 2 --timeout 60 --debug

# or interactive prompt
./venv/bin/python client.py

# library
./venv/bin/python - <<'PY'
from deaddrop import DeadDropClient
client = DeadDropClient(debug=False, retries=2, timeout=60)
print(client.send_text("hello"))
PY
```

Runtime state is stored in `server_data.json` and `client_data.json` next to
the code (mode 600, atomic writes, git-ignored).

## Tests and pre-publish check

```bash
./venv/bin/python -m unittest discover -s tests -v
./venv/bin/python scripts/sanitize_check.py
```

The tests use an in-process fake websocket relay and real Nostr keypairs, and
cover envelope parsing, validation, seal/unseal roundtrips, encrypted and
plaintext server/client flows, signature/author/short-key/e-tag rejection,
retry identity rotation, handler behaviour, relay quarantine, and atomic
storage. `scripts/sanitize_check.py` scans everything that would be committed
for `.env` values, runtime identifiers and common secret shapes.

## Threat model and security notes

Three properties are often conflated; DeadDrop provides them to different
degrees:

| Property | What DeadDrop gives you |
|---|---|
| **Network isolation** | Neither endpoint listens for inbound connections or learns the other's IP. Both only make outbound WebSocket connections to public relays. Relay operators (and anyone watching relays) see source IPs, public keys and timing. |
| **Message confidentiality** | Payloads are encrypted to the pinned peer key by default (`DEADDROP_ENCRYPT=true`, fail-closed). Envelope metadata (UUID, short key, timing, message size) remains visible. No forward secrecy: compromising a long-lived private key exposes previously recorded ciphertexts. |
| **Anonymity** | Not provided. Public keys are long-lived and linkable across requests; relays see your IP unless you use Tor or private relays. There is no cover traffic or timing obfuscation. |

Other notes:

- **Relays are untrusted.** Both endpoints pin the peer public key, verify
  the event ID and Schnorr signature, check freshness, deduplicate event IDs
  and logical request UUIDs, and require the reply's `e` tag to point at the
  request.
- **Retention:** decrypted replies are not stored in `client_data.json` unless
  `DEADDROP_RETAIN_REPLIES=true`. Metadata (relay, timestamps, event IDs) is
  always kept for replay/audit purposes and bounded in size.
- **State files fail closed:** corrupt `server_data.json` or `client_data.json`
  aborts startup instead of silently resetting replay/idempotency state.
- **Relay quarantine expires:** failed relays are retried automatically with
  exponential backoff (default 900s doubling to a 3600s cap).
- **Payload encryption is NIP-44 v2** (authenticated per-message key from
  secp256k1 ECDH + HKDF + ChaCha20 + HMAC). There is still no forward secrecy:
  long-lived identity keys protect all messages, so a compromised key exposes
  previously recorded ciphertexts.
- **One-shot by design.** There is no offline inbox; the server caches one
  reply per logical `uuid` for the request freshness window so retries are
  safe, then forgets it.
- Personal research code, not audited, no warranty. See `SECURITY.md`.

## License

MIT — see `LICENSE`.
