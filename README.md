# deaddrop — two-party dead-drop messaging over public Nostr relays

A small, self-contained messaging system where two endpoints exchange
one-shot request/reply messages through public [Nostr](https://github.com/nostr-protocol/nostr)
relays, without trusting the relays and without exposing either endpoint to
the other.

It is the generic "clean messaging" half of the Hermes/Mercury experiment: the
original project used exactly this dead-drop pattern to let an anonymous
shopping cart ask a Bitcoin node for payment addresses. This repository strips
out the payment logic and leaves a reusable two-party messaging library and
CLI.

- **Server** (`server.py`, `deaddrop/server.py`) listens for signed kind-1
  events from the pinned client public key, passes the decoded payload to
  your handler, and publishes a signed reply back to the request.
- **Client** (`client.py`, `deaddrop/client.py`) sends one message per
  request with a fresh one-time envelope and waits for the signed reply.

```
   Client (pinned key)                  public Nostr relays               Server (pinned key)
   -------------------                  -------------------               -------------------
   uuid|short_key|payload       --->   kind-1 event, signed by client   ---> verify author + sig
                                                                               dedupe + freshness
                                                                               decode payload -> handler
   verify sig + e-tag + token   <---   kind-1 reply, signed by server   <---  uuid|short_key|payload reply
```

## Wire format

All envelopes are plain text with `|` separators (no spaces):

```
uuid|short_key|payload_b64
```

- `uuid`: client-chosen identifier (a UUID; retries append `-<attempt>`)
- `short_key`: 8–64 chars of `[A-Za-z0-9_-]`, fresh on every attempt; echoed in
  the reply and verified, so a reply cannot be matched to another request
- `payload_b64`: URL-safe base64 (unpadded) of the payload bytes

With `DEADDROP_ENCRYPT=true` (the default), the payload bytes are the ASCII
ciphertext from the pinned-key encryption helpers in `deaddrop/crypto.py`
(NIP-04-style ECDH + AES-CBC on top of the two Nostr keys); with encryption
off the payload bytes are raw UTF-8. Both endpoints must agree on the setting.

Replies are kind-1 Nostr events signed by the server key, carry an
`["e", <request_event_id>]` tag linking them to the request, and reuse the
request's UUID and `short_key`. Both sides verify the event ID and Schnorr
signature before doing anything else.

## What's in the box

| Path | Purpose |
|---|---|
| `deaddrop/protocol.py` | envelope parsing/formatting and validation (stdlib only) |
| `deaddrop/storage.py` | atomic JSON/`.env` helpers, `JsonStore`, `RelayHealth` |
| `deaddrop/crypto.py` | seal/unseal payloads between the pinned keypairs |
| `deaddrop/nostr_verify.py` | event ID + Schnorr signature verification |
| `deaddrop/server.py` | `DeadDropServer` daemon and relay workers |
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

## Security notes

- **Relays are untrusted.** Both endpoints pin the peer public key, verify
  the event ID and Schnorr signature, check freshness, deduplicate event IDs
  and burned request contents, and require the reply's `e` tag to point at
  the request.
- **Metadata is public.** Relays see the two public keys, timing and source
  IPs. Payloads are encrypted by default, but the envelope's UUID/short-key
  structure and event timing are visible. Run behind Tor or your own relays
  if that matters.
- **Encryption helper is NIP-04-style legacy** (ECDH + AES-CBC). Event
  signatures authenticate both endpoints so a relay cannot tamper with a
  ciphertext, but NIP-44 is the modern replacement if you need standards
  compatibility or stronger primitives.
- **One-shot by design.** A request is burned before the handler runs; a
  crash or failed reply means the client should send a new message. There is
  no offline inbox or delivery retry on the server side.
- Personal research code, not audited, no warranty.

## License

MIT — see `LICENSE`.
