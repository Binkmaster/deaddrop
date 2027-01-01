"""Envelope format and validation for two-party dead-drop messages.

Wire format (``|``-separated, no spaces)::

    v1|uuid|short_key|payload_b64

- ``v1``: envelope protocol version
- ``uuid``: stable per-message identifier, reused across retry attempts so the
  server can cache and replay replies idempotently
- ``short_key``: one-time token (8-64 chars of ``[A-Za-z0-9_-]``) echoed in
  the reply so replies cannot be replayed against another request
- ``payload_b64``: URL-safe base64 (unpadded) of the payload bytes. When
  payload encryption is enabled the bytes are the ASCII ciphertext from the
  NIP-04-style helper in :mod:`deaddrop.crypto`; otherwise plaintext UTF-8.

Requests and replies use the same envelope; the direction is determined by
who signed the Nostr event.
"""

from __future__ import annotations

import base64
import re
from typing import Any

ENVELOPE_VERSION = "v1"
SEP = "|"
MAX_CONTENT_LEN = 16384
MAX_PAYLOAD_BYTES = 8192

SHORT_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
USER_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")

DEFAULT_MAX_REQUEST_AGE = 7200
DEFAULT_MAX_REPLY_AGE = 300
DEFAULT_MAX_FUTURE = 300
DATA_LIST_CAP = 5000


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def parse_message(content: str) -> dict[str, Any] | None:
    """Parse ``v1|uuid|short_key|payload_b64``. Returns None if malformed."""
    if not isinstance(content, str):
        return None
    content = content.strip()
    if not content or len(content) > MAX_CONTENT_LEN:
        return None
    parts = content.split(SEP)
    if len(parts) != 4:
        return None
    version, user_uuid, short_key, payload_b64 = parts
    if version != ENVELOPE_VERSION:
        return None
    if not USER_ID_RE.match(user_uuid):
        return None
    if not SHORT_KEY_RE.match(short_key):
        return None
    if len(payload_b64) > MAX_CONTENT_LEN or not B64URL_RE.match(payload_b64):
        return None
    try:
        payload = b64decode(payload_b64)
    except Exception:  # noqa: BLE001 - malformed base64
        return None
    if len(payload) > MAX_PAYLOAD_BYTES:
        return None
    return {
        "user_uuid": user_uuid,
        "short_key": short_key,
        "payload": payload,
        "payload_b64": payload_b64,
    }


def build_message(user_uuid: str, short_key: str, payload: bytes | str) -> str:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes or str")
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError("payload too large")
    content = (
        f"{ENVELOPE_VERSION}{SEP}{user_uuid}{SEP}{short_key}{SEP}"
        f"{b64encode(bytes(payload))}"
    )
    parsed = parse_message(content)
    if parsed is None:
        raise ValueError("invalid message fields")
    return content


def message_fresh(
    created_at: int | None,
    *,
    now: int | None = None,
    max_age: int = DEFAULT_MAX_REQUEST_AGE,
    max_future: int = DEFAULT_MAX_FUTURE,
) -> bool:
    if now is None:
        import time

        now = int(time.time())
    if not isinstance(created_at, (int, float)) or isinstance(created_at, bool):
        return False
    created_at = int(created_at)
    if created_at <= 0:
        return False
    age = now - created_at
    return -max_future <= age <= max_age


def reply_event_links(reply_event: dict[str, Any], request_event_id: str) -> bool:
    for tag in reply_event.get("tags") or []:
        if (
            isinstance(tag, (list, tuple))
            and len(tag) >= 2
            and tag[0] == "e"
            and tag[1] == request_event_id
        ):
            return True
    return False


def match_reply(
    content: str,
    *,
    expected_uuid: str,
    expected_short_key: str,
    created_at: int | None = None,
    now: int | None = None,
    max_age: int = DEFAULT_MAX_REPLY_AGE,
) -> bytes | None:
    """Validate a reply envelope and return the payload bytes, or None."""
    parsed = parse_message(content)
    if parsed is None:
        return None
    if parsed["user_uuid"] != expected_uuid:
        return None
    if parsed["short_key"] != expected_short_key:
        return None
    if created_at is not None and not message_fresh(
        created_at, now=now, max_age=max_age
    ):
        return None
    return parsed["payload"]
