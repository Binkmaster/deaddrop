"""Nostr event signature verification (BIP-340 / NIP-01)."""

from __future__ import annotations

from nostr.event import Event


def verify_event(ev: dict) -> bool:
    """Return True only for a well-formed event with a valid Schnorr signature.

    Relays are untrusted: a malicious relay can send arbitrary JSON claiming
    any ``pubkey``, so both endpoints verify before acting on an event.
    """
    if not isinstance(ev, dict):
        return False
    try:
        event = Event(
            public_key=ev["pubkey"],
            content=ev["content"],
            created_at=ev["created_at"],
            kind=ev["kind"],
            tags=ev.get("tags") or [],
            id=ev.get("id"),
            signature=ev.get("sig"),
        )
        if not isinstance(event.signature, str) or not isinstance(event.id, str):
            return False
        expected_id = Event.compute_id(
            event.public_key, event.created_at, event.kind, event.tags, event.content
        )
        if event.id != expected_id:
            return False
        return bool(event.verify())
    except Exception:  # noqa: BLE001 - malformed events are simply rejected
        return False
