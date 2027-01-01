"""Payload confidentiality helpers built on the pinned Nostr keypairs.

Uses the ``nostr`` package's NIP-04-style ECDH + AES-CBC helpers for
compatibility with the pinned two-party trust model. Because both endpoints
are fixed public keys and every Nostr event is Schnorr-signed, a relay cannot
tamper with a ciphertext without failing signature verification. For new
deployments, NIP-44 is the modern replacement for this envelope.
"""

from __future__ import annotations

from nostr.key import PrivateKey


def seal(priv: PrivateKey, peer_pubkey_hex: str, plaintext: str) -> str:
    """Encrypt ``plaintext`` to ``peer_pubkey_hex``; returns ASCII ciphertext."""
    return priv.encrypt_message(plaintext, peer_pubkey_hex)


def unseal(priv: PrivateKey, peer_pubkey_hex: str, ciphertext: str) -> str:
    """Decrypt ciphertext from ``peer_pubkey_hex``; raises on bad input."""
    return priv.decrypt_message(ciphertext, peer_pubkey_hex)
