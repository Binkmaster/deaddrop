"""Payload sealing between the pinned peer keypairs (NIP-44 v2).

Every Nostr event is Schnorr-signed and both peers are pinned, so a relay
cannot forge or alter a frame without failing signature verification; NIP-44
adds authenticated encryption with a per-message key.
"""

from __future__ import annotations

from nostr.key import PrivateKey

from . import nip44


def seal(priv: PrivateKey, peer_pubkey_hex: str, plaintext: str) -> str:
    """Encrypt ``plaintext`` to ``peer_pubkey_hex`` using NIP-44 v2."""
    return nip44.encrypt(plaintext, priv, peer_pubkey_hex)


def unseal(priv: PrivateKey, peer_pubkey_hex: str, ciphertext: str) -> str:
    """Decrypt a NIP-44 v2 payload from ``peer_pubkey_hex``."""
    return nip44.decrypt(ciphertext, priv, peer_pubkey_hex)
