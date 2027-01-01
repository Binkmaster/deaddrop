"""Shared Nostr identity loading helpers for Janus/Hermes/DeadDrop apps."""

from __future__ import annotations

import os
from pathlib import Path

from nostr.key import PrivateKey

from .storage import upsert_env


def load_or_create_key(
    env_file: str | os.PathLike[str],
    prefix: str,
    *,
    environ: dict[str, str] | None = None,
) -> PrivateKey:
    """Load ``<PREFIX>_PRIVATE_KEY`` from the environment.

    Generates and persists a keypair only when the value is missing/empty.
    A malformed existing key raises ValueError instead of silently rotating
    identity.
    """
    env = os.environ if environ is None else environ
    env_path = Path(env_file)
    priv_hex = env.get(f"{prefix}_PRIVATE_KEY", "").strip()
    if not priv_hex:
        key = PrivateKey()
        upsert_env(env_path, f"{prefix}_PRIVATE_KEY", key.hex())
        upsert_env(env_path, f"{prefix}_PUBLIC_KEY", key.public_key.hex())
        return key
    if len(priv_hex) != 64:
        raise ValueError(
            f"{prefix}_PRIVATE_KEY is invalid (expected 64 hex chars); refusing to replace it"
        )
    try:
        key = PrivateKey(bytes.fromhex(priv_hex))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(
            f"{prefix}_PRIVATE_KEY is invalid; refusing to replace it"
        ) from exc
    upsert_env(env_path, f"{prefix}_PRIVATE_KEY", key.hex())
    upsert_env(env_path, f"{prefix}_PUBLIC_KEY", key.public_key.hex())
    return key


def require_pubkey(prefix: str, *, environ: dict[str, str] | None = None) -> str:
    """Require a valid 64-hex peer public key from ``<PREFIX>_PUBLIC_KEY``."""
    env = os.environ if environ is None else environ
    value = env.get(f"{prefix}_PUBLIC_KEY", "").strip()
    if len(value) != 64:
        raise ValueError(
            f"{prefix}_PUBLIC_KEY must be set to the peer's 64-hex public key in .env"
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{prefix}_PUBLIC_KEY is not valid hex") from exc
    return value.lower()


def validate_pubkey_hex(value: str, name: str = "public key") -> str:
    value = (value or "").strip()
    if len(value) != 64:
        raise ValueError(f"{name} must be 64 hex characters")
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} is not valid hex") from exc
    return value.lower()
