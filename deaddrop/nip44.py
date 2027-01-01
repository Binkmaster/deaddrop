"""NIP-44 v2 encryption (independent implementation).

Implements the NIP-44 version 2 scheme:
secp256k1 ECDH (x-coordinate only, no extra hashing) -> HKDF-SHA256
conversation key -> per-message HKDF-expand keys -> zero padding with 2- or
6-byte length prefix -> ChaCha20 -> HMAC-SHA256 over nonce||ciphertext ->
``base64(0x02 || nonce || ciphertext || mac)``.

Verified against the official NIP-44 v2 inline vector and the extended-prefix
checksum vectors (65535/65536/65537-byte plaintexts).

Only depends on the standard library plus ``cryptography`` (for ChaCha20) and
the pinned ``nostr`` key object for secp256k1 ECDH.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from nostr.key import PrivateKey

VERSION = 2
SALT = b"nip44-v2"
NONCE_SIZE = 32
KEY_SIZE = 32
MAC_SIZE = 32
MIN_PLAINTEXT_SIZE = 1
MAX_PLAINTEXT_SIZE = 0xFFFFFFFF
# Practical DoS guard for decoding (overridable by callers if needed).
MAX_DECODE_BYTES = 16 * 1024 * 1024


class Nip44Error(ValueError):
    """Raised for malformed payloads, wrong keys or failed authentication."""


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise Nip44Error("invalid HKDF output length")
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(
            prk, previous + info + bytes([counter]), hashlib.sha256
        ).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def _validate_pubkey(pubkey_hex: str) -> str:
    if not isinstance(pubkey_hex, str) or len(pubkey_hex) != 64:
        raise Nip44Error("public key must be 64 hex characters")
    try:
        bytes.fromhex(pubkey_hex)
    except ValueError as exc:
        raise Nip44Error("public key must be valid hex") from exc
    return pubkey_hex.lower()


def get_conversation_key(private_key: PrivateKey, peer_pubkey_hex: str) -> bytes:
    """Conversation key: HKDF-extract(salt='nip44-v2', ikm=ECDH_x)."""
    peer = _validate_pubkey(peer_pubkey_hex)
    try:
        shared_x = private_key.compute_shared_secret(peer)
    except Exception as exc:  # noqa: BLE001
        raise Nip44Error("ECDH failed (invalid key or point)") from exc
    if not isinstance(shared_x, (bytes, bytearray)) or len(shared_x) != KEY_SIZE:
        raise Nip44Error("unexpected ECDH output")
    return hkdf_extract(SALT, bytes(shared_x))


def get_message_keys(
    conversation_key: bytes, nonce: bytes
) -> Tuple[bytes, bytes, bytes]:
    if len(conversation_key) != KEY_SIZE:
        raise Nip44Error("conversation key must be 32 bytes")
    if len(nonce) != NONCE_SIZE:
        raise Nip44Error("nonce must be 32 bytes")
    okm = hkdf_expand(conversation_key, nonce, 76)
    return okm[0:32], okm[32:44], okm[44:76]


def calc_padded_len(unpadded_len: int) -> int:
    if not isinstance(unpadded_len, int) or isinstance(unpadded_len, bool):
        raise Nip44Error("length must be an integer")
    if unpadded_len < MIN_PLAINTEXT_SIZE:
        raise Nip44Error("plaintext must not be empty")
    if unpadded_len > MAX_PLAINTEXT_SIZE:
        raise Nip44Error("plaintext too long")
    if unpadded_len <= 32:
        return 32
    next_power = 1 << ((unpadded_len - 1).bit_length())
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * (((unpadded_len - 1) // chunk) + 1)


def _chacha20(key: bytes, nonce12: bytes, data: bytes) -> bytes:
    # cryptography's ChaCha20 takes a 16-byte nonce: 4-byte little-endian
    # initial block counter (0 here) followed by the 12-byte RFC 7539 nonce.
    nonce16 = b"\x00\x00\x00\x00" + nonce12
    cipher = Cipher(algorithms.ChaCha20(key, nonce16), mode=None)
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _pad(plaintext: bytes) -> bytes:
    length = len(plaintext)
    if not (MIN_PLAINTEXT_SIZE <= length <= MAX_PLAINTEXT_SIZE):
        raise Nip44Error("plaintext length out of range")
    if length < 65536:
        prefix = length.to_bytes(2, "big")
    else:
        prefix = b"\x00\x00" + length.to_bytes(4, "big")
    padded_len = calc_padded_len(length)
    return prefix + plaintext + b"\x00" * (padded_len - length)


def _unpad(padded: bytes) -> bytes:
    if len(padded) < 2:
        raise Nip44Error("padded plaintext too short")
    first = int.from_bytes(padded[:2], "big")
    if first == 0:
        if len(padded) < 6:
            raise Nip44Error("extended length prefix is truncated")
        length = int.from_bytes(padded[2:6], "big")
        if length < 65536:
            raise Nip44Error("extended length prefix used for small payload")
        prefix_len = 6
    else:
        length = first
        prefix_len = 2
    if length < MIN_PLAINTEXT_SIZE or length > MAX_PLAINTEXT_SIZE:
        raise Nip44Error("invalid plaintext length")
    expected = prefix_len + calc_padded_len(length)
    if len(padded) != expected:
        raise Nip44Error("padded length mismatch")
    plaintext = padded[prefix_len : prefix_len + length]
    if any(padded[prefix_len + length :]):
        raise Nip44Error("non-zero padding")
    return plaintext


def encrypt(
    plaintext: str,
    private_key: PrivateKey,
    peer_pubkey_hex: str,
    *,
    nonce: bytes | None = None,
) -> str:
    if not isinstance(plaintext, str):
        raise Nip44Error("plaintext must be a string")
    data = plaintext.encode("utf-8")
    if not (MIN_PLAINTEXT_SIZE <= len(data) <= MAX_PLAINTEXT_SIZE):
        raise Nip44Error("plaintext length out of range")
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_SIZE)
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        raise Nip44Error("nonce must be 32 bytes")
    nonce = bytes(nonce)
    conversation_key = get_conversation_key(private_key, peer_pubkey_hex)
    chacha_key, chacha_nonce, hmac_key = get_message_keys(conversation_key, nonce)
    padded = _pad(data)
    ciphertext = _chacha20(chacha_key, chacha_nonce, padded)
    mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()
    payload = bytes([VERSION]) + nonce + ciphertext + mac
    return base64.b64encode(payload).decode("ascii")


def decrypt(
    payload: str,
    private_key: PrivateKey,
    peer_pubkey_hex: str,
    *,
    max_decode_bytes: int = MAX_DECODE_BYTES,
) -> str:
    if not isinstance(payload, str):
        raise Nip44Error("payload must be a string")
    if payload.startswith("#"):
        raise Nip44Error("unsupported NIP-44 payload format")
    if len(payload) < 132:
        raise Nip44Error("payload too short")
    # Bound base64 input before decoding to avoid memory abuse.
    if (len(payload) // 4) * 3 > max_decode_bytes + 3:
        raise Nip44Error("payload too large")
    try:
        raw = base64.b64decode(payload.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise Nip44Error("invalid base64 payload") from exc
    if len(raw) < 99 or len(raw) > max_decode_bytes:
        raise Nip44Error("invalid decoded payload length")
    version = raw[0]
    if version != VERSION:
        raise Nip44Error(f"unsupported NIP-44 version: {version}")
    nonce = raw[1:33]
    ciphertext = raw[33:-32]
    mac = raw[-32:]
    conversation_key = get_conversation_key(private_key, peer_pubkey_hex)
    chacha_key, chacha_nonce, hmac_key = get_message_keys(conversation_key, nonce)
    expected_mac = hmac.new(
        hmac_key, nonce + ciphertext, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(expected_mac, mac):
        raise Nip44Error("MAC verification failed")
    padded = _chacha20(chacha_key, chacha_nonce, ciphertext)
    plaintext = _unpad(padded)
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Nip44Error("plaintext is not valid UTF-8") from exc
