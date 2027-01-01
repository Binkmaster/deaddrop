"""Atomic JSON/env storage and relay-health bookkeeping (stdlib only)."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterable


def atomic_write_text(path: str | os.PathLike[str], text: str, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def atomic_write_json(
    path: str | os.PathLike[str], data: Any, mode: int = 0o600
) -> None:
    atomic_write_text(path, json.dumps(data, indent=2) + "\n", mode=mode)


def read_json(path: str | os.PathLike[str], default: Any) -> Any:
    path = Path(path)
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return default


def upsert_env(env_path: str | os.PathLike[str], key: str, value: str) -> bool:
    env_path = Path(env_path)
    lines: list[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    replaced = False
    prefix = f"{key}="
    new_line = f"{key}={value}"
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            lines[i] = new_line
            replaced = True
            break
    if not replaced:
        lines.append(new_line)
    text = "\n".join(lines) + "\n"
    old_text = env_path.read_text(encoding="utf-8") if env_path.exists() else None
    if old_text != text:
        atomic_write_text(env_path, text, mode=0o600)
        return True
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    return False


class JsonStore:
    """Tiny JSON document with atomic saves."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        default: Callable[[], dict] | None = None,
    ):
        self.path = Path(path)
        self._default = default or (lambda: {})
        self.data: dict = read_json(self.path, self._default())
        if not isinstance(self.data, dict):
            self.data = self._default()

    def save(self) -> None:
        atomic_write_json(self.path, self.data)

    @staticmethod
    def append_capped(items: list, value: Any, cap: int = 5000) -> None:
        items.append(value)
        if len(items) > cap:
            del items[: len(items) - cap]


class RelayHealth:
    """Quarantine bookkeeping shared by both endpoints."""

    def __init__(
        self,
        base_relays: Iterable[str],
        data: dict,
        save: Callable[[], None] | None = None,
        now: Callable[[], int] | None = None,
    ):
        self.base_relays = list(base_relays)
        self.data = data
        self.save = save or (lambda: None)
        self.now = now or (lambda: int(time.time()))
        self.bad_relays: set[str] = set(data.get("bad_relays", []))
        self.relay_health: dict = data.setdefault("relay_health", {})

    def get_healthy_relays(self) -> list[str]:
        healthy = [r for r in self.base_relays if r not in self.bad_relays]
        return healthy or list(self.base_relays)

    def mark_relay_bad(self, relay_url: str, reason: str) -> None:
        self.bad_relays.add(relay_url)
        self.relay_health[relay_url] = {
            "status": "bad",
            "reason": reason,
            "timestamp": self.now(),
        }
        self._persist()

    def mark_relay_good(self, relay_url: str) -> None:
        self.bad_relays.discard(relay_url)
        self.relay_health[relay_url] = {
            "status": "good",
            "last_success": self.now(),
        }
        self._persist()

    def _persist(self) -> None:
        self.data["bad_relays"] = sorted(self.bad_relays)
        self.data["relay_health"] = self.relay_health
        self.save()


BAD_NOTICE_WORDS = (
    "rate limit",
    "too many",
    "banned",
    "restricted",
    "auth required",
    "payment required",
    "blocked",
)


def notice_is_bad(notice: str) -> bool:
    lowered = (notice or "").lower()
    return any(word in lowered for word in BAD_NOTICE_WORDS)
