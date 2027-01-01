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


def read_json_strict(path: str | os.PathLike[str], default: Any) -> Any:
    """Read JSON, raising if an existing state file is corrupt/unreadable.

    Used for replay/idempotency state so a damaged file fails closed instead
    of silently resetting and re-enabling old requests.
    """
    path = Path(path)
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(f"State file {path} is unreadable/corrupt: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"State file {path} is not a JSON object")
    return data


def parse_bool_env(
    name: str, *, default: bool, environ: dict[str, str] | None = None
) -> bool:
    """Strict boolean env parser: unknown values are a fatal configuration error."""
    env = os.environ if environ is None else environ
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("true", "1", "yes", "on"):
        return True
    if value in ("false", "0", "no", "off"):
        return False
    raise ValueError(
        f"{name}={raw!r} is not a valid boolean (use true/false); refusing to guess"
    )


def parse_int_env(
    name: str,
    *,
    default: int,
    minimum: int = 0,
    maximum: int = 2**31 - 1,
    environ: dict[str, str] | None = None,
) -> int:
    env = os.environ if environ is None else environ
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name}={raw!r} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name}={value} must be between {minimum} and {maximum}")
    return value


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
    """Tiny JSON document with atomic saves.

    ``strict=True`` fails closed when an existing file is corrupt; server and
    client replay/idempotency state use it.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        default: Callable[[], dict] | None = None,
        strict: bool = False,
    ):
        self.path = Path(path)
        self._default = default or (lambda: {})
        if strict:
            self.data: dict = read_json_strict(self.path, self._default())
        else:
            self.data = read_json(self.path, self._default())
        if not isinstance(self.data, dict):
            if strict:
                raise RuntimeError(f"State file {self.path} is not a JSON object")
            self.data = self._default()

    def save(self) -> None:
        atomic_write_json(self.path, self.data)

    @staticmethod
    def append_capped(items: list, value: Any, cap: int = 5000) -> None:
        items.append(value)
        if len(items) > cap:
            del items[: len(items) - cap]


class RelayHealth:
    """Quarantine bookkeeping with expiring quarantine and exponential backoff.

    A relay marked bad is skipped only until ``until``; after that it is
    retried automatically. Repeated failures back off up to
    ``max_quarantine_seconds``.
    """

    def __init__(
        self,
        base_relays: Iterable[str],
        data: dict,
        save: Callable[[], None] | None = None,
        now: Callable[[], int] | None = None,
        quarantine_seconds: int = 900,
        max_quarantine_seconds: int = 3600,
    ):
        self.base_relays = list(base_relays)
        self.data = data
        self.save = save or (lambda: None)
        self.now = now or (lambda: int(time.time()))
        self.quarantine_seconds = max(1, int(quarantine_seconds))
        self.max_quarantine_seconds = max(
            self.quarantine_seconds, int(max_quarantine_seconds)
        )
        self.bad_relays: set[str] = set(data.get("bad_relays", []))
        self.relay_health: dict = data.setdefault("relay_health", {})

    def _entry(self, relay_url: str) -> dict:
        entry = self.relay_health.get(relay_url)
        return entry if isinstance(entry, dict) else {}

    def _until(self, relay_url: str) -> float:
        entry = self._entry(relay_url)
        if entry.get("status") != "bad":
            return 0
        until = entry.get("until")
        if isinstance(until, (int, float)):
            return float(until)
        # Legacy entries without an explicit until: timestamp + default
        # quarantine. Entries with no timestamp at all stay quarantined.
        ts = entry.get("timestamp")
        if isinstance(ts, (int, float)):
            return float(ts) + self.quarantine_seconds
        return float("inf")

    def is_bad(self, relay_url: str, now: int | None = None) -> bool:
        if now is None:
            now = self.now()
        if relay_url not in self.bad_relays and self._entry(relay_url).get("status") != "bad":
            return False
        return now < self._until(relay_url)

    def seconds_until_retry(self, relay_url: str, now: int | None = None) -> float:
        if now is None:
            now = self.now()
        return max(0.0, self._until(relay_url) - now)

    def get_healthy_relays(self, now: int | None = None) -> list[str]:
        if now is None:
            now = self.now()
        healthy = [r for r in self.base_relays if not self.is_bad(r, now)]
        return healthy or list(self.base_relays)

    def mark_relay_bad(self, relay_url: str, reason: str) -> None:
        now = self.now()
        previous = self._entry(relay_url)
        failures = 1
        if previous.get("status") == "bad":
            failures = int(previous.get("failures", 0)) + 1
        delay = min(
            self.max_quarantine_seconds,
            self.quarantine_seconds * (2 ** (failures - 1)),
        )
        self.bad_relays.add(relay_url)
        self.relay_health[relay_url] = {
            "status": "bad",
            "reason": reason,
            "timestamp": now,
            "until": now + delay,
            "failures": failures,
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

    # Short aliases used by deaddrop.relay.RelayPool and Janus.
    mark_bad = mark_relay_bad
    mark_good = mark_relay_good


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
