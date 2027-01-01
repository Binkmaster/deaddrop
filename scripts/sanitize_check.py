#!/usr/bin/env python3
"""Sanitization check — run before publishing or committing.

Scans every file that would be committed for:
  * values from the local .env (private keys, tokens),
  * generic secret shapes (GitHub tokens, nsec keys, PEM private keys,
    64-hex private keys),
  * identifiers from local runtime data files,
  * whether .env or runtime data files are accidentally tracked.

Exits non-zero if anything looks like a leak. Stdlib only.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "venv", ".venv", "__pycache__"}
MAX_FILE_BYTES = 2_000_000

PATTERNS = [
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("Nostr nsec key", re.compile(r"\bnsec1[02-9ac-hj-np-z]{20,}\b")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("64-hex literal", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
    ("LAN private IP", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
]

SENSITIVE_ENV_KEY = re.compile(r"(PRIVATE|SECRET|PASS|TOKEN|KEY)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def git_files(root: Path) -> list[Path] | None:
    try:
        out = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return None
    return [
        root / line
        for line in out.decode().splitlines()
        if (root / line).is_file()
    ]


def walk_files(root: Path) -> list[Path]:
    files = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
            files.append(p)
    return files


def load_env_values(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    for line in env_path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip("'\"")
        if len(value) >= 8 and SENSITIVE_ENV_KEY.search(key):
            values[key] = value
    return values


def load_data_markers(root: Path) -> set[str]:
    markers: set[str] = set()
    for name in ("server_data.json", "client_data.json"):
        path = root / name
        if not path.exists():
            continue
        text = path.read_text(errors="replace")
        markers.update(m.group(0) for m in UUID_RE.finditer(text))
    return {m for m in markers if "0000" not in m}


def scan(root: Path, env_path: Path | None = None) -> list[str]:
    problems: list[str] = []
    env_path = env_path or root / ".env"
    files = git_files(root)
    if files is None:
        files = walk_files(root)

    names = {p.relative_to(root).as_posix() for p in files}
    for forbidden in (".env", "server_data.json", "client_data.json"):
        if forbidden in names:
            problems.append(f"{forbidden}: tracked in git — remove it")

    env_values = load_env_values(env_path)
    markers = load_data_markers(root)

    for path in files:
        rel = path.relative_to(root).as_posix()
        if rel == ".env" or path.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for label, regex in PATTERNS:
            for m in regex.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                problems.append(f"{rel}:{line_no}: {label}: {m.group(0)[:24]}...")
        for key, value in env_values.items():
            if value in text:
                problems.append(f"{rel}: contains .env value for {key}")
        for marker in markers:
            if marker in text:
                problems.append(f"{rel}: contains runtime-data identifier {marker[:16]}...")
    return problems


def main() -> None:
    parser = argparse.ArgumentParser(description="Check repo for secrets before publishing")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--env-file", default=None)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    env_path = Path(args.env_file).resolve() if args.env_file else None
    problems = scan(root, env_path)
    if problems:
        print(f"SANITIZATION FAILED — {len(problems)} problem(s):")
        for problem in problems:
            print(f"  - {problem}")
        sys.exit(1)
    print("SANITIZATION OK — no secrets or runtime identifiers found")


if __name__ == "__main__":
    main()
