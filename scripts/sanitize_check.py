#!/usr/bin/env python3
"""Sanitization check — run before publishing or committing.

Scans every file that would be committed (plus git history when available) for:
  * values from the local .env (private keys, tokens),
  * generic secret shapes (GitHub/AWS/Slack/Stripe/Google tokens, nsec keys,
    PEM private keys, 64-hex literals),
  * RFC1918 LAN IP addresses,
  * identifiers from local runtime data files,
  * commit metadata with non-GitHub-noreply emails,
  * whether .env or runtime data files are accidentally tracked.

Detected values are redacted in output. Exits non-zero on any finding.
Stdlib only.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "venv", ".venv", "__pycache__"}
MAX_FILE_BYTES = 10_000_000

PATTERNS = [
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Nostr nsec key", re.compile(r"\bnsec1[02-9ac-hj-np-z]{20,}\b")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("64-hex literal", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
    (
        "RFC1918 private IP",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
]

SENSITIVE_ENV_KEY = re.compile(r"(PRIVATE|SECRET|PASS|TOKEN|KEY)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
NOHOST_EMAIL_RE = re.compile(r"^(\d+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com$")
RUNTIME_DATA_FILES = ("server_data.json", "client_data.json")

# Public test vectors from the official NIP-44 specification (conversation key
# and SHA-256 checksums of extended-prefix payload examples). These are not
# secrets and are intentionally checked into tests/test_nip44.py.
PUBLIC_TEST_VECTORS = {
    "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
    "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
    "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
    "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
}


def redacted(match: re.Match[str]) -> str:
    text = match.group(0)
    return f"[redacted len={len(text)}]"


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
        if p.is_file():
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
    for name in RUNTIME_DATA_FILES:
        path = root / name
        if not path.exists():
            continue
        text = path.read_text(errors="replace")
        markers.update(m.group(0) for m in UUID_RE.finditer(text))
    # Synthetic test fixtures are allowed.
    return {m for m in markers if not m.startswith("00000000-")}


def scan_text(text: str, where: str, env_values: dict[str, str], markers: set[str]) -> list[str]:
    problems: list[str] = []
    for label, regex in PATTERNS:
        for m in regex.finditer(text):
            if label == "64-hex literal" and m.group(0).lower() in PUBLIC_TEST_VECTORS:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            problems.append(f"{where}:{line_no}: {label} {redacted(m)}")
    for key, value in env_values.items():
        if value in text:
            problems.append(f"{where}: contains .env value for {key} (redacted)")
    for marker in markers:
        if marker in text:
            problems.append(f"{where}: contains runtime-data identifier {marker[:16]}...")
    return problems


def scan_history(root: Path, env_values: dict[str, str], markers: set[str]) -> list[str]:
    problems: list[str] = []
    try:
        commits = subprocess.check_output(
            ["git", "rev-list", "--all"], cwd=root, stderr=subprocess.DEVNULL
        ).decode().split()
    except Exception:
        commits = []
    if not commits:
        return problems

    seen: set[str] = set()
    for sha in commits:
        try:
            patch = subprocess.check_output(
                ["git", "show", "--format=", "--no-color", "--unified=0", sha],
                cwd=root,
                stderr=subprocess.DEVNULL,
            ).decode(errors="replace")
        except Exception:
            continue
        where = f"git-history:{sha[:7]}"
        for finding in scan_text(patch, where, env_values, markers):
            if finding not in seen:
                seen.add(finding)
                problems.append(finding)

    try:
        log = subprocess.check_output(
            ["git", "log", "--all", "--format=%H%x09%an%x09%ae%x09%cn%x09%ce"],
            cwd=root,
            stderr=subprocess.DEVNULL,
        ).decode(errors="replace")
    except Exception:
        log = ""
    for line in log.splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        sha, an, ae, cn, ce = parts
        for role, email in (("author", ae), ("committer", ce)):
            if email and not NOHOST_EMAIL_RE.match(email):
                problems.append(
                    f"git-metadata:{sha[:7]}: {role} email is not a GitHub noreply address (redacted)"
                )
    return problems


def scan(
    root: Path,
    env_path: Path | None = None,
    include_history: bool = True,
) -> list[str]:
    problems: list[str] = []
    env_path = env_path or root / ".env"
    files = git_files(root)
    if files is None:
        files = walk_files(root)

    names = {p.relative_to(root).as_posix() for p in files}
    for forbidden in (".env",) + RUNTIME_DATA_FILES:
        if forbidden in names:
            problems.append(f"{forbidden}: tracked in git — remove it")

    env_values = load_env_values(env_path)
    markers = load_data_markers(root)

    for path in files:
        rel = path.relative_to(root).as_posix()
        if rel == ".env":
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            problems.append(
                f"{rel}: file exceeds scan limit ({path.stat().st_size} bytes); review manually"
            )
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        problems.extend(scan_text(text, rel, env_values, markers))

    if include_history:
        problems.extend(scan_history(root, env_values, markers))
    return problems


def main() -> None:
    parser = argparse.ArgumentParser(description="Check repo for secrets before publishing")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--env-file", default=None)
    parser.add_argument("--no-history", action="store_true", help="skip git history scan")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    env_path = Path(args.env_file).resolve() if args.env_file else None
    problems = scan(root, env_path, include_history=not args.no_history)
    if problems:
        print(f"SANITIZATION FAILED — {len(problems)} problem(s):")
        for problem in problems:
            print(f"  - {problem}")
        sys.exit(1)
    print("SANITIZATION OK — no secrets, history leaks or metadata problems found")


if __name__ == "__main__":
    main()
