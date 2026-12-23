"""Renew only the internal mail UI grant, preserving all external client grants."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

MAX_REGISTRY_ENTRIES = 32
MAX_REGISTRY_TTL_DAYS = 400


def _private_token(path: Path) -> str:
    if path.is_symlink():
        raise RuntimeError("mail UI MCP token must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("mail UI MCP token must not be a symlink") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise RuntimeError("mail UI MCP token must be a regular mode-0600 file")
        if not 32 <= info.st_size <= 4096:
            raise RuntimeError("mail UI MCP token size is outside the safety bound")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            token = handle.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)
    if len(token) < 32 or any(character.isspace() for character in token):
        raise RuntimeError("mail UI MCP token is malformed")
    return token


def _load_registry(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink():
        raise ValueError("compatibility token registry must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if path.is_symlink() or not path.exists():
            raise ValueError("compatibility token registry must not be a symlink") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("compatibility token registry must be mode 0600")
        if info.st_size > 1024 * 1024:
            raise ValueError("compatibility token registry exceeds 1 MiB")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            raw_text = handle.read()
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        value = json.loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("compatibility token registry is malformed") from exc
    entries = value.get("tokens") if isinstance(value, dict) else None
    if not isinstance(entries, list):
        raise ValueError("compatibility token registry is malformed")
    if len(entries) > MAX_REGISTRY_ENTRIES:
        raise ValueError("compatibility token registry holds too many entries")
    horizon = dt.datetime.now(dt.UTC) + dt.timedelta(days=MAX_REGISTRY_TTL_DAYS)
    validated: list[dict[str, Any]] = []
    hashes: set[str] = set()
    clients: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("compatibility token entry is malformed")
        digest = str(entry.get("sha256") or "")
        client_id = str(entry.get("client_id") or "")
        subject = str(entry.get("subject") or "")
        audiences = entry.get("audience")
        scopes = entry.get("scopes")
        if (
            not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not client_id
            or not subject
            or not isinstance(audiences, list)
            or not audiences
            or not all(isinstance(item, str) and item for item in audiences)
            or not isinstance(scopes, list)
            or not all(isinstance(item, str) and item for item in scopes)
        ):
            raise ValueError("compatibility token entry is malformed")
        never_expires = "expires_at" in entry and entry["expires_at"] is None
        try:
            expires_at = (
                dt.datetime.fromisoformat(str(entry["expires_at"]).replace("Z", "+00:00"))
                if not never_expires
                else None
            )
            if expires_at is not None and expires_at.tzinfo is None:
                raise ValueError
        except (KeyError, ValueError) as exc:
            raise ValueError("compatibility token expiry is malformed") from exc
        if expires_at is not None and expires_at.astimezone(dt.UTC) > horizon:
            raise ValueError("compatibility token expiry exceeds the permitted horizon")
        if digest in hashes or client_id in clients:
            raise ValueError("compatibility token registry contains duplicate identities")
        hashes.add(digest)
        clients.add(client_id)
        validated.append(entry)
    return validated


def _private_directory(path: Path) -> None:
    if path.is_symlink():
        raise RuntimeError("private runtime directory must not be a symlink")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir():
        raise RuntimeError("private runtime path must be a directory")
    path.chmod(0o700)


def _atomic_private(path: Path, content: str, *, mode: int = 0o600) -> None:
    _private_directory(path.parent)
    if path.is_symlink() or (path.exists() and not stat.S_ISREG(path.lstat().st_mode)):
        raise RuntimeError("private runtime file must be regular and must not be a symlink")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def renew(
    run_root: Path, backup_dir: Path, *, days: int = 45, restart_pending: Path | None = None
) -> dict:
    if not 1 <= days <= 45:
        raise ValueError("internal grant lifetime must be between 1 and 45 days")
    path = run_root / "compatibility_tokens.json"
    entries = _load_registry(path)
    token_hash = hashlib.sha256(_private_token(run_root / "mail_ui_mcp_token").encode()).hexdigest()
    matches = [entry for entry in entries if entry["client_id"] == "mail-ui"]
    if len(matches) != 1 or matches[0]["sha256"] != token_hash:
        raise ValueError("internal token does not match its registered grant")
    entry = matches[0]
    if entry["expires_at"] is None:
        return {"renewed": False, "expires_at": None}
    now = dt.datetime.now(dt.UTC)
    expiry = dt.datetime.fromisoformat(entry["expires_at"].replace("Z", "+00:00"))
    if expiry > now + dt.timedelta(days=7):
        return {"renewed": False, "expires_at": entry["expires_at"]}
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    saved = backup_dir / path.name
    shutil.copy2(path, saved)
    saved.chmod(0o600)
    document = json.loads(path.read_text())
    new_expiry = (now + dt.timedelta(days=days)).isoformat(timespec="seconds")
    for item in document["tokens"]:
        if item["client_id"] == "mail-ui":
            item["expires_at"] = new_expiry
    if restart_pending is not None:
        # A stopped maintenance run must retry the reload after the atomic replacement.
        _atomic_private(restart_pending, "mail-ui grant renewal\n")
    _atomic_private(path, json.dumps(document, separators=(",", ":")))
    return {"renewed": True, "expires_at": new_expiry, "restart_services": ["mcp"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, default=Path(".local/run"))
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--days", type=int, default=45)
    parser.add_argument(
        "--restart-mcp", action="store_true", help="reload a renewed grant in Compose"
    )
    args = parser.parse_args()
    backup = args.backup_dir or args.run_root.parent / "backups" / dt.datetime.now(dt.UTC).strftime(
        "mail-ui-grant-%Y%m%dT%H%M%S%fZ"
    )
    pending = args.run_root / "mail-ui-grant-reload.pending" if args.restart_mcp else None
    result = renew(args.run_root, backup, days=args.days, restart_pending=pending)
    if pending is not None and pending.exists():
        subprocess.run(["docker", "compose", "restart", "mcp"], check=True)  # noqa: S607
        pending.unlink()
    print(json.dumps(result))


if __name__ == "__main__":
    main()
