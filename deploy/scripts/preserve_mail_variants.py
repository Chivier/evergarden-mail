"""Resolve quarantined provider copies without merging or overwriting mail.

Preview (default): python -m deploy.scripts.preserve_mail_variants
Apply after backing up mail-hot.db: add --apply.
All provider access is SELECT readonly / BODY.PEEK. Complete MIME copies stay
in the private archive's provider_message_variants table, not message locators.
"""

from __future__ import annotations

import argparse
import imaplib
import json
import re
from contextlib import closing
from typing import TYPE_CHECKING

from evergarden.archive.sqlite_base import open_readonly
from evergarden.config import get_settings
from evergarden.mail.runtime import MailRuntime
from evergarden.mail.sync import _parse_fetch_flags, _quote_folder, account_sync_lock, parse_message

if TYPE_CHECKING:
    from evergarden.archive.sqlite_archive import ArchiveWriter


def _validate_conflict_preflight(
    writer: ArchiveWriter, conn, row: dict, record, *, apply: bool
) -> str | None:
    if apply and writer._attachment_cipher is None:
        raise ValueError("provider variant preservation requires the archive encryption key")
    if writer._attachment_cipher is None:
        return "blocked_missing_encryption_key"
    if conn.execute(
        "SELECT 1 FROM provider_uid_observations "
        "WHERE account=? AND folder=? AND uid_validity=? AND uid=? AND active=1",
        (row["account"], row["folder"], row["uid_validity"], row["uid"]),
    ).fetchone():
        return "blocked_active_locator"
    original_hash = writer._archived_raw_body_sha256(conn, record.stable_id, record.account)
    if (
        original_hash is None
        or row["archive_raw_body_sha256"] != original_hash
        or original_hash == record.raw_body_sha256
    ):
        return "blocked_archive_identity_mismatch"
    return None


def preserve_variants(
    runtime: MailRuntime, *, apply: bool = False, account: str | None = None
) -> list[dict]:
    writer = runtime.archive_writer
    if not writer.hot_path.is_file():
        return []
    accounts = {item.alias: item for item in runtime.accounts}
    if account is not None and account not in accounts:
        raise ValueError(f"unknown or disabled account: {account}")
    with closing(open_readonly(writer.hot_path)) as conn:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_identity_conflicts'"
        ).fetchone()
        if not has_table:
            return []
        if account is not None:
            conflicts = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM provider_identity_conflicts "
                    "WHERE cleared_at IS NULL AND account=? ORDER BY account,folder,uid",
                    (account,),
                )
            ]
        else:
            conflicts = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM provider_identity_conflicts WHERE cleared_at IS NULL "
                    "ORDER BY account,folder,uid"
                )
            ]
    if not conflicts:
        return []
    results: list[dict] = []
    by_account: dict[str, list[dict]] = {}
    for row in conflicts:
        if row["account"] not in accounts:
            results.append(
                {
                    "account": row["account"],
                    "folder": row["folder"],
                    "uid": row["uid"],
                    "stable_id": row["stable_id"],
                    "status": "skipped_disabled_account",
                }
            )
            continue
        by_account.setdefault(row["account"], []).append(row)

    for alias, account_rows in by_account.items():
        acc_cfg = accounts[alias]
        with account_sync_lock(writer.data_dir, acc_cfg.alias):
            client = runtime.sync.authenticate(acc_cfg)
            selected_folder: str | None = None
            selected_validity = ""
            broken = False
            try:
                for row in account_rows:
                    if row["folder"] != selected_folder:
                        status, selected = client.select(
                            _quote_folder(row["folder"]), readonly=True
                        )
                        if status != "OK":
                            raise RuntimeError(
                                "read-only SELECT failed for quarantined provider copy"
                            )
                        selected_folder = str(row["folder"])
                        selected_validity = runtime.sync._uid_validity(client, selected)
                    if selected_validity != row["uid_validity"]:
                        raise RuntimeError(
                            "UIDVALIDITY changed; run a normal sync before resolving"
                        )
                    status, fetched = client.uid(
                        "FETCH", str(row["uid"]), "(UID FLAGS RFC822.SIZE BODY.PEEK[])"
                    )
                    if status != "OK":
                        raise RuntimeError("read-only FETCH failed for quarantined provider copy")
                    metadata, raw = runtime.sync._fetch_parts(fetched)
                    uid_match = re.search(r"\bUID\s+(\d+)\b", metadata, re.I)
                    if not uid_match or int(uid_match[1]) != row["uid"]:
                        raise RuntimeError("provider FETCH returned an unexpected UID")
                    record = parse_message(
                        account=acc_cfg.alias,
                        folder=row["folder"],
                        uid=row["uid"],
                        raw=raw,
                        raw_size=runtime.sync._rfc822_size(metadata),
                        flags=_parse_fetch_flags(metadata),
                    )
                    if record.stable_id != row["stable_id"]:
                        raise RuntimeError(
                            "provider copy no longer matches the quarantined stable identity"
                        )
                    with closing(open_readonly(writer.hot_path)) as conn:
                        version = writer._state_version(conn, acc_cfg.alias)
                        blocked = _validate_conflict_preflight(
                            writer, conn, row, record, apply=apply
                        )
                    if apply:
                        writer.preserve_identity_variant(
                            record, raw, uid_validity=selected_validity, expected_version=version
                        )
                        outcome = "preserved_separately"
                    else:
                        outcome = blocked or "would_preserve_separately"
                    results.append(
                        {
                            "account": acc_cfg.alias,
                            "folder": row["folder"],
                            "uid": row["uid"],
                            "stable_id": record.stable_id,
                            "provider_raw_body_sha256": record.raw_body_sha256,
                            "raw_bytes": len(raw),
                            "status": outcome,
                        }
                    )
            except (OSError, imaplib.IMAP4.error, TimeoutError):
                broken = True
                raise
            finally:
                # A logout fault must not hide a successful local preservation.
                if broken:
                    runtime.sync._discard_connection(client)
                else:
                    try:
                        client.logout()
                    except (OSError, imaplib.IMAP4.error):
                        runtime.sync._discard_connection(client)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply", action="store_true", help="retain the full variant and resolve quarantine"
    )
    parser.add_argument("--account", help="limit inspection/preservation to one account alias")
    args = parser.parse_args(argv)
    results = preserve_variants(MailRuntime(get_settings()), apply=args.apply, account=args.account)
    print(json.dumps({"applied": args.apply, "copies": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
