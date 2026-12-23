from __future__ import annotations

import datetime as dt
import re
from email.utils import getaddresses
from typing import Any

from evergarden.archive.sqlite_archive import ArchiveReader
from evergarden.audit.redaction import redact_secrets
from evergarden.mail.verification_codes import code_matches

_DOMAIN = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.I,
)


class VerificationCodeError(RuntimeError):
    pass


def _received_at(value: object) -> dt.datetime | None:
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=parsed.tzinfo or dt.UTC).astimezone(dt.UTC)


def _sender_domain(candidate: dict[str, Any] | object) -> str:
    if isinstance(candidate, dict):
        raw_value = str(candidate.get("sender_raw") or "").strip()
        email_value = str(candidate.get("sender_email") or "").strip()
        source = raw_value or email_value
    else:
        source = str(candidate or "").strip()
    if not source:
        return ""
    domains: set[str] = set()
    for _, address in getaddresses([source]):
        addr = address.strip().casefold()
        if "@" not in addr or any(ch.isspace() or ch in "<>," for ch in addr):
            return ""
        _, _, domain = addr.rpartition("@")
        if not domain:
            return ""
        domains.add(domain)
    if len(domains) != 1:
        return ""
    return next(iter(domains))


def _extract(text: str) -> list[str]:
    return list(dict.fromkeys(match.group(1) for match in code_matches(text)))[:3]


def find_verification_codes(
    archive: ArchiveReader,
    *,
    account: str | None,
    sender_domain: str | None,
    minutes: int,
    limit: int,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Read only recent, context-bound codes; never follows links or submits a code."""
    if not 1 <= minutes <= 60 or not 1 <= limit <= 20:
        raise VerificationCodeError("verification-code search bounds are invalid")
    requested_domain = str(sender_domain or "").strip().casefold().lstrip("@")
    if requested_domain and not _DOMAIN.fullmatch(requested_domain):
        raise VerificationCodeError("sender domain filter is malformed")
    current = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    cutoff = current - dt.timedelta(minutes=minutes)
    upper = current + dt.timedelta(minutes=5)
    candidates = archive.recent_verification_material(
        account=account,
        since=cutoff.isoformat(timespec="seconds"),
        before=upper.isoformat(timespec="seconds"),
        sender_domain=requested_domain or None,
        limit=min(100, max(limit * 5, 20)),
    )
    found: list[dict[str, Any]] = []
    for candidate in candidates:
        received = _received_at(candidate.get("date_received"))
        if received is None or received < cutoff or received > upper:
            continue
        domain = _sender_domain(candidate)
        if requested_domain and not (
            domain == requested_domain or domain.endswith(f".{requested_domain}")
        ):
            continue
        text = f"{candidate.get('subject') or ''}\n{candidate.get('body_text') or ''}".replace(
            "\x00", ""
        )
        codes = _extract(text)
        if not codes:
            continue
        found.append(
            {
                "message_id": candidate["id"],
                "account": candidate["account"],
                "sender_domain": domain,
                "subject": redact_secrets(str(candidate.get("subject") or "")),
                "date_received": candidate.get("date_received"),
                "codes": codes,
            }
        )
        if len(found) >= limit:
            break
    return {
        "sensitive": True,
        "read_only": True,
        "automatic_submission": False,
        "window_minutes": minutes,
        "matches": found,
    }
