from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Mapping, Sequence
from typing import Any

from evergarden.mail.verification_codes import redact_verification_codes

SECRET_KEY_RE = re.compile(
    r"(?i)(access.?token|refresh.?token|authorization|password|client.?secret|"
    r"credential|cookie|session|app.?password|smtp.?password|api.?key|totp)"
)
SECRET_VALUE_RE = re.compile(
    r"(?i)"
    r'(authorization["\']?\s*[:=]\s*(?:(?:bearer|basic)\s+)?)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|\S+)|'
    r"(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}|"
    r"((?:(?:access|refresh)[_-]?token|(?:app|smtp)[_-]?password|api[_-]?key|"
    r"totp[_-]?(?:secret|seed)|password|client[_-]?secret|cookie)"
    r'["\']?\s*[:=]\s*)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|\S+)|'
    r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+@"
)
ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ERROR_DETAIL_LIMIT = 200


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def redact_secrets(value: str) -> str:
    cleaned = value.replace("\x00", "")

    def _replace(match: re.Match[str]) -> str:
        prefix = match.group(1) or match.group(2) or match.group(3)
        if prefix is not None:
            return f"{prefix}[REDACTED]"
        return f"{match.group(4)}[REDACTED]@"

    return SECRET_VALUE_RE.sub(_replace, cleaned)


def redact_text(value: str, *, prefix_context: str = "", suffix_context: str = "") -> str:
    redacted = redact_secrets(value)
    return redact_verification_codes(
        redacted,
        prefix_context=prefix_context.replace("\x00", "") if prefix_context else "",
        suffix_context=suffix_context.replace("\x00", "") if suffix_context else "",
    )


def redact_error_detail(value: Any, *, limit: int = ERROR_DETAIL_LIMIT) -> str:
    """Bound a provider/IMAP error string for a private report or log line.

    Diagnosing a failed sync needs the provider's own wording, but that wording
    may quote a mailbox address. Secrets, verification codes and addresses are
    removed and the remainder is truncated.
    """
    text = ADDRESS_RE.sub("[ADDRESS]", redact_text(str(value))).strip()
    if len(text) > limit:
        return text[: limit - 3].rstrip() + "..."
    return text


def redact(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): "[REDACTED]" if SECRET_KEY_RE.search(str(key)) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def safe_json(value: Any) -> str:
    return json.dumps(redact(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = str(record.msg)
        record.msg = redact_text(message)
        record.args = ()
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = redact_text(record.exc_text)
        record.exc_info = None
        return True


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactingFilter())
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
