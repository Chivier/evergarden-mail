"""Shared code recognition for restricted lookups and general-text redaction."""

from __future__ import annotations

import re
from collections.abc import Iterator

_CONTEXT = (
    r"\b(?:"
    r"security\s+(?:code|passcode)|verification\s+(?:code|passcode)|"
    r"one[- ]?time\s+(?:code|passcode|password)|login\s+code|sign[- ]?in\s+code|"
    r"authentication\s+code|(?:code|passcode)\s+is|otp"
    r")\b|验证码|校验码|認証コード"
)
_CONTEXT_RE = re.compile(rf"(?is){_CONTEXT}")
_DIGIT_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
_MONTH_DAY_BEFORE_RE = re.compile(
    r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2},?\s+$"
)


def _is_date_component(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 20) : start]
    after = text[end : min(len(text), end + 12)]
    if re.match(r"^(?:[-/.]\d{1,2}[-/.]\d{1,4})", after):
        return True
    if re.search(r"(?:\d{1,4}[-/.]\d{1,2}[-/.]|\d{4}[-])$", before):
        return True
    if end - start == 4:
        if after.startswith("年") or re.match(r"^-(?:0[1-9]|1[0-2])(?!\d)", after):
            return True
        if _MONTH_DAY_BEFORE_RE.search(before):
            return True
    return False


def code_matches(text: str) -> Iterator[re.Match[str]]:
    contexts = list(_CONTEXT_RE.finditer(text))
    if not contexts:
        return
    digits = [
        match
        for match in _DIGIT_RE.finditer(text)
        if not _is_date_component(text, match.start(1), match.end(1))
    ]
    if not digits:
        return
    scored: list[tuple[bool, int, int, int, re.Match[str]]] = []
    for ctx in contexts:
        ctx_start, ctx_end = ctx.span()
        for match in digits:
            d_start, d_end = match.span(1)
            if 0 <= d_start - ctx_end <= 80:
                between = text[ctx_end:d_start]
                has_break = bool(re.search(r"\.(?:\s|$)", between))
                scored.append((has_break, d_start - ctx_end, 0, d_start, match))
            elif 0 <= ctx_start - d_end <= 50:
                between = text[d_end:ctx_start]
                has_break = bool(re.search(r"\.(?:\s|$)", between))
                scored.append((has_break, ctx_start - d_end, 1, d_start, match))
    scored.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    seen_spans: set[tuple[int, int]] = set()
    for _, _, _, _, match in scored:
        span = match.span(1)
        if span not in seen_spans:
            seen_spans.add(span)
            yield match


def redact_verification_codes(
    text: str, *, prefix_context: str = "", suffix_context: str = ""
) -> str:
    prefix = prefix_context[-80:] if prefix_context else ""
    suffix = suffix_context[:50] if suffix_context else ""
    if not prefix and not suffix:
        combined = text
        offset = 0
    else:
        combined = f"{prefix}\n{text}\n{suffix}" if suffix else f"{prefix}\n{text}"
        offset = len(prefix) + 1 if prefix else 0
    limit = offset + len(text)
    spans = sorted(
        {
            (match.start(1) - offset, match.end(1) - offset)
            for match in code_matches(combined)
            if offset <= match.start(1) and match.end(1) <= limit
        }
    )
    parts: list[str] = []
    cursor = 0
    for start, end in spans:
        parts.extend((text[cursor:start], "[REDACTED]"))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)
