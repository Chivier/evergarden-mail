from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import re
import threading
import uuid
from collections.abc import Callable
from typing import Any

from evergarden.auth.credential_store import (
    CredentialNotFound,
    CredentialStore,
    CredentialStoreError,
)
from evergarden.mail.attachments import AttachmentPolicyError, validate_download

RECORD_PREFIX = "draft-attachment:"
MAX_STAGE_BYTES = 5 * 1024 * 1024
MAX_ACTIVE_STAGED_ATTACHMENTS = 20
MAX_ACTIVE_STAGED_BYTES = 25 * 1024 * 1024
MAX_BASE64_CHARS = ((MAX_STAGE_BYTES + 2) // 3) * 4
STAGED_ATTACHMENT_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


class StagedAttachmentError(RuntimeError):
    pass


class StagedAttachmentStore:
    """Encrypted, immutable, expiring attachment staging for outbound drafts."""

    def __init__(
        self,
        store: CredentialStore,
        *,
        now: Callable[[], dt.datetime] | None = None,
        lifetime: dt.timedelta = dt.timedelta(hours=24),
    ):
        self.store = store
        self.now = now or (lambda: dt.datetime.now(dt.UTC))
        self.lifetime = lifetime
        self._lock = threading.Lock()

    @staticmethod
    def _record_id(staged_id: str) -> str:
        if not STAGED_ATTACHMENT_ID.fullmatch(str(staged_id)):
            raise StagedAttachmentError("staged attachment id is malformed")
        return f"{RECORD_PREFIX}{staged_id}"

    @staticmethod
    def _expiry(value: object) -> dt.datetime:
        try:
            parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError as exc:
            raise StagedAttachmentError("staged attachment expiry is malformed") from exc
        return parsed.replace(tzinfo=parsed.tzinfo or dt.UTC).astimezone(dt.UTC)

    def _active_locked(self) -> list[tuple[str, dict[str, Any], int]]:
        current = self.now().astimezone(dt.UTC)
        active: list[tuple[str, dict[str, Any], int]] = []
        for item in self.store.metadata():
            record_id = str(item["record_id"])
            if not record_id.startswith(RECORD_PREFIX):
                continue
            try:
                value, version = self.store.get_with_version(record_id)
                expired = self._expiry(value.get("expires_at")) <= current
            except (CredentialStoreError, StagedAttachmentError):
                continue
            if value.get("consumed") or expired:
                if not value.get("consumed"):
                    self._tombstone_locked(
                        record_id, value, version, event="draft-attachment-expired"
                    )
                continue
            active.append((record_id, value, version))
        return active

    def _active(self) -> list[tuple[str, dict[str, Any], int]]:
        with self._lock:
            return self._active_locked()

    def stage(self, *, filename: str, mimetype: str, content_base64: str) -> dict[str, Any]:
        if not isinstance(content_base64, str) or len(content_base64) > MAX_BASE64_CHARS:
            raise StagedAttachmentError("attachment exceeds the 5 MiB staging limit")
        try:
            content = base64.b64decode(content_base64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise StagedAttachmentError("attachment content is not valid base64") from exc
        try:
            clean_name, media_type = validate_download(
                filename=filename,
                mimetype=mimetype,
                content=content,
                requested_max_bytes=MAX_STAGE_BYTES,
            )
        except AttachmentPolicyError as exc:
            raise StagedAttachmentError(str(exc)) from exc
        with self._lock:
            active = self._active_locked()
            if len(active) >= MAX_ACTIVE_STAGED_ATTACHMENTS:
                raise StagedAttachmentError("too many active staged attachments")
            active_bytes = sum(int(item.get("size") or 0) for _, item, _ in active)
            if active_bytes + len(content) > MAX_ACTIVE_STAGED_BYTES:
                raise StagedAttachmentError("staged attachments exceed total storage limit")
            staged_id = str(uuid.uuid4())
            now = self.now().astimezone(dt.UTC)
            value = {
                "schema_version": 1,
                "filename": clean_name,
                "mimetype": media_type,
                "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "content_base64": content_base64,
                "created_at": now.isoformat(timespec="seconds"),
                "expires_at": (now + self.lifetime).isoformat(timespec="seconds"),
                "consumed": False,
                "bound_drafts": [],
            }
            try:
                self.store.create_if_absent(
                    self._record_id(staged_id),
                    value=value,
                    event="draft-attachment-staged",
                )
            except CredentialStoreError as exc:
                raise StagedAttachmentError("attachment could not be staged") from exc
            return {"staged_attachment_id": staged_id, **self._metadata(value)}

    @staticmethod
    def _metadata(value: dict[str, Any]) -> dict[str, Any]:
        return {
            "filename": str(value["filename"]),
            "mimetype": str(value["mimetype"]),
            "size": int(value["size"]),
            "sha256": str(value["sha256"]),
            "expires_at": str(value["expires_at"]),
        }

    def describe(self, staged_id: str) -> dict[str, Any]:
        with self._lock:
            value = self._get_active_locked(staged_id)[0]
            return {"staged_attachment_id": staged_id, **self._metadata(value)}

    def bind_for_draft(self, attachment_ids: list[str], *, draft_id: str) -> None:
        if len(set(attachment_ids)) != len(attachment_ids):
            raise StagedAttachmentError("duplicate staged attachment reference")
        with self._lock:
            for staged_id in attachment_ids:
                record_id = self._record_id(staged_id)
                value, version = self._get_active_locked(staged_id)
                bound = [
                    str(item) for item in value.get("bound_drafts", []) if isinstance(item, str)
                ]
                if draft_id not in bound:
                    bound.append(draft_id)
                    try:
                        self.store.put_if_version(
                            record_id,
                            expected_version=version,
                            value={**value, "bound_drafts": bound},
                            event="draft-attachment-bound",
                        )
                    except CredentialStoreError as exc:
                        raise StagedAttachmentError("staged attachment could not be bound") from exc

    def content(self, reference: dict[str, Any]) -> tuple[bytes, str, str]:
        staged_id = str(reference.get("staged_attachment_id") or "")
        with self._lock:
            value, _version = self._get_active_locked(staged_id)
        metadata = self._metadata(value)
        for key in ("filename", "mimetype", "size", "sha256"):
            if reference.get(key) != metadata[key]:
                raise StagedAttachmentError("staged attachment changed after approval")
        try:
            content = base64.b64decode(str(value["content_base64"]), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise StagedAttachmentError("staged attachment content is malformed") from exc
        if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
            raise StagedAttachmentError("staged attachment integrity check failed")
        return content, metadata["filename"], metadata["mimetype"]

    def _get_active_locked(self, staged_id: str) -> tuple[dict[str, Any], int]:
        record_id = self._record_id(staged_id)
        try:
            value, version = self.store.get_with_version(record_id)
        except CredentialNotFound as exc:
            raise StagedAttachmentError("staged attachment was not found") from exc
        if (
            value.get("schema_version") != 1
            or value.get("consumed")
            or self._expiry(value.get("expires_at")) <= self.now().astimezone(dt.UTC)
        ):
            raise StagedAttachmentError("staged attachment is expired or consumed")
        return value, version

    def _get_active(self, staged_id: str) -> tuple[dict[str, Any], int]:
        with self._lock:
            return self._get_active_locked(staged_id)

    def consume(self, references: list[dict[str, Any]], *, draft_id: str | None = None) -> None:
        ordered_ids: list[str] = []
        seen: set[str] = set()
        for reference in references:
            staged_id = reference.get("staged_attachment_id")
            if not staged_id:
                continue
            sid = str(staged_id)
            if sid not in seen:
                seen.add(sid)
                ordered_ids.append(sid)
        with self._lock:
            for sid in ordered_ids:
                record_id = self._record_id(sid)
                try:
                    value, version = self._get_active_locked(sid)
                except StagedAttachmentError:
                    continue
                bound = [
                    str(item) for item in value.get("bound_drafts", []) if isinstance(item, str)
                ]
                if draft_id is not None and draft_id in bound:
                    bound.remove(draft_id)
                elif draft_id is None and len(bound) > 1:
                    bound.pop(0)
                else:
                    bound = []
                if bound:
                    try:
                        self.store.put_if_version(
                            record_id,
                            expected_version=version,
                            value={**value, "bound_drafts": bound},
                            event="draft-attachment-unbound",
                        )
                    except CredentialStoreError:
                        continue
                else:
                    self._tombstone_locked(
                        record_id,
                        value,
                        version,
                        event="draft-attachment-consumed",
                    )

    def _tombstone_locked(
        self, record_id: str, value: dict[str, Any], version: int, *, event: str
    ) -> None:
        tombstone = {
            "schema_version": 1,
            "filename": str(value.get("filename") or "attachment"),
            "mimetype": str(value.get("mimetype") or "application/octet-stream"),
            "size": int(value.get("size") or 0),
            "sha256": str(value.get("sha256") or ""),
            "created_at": str(value.get("created_at") or ""),
            "expires_at": str(value.get("expires_at") or ""),
            "consumed": True,
        }
        try:
            self.store.put_if_version(
                record_id,
                expected_version=version,
                value=tombstone,
                event=event,
            )
        except CredentialStoreError:
            return

    def _tombstone(
        self, record_id: str, value: dict[str, Any], version: int, *, event: str
    ) -> None:
        with self._lock:
            self._tombstone_locked(record_id, value, version, event=event)
