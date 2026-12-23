from __future__ import annotations

import gzip
import io
import re
import unicodedata
import zipfile
import zlib

MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
MAX_ZIP_ENTRIES = 1_000
MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_ZIP_RATIO = 100

ALLOWED_MIME_TYPES = frozenset(
    {
        "application/gzip",
        "application/json",
        "application/pdf",
        "application/pgp-keys",
        "application/pgp-signature",
        "application/pkcs7-signature",
        "application/rtf",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/xml",
        "application/zip",
        "audio/mpeg",
        "image/gif",
        "image/heic",
        "image/jpeg",
        "image/png",
        "image/tiff",
        "image/webp",
        "message/rfc822",
        "text/calendar",
        "text/csv",
        "text/markdown",
        "text/plain",
        "text/tab-separated-values",
    }
)
ZIP_MIME_TYPES = frozenset(
    {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
    }
)
FORBIDDEN_EXTENSIONS = frozenset(
    {
        ".app",
        ".bat",
        ".chm",
        ".cmd",
        ".com",
        ".cpl",
        ".dll",
        ".docb",
        ".docm",
        ".dotm",
        ".drv",
        ".exe",
        ".hta",
        ".html",
        ".htm",
        ".iqy",
        ".jar",
        ".js",
        ".jse",
        ".lnk",
        ".mjs",
        ".msi",
        ".ocx",
        ".pif",
        ".potm",
        ".ppam",
        ".ppsm",
        ".pptm",
        ".ps1",
        ".reg",
        ".scf",
        ".scr",
        ".sh",
        ".slk",
        ".svg",
        ".svgz",
        ".sys",
        ".vb",
        ".vbe",
        ".vbs",
        ".vxd",
        ".ws",
        ".wsc",
        ".wsf",
        ".wsh",
        ".xht",
        ".xhtml",
        ".xlam",
        ".xll",
        ".xlsm",
        ".xltm",
    }
)
MIME_ALIASES = {
    "application/gzip-compressed": "application/gzip",
    "application/ics": "text/calendar",
    "application/x-gzip": "application/gzip",
    "application/x-pdf": "application/pdf",
    "application/x-pkcs7-signature": "application/pkcs7-signature",
    "application/x-sharing-metadata-xml": "application/xml",
    "application/x-zip": "application/zip",
    "application/x-zip-compressed": "application/zip",
    "audio/mp3": "audio/mpeg",
    "audio/x-mp3": "audio/mpeg",
    "image/jpg": "image/jpeg",
    "image/pjpeg": "image/jpeg",
    "image/tif": "image/tiff",
    "image/x-png": "image/png",
    "text/xml": "application/xml",
}
# Senders often mislabel real documents, either as generic binary or as the
# wrong image type. A self-identifying content signature (PDF or a raster
# image) overrides such labels; generic-binary Office/ZIP files additionally need
# a matching extension, and plain-text/signature files must match clean content.
# All type-specific checks and the forbidden-extension list still apply.
GENERIC_MIME_TYPES = frozenset(
    {
        "application/download",
        "application/force-download",
        "application/octet-stream",
        "application/unknown",
        "application/x-download",
        "binary/octet-stream",
    }
)
CONTENT_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"II*\x00", "image/tiff"),
    (b"MM\x00*", "image/tiff"),
)
ZIP_EXTENSION_TYPES = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".zip": "application/zip",
}
TEXT_EXTENSION_TYPES = {
    ".asc": "application/pgp-signature",
    ".bib": "text/plain",
    ".csv": "text/csv",
    ".eml": "message/rfc822",
    ".ics": "text/calendar",
    ".json": "application/json",
    ".log": "text/plain",
    ".md": "text/markdown",
    ".py": "text/plain",
    ".sig": "application/pgp-signature",
    ".tex": "text/plain",
    ".toml": "text/plain",
    ".tsv": "text/tab-separated-values",
    ".txt": "text/plain",
    ".xml": "application/xml",
    ".yaml": "text/plain",
    ".yml": "text/plain",
}
EXECUTABLE_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
)


class AttachmentPolicyError(ValueError):
    pass


def _sniffed_type(content: bytes) -> str:
    for signature, media_type in CONTENT_SIGNATURES:
        if content.startswith(signature):
            return media_type
    if content[:4] == b"RIFF" and content[8:12] == b"WEBP":
        return "image/webp"
    return ""


def _is_text(content: bytes) -> bool:
    if b"\x00" in content:
        return False
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def effective_media_type(*, filename: str, mimetype: str, content: bytes) -> str:
    media_type = mimetype.lower().split(";", 1)[0].strip()
    media_type = MIME_ALIASES.get(media_type, media_type)
    generic = media_type in GENERIC_MIME_TYPES or not media_type
    if generic or media_type.startswith("image/"):
        sniffed = _sniffed_type(content)
        if sniffed:
            return sniffed
    if generic:
        extension = _extension(safe_filename(filename))
        if extension in ZIP_EXTENSION_TYPES and content.startswith(b"PK\x03\x04"):
            return ZIP_EXTENSION_TYPES[extension]
        if extension in {".gz", ".tgz"} and content.startswith(b"\x1f\x8b"):
            return "application/gzip"
        if extension == ".p7s" and content.startswith(b"\x30"):
            return "application/pkcs7-signature"
        if extension == ".eml" and content and b"\x00" not in content:
            return "message/rfc822"
        if extension in TEXT_EXTENSION_TYPES and content and _is_text(content):
            return TEXT_EXTENSION_TYPES[extension]
    return media_type


def safe_filename(value: str) -> str:
    normalized = value.replace("\\", "/").rsplit("/", 1)[-1]
    normalized = "".join(
        character for character in normalized if unicodedata.category(character)[0] != "C"
    )
    normalized = normalized.strip().strip(".")
    return normalized[:255] or "attachment"


def _extension(filename: str) -> str:
    match = re.search(r"(\.[A-Za-z0-9]+)$", filename)
    return match.group(1).lower() if match else ""


_ZIP_EXECUTABLE_SUFFIXES = (
    "vbaproject.bin",
    ".exe",
    ".dll",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".hta",
    ".jar",
    ".js",
    ".jse",
    ".mjs",
    ".vbs",
    ".vbe",
    ".ws",
    ".wsc",
    ".wsf",
    ".wsh",
    ".msi",
    ".com",
    ".pif",
    ".cpl",
    ".lnk",
    ".reg",
    ".scf",
    ".docm",
    ".dotm",
    ".xlsm",
    ".xltm",
    ".xlam",
    ".xll",
    ".pptm",
    ".potm",
    ".ppam",
    ".ppsm",
)
_ZIP_OFFICE_SUFFIXES = (".html", ".htm", ".svg", ".svgz", ".xht", ".xhtml")
_RELS_TAG_RE = re.compile(rb"(?is)<Relationship\b[^>]*>")
_EXTERNAL_TARGET_RE = re.compile(rb'(?is)\bTargetMode\s*=\s*["\']External["\']')
_MAX_METADATA_ENTRY_BYTES = 1024 * 1024


def _validate_zip(content: bytes, *, is_office: bool = True) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise AttachmentPolicyError("attachment archive has too many entries")
            total_compressed = sum(max(1, item.compress_size) for item in entries)
            total_uncompressed = sum(item.file_size for item in entries)
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise AttachmentPolicyError("attachment archive expands beyond the safety limit")
            if total_uncompressed > total_compressed * MAX_ZIP_RATIO:
                raise AttachmentPolicyError("attachment archive compression ratio is unsafe")
            actual_uncompressed = 0
            for item in entries:
                if item.flag_bits & 0x1:
                    raise AttachmentPolicyError(
                        "encrypted office attachment container is forbidden"
                    )
                if (item.external_attr >> 16) & 0o170000 == 0o120000:
                    raise AttachmentPolicyError("symbolic link in office attachment is forbidden")
                name = item.filename.lower().replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/"):
                    raise AttachmentPolicyError("unsafe path in office attachment container")
                padded = f"/{name}"
                if name.endswith(_ZIP_EXECUTABLE_SUFFIXES) or (
                    is_office
                    and (
                        name.endswith(_ZIP_OFFICE_SUFFIXES)
                        or "/activex/" in padded
                        or "/vba/" in padded
                    )
                ):
                    raise AttachmentPolicyError("active or macro content is forbidden")
                if item.is_dir():
                    continue
                inspect_types = is_office and name == "[content_types].xml"
                inspect_rels = is_office and name.endswith(".rels")
                metadata_buffer = bytearray()
                with archive.open(item) as member:
                    while chunk := member.read(65536):
                        actual_uncompressed += len(chunk)
                        if actual_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                            raise AttachmentPolicyError(
                                "attachment archive expands beyond the safety limit"
                            )
                        if actual_uncompressed > total_compressed * MAX_ZIP_RATIO:
                            raise AttachmentPolicyError(
                                "attachment archive compression ratio is unsafe"
                            )
                        if inspect_types or inspect_rels:
                            if len(metadata_buffer) + len(chunk) > _MAX_METADATA_ENTRY_BYTES:
                                raise AttachmentPolicyError(
                                    "office attachment container is malformed"
                                )
                            metadata_buffer.extend(chunk)
                if inspect_types:
                    lowered = bytes(metadata_buffer).lower()
                    if (
                        b"vbaproject" in lowered
                        or b"macroenabled" in lowered
                        or b"activex" in lowered
                    ):
                        raise AttachmentPolicyError("active or macro content is forbidden")
                if inspect_rels:
                    for tag in _RELS_TAG_RE.findall(bytes(metadata_buffer)):
                        if (
                            _EXTERNAL_TARGET_RE.search(tag)
                            and b"relationships/hyperlink" not in tag.lower()
                        ):
                            raise AttachmentPolicyError(
                                "external active relationship in office attachment is forbidden"
                            )
    except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, ValueError) as exc:
        if isinstance(exc, AttachmentPolicyError):
            raise
        raise AttachmentPolicyError("office attachment container is malformed") from exc


def _validate_gzip(content: bytes) -> None:
    if not content.startswith(b"\x1f\x8b"):
        raise AttachmentPolicyError("attachment content does not match its GZIP type")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as archive:
            actual_uncompressed = 0
            limit_ratio = max(len(content), 1) * MAX_ZIP_RATIO
            while chunk := archive.read(65536):
                actual_uncompressed += len(chunk)
                if actual_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise AttachmentPolicyError(
                        "attachment archive expands beyond the safety limit"
                    )
                if actual_uncompressed > limit_ratio:
                    raise AttachmentPolicyError("attachment archive compression ratio is unsafe")
    except (EOFError, OSError, ValueError, zlib.error) as exc:
        if isinstance(exc, AttachmentPolicyError):
            raise
        raise AttachmentPolicyError("gzip attachment container is malformed") from exc


def validate_download(
    *, filename: str, mimetype: str, content: bytes, requested_max_bytes: int
) -> tuple[str, str]:
    bounded_limit = max(1, min(int(requested_max_bytes), MAX_DOWNLOAD_BYTES))
    if len(content) > bounded_limit:
        raise AttachmentPolicyError("attachment exceeds the requested download limit")
    clean_name = safe_filename(filename)
    media_type = effective_media_type(filename=clean_name, mimetype=mimetype, content=content)
    if media_type not in ALLOWED_MIME_TYPES:
        raise AttachmentPolicyError("attachment MIME type is not allowlisted")
    if _extension(clean_name) in FORBIDDEN_EXTENSIONS:
        raise AttachmentPolicyError("active attachment type is forbidden")
    if content.startswith(EXECUTABLE_MAGIC) or content.startswith(b"#!"):
        raise AttachmentPolicyError("executable attachment content is forbidden")
    if media_type == "application/pdf" and not content.startswith(b"%PDF-"):
        raise AttachmentPolicyError("attachment content does not match its PDF type")
    if media_type == "image/png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AttachmentPolicyError("attachment content does not match its PNG type")
    if media_type == "image/jpeg" and not content.startswith(b"\xff\xd8\xff"):
        raise AttachmentPolicyError("attachment content does not match its JPEG type")
    if media_type == "image/gif" and not content.startswith((b"GIF87a", b"GIF89a")):
        raise AttachmentPolicyError("attachment content does not match its GIF type")
    if media_type == "image/webp" and not (
        len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    ):
        raise AttachmentPolicyError("attachment content does not match its WebP type")
    if media_type == "image/heic" and not (len(content) >= 12 and content[4:8] == b"ftyp"):
        raise AttachmentPolicyError("attachment content does not match its HEIC type")
    if media_type == "image/tiff" and not content.startswith((b"II*\x00", b"MM\x00*")):
        raise AttachmentPolicyError("attachment content does not match its TIFF type")
    if media_type == "application/gzip":
        _validate_gzip(content)
    if media_type in ZIP_MIME_TYPES or content.startswith(b"PK\x03\x04"):
        _validate_zip(content, is_office=(media_type != "application/zip"))
    if (media_type.startswith("text/") or media_type == "message/rfc822") and b"\x00" in content:
        raise AttachmentPolicyError("text attachment contains binary data")
    return clean_name, media_type
