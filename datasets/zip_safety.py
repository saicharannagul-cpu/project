"""Centralised safe ZIP-member extraction (Phase 1, SEC-04).

All pipeline ZIP reads go through :func:`read_first_matching_member` so a
malicious or corrupted archive (zip bomb, millions of entries, oversized
member) is rejected with a clear error instead of exhausting memory/disk.

Raw source ZIPs are never modified; this helper only performs bounded reads.
"""
from __future__ import annotations

import zipfile
from pathlib import Path

# Conservative defaults: the largest legitimate inputs (PhiUSIIL CSV,
# Tranco top-1M) are single members of a few hundred MB with modest ratios.
DEFAULT_MAX_MEMBERS = 10_000
DEFAULT_MAX_MEMBER_BYTES = 2_000_000_000
DEFAULT_MAX_TOTAL_BYTES = 4_000_000_000
DEFAULT_MAX_RATIO = 200
#: Ratios are only suspicious above this uncompressed size; tiny members
#: (directory entries, READMEs) legitimately compress 1000x+.
RATIO_SIZE_FLOOR = 10_000_000


class ZipSafetyError(ValueError):
    """Raised when an archive violates a decompression guardrail."""


def read_first_matching_member(
    zip_path: str | Path,
    member_suffix: str,
    *,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_ratio: int = DEFAULT_MAX_RATIO,
) -> tuple[str, bytes]:
    """Return ``(member_name, content)`` for the first member ending with suffix.

    Raises:
        FileNotFoundError: when the archive does not exist.
        ZipSafetyError: when member-count, size, total-size or compression-ratio
            guardrails are violated.
        LookupError: when no member matches ``member_suffix``.
    """
    zip_path = Path(zip_path)
    if not zip_path.is_file():
        raise FileNotFoundError(f"archive not found: {zip_path}")
    with zipfile.ZipFile(zip_path) as archive:
        infos = archive.infolist()
        if len(infos) > max_members:
            raise ZipSafetyError(
                f"{zip_path.name}: {len(infos)} members exceeds cap {max_members}"
            )
        total = sum(info.file_size for info in infos)
        if total > max_total_bytes:
            raise ZipSafetyError(
                f"{zip_path.name}: {total:,} uncompressed bytes exceeds cap "
                f"{max_total_bytes:,}"
            )
        for info in infos:
            if info.file_size > max_member_bytes:
                raise ZipSafetyError(
                    f"{zip_path.name}:{info.filename}: {info.file_size:,} bytes "
                    f"exceeds per-member cap {max_member_bytes:,}"
                )
            if info.file_size >= RATIO_SIZE_FLOOR:
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > max_ratio:
                    raise ZipSafetyError(
                        f"{zip_path.name}:{info.filename}: compression ratio "
                        f"{ratio:.0f}x exceeds cap {max_ratio}x "
                        f"({info.file_size:,} bytes)"
                    )
        for info in infos:
            if info.filename.endswith(member_suffix):
                return info.filename, archive.read(info.filename)
    raise LookupError(f"{zip_path.name}: no member ending with {member_suffix!r}")
