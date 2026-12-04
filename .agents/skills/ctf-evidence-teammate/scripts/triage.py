#!/usr/bin/env python3
"""Classify named local files with bounded reads and JSON-lines output."""

import argparse
import codecs
import json
import os
import stat
import struct
from contextlib import contextmanager
from pathlib import Path

MAX_FILES = 12
SAMPLE_BYTES = 4096
SIGNATURES = (
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("zip", b"PK\x03\x04"),
    ("zip", b"PK\x05\x06"),
    ("gzip", b"\x1f\x8b\x08"),
    ("bzip2", b"BZh"),
    ("xz", b"\xfd7zXZ\x00"),
    ("zstd", b"\x28\xb5\x2f\xfd"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("rar", b"Rar!\x1a\x07"),
    ("pdf", b"%PDF-"),
    ("elf", b"\x7fELF"),
    ("pe", b"MZ"),
    ("dex", b"dex\n"),
    ("axml", b"\x03\x00\x08\x00"),
    ("godot-pck", b"GDPC"),
    ("sqlite", b"SQLite format 3\x00"),
    ("pcapng", b"\x0a\x0d\x0d\x0a"),
    ("pcap", b"\xd4\xc3\xb2\xa1"),
    ("pcap", b"\xa1\xb2\xc3\xd4"),
    ("pcap", b"\x4d\x3c\xb2\xa1"),
    ("pcap", b"\xa1\xb2\x3c\x4d"),
    ("flac", b"fLaC"),
    ("ogg", b"OggS"),
)


def classify(prefix: bytes, complete: bool) -> str:
    if not prefix:
        return "empty"
    for label, signature in SIGNATURES:
        if prefix.startswith(signature):
            return label
    if len(prefix) >= 12 and prefix[:4] == b"RIFF" and prefix[8:12] == b"WAVE":
        return "wav"
    if prefix[257:263] in (b"ustar\x00", b"ustar "):
        return "tar"
    try:
        decoder = codecs.getincrementaldecoder("utf-8-sig")()
        sample = decoder.decode(prefix, final=complete)
    except UnicodeDecodeError:
        return "unknown"
    if sample and all(char.isprintable() or char in "\r\n\t" for char in sample):
        return "utf8-text"
    return "unknown"


@contextmanager
def open_regular(path: Path):
    """Open a regular file and verify its identity before reading."""
    if os.name == "nt":
        if not hasattr(os.path, "isreserved"):
            raise ValueError("Windows needs Python 3.13 or later")
        if path.drive.startswith("\\\\") or os.path.isreserved(path):
            raise ValueError("expected an ordinary local path")
        flags = os.O_RDONLY | os.O_BINARY
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    original = path.lstat()
    if not stat.S_ISREG(original.st_mode) or (
        os.name == "nt" and original.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("not a regular file")
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb", buffering=0) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        if not os.path.samestat(original, info):
            raise ValueError("file changed during inspection")
        yield stream, info


def detect_embedded_pck(stream, file_size: int) -> dict | None:
    if file_size < 28:
        return None
    stream.seek(file_size - 12)
    trailer = stream.read(12)
    if len(trailer) != 12 or trailer[8:12] != b"GDPC":
        return None
    (pck_size,) = struct.unpack("<Q", trailer[:8])
    if not 16 <= pck_size <= file_size - 12:
        return None
    pck_offset = file_size - 12 - pck_size
    stream.seek(pck_offset)
    if stream.read(4) != b"GDPC":
        return None
    return {"offset": pck_offset, "size_bytes": pck_size}


def inspect(path: Path) -> dict:
    with open_regular(path) as (stream, info):
        prefix = stream.read(SAMPLE_BYTES)
        type_hint = classify(prefix, complete=len(prefix) == info.st_size)
        embedded_pck = None if type_hint == "godot-pck" else detect_embedded_pck(stream, info.st_size)
    row = {
        "type_hint": type_hint,
        "size_bytes": info.st_size,
        "sample_bytes": len(prefix),
    }
    if embedded_pck is not None:
        row["embedded_pck"] = embedded_pck
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, metavar="FILE")
    args = parser.parse_args()
    if len(args.files) > MAX_FILES:
        parser.error(f"pass at most {MAX_FILES} files per run")
    if os.name == "nt" and not hasattr(os.path, "isreserved"):
        parser.error("this helper requires Python 3.13 or later on Windows")

    failed = False
    for index, path in enumerate(args.files, start=1):
        row = {"input": index}
        try:
            row.update(inspect(path))
        except OSError as error:
            row["error"] = error.strerror or type(error).__name__
            failed = True
        except ValueError as error:
            row["error"] = str(error)
            failed = True
        print(json.dumps(row, separators=(",", ":")))
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
