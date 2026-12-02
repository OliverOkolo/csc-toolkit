#!/usr/bin/env python3
"""Classify named local files with bounded reads and JSON-lines output."""

import argparse
import codecs
import json
import os
import stat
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
    ("xz", b"\xfd7zXZ\x00"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("pdf", b"%PDF-"),
    ("elf", b"\x7fELF"),
    ("sqlite", b"SQLite format 3\x00"),
    ("pcapng", b"\x0a\x0d\x0d\x0a"),
    ("pcap", b"\xd4\xc3\xb2\xa1"),
    ("pcap", b"\xa1\xb2\xc3\xd4"),
    ("pcap", b"\x4d\x3c\xb2\xa1"),
    ("pcap", b"\xa1\xb2\x3c\x4d"),
)


def classify(prefix: bytes, complete: bool) -> str:
    if not prefix:
        return "empty"
    for label, signature in SIGNATURES:
        if prefix.startswith(signature):
            return label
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


def inspect(path: Path) -> dict:
    with open_regular(path) as (stream, info):
        prefix = stream.read(SAMPLE_BYTES)
    return {
        "type_hint": classify(prefix, complete=len(prefix) == info.st_size),
        "size_bytes": info.st_size,
        "sample_bytes": len(prefix),
    }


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
