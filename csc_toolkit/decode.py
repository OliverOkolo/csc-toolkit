"""Replay explicit offline decoding recipes with bounded previews."""

import base64
import codecs
import hashlib
import re
from pathlib import Path

from .core import Result, positive_int, preview_bytes, read_small

TRANSFORMS = ("hex", "base64", "base64url", "rot13")
INPUT_LIMIT = 64 * 1024


def transform(step, data):
    if step == "hex":
        return bytes.fromhex(data.decode("ascii"))
    if step == "rot13":
        return codecs.decode(data.decode("ascii"), "rot_13").encode("ascii")
    if step == "base64url":
        if not re.fullmatch(rb"[A-Za-z0-9_-]*={0,2}", data):
            raise ValueError("invalid URL-safe Base64 alphabet")
        if b"=" not in data:
            data += b"=" * (-len(data) % 4)
        return base64.b64decode(data, altchars=b"-_", validate=True)
    return base64.b64decode(data, validate=True)


def decode(args):
    if (args.value is None) == (args.file is None):
        raise ValueError("provide one input argument or --file")
    if args.preview_bytes > 4096:
        raise ValueError("--preview-bytes must be at most 4096")
    steps = [step.strip() for step in args.steps.split(",")]
    if len(steps) > 8 or any(step not in TRANSFORMS for step in steps):
        raise ValueError(f"give 1 to 8 comma-separated steps from {', '.join(TRANSFORMS)}")
    data = args.value.encode("utf-8") if args.file is None else read_small(args.file, INPUT_LIMIT)
    if len(data) > INPUT_LIMIT:
        raise ValueError("input exceeds 64 KiB")
    if args.strip_input:
        data = data.strip(b" \t\r\n")

    record, lines = [], []
    for index, step in enumerate(steps, start=1):
        try:
            data = transform(step, data)
        except ValueError as error:
            raise ValueError(f"step {index} ({step}): {error}") from error
        row = {"step": step, **preview_bytes(data, args.preview_bytes)}
        record.append(row)
        suffix = ", clipped" if row["truncated"] else ""
        lines.append(f"{index}. {step}  [{row['bytes']} bytes, {row['encoding']}{suffix}]")
        lines.append(f"   {row['preview']}")
    checksum = hashlib.sha256(data).hexdigest()
    lines.append(f"Output SHA-256  {checksum}")
    return Result({"steps": record, "output_sha256": checksum}, lines)


def register(parser):
    parser.add_argument("value", nargs="?", help="literal input string")
    parser.add_argument("--file", type=Path, help="read input bytes from a local file")
    parser.add_argument("--steps", required=True, help="comma-separated hex, base64, base64url or rot13 steps")
    parser.add_argument("--strip-input", action="store_true", help="trim ASCII whitespace once before decoding")
    parser.add_argument("--preview-bytes", type=positive_int, default=128, help="bytes per step preview (default 128)")
    parser.set_defaults(action=decode)
