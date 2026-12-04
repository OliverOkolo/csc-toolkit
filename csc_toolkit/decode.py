"""Replay explicit encoding recipes, auto-unwrap layers, brute-force XOR, and inspect JWTs."""

from __future__ import annotations

import base64
import codecs
import hashlib
import html
import json
import re
import urllib.parse
import zlib
from pathlib import Path

from .core import Result, positive_int, preview, preview_bytes, read_small, row_limit

TRANSFORMS = (
    "hex",
    "base64",
    "base64url",
    "base32",
    "base85",
    "ascii85",
    "url",
    "html",
    "rot13",
    "caesar:<N>",
    "binary",
    "reverse",
    "zlib",
    "gzip",
    "xor:<KEY>",
)
INPUT_LIMIT = 64 * 1024
DECOMPRESS_LIMIT = 64 * 1024
_ENGLISH_FREQ = set(b"etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ 0123456789_{}-")


def _caesar(data: bytes, shift: int) -> bytes:
    shift %= 26
    out = bytearray(len(data))
    for i, b in enumerate(data):
        if 65 <= b <= 90:
            out[i] = 65 + ((b - 65 + shift) % 26)
        elif 97 <= b <= 122:
            out[i] = 97 + ((b - 97 + shift) % 26)
        else:
            out[i] = b
    return bytes(out)


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key cannot be empty")
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _parse_xor_key(raw: str) -> bytes:
    if not raw:
        raise ValueError("xor step needs a key, e.g. xor:0x42 or xor:secret")
    if raw.lower().startswith("0x"):
        hex_part = raw[2:]
        if not hex_part or len(hex_part) % 2 != 0:
            raise ValueError("hex XOR key needs an even number of hex digits")
        return bytes.fromhex(hex_part)
    return raw.encode("utf-8")


def _bounded_decompress(data: bytes, wbits: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = decomp.decompress(data, DECOMPRESS_LIMIT + 1)
    if len(out) > DECOMPRESS_LIMIT:
        raise ValueError(f"decompressed output exceeds {DECOMPRESS_LIMIT:,} bytes")
    if not decomp.eof:
        raise ValueError("incomplete compressed stream")
    return out


def _decode_b64url(data: bytes) -> bytes:
    if not re.fullmatch(rb"[A-Za-z0-9_-]*={0,2}", data):
        raise ValueError("invalid URL-safe Base64 alphabet")
    if b"=" not in data:
        data += b"=" * (-len(data) % 4)
    return base64.b64decode(data, altchars=b"-_", validate=True)


def transform(step: str, data: bytes) -> bytes:
    if step == "hex":
        return bytes.fromhex(data.decode("ascii"))
    if step == "rot13":
        return codecs.decode(data.decode("ascii"), "rot_13").encode("ascii")
    if step.startswith("caesar:"):
        arg = step.split(":", 1)[1]
        try:
            shift = int(arg)
        except ValueError as error:
            raise ValueError("caesar shift must be an integer") from error
        if not -25 <= shift <= 25:
            raise ValueError("caesar shift must be between -25 and 25")
        return _caesar(data, shift)
    if step == "base64url":
        return _decode_b64url(data)
    if step == "base64":
        return base64.b64decode(data, validate=True)
    if step == "base32":
        upper = data.upper()
        if not re.fullmatch(rb"[A-Z2-7]*={0,6}", upper):
            raise ValueError("invalid Base32 alphabet")
        if b"=" not in upper:
            upper += b"=" * (-len(upper) % 8)
        return base64.b32decode(upper, casefold=False)
    if step == "base85":
        return base64.b85decode(data)
    if step == "ascii85":
        adobe = data.startswith(b"<~") and data.endswith(b"~>")
        return base64.a85decode(data, adobe=adobe)
    if step == "url":
        return urllib.parse.unquote_to_bytes(data.decode("ascii"))
    if step == "html":
        return html.unescape(data.decode("utf-8")).encode("utf-8")
    if step == "binary":
        bits = re.sub(rb"\s+", b"", data)
        if not bits or len(bits) % 8 != 0 or not re.fullmatch(rb"[01]+", bits):
            raise ValueError("binary input needs 8-bit groups of 0 and 1")
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    if step == "reverse":
        return data[::-1]
    if step == "zlib":
        try:
            return _bounded_decompress(data, zlib.MAX_WBITS)
        except zlib.error:
            return _bounded_decompress(data, -zlib.MAX_WBITS)
    if step == "gzip":
        return _bounded_decompress(data, 31)
    if step.startswith("xor:"):
        key = _parse_xor_key(step.split(":", 1)[1])
        return _xor_bytes(data, key)
    raise ValueError(f"unknown transform {step}")


def _validate_step(step: str) -> None:
    if step in {"hex", "base64", "base64url", "base32", "base85", "ascii85", "url", "html", "rot13", "binary", "reverse", "zlib", "gzip"}:
        return
    if step.startswith("caesar:"):
        arg = step.split(":", 1)[1]
        shift = int(arg)
        if not -25 <= shift <= 25:
            raise ValueError("caesar shift must be between -25 and 25")
        return
    if step.startswith("xor:"):
        _parse_xor_key(step.split(":", 1)[1])
        return
    raise ValueError(f"unsupported step {step!r}; choose from {', '.join(TRANSFORMS)}")


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return good / len(data)


def _looks_like_magic(data: bytes) -> bool:
    return any(
        data.startswith(sig)
        for sig in (b"\x89PNG", b"\xff\xd8\xff", b"PK\x03\x04", b"\x1f\x8b\x08", b"%PDF-", b"\x7fELF", b"SQLite format 3\x00", b"GDPC")
    )


def _plausible_decoded(data: bytes) -> bool:
    if not data:
        return False
    return _looks_like_magic(data) or _printable_ratio(data) >= 0.85


def _auto_step(data: bytes, crib: bytes | None) -> tuple[str, bytes] | None:
    if data.startswith(b"\x1f\x8b\x08"):
        try:
            out = _bounded_decompress(data, 31)
            if out and out != data:
                return "gzip", out
        except (zlib.error, ValueError):
            pass
    if len(data) >= 2 and data[0] == 0x78 and data[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            out = _bounded_decompress(data, zlib.MAX_WBITS)
            if out and out != data:
                return "zlib", out
        except (zlib.error, ValueError):
            pass

    stripped = data.strip(b" \t\r\n")
    if stripped and b"%" in stripped and re.search(rb"%[0-9a-fA-F]{2}", stripped):
        try:
            out = transform("url", stripped)
            if out != stripped:
                return "url", out
        except (UnicodeDecodeError, ValueError):
            pass

    bits = re.sub(rb"\s+", b"", stripped)
    if len(bits) >= 16 and len(bits) % 8 == 0 and re.fullmatch(rb"[01]+", bits):
        out = transform("binary", bits)
        if _plausible_decoded(out):
            return "binary", out

    if len(stripped) >= 4 and len(stripped) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", stripped):
        out = bytes.fromhex(stripped.decode("ascii"))
        if _plausible_decoded(out):
            return "hex", out

    if len(stripped) >= 8 and re.fullmatch(rb"[A-Z2-7]+={0,6}", stripped.upper()):
        try:
            out = transform("base32", stripped)
            if _plausible_decoded(out):
                return "base32", out
        except ValueError:
            pass

    if len(stripped) >= 4 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", stripped):
        try:
            out = base64.b64decode(stripped, validate=True)
            if _plausible_decoded(out):
                return "base64", out
        except ValueError:
            pass

    if len(stripped) >= 4 and re.fullmatch(rb"[A-Za-z0-9_-]+={0,2}", stripped):
        try:
            out = _decode_b64url(stripped)
            if _plausible_decoded(out):
                return "base64url", out
        except ValueError:
            pass

    if crib and crib not in data:
        for shift in range(1, 26):
            cand = _caesar(data, shift)
            if crib in cand:
                step_name = "rot13" if shift == 13 else f"caesar:{shift}"
                return step_name, cand

    return None


def _run_auto(data: bytes, preview_len: int, crib: str | None) -> Result:
    crib_bytes = crib.encode("utf-8") if crib else None
    record, lines = [], []
    current = data
    for index in range(1, 7):
        picked = _auto_step(current, crib_bytes)
        if picked is None:
            break
        step_name, current = picked
        row = {"step": step_name, **preview_bytes(current, preview_len)}
        record.append(row)
        suffix = ", clipped" if row["truncated"] else ""
        lines.append(f"{index}. {step_name}  [{row['bytes']} bytes, {row['encoding']}{suffix}]")
        lines.append(f"   {row['preview']}")
    checksum = hashlib.sha256(current).hexdigest()
    if not record:
        lines.append("No unambiguous encoding layer detected.")
        return Result({"steps": [], "output_sha256": checksum}, lines, 1)
    lines.append(f"Output SHA-256  {checksum}")
    return Result({"steps": record, "output_sha256": checksum}, lines, 0)


def _score_xor(plain: bytes, crib: bytes | None) -> tuple[bool, float, float]:
    ratio = _printable_ratio(plain)
    if not plain:
        return False, 0.0, 0.0
    freq = sum(1 for b in plain if b in _ENGLISH_FREQ) / len(plain)
    bad = sum(1 for b in plain if b < 32 and b not in (9, 10, 13) or b >= 127) / len(plain)
    crib_hit = bool(crib and crib in plain)
    score = round((1000.0 if crib_hit else 0.0) + ratio * 50.0 + freq * 50.0 - bad * 80.0, 2)
    return crib_hit, ratio, score


def _minimal_period(buf: bytes) -> int:
    n = len(buf)
    for period in range(1, n + 1):
        if all(buf[i] == buf[i % period] for i in range(n)):
            return period
    return n


def _run_xor_brute(data: bytes, preview_len: int, crib: str | None, limit: int) -> Result:
    crib_bytes = crib.encode("utf-8") if crib else None
    candidates: list[dict] = []
    seen_outputs: set[str] = set()

    def consider(key_bytes: bytes, kind: str) -> None:
        plain = _xor_bytes(data, key_bytes)
        digest = hashlib.sha256(plain).hexdigest()
        if digest in seen_outputs:
            return
        seen_outputs.add(digest)
        crib_hit, ratio, score = _score_xor(plain, crib_bytes)
        key_preview = preview_bytes(key_bytes, 32)
        out_preview = preview_bytes(plain, preview_len)
        candidates.append({
            "kind": kind,
            "key_hex": key_bytes.hex(),
            "key_preview": key_preview["preview"],
            "score": score,
            "printable_ratio": round(ratio, 3),
            "crib_match": crib_hit,
            **out_preview,
        })

    for key_byte in range(256):
        consider(bytes((key_byte,)), "single-byte")

    if crib_bytes and 2 <= len(crib_bytes) <= 32 and len(data) >= len(crib_bytes):
        clen = len(crib_bytes)
        for pos in range(0, len(data) - clen + 1):
            window_key = bytes(data[pos + i] ^ crib_bytes[i] for i in range(clen))
            period = _minimal_period(window_key)
            if period == 1:
                continue
            fragment = window_key[:period]
            shift = pos % period
            aligned = fragment[-shift:] + fragment[:-shift] if shift else fragment
            consider(aligned, "repeating-key")

    candidates.sort(key=lambda item: (item["crib_match"], item["score"]), reverse=True)
    top = candidates[:limit]
    ok = any(item["crib_match"] or item["printable_ratio"] >= 0.85 for item in top)
    lines = [f"Top {len(top)} XOR candidate(s)"]
    for item in top:
        crib_tag = " [CRIB]" if item["crib_match"] else ""
        lines.append(
            f"  0x{item['key_hex']} ({item['kind']}, score {item['score']:.1f}{crib_tag})  {item['preview']}"
        )
    return Result({"crib": crib, "candidates": top}, lines, 0 if ok else 1)


def _run_jwt(data: bytes) -> Result:
    token = data.strip(b" \t\r\n")
    parts = token.split(b".")
    if len(parts) != 3:
        raise ValueError("expected a 3-part JWT (header.payload.signature)")
    try:
        header_raw = _decode_b64url(parts[0])
        payload_raw = _decode_b64url(parts[1])
        header = json.loads(header_raw.decode("utf-8"))
        payload = json.loads(payload_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid JWT header or payload: {error}") from error
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")

    sig_bytes = b""
    if parts[2]:
        try:
            sig_bytes = _decode_b64url(parts[2])
        except ValueError:
            sig_bytes = parts[2]

    warnings: list[str] = []
    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        warnings.append("alg=none disables signature verification")
    elif alg.upper().startswith("HS"):
        warnings.append(f"symmetric HMAC algorithm {alg}: check weak secret or RS256->HS256 confusion")
    if not parts[2]:
        warnings.append("signature segment is empty")
    if "kid" in header:
        warnings.append(f"header defines kid={preview(header['kid'], 48)} (check path traversal / SQLi)")
    for remote_key in ("jku", "x5u"):
        if remote_key in header:
            warnings.append(f"header defines {remote_key} (check SSRF / external key injection)")

    lines = [
        f"JWT header   {json.dumps(header, separators=(',', ':'))}",
        f"JWT payload  {json.dumps(payload, separators=(',', ':'))}",
        f"Signature    {'present' if parts[2] else 'empty'} ({len(sig_bytes)} bytes)",
    ]
    for warning in warnings:
        lines.append(f"  Warning: {warning}")
    return Result(
        {
            "header": header,
            "payload": payload,
            "signature_present": bool(parts[2]),
            "signature_bytes": len(sig_bytes),
            "warnings": warnings,
        },
        lines,
        0,
    )


def decode(args):
    if (args.value is None) == (args.file is None):
        raise ValueError("provide one input argument or --file")
    if args.preview_bytes > 4096:
        raise ValueError("--preview-bytes must be at most 4096")
    selected = sum(bool(flag) for flag in (args.steps is not None, args.auto, args.xor_brute, args.jwt))
    if selected != 1:
        raise ValueError("choose exactly one of --steps, --auto, --xor-brute, or --jwt")

    data = args.value.encode("utf-8") if args.file is None else read_small(args.file, INPUT_LIMIT)
    if len(data) > INPUT_LIMIT:
        raise ValueError("input exceeds 64 KiB")
    if args.strip_input:
        data = data.strip(b" \t\r\n")

    if args.auto:
        return _run_auto(data, args.preview_bytes, args.crib)
    if args.xor_brute:
        return _run_xor_brute(data, args.preview_bytes, args.crib, args.limit)
    if args.jwt:
        return _run_jwt(data)

    steps = [step.strip() for step in args.steps.split(",") if step.strip()]
    if not 1 <= len(steps) <= 8:
        raise ValueError(f"give 1 to 8 comma-separated steps from {', '.join(TRANSFORMS)}")
    for step in steps:
        _validate_step(step)

    record, lines = [], []
    for index, step in enumerate(steps, start=1):
        try:
            data = transform(step, data)
        except (ValueError, UnicodeDecodeError, zlib.error) as error:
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
    parser.add_argument("--steps", help="comma-separated steps (hex, base64, base64url, base32, base85, ascii85, url, html, rot13, caesar:N, binary, reverse, zlib, gzip, xor:KEY)")
    parser.add_argument("--auto", action="store_true", help="iteratively unwrap unambiguous encoding layers")
    parser.add_argument("--xor-brute", action="store_true", help="score single-byte (and crib repeating) XOR keys")
    parser.add_argument("--jwt", action="store_true", help="decode a JWT header/payload and check algorithm risks")
    parser.add_argument("--crib", help="known plaintext substring for --auto or --xor-brute")
    parser.add_argument("--limit", type=row_limit, default=5, help="top candidates for --xor-brute (default 5)")
    parser.add_argument("--strip-input", action="store_true", help="trim ASCII whitespace once before decoding")
    parser.add_argument("--preview-bytes", type=positive_int, default=128, help="bytes per step preview (default 128)")
    parser.set_defaults(action=decode)
