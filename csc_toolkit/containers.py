"""Bounded container, binary XML, image structure, and carving helpers."""

from __future__ import annotations

import struct
import tarfile
import zlib

from .core import classify_bytes, preview, preview_bytes

IMAGE_SCAN_LIMIT = 32 * 1024 * 1024
CARVE_LIMIT = 16 * 1024 * 1024
PCK_MAX_FILES = 100_000
AXML_MAX_STRINGS = 20_000

CARVE_SIGNATURES = (
    ("zip", b"PK\x03\x04"),
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff\xe0"),
    ("jpeg", b"\xff\xd8\xff\xe1"),
    ("gzip", b"\x1f\x8b\x08"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("pdf", b"%PDF-"),
    ("elf", b"\x7fELF"),
    ("sqlite", b"SQLite format 3\x00"),
    ("godot-pck", b"GDPC"),
)


def _normalize_pck_path(raw_path: str) -> str:
    cleaned = raw_path.rstrip("\x00")
    if cleaned.startswith("res://"):
        return cleaned
    return f"res://{cleaned.lstrip('/')}"


def _pck_header(stream, file_size: int, pck_start: int) -> dict:
    if pck_start < 0 or pck_start + 20 > file_size:
        raise ValueError("PCK header out of bounds")
    stream.seek(pck_start)
    head = stream.read(20)
    if len(head) != 20:
        raise ValueError("truncated PCK header")
    magic, fmt_ver, major, minor, patch = struct.unpack("<4sIIII", head)
    if magic != b"GDPC":
        raise ValueError("missing GDPC header")
    if fmt_ver not in (1, 2, 3, 4):
        raise ValueError(f"unsupported PCK format version {fmt_ver}")

    pack_flags = 0
    file_base = 0
    if fmt_ver == 1:
        dir_pos = pck_start + 84
        data_base = pck_start if pck_start > 0 else 0
    elif fmt_ver == 2:
        raw = stream.read(12)
        if len(raw) != 12:
            raise ValueError("truncated PCK v2 header")
        pack_flags, file_base = struct.unpack("<IQ", raw)
        dir_pos = pck_start + 96
        data_base = (pck_start + file_base) if (pack_flags & 2) else file_base
    else:
        raw = stream.read(20)
        if len(raw) != 20:
            raise ValueError("truncated PCK v3/v4 header")
        pack_flags, file_base, dir_offset = struct.unpack("<IQQ", raw)
        dir_pos = pck_start + dir_offset
        data_base = (pck_start + file_base) if (pack_flags & 2) else file_base

    return {
        "format_version": fmt_ver,
        "godot_version": f"{major}.{minor}.{patch}",
        "pack_flags": pack_flags,
        "encrypted_directory": bool(pack_flags & 1),
        "pck_start": pck_start,
        "data_base": data_base,
        "dir_pos": dir_pos,
    }


def _iter_pck_entries(stream, file_size: int, header: dict):
    dir_pos = header["dir_pos"]
    if dir_pos < 0 or dir_pos + 4 > file_size:
        raise ValueError("PCK directory offset out of bounds")
    stream.seek(dir_pos)
    count_raw = stream.read(4)
    if len(count_raw) != 4:
        raise ValueError("truncated PCK file count")
    (count,) = struct.unpack("<I", count_raw)
    if count > PCK_MAX_FILES:
        raise ValueError(f"PCK directory count {count} exceeds safety limit")

    fmt_ver = header["format_version"]
    entries = []
    for _ in range(count):
        len_raw = stream.read(4)
        if len(len_raw) != 4:
            raise ValueError("truncated PCK path length")
        (path_len,) = struct.unpack("<I", len_raw)
        if path_len > 4096:
            raise ValueError("PCK path exceeds 4096 bytes")
        raw_path = stream.read(path_len)
        if len(raw_path) != path_len:
            raise ValueError("truncated PCK path")
        meta = stream.read(32)
        if len(meta) != 32:
            raise ValueError("truncated PCK entry metadata")
        ofs, size, _md5 = struct.unpack("<QQ16s", meta)
        entry_flags = 0
        if fmt_ver >= 2:
            flag_raw = stream.read(4)
            if len(flag_raw) != 4:
                raise ValueError("truncated PCK entry flags")
            (entry_flags,) = struct.unpack("<I", flag_raw)
        entries.append({
            "path": _normalize_pck_path(raw_path.decode("utf-8", "replace")),
            "offset": ofs,
            "size_bytes": size,
            "encrypted": bool(entry_flags & 1),
        })
    return count, entries


def inspect_pck(stream, file_size: int, pck_start: int, limit: int) -> dict:
    header = _pck_header(stream, file_size, pck_start)
    info = {
        "format_version": header["format_version"],
        "godot_version": header["godot_version"],
        "pck_offset": pck_start,
        "encrypted_directory": header["encrypted_directory"],
    }
    if header["encrypted_directory"]:
        info["member_count"] = None
        info["members"] = []
        return info

    count, entries = _iter_pck_entries(stream, file_size, header)
    info["member_count"] = count
    info["members"] = [
        {"path": preview(item["path"]), "size_bytes": item["size_bytes"], "encrypted": item["encrypted"]}
        for item in entries[:limit]
    ]
    return info


def read_pck_member(stream, file_size: int, pck_start: int, member_name: str, max_bytes: int) -> dict | None:
    header = _pck_header(stream, file_size, pck_start)
    if header["encrypted_directory"]:
        raise ValueError("PCK directory is encrypted")
    _, entries = _iter_pck_entries(stream, file_size, header)
    target = _normalize_pck_path(member_name)
    match = next((item for item in entries if item["path"] == target), None)
    if match is None:
        return None
    if match["encrypted"]:
        raise ValueError(f"PCK member {target} is encrypted")

    abs_offset = header["data_base"] + match["offset"]
    if abs_offset < 0 or abs_offset > file_size:
        raise ValueError(f"PCK member {target} offset out of bounds")
    available = min(match["size_bytes"], file_size - abs_offset, max_bytes)
    stream.seek(abs_offset)
    data = stream.read(available)
    out = preview_bytes(data, max_bytes)
    out["name"] = match["path"]
    out["size_bytes"] = match["size_bytes"]
    out["truncated"] = out["truncated"] or match["size_bytes"] > len(data)
    return out


def _read_axml_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        return 0, pos
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= len(data):
            return 0, pos
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_axml_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data):
        return 0, pos
    (first,) = struct.unpack_from("<H", data, pos)
    pos += 2
    if first & 0x8000:
        if pos + 2 > len(data):
            return 0, pos
        (second,) = struct.unpack_from("<H", data, pos)
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def parse_axml_strings(data: bytes, limit: int = 200) -> list[str]:
    if len(data) < 36:
        raise ValueError("AXML input too small")
    ftype, fhdr_size = struct.unpack_from("<HH", data, 0)
    if ftype != 0x0003 or fhdr_size != 0x0008:
        raise ValueError("not an Android binary XML file")

    pos = 8
    pool_offset = None
    while pos + 8 <= len(data):
        ctype, _chdr_size, csize = struct.unpack_from("<HHI", data, pos)
        if ctype == 0x0001:
            pool_offset = pos
            break
        if csize < 8:
            break
        pos += csize

    if pool_offset is None or pool_offset + 28 > len(data):
        return []

    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, pool_offset + 8
    )
    if string_count > AXML_MAX_STRINGS:
        raise ValueError("AXML string pool exceeds safety limit")

    offsets_base = pool_offset + 28
    strings_base = pool_offset + strings_start
    if offsets_base + string_count * 4 > len(data) or strings_base > len(data):
        return []

    is_utf8 = bool(flags & 0x100)
    strings: list[str] = []
    for idx in range(string_count):
        if len(strings) >= limit:
            break
        (rel_off,) = struct.unpack_from("<I", data, offsets_base + idx * 4)
        cursor = strings_base + rel_off
        if cursor >= len(data):
            continue
        if is_utf8:
            _char_len, cursor = _read_axml_utf8_len(data, cursor)
            byte_len, cursor = _read_axml_utf8_len(data, cursor)
            raw = data[cursor:cursor + byte_len]
            text = raw.decode("utf-8", "replace")
        else:
            char_len, cursor = _read_axml_utf16_len(data, cursor)
            raw = data[cursor:cursor + char_len * 2]
            text = raw.decode("utf-16-le", "replace")
        text = text.strip()
        if text and any(ch.isprintable() and not ch.isspace() for ch in text):
            strings.append(preview(text, 200))
    return strings


def _decode_png_ztxt(payload: bytes) -> tuple[str, str] | None:
    sep = payload.find(b"\x00")
    if sep <= 0 or sep + 2 > len(payload):
        return None
    key = payload[:sep].decode("latin-1", "replace")
    if payload[sep + 1] != 0:
        return None
    decomp = zlib.decompressobj()
    text_bytes = decomp.decompress(payload[sep + 2:], 65536)
    return key, preview(text_bytes.decode("utf-8", "replace"), 240)


def _decode_png_itxt(payload: bytes) -> tuple[str, str] | None:
    sep = payload.find(b"\x00")
    if sep <= 0 or sep + 3 > len(payload):
        return None
    key = payload[:sep].decode("latin-1", "replace")
    comp_flag = payload[sep + 1]
    rest = payload[sep + 3:]
    lang_end = rest.find(b"\x00")
    if lang_end == -1:
        return None
    trans_end = rest.find(b"\x00", lang_end + 1)
    if trans_end == -1:
        return None
    raw_text = rest[trans_end + 1:]
    if comp_flag == 1:
        decomp = zlib.decompressobj()
        raw_text = decomp.decompress(raw_text, 65536)
    return key, preview(raw_text.decode("utf-8", "replace"), 240)


def inspect_image_structure(stream, file_size: int, file_type: str) -> dict:
    if file_size > IMAGE_SCAN_LIMIT:
        return {}
    result: dict = {}
    if file_type == "png":
        stream.seek(0)
        data = stream.read(file_size)
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return {}
        pos = 8
        png_text: dict[str, str] = {}
        iend_end = None
        while pos + 8 <= len(data):
            length, ctype = struct.unpack_from(">I4s", data, pos)
            chunk_start = pos + 8
            chunk_end = chunk_start + length
            if chunk_end + 4 > len(data):
                break
            payload = data[chunk_start:chunk_end]
            if ctype == b"IHDR" and len(payload) >= 10:
                w, h, bit_depth, color_type = struct.unpack_from(">IIBB", payload, 0)
                result["ihdr"] = {"width": w, "height": h, "bit_depth": bit_depth, "color_type": color_type}
            elif ctype == b"tEXt" and b"\x00" in payload:
                k, v = payload.split(b"\x00", 1)
                png_text[preview(k.decode("latin-1", "replace"), 64)] = preview(v.decode("latin-1", "replace"), 240)
            elif ctype == b"zTXt":
                try:
                    decoded = _decode_png_ztxt(payload)
                except zlib.error:
                    decoded = None
                if decoded:
                    png_text[preview(decoded[0], 64)] = decoded[1]
            elif ctype == b"iTXt":
                try:
                    decoded = _decode_png_itxt(payload)
                except zlib.error:
                    decoded = None
                if decoded:
                    png_text[preview(decoded[0], 64)] = decoded[1]
            elif ctype == b"IEND":
                iend_end = chunk_end + 4
                break
            pos = chunk_end + 4
        if png_text:
            result["png_text"] = png_text
        if iend_end is not None and iend_end < len(data):
            tail = data[iend_end:iend_end + 4096]
            result["trailing_data"] = {
                "offset": iend_end,
                "size_bytes": len(data) - iend_end,
                "type_hint": classify_bytes(tail, complete=(iend_end + len(tail) == len(data))),
            }
    elif file_type == "jpeg":
        stream.seek(0)
        data = stream.read(file_size)
        idx = data.rfind(b"\xff\xd9")
        if idx != -1 and idx + 2 < len(data):
            offset = idx + 2
            tail = data[offset:offset + 4096]
            result["trailing_data"] = {
                "offset": offset,
                "size_bytes": len(data) - offset,
                "type_hint": classify_bytes(tail, complete=(offset + len(tail) == len(data))),
            }
    return result


def inspect_tar(stream, file_size: int, limit: int, max_bytes: int) -> dict | None:
    if file_size > CARVE_LIMIT:
        return None
    stream.seek(0)
    try:
        with tarfile.open(fileobj=stream, mode="r:*") as archive:
            members = archive.getmembers()
            return {
                "type": "tar",
                "member_count": len(members),
                "members": [
                    {"name": preview(item.name), "size_bytes": item.size}
                    for item in members[:limit]
                ],
            }
    except (tarfile.TarError, EOFError, OSError):
        return None


def read_tar_member(stream, file_size: int, member_name: str, max_bytes: int) -> dict | None:
    if file_size > CARVE_LIMIT:
        raise ValueError("tar inspection skipped above 16 MiB")
    stream.seek(0)
    try:
        with tarfile.open(fileobj=stream, mode="r:*") as archive:
            try:
                member = archive.getmember(member_name)
            except KeyError:
                cleaned = member_name.lstrip("./")
                member = next(
                    (item for item in archive.getmembers() if item.name.lstrip("./") == cleaned),
                    None,
                )
            if member is None:
                return None
            if not member.isfile():
                raise ValueError(f"tar member {member.name} is not a regular file")
            extracted = archive.extractfile(member)
            if extracted is None:
                return None
            with extracted:
                data = extracted.read(max_bytes + 1)
            out = preview_bytes(data[:max_bytes], max_bytes)
            out["name"] = member.name
            out["size_bytes"] = member.size
            out["truncated"] = out["truncated"] or len(data) > max_bytes or member.size > len(data[:max_bytes])
            return out
    except (tarfile.TarError, EOFError) as error:
        raise ValueError(f"invalid tar archive: {error}") from error


def carve_signatures(stream, file_size: int, limit: int) -> list[dict]:
    scan_bytes = min(file_size, CARVE_LIMIT)
    chunk_size = 1024 * 1024
    overlap = 32
    hits: dict[int, str] = {}
    offset = 0
    stream.seek(0)
    prev_tail = b""
    while offset < scan_bytes:
        to_read = min(chunk_size, scan_bytes - offset)
        block = stream.read(to_read)
        if not block:
            break
        window = prev_tail + block
        base = offset - len(prev_tail)
        for label, sig in CARVE_SIGNATURES:
            start = 0
            while True:
                idx = window.find(sig, start)
                if idx == -1:
                    break
                abs_pos = base + idx
                if abs_pos > 0 and abs_pos not in hits:
                    hits[abs_pos] = label
                start = idx + 1
        prev_tail = window[-overlap:] if len(window) >= overlap else window
        offset += len(block)

    ordered = sorted(hits.items(), key=lambda pair: pair[0])[:limit]
    return [{"offset": pos, "hex_offset": f"0x{pos:08x}", "type": label} for pos, label in ordered]
