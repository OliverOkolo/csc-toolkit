"""Batch file triage with metadata, containers, carving, and byte offsets."""

import json
import os
import re
from pathlib import Path
from zipfile import BadZipFile, ZipFile, is_zipfile

from .containers import (
    carve_signatures,
    inspect_image_structure,
    inspect_pck,
    inspect_tar,
    parse_axml_strings,
    read_pck_member,
    read_tar_member,
)
from .core import (
    MAX_FILES,
    Result,
    executable,
    inspect_file,
    open_regular,
    positive_int,
    preview,
    preview_bytes,
    row_limit,
    run_tool,
)
from .packets import describe, http_records

ZIP_LIMIT = 16 * 1024 * 1024
SEARCH_LIMIT = 1024 * 1024
AXML_READ_LIMIT = 1024 * 1024
METADATA = ("FileType", "ImageWidth", "ImageHeight", "Title", "Comment", "Description")


def image_tags(path, override):
    tool = executable("exiftool", override, "ExifTool/exiftool.exe")
    output = run_tool([tool, "-json", *(f"-{key}" for key in METADATA), os.path.abspath(path)])
    if output.exit_code or output.truncated:
        raise ValueError("ExifTool could not return the selected tags within the output limit")
    tags, = json.loads(output.stdout)
    if "Error" in tags:
        raise ValueError(preview(tags["Error"]))
    return {key: preview(tags[key]) for key in METADATA if key in tags}


def inspect_archive(path, row, limit):
    if row["size_bytes"] > ZIP_LIMIT:
        if row["type_hint"] == "zip":
            row["notice"] = f"ZIP listing skipped above {ZIP_LIMIT // (1024 * 1024)} MiB"
        return []
    axml_strings: list[str] = []
    with open_regular(path) as (stream, _):
        if row["type_hint"] != "zip" and not is_zipfile(stream):
            return []
        stream.seek(0)
        with ZipFile(stream) as archive:
            members = archive.infolist()
            names = {item.filename for item in members}
            archive_info = {
                "type": "zip",
                "member_count": len(members),
                "members": [{"name": preview(item.filename), "size_bytes": item.file_size}
                            for item in members[:limit]],
            }
            if "AndroidManifest.xml" in names or "classes.dex" in names:
                archive_info["subtype"] = "apk"
                if "AndroidManifest.xml" in names:
                    manifest_info = archive.getinfo("AndroidManifest.xml")
                    if manifest_info.file_size <= AXML_READ_LIMIT:
                        with archive.open(manifest_info) as mf:
                            raw_axml = mf.read(AXML_READ_LIMIT + 1)
                        if len(raw_axml) <= AXML_READ_LIMIT and raw_axml.startswith(b"\x03\x00\x08\x00"):
                            try:
                                axml_strings = parse_axml_strings(raw_axml, limit=max(limit * 4, 24))
                            except ValueError:
                                axml_strings = []
                            if axml_strings:
                                archive_info["manifest_strings"] = axml_strings
            row["archive"] = archive_info
    return axml_strings


def read_zip_member(path, member_name: str, max_bytes: int) -> dict | None:
    with open_regular(path) as (stream, info):
        if info.st_size > ZIP_LIMIT:
            raise ValueError(f"ZIP reading skipped above {ZIP_LIMIT // (1024 * 1024)} MiB")
        if not is_zipfile(stream):
            return None
        stream.seek(0)
        with ZipFile(stream) as archive:
            try:
                member = archive.getinfo(member_name)
            except KeyError:
                return None
            with archive.open(member) as handle:
                if member_name.endswith("AndroidManifest.xml") and member.file_size <= AXML_READ_LIMIT:
                    raw = handle.read(AXML_READ_LIMIT + 1)
                    out = preview_bytes(raw[:max_bytes], max_bytes)
                    out["name"] = member.filename
                    out["size_bytes"] = member.file_size
                    out["truncated"] = out["truncated"] or member.file_size > max_bytes
                    if len(raw) <= AXML_READ_LIMIT and raw.startswith(b"\x03\x00\x08\x00"):
                        try:
                            out["axml_strings"] = parse_axml_strings(raw, limit=100)
                        except ValueError:
                            pass
                    return out
                raw = handle.read(max_bytes + 1)
            out = preview_bytes(raw[:max_bytes], max_bytes)
            out["name"] = member.filename
            out["size_bytes"] = member.file_size
            out["truncated"] = out["truncated"] or len(raw) > max_bytes or member.file_size > len(raw[:max_bytes])
            return out


def printable_matches(path, needle, limit, extra_strings=None):
    with open_regular(path) as (stream, _):
        sample = stream.read(SEARCH_LIMIT + 1)
    results = []
    more_matches = False
    for match in re.finditer(re.escape(needle), sample[:SEARCH_LIMIT]):
        if len(results) == limit:
            more_matches = True
            break
        offset = match.start()
        tail = re.match(rb"[ -~]{0,100}", sample[offset:offset + 100])
        results.append({"offset": offset, "text": tail.group().decode("ascii")})
    if extra_strings:
        needle_text = needle.decode("ascii")
        for item in extra_strings:
            if needle_text in item:
                if len(results) == limit:
                    more_matches = True
                    break
                results.append({"source": "AndroidManifest.xml", "text": preview(item, 100)})
    return {
        "matches": results,
        "scanned_bytes": min(len(sample), SEARCH_LIMIT),
        "more_input": len(sample) > SEARCH_LIMIT,
        "more_matches": more_matches,
    }


def _read_requested_member(path: Path, row: dict, member_name: str, max_bytes: int) -> dict | None:
    archive = row.get("archive")
    if archive and archive["type"] == "zip":
        return read_zip_member(path, member_name, max_bytes)
    if archive and archive["type"] == "tar":
        with open_regular(path) as (stream, info):
            return read_tar_member(stream, info.st_size, member_name, max_bytes)
    if "pck" in row:
        pck_start = row["pck"]["pck_offset"]
        with open_regular(path) as (stream, info):
            return read_pck_member(stream, info.st_size, pck_start, member_name, max_bytes)
    return None


def triage(args):
    if len(args.files) > MAX_FILES:
        raise ValueError(f"pass at most {MAX_FILES} files")
    if args.preview_bytes > 4096:
        raise ValueError("--preview-bytes must be at most 4096")
    needle = None
    if args.find is not None:
        if not re.fullmatch(r"[ -~]{1,100}", args.find):
            raise ValueError("--find needs 1 to 100 printable ASCII characters")
        needle = args.find.encode("ascii")

    results, lines = [], []
    for path in args.files:
        row = {"file": str(path)}
        try:
            row.update(inspect_file(path))
            file_type = row["type_hint"]
            axml_strings: list[str] = []

            if file_type in {"png", "jpeg", "gif"} and not args.type_only:
                try:
                    row["metadata"] = image_tags(path, args.exiftool)
                except (OSError, ValueError) as error:
                    row["metadata_error"] = preview(error, 240)
                if file_type in {"png", "jpeg"}:
                    with open_regular(path) as (stream, info):
                        img_info = inspect_image_structure(stream, info.st_size, file_type)
                    row.update(img_info)

            if file_type in {"zip", "unknown"} and not args.type_only:
                axml_strings = inspect_archive(path, row, args.limit)

            if "archive" not in row and file_type in {"tar", "gzip", "bzip2", "xz"} and not args.type_only:
                with open_regular(path) as (stream, info):
                    tar_info = inspect_tar(stream, info.st_size, args.limit, args.preview_bytes)
                if tar_info is not None:
                    row["archive"] = tar_info

            if file_type == "godot-pck" and not args.type_only:
                with open_regular(path) as (stream, info):
                    row["pck"] = inspect_pck(stream, info.st_size, 0, args.limit)
            elif "embedded_pck" in row and not args.type_only:
                with open_regular(path) as (stream, info):
                    row["pck"] = inspect_pck(stream, info.st_size, row["embedded_pck"]["offset"], args.limit)

            if file_type == "axml" and not args.type_only:
                with open_regular(path) as (stream, info):
                    if info.st_size <= AXML_READ_LIMIT:
                        raw = stream.read(AXML_READ_LIMIT + 1)
                        if len(raw) <= AXML_READ_LIMIT:
                            axml_strings = parse_axml_strings(raw, limit=max(args.limit * 4, 24))
                            if axml_strings:
                                row["axml_strings"] = axml_strings

            if file_type in {"pcap", "pcapng"} and args.packets:
                records, clipped = http_records(path, args.tshark)
                row["http"] = {"records": records[:args.limit], "observed": len(records),
                               "output_truncated": clipped}

            if args.carve:
                with open_regular(path) as (stream, info):
                    carved = carve_signatures(stream, info.st_size, args.limit)
                if carved:
                    row["carved"] = carved

            if args.member is not None:
                member_data = _read_requested_member(path, row, args.member, args.preview_bytes)
                if member_data is None:
                    row["member_error"] = f"member not found: {preview(args.member, 120)}"
                else:
                    row["member"] = member_data

            if needle:
                row["search"] = printable_matches(path, needle, args.limit, axml_strings)
        except (OSError, ValueError, BadZipFile) as error:
            row["error"] = preview(error, 240)
        results.append(row)

        if "type_hint" in row:
            lines.append(f"{path}  [{row['type_hint']}, {row['size_bytes']:,} bytes]")
        if "metadata" in row:
            lines.extend(f"  {key:<12} {value}" for key, value in row["metadata"].items())
        if "png_text" in row:
            lines.extend(f"  PNG {key:<10} {value}" for key, value in row["png_text"].items())
        if "trailing_data" in row:
            tail = row["trailing_data"]
            lines.append(
                f"  Trailing data: {tail['size_bytes']:,} bytes at 0x{tail['offset']:08x} [{tail['type_hint']}]"
            )
        if "archive" in row:
            archive = row["archive"]
            label = "APK" if archive.get("subtype") == "apk" else archive["type"].upper()
            lines.append(f"  {label} members ({len(archive['members'])}/{archive['member_count']})")
            lines.extend(f"  {item['size_bytes']:>10,}  {item['name']}" for item in archive["members"])
            if "manifest_strings" in archive:
                lines.append(f"  Manifest strings ({len(archive['manifest_strings'])} shown): "
                             + ", ".join(archive["manifest_strings"][:8]))
        if "pck" in row:
            pck = row["pck"]
            if pck["encrypted_directory"]:
                lines.append(
                    f"  Godot PCK v{pck['format_version']} ({pck['godot_version']}) at 0x{pck['pck_offset']:x} [encrypted directory]"
                )
            else:
                lines.append(
                    f"  Godot PCK v{pck['format_version']} ({pck['godot_version']}) at 0x{pck['pck_offset']:x}"
                    f" ({len(pck['members'])}/{pck['member_count']} shown)"
                )
                lines.extend(f"  {item['size_bytes']:>10,}  {item['path']}" for item in pck["members"])
        if "axml_strings" in row:
            lines.append(f"  AXML strings ({len(row['axml_strings'])}): " + ", ".join(row["axml_strings"][:10]))
        if "carved" in row:
            lines.append(f"  Embedded signatures ({len(row['carved'])})")
            lines.extend(f"  {hit['hex_offset']}  {hit['type']}" for hit in row["carved"])
        if "member" in row:
            mem = row["member"]
            suffix = ", clipped" if mem["truncated"] else ""
            lines.append(f"  Member {mem['name']} [{mem['bytes']} bytes, {mem['encoding']}{suffix}]")
            lines.append(f"    {mem['preview']}")
        if "member_error" in row:
            lines.append(f"  {row['member_error']}")
        if "http" in row:
            http = row["http"]
            lines.append(f"  {len(http['records'])}/{http['observed']} HTTP records shown"
                         + (" (partial scan)" if http["output_truncated"] else ""))
            lines.extend(f"  {describe(record)}" for record in http["records"])
        if "search" in row:
            search = row["search"]
            suffix = " (sample only)" if search["more_input"] else ""
            lines.append(f"  {len(search['matches'])} displayed matches in {search['scanned_bytes']:,} bytes{suffix}")
            for hit in search["matches"]:
                if "offset" in hit:
                    lines.append(f"  0x{hit['offset']:08x}  {hit['text']}")
                else:
                    lines.append(f"  {hit['source']}  {hit['text']}")
            if search["more_matches"]:
                lines.append("  More matches are present in the sample.")
        if "notice" in row:
            lines.append(f"  {row['notice']}")
        if "metadata_error" in row:
            lines.append(f"  Metadata unavailable: {row['metadata_error']}")
        if "error" in row:
            lines.append(f"  {path}  {row['error']}")

    has_failure = any("error" in row or "metadata_error" in row or "member_error" in row for row in results)
    return Result({"files": results}, lines, 1 if has_failure else 0)


def register(parser):
    parser.add_argument("files", nargs="+", type=Path, metavar="FILE")
    parser.add_argument("--find", metavar="TEXT", help="find printable text in the first 1 MiB per file")
    parser.add_argument("--limit", type=row_limit, default=5, help="maximum entries per file (default 5)")
    parser.add_argument("--type-only", action="store_true", help="skip metadata and archive listing")
    parser.add_argument("--packets", action="store_true", help="preview HTTP records in saved captures")
    parser.add_argument("--carve", action="store_true", help="scan first 16 MiB for embedded magic signatures")
    parser.add_argument("--member", metavar="NAME", help="preview a named member from ZIP, APK, tar, or Godot PCK")
    parser.add_argument("--preview-bytes", type=positive_int, default=512,
                        help="bytes to preview for --member (default 512, max 4096)")
    parser.add_argument("--exiftool", type=Path, help="path to ExifTool")
    parser.add_argument("--tshark", type=Path, help="path to TShark")
    parser.set_defaults(action=triage)
