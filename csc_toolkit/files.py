"""Batch file triage with selected metadata, archive members and byte offsets."""

import json
import os
import re
from pathlib import Path
from zipfile import BadZipFile, ZipFile, is_zipfile

from .core import MAX_FILES, Result, executable, inspect_file, open_regular, preview, row_limit, run_tool
from .packets import describe, http_records

ZIP_LIMIT = 16 * 1024 * 1024
SEARCH_LIMIT = 1024 * 1024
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
        return
    with open_regular(path) as (stream, _):
        if row["type_hint"] != "zip" and not is_zipfile(stream):
            return
        with ZipFile(stream) as archive:
            members = archive.infolist()
            row["archive"] = {
                "type": "zip",
                "member_count": len(members),
                "members": [{"name": preview(item.filename), "size_bytes": item.file_size}
                            for item in members[:limit]],
            }


def printable_matches(path, needle, limit):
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
    return {
        "matches": results,
        "scanned_bytes": min(len(sample), SEARCH_LIMIT),
        "more_input": len(sample) > SEARCH_LIMIT,
        "more_matches": more_matches,
    }


def triage(args):
    if len(args.files) > MAX_FILES:
        raise ValueError(f"pass at most {MAX_FILES} files")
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
            if file_type in {"png", "jpeg", "gif"} and not args.type_only:
                try:
                    row["metadata"] = image_tags(path, args.exiftool)
                except (OSError, ValueError) as error:
                    row["metadata_error"] = preview(error, 240)
            if file_type in {"zip", "unknown"} and not args.type_only:
                inspect_archive(path, row, args.limit)
            if file_type in {"pcap", "pcapng"} and args.packets:
                records, clipped = http_records(path, args.tshark)
                row["http"] = {"records": records[:args.limit], "observed": len(records),
                               "output_truncated": clipped}
            if needle:
                row["search"] = printable_matches(path, needle, args.limit)
        except (OSError, ValueError, BadZipFile) as error:
            row["error"] = preview(error, 240)
        results.append(row)
        if "type_hint" in row:
            lines.append(f"{path}  [{row['type_hint']}, {row['size_bytes']:,} bytes]")
        if "metadata" in row:
            lines.extend(f"  {key:<12} {value}" for key, value in row["metadata"].items())
        if "archive" in row:
            archive = row["archive"]
            lines.append(f"  ZIP members ({len(archive['members'])}/{archive['member_count']})")
            lines.extend(f"  {item['size_bytes']:>10,}  {item['name']}" for item in archive["members"])
        if "http" in row:
            http = row["http"]
            lines.append(f"  {len(http['records'])}/{http['observed']} HTTP records shown"
                         + (" (partial scan)" if http["output_truncated"] else ""))
            lines.extend(f"  {describe(record)}" for record in http["records"])
        if "search" in row:
            search = row["search"]
            suffix = " (sample only)" if search["more_input"] else ""
            lines.append(f"  {len(search['matches'])} displayed matches in {search['scanned_bytes']:,} bytes{suffix}")
            lines.extend(f"  0x{hit['offset']:08x}  {hit['text']}" for hit in search["matches"])
            if search["more_matches"]:
                lines.append("  More matches are present in the sample.")
        if "notice" in row:
            lines.append(f"  {row['notice']}")
        if "metadata_error" in row:
            lines.append(f"  Metadata unavailable: {row['metadata_error']}")
        if "error" in row:
            lines.append(f"  {path}  {row['error']}")
    return Result({"files": results}, lines,
                  1 if any("error" in row or "metadata_error" in row for row in results) else 0)


def register(parser):
    parser.add_argument("files", nargs="+", type=Path, metavar="FILE")
    parser.add_argument("--find", metavar="TEXT", help="find printable text in the first 1 MiB per file")
    parser.add_argument("--limit", type=row_limit, default=5, help="maximum entries per file (default 5)")
    parser.add_argument("--type-only", action="store_true", help="skip metadata and archive listing")
    parser.add_argument("--packets", action="store_true", help="preview HTTP records in saved captures")
    parser.add_argument("--exiftool", type=Path, help="path to ExifTool")
    parser.add_argument("--tshark", type=Path, help="path to TShark")
    parser.set_defaults(action=triage)
