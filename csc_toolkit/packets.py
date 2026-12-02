"""Read saved HTTP/1.x evidence through TShark."""

import csv
import io
import os
from pathlib import Path

from .core import Result, executable, inspect_file, positive_int, preview, preview_bytes, row_limit, run_tool

DEFAULT_SCAN = 100_000
FIELDS = ("frame.number", "tcp.stream", "http.request.method", "http.request.uri",
          "http.response.code", "http.request_in")


def tshark_fields(path, override, display_filter, fields, scan, output_limit):
    tool = executable("tshark", override, "Wireshark/tshark.exe")
    argv = [tool, "-n", "-r", os.path.abspath(path), "-c", str(scan), "-Y", display_filter,
            "-T", "fields", "-E", "quote=d", "-E", "occurrence=f"]
    for field in fields:
        argv.extend(("-e", field))
    output = run_tool(argv, output_limit=output_limit)
    if output.exit_code:
        raise ValueError(f"TShark failed: {preview(output.stderr.decode('utf-8', 'replace').strip(), 240)}")
    return output


def http_records(path, override=None, scan=DEFAULT_SCAN):
    info = inspect_file(path)
    if info["type_hint"] not in ("pcap", "pcapng"):
        raise ValueError("expected a saved PCAP or PCAPNG file")
    if info["size_bytes"] > 512 * 1024 * 1024:
        raise ValueError("capture exceeds the 512 MiB limit")
    output = tshark_fields(path, override, "http.request || http.response", FIELDS, scan, 2 * 1024 * 1024)
    data = output.stdout.rpartition(b"\n")[0] if output.truncated else output.stdout
    rows = csv.reader(io.StringIO(data.decode("utf-8", "replace")), delimiter="\t")
    try:
        return parse_rows(rows), output.truncated
    except csv.Error as error:
        raise ValueError(f"TShark fields could not be parsed: {error}") from error


def parse_rows(rows):
    records = []
    for row in rows:
        if len(row) != len(FIELDS):
            continue
        frame, stream, method, uri, status, request_frame = row
        if not frame.isdecimal():
            continue
        record = {"frame": int(frame), "stream": int(stream) if stream.isdecimal() else None}
        if method:
            record.update(method=preview(method, 16), path=preview(uri.partition("?")[0], 512))
        if status.isdecimal():
            record["status"] = int(status)
            if request_frame.isdecimal():
                record["request_frame"] = int(request_frame)
        records.append(record)
    return records


def describe(record):
    source = f"frame {record['frame']}  stream {record['stream']}"
    if "method" in record:
        return f"{source}  {record['method']} {record['path']}"
    request = f"  request frame {record['request_frame']}" if "request_frame" in record else ""
    return f"{source}  HTTP {record.get('status', '?')}{request}"


def body_preview(path, override, frame, scan):
    output = tshark_fields(path, override, f"http.response && frame.number == {frame}",
                           ("http.file_data",), scan, 2052)
    raw = output.stdout.strip().strip(b'"')
    if not raw:
        return None
    try:
        sample = bytes.fromhex(raw[:2048].decode("ascii"))
    except ValueError as error:
        raise ValueError("TShark did not provide a usable response body field") from error
    if not sample:
        return None
    body = preview_bytes(sample, 1024)
    body["sample_bytes"] = body.pop("bytes")
    body["truncated"] = output.truncated or len(raw) > 2048
    body["frame"] = frame
    return body


def capture(args):
    if args.scan > 1_000_000:
        raise ValueError("--scan must be at most 1000000 frames")
    if args.body and args.frame is None:
        raise ValueError("--body uses --frame with a specific response frame")
    if args.path and len(args.path) > 512:
        raise ValueError("--path must be at most 512 characters")
    records, clipped = http_records(args.capture, args.tshark, args.scan)
    matches = records
    if args.frame is not None:
        selected = [row for row in records if row["frame"] == args.frame]
        request_numbers = {row.get("request_frame", row["frame"]) for row in selected}
        matches = [row for row in records if row.get("request_frame", row["frame"]) in request_numbers]
    elif args.path is not None:
        request_numbers = {row["frame"] for row in records if row.get("path") == args.path}
        matches = [row for row in records if row.get("request_frame", row["frame"]) in request_numbers]
    shown = matches[:args.limit]
    data = {"capture": str(args.capture), "scan_limit": args.scan, "matched_records": len(matches),
            "record_output_truncated": clipped, "records": shown}
    lines = [f"{len(shown)}/{len(matches)} HTTP records shown (scan limit {args.scan:,} frames)"]
    if clipped:
        lines.append("  TShark output reached the read limit. The results are partial.")
    lines.extend(f"  {describe(record)}" for record in shown)
    if args.body:
        response = next((row for row in matches if row["frame"] == args.frame and "status" in row), None)
        if response is None:
            lines.append("  Select the response frame number to read its body.")
            return Result(data, lines, 1)
        data["body"] = body_preview(args.capture, args.tshark, args.frame, args.scan)
        if data["body"] is None:
            lines.append("  No HTTP response body field was available for this frame.")
            return Result(data, lines, 1)
        body = data["body"]
        suffix = " (clipped)" if body["truncated"] else ""
        lines.append(f"  Body from frame {body['frame']} ({body['sample_bytes']} bytes, {body['encoding']}){suffix}")
        lines.append(f"  {body['preview']}")
    return Result(data, lines, 0 if matches else 1)


def register(parser):
    parser.add_argument("capture", type=Path, metavar="PCAP")
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--path", help="match an HTTP request path (omit the query)")
    selector.add_argument("--frame", type=positive_int, help="match a request or response frame number")
    parser.add_argument("--body", action="store_true", help="show up to 1024 bytes from the selected response frame")
    parser.add_argument("--scan", type=positive_int, default=DEFAULT_SCAN, help="input frame limit (default 100000)")
    parser.add_argument("--limit", type=row_limit, default=10, help="maximum displayed records (default 10)")
    parser.add_argument("--tshark", type=Path, help="path to TShark")
    parser.set_defaults(action=capture)
