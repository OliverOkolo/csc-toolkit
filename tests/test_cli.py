"""Exercise the public CLI on synthetic local evidence."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="csc-cli-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def run_cli(self, *args, json_output=True):
        command = [sys.executable, "-B", "-m", "csc_toolkit"]
        if json_output:
            command.append("--json")
        return subprocess.run([*command, *map(str, args)], cwd=self.root,
                              env=dict(os.environ, PYTHONPATH=str(ROOT)),
                              capture_output=True, text=True, encoding="utf-8", timeout=25)

    def assert_result(self, result, code=0):
        self.assertEqual(result.returncode, code, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def test_triage_recognises_wrapped_zip_and_reports_exact_offset(self):
        archive = io.BytesIO()
        with ZipFile(archive, "w") as zip_file:
            zip_file.writestr("read me.txt", "training note")
            zip_file.writestr("other.txt", "unrelated")
        path = self.write("sample data.bin", b"\x00\x02NOTE:Clue\n" + archive.getvalue())
        result = self.assert_result(self.run_cli("triage", "--limit", 1, "--find", "Clue", path))
        row, = result["files"]
        self.assertEqual(row["archive"]["member_count"], 2)
        self.assertEqual(row["archive"]["members"], [{"name": "read me.txt", "size_bytes": 13}])
        self.assertEqual(row["search"]["matches"], [{"offset": 7, "text": "Clue"}])

    def test_triage_preserves_good_rows_after_an_input_error(self):
        path = self.write("ok.txt", b"ready\n")
        result = self.assert_result(self.run_cli("triage", self.root / "missing", path), 1)
        self.assertIn("error", result["files"][0])
        self.assertEqual(result["files"][1]["type_hint"], "utf8-text")

    def test_triage_metadata_failure_keeps_search_hits(self):
        path = self.write("test.png", b"\x89PNG\r\n\x1a\nneedle")
        result = self.assert_result(
            self.run_cli("triage", "--exiftool", self.root / "missing", "--find", "needle", path), 1
        )
        row, = result["files"]
        self.assertIn("metadata_error", row)
        self.assertEqual(row["search"]["matches"][0]["offset"], 8)

    @unittest.skipUnless(shutil.which("tshark") and shutil.which("text2pcap"),
                         "TShark and text2pcap are required for capture integration")
    def test_capture_matches_request_and_response_and_extracts_only_selected_body(self):
        request = b"GET /note?ignored=test HTTP/1.1\r\nHost: practice.example\r\n\r\n"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Phrase: decoy\r\n\r\nhello"
        later_response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone"

        def hexdump(direction, data):
            lines = [direction]
            lines.extend(f"{offset:06x}  {data[offset:offset + 16].hex(' ')}"
                         for offset in range(0, len(data), 16))
            return "\n".join(lines)

        frames = [("O", request), ("I", response), ("O", request), ("I", later_response)]
        source = self.write("frames.txt", ("\n\n".join(hexdump(*frame) for frame in frames) + "\n").encode())
        capture = self.root / "saved.pcapng"
        subprocess.run(["text2pcap", "-q", "-D", "-4", "192.0.2.1,198.51.100.2", "-T", "50000,80",
                        str(source), str(capture)], check=True, capture_output=True, timeout=10)
        result = self.assert_result(self.run_cli("capture", capture, "--path", "/note"))
        self.assertEqual([row["frame"] for row in result["records"]], [1, 2, 3, 4])
        self.assertEqual(result["records"][0]["path"], "/note")
        self.assertEqual(result["records"][1]["request_frame"], 1)
        self.assertEqual(result["records"][3]["request_frame"], 3)
        self.assertNotIn("body", result)
        result = self.assert_result(self.run_cli("capture", capture, "--frame", 2, "--body"))
        self.assertEqual([row["frame"] for row in result["records"]], [1, 2])
        self.assertEqual(result["body"]["preview"], "hello")
        self.assertEqual(result["body"]["frame"], 2)
        result = self.assert_result(self.run_cli("capture", capture, "--path", "/missing"), 1)
        self.assertEqual(result["records"], [])

    def test_flag_keeps_whitespace_and_checks_source_line(self):
        source = self.write("notes.txt", b"Draft\nComment: cv{known}\n")
        args = ("flag", "--prefix", "cv", "--source", source)
        checked = self.assert_result(self.run_cli(*args, "--line", 2, "cv{known}"))
        self.assertEqual(checked["evidence"]["lines"], [2])
        wrong_line = self.assert_result(self.run_cli(*args, "--line", 1, "cv{known}"), 1)
        self.assertTrue(wrong_line["format_ok"])
        candidate = self.write("candidate.txt", b"cv{known}\n")
        rejected = self.assert_result(self.run_cli(*args, "--file", candidate), 1)
        self.assertFalse(rejected["format_ok"])
        self.assertIn("candidate contains whitespace", rejected["errors"])

    def test_logs_correlation_honours_type_time_and_success(self):
        rows = [
            {"session": 7, "user": "sam", "event": "download", "time": "08:09:00Z", "file": "wrong-by-type"},
            {"session": "7", "user": "sam", "event": "download", "time": "10:10:00+02:00", "file": "valid"},
            {"session": "9", "user": "sam", "event": "login", "result": "failed", "time": "08:06:00Z"},
            {"session": "7", "user": "sam", "event": "login", "result": "success", "time": "08:08:00Z"},
            {"session": "7", "user": "sam", "event": "download", "time": "08:07:00Z", "file": "before"},
        ]
        log = self.write("events.jsonl", "\n".join(map(json.dumps, rows)).encode())
        result = self.assert_result(
            self.run_cli("logs", log, "--account", "sam", "--successful-login", "--date", "2026-12-02")
        )
        self.assertEqual(result["matched_ids"], 1)
        self.assertEqual([row["line"] for row in result["events"]], [4, 2])
        self.assertEqual(result["events"][1]["file"], "valid")
        bad = self.write("broken.jsonl", b"\n{broken")
        result = self.assert_result(self.run_cli("logs", bad, "--session", "7"), 2)
        self.assertIn("line 2", result["error"])

    def test_decode_tracks_stages_and_rejects_bad_base64(self):
        result = self.assert_result(self.run_cli("decode", "--steps", "hex,rot13", "7572797962"))
        self.assertEqual([row["preview"] for row in result["steps"]], ["uryyb", "hello"])
        result = self.assert_result(self.run_cli("decode", "--steps", "hex", "ff00"))
        self.assertEqual(result["steps"][0]["encoding"], "hex")
        self.assertEqual(result["steps"][0]["preview"], "ff00")
        result = self.assert_result(self.run_cli("decode", "--steps", "base64url", "YQ"), 0)
        self.assertEqual(result["steps"][0]["preview"], "a")
        result = self.assert_result(self.run_cli("decode", "--steps", "base64", "YQ==!"), 2)
        self.assertIn("step 1 (base64)", result["error"])

    def test_handoff_is_three_safe_lines_and_preserves_existing_file(self):
        output = self.root / "handoff.txt"
        args = ("handoff", "poster", "--status", "verified", "--finding", "\x1b[31mclue\nnew line",
                "--source", "poster.jpg Comment", "--check", "exiftool -Comment poster.jpg", "--out", output)
        result = self.run_cli(*args, json_output=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 3)
        self.assertNotIn("\x1b", result.stdout)
        self.assertEqual(output.read_text(), result.stdout)
        self.assert_result(self.run_cli(*args), 2)
        self.assertEqual(len(output.read_text().splitlines()), 3)

    def test_restore_checks_bytes_and_runs_only_named_tests(self):
        backup = self.write("backup", b"mode=normal\n")
        restored = self.write("copy", b"mode=normal\n")
        self.write("local_checks.py", b"import unittest\nclass Checks(unittest.TestCase):\n"
                   b"    def test_pass(self): self.assertTrue(True)\n"
                   b"    def test_fail(self): self.assertTrue(False)\n")
        args = ("restore-check", backup, restored, "--unittest")
        passed = self.assert_result(self.run_cli(*args, "local_checks.Checks.test_pass"))
        self.assertEqual(passed["backup"]["sha256"], passed["restored"]["sha256"])
        self.assertEqual(passed["tests"]["exit_code"], 0)
        failed = self.assert_result(self.run_cli(*args, "local_checks.Checks.test_fail"), 1)
        self.assertTrue(failed["match"])
        self.assertNotEqual(failed["tests"]["exit_code"], 0)
        restored.write_bytes(b"mode=broken\n")
        mismatch = self.assert_result(self.run_cli(*args, "local_checks.Checks.test_pass"), 1)
        self.assertFalse(mismatch["match"])
        self.assertIsNone(mismatch["tests"])


if __name__ == "__main__":
    unittest.main()
