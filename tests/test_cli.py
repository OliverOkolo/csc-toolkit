"""Exercise the public CLI on synthetic local evidence."""

import base64
import gzip
import hashlib
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def _build_synthetic_axml(strings: list[str], utf8: bool = True) -> bytes:
    encoded_strings = bytearray()
    offsets = []
    for text in strings:
        offsets.append(len(encoded_strings))
        if utf8:
            raw = text.encode("utf-8")
            encoded_strings.extend((len(text), len(raw)))
            encoded_strings.extend(raw + b"\x00")
        else:
            raw = text.encode("utf-16-le")
            encoded_strings.extend(struct.pack("<H", len(text)))
            encoded_strings.extend(raw + b"\x00\x00")
    while len(encoded_strings) % 4 != 0:
        encoded_strings.append(0)
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(encoded_strings)
    flags = 0x100 if utf8 else 0
    pool_header = struct.pack(
        "<HHIIIIII",
        0x0001,
        0x001C,
        pool_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    offset_table = struct.pack(f"<{len(strings)}I", *offsets)
    total_size = 8 + pool_size
    file_header = struct.pack("<HHI", 0x0003, 0x0008, total_size)
    return file_header + pool_header + offset_table + bytes(encoded_strings)


def _build_synthetic_pck(files: dict[str, bytes], version: int = 3) -> bytes:
    header_size = 40 + 64  # magic..dir_offset + reserved padding
    entries_meta = []
    data_blob = bytearray()
    for path, content in files.items():
        ofs = len(data_blob)
        data_blob.extend(content)
        entries_meta.append((path, ofs, len(content), hashlib.md5(content).digest()))
    file_base = header_size
    dir_offset = header_size + len(data_blob)
    if version in (3, 4):
        header = struct.pack("<4sIIIIIQQ", b"GDPC", version, 4, 3, 0, 2, file_base, dir_offset)
        header += b"\x00" * (header_size - len(header))
    elif version == 2:
        header = struct.pack("<4sIIIIIQ", b"GDPC", 2, 3, 5, 0, 2, file_base)
        header += b"\x00" * (96 - len(header))
        dir_offset = 96
    else:
        raise ValueError("test helper supports v2-v4")
    directory = bytearray(struct.pack("<I", len(entries_meta)))
    for path, ofs, size, md5 in entries_meta:
        path_b = path.encode("utf-8")
        pad = (-len(path_b)) % 4
        path_padded = path_b + b"\x00" * pad
        directory.extend(struct.pack("<I", len(path_padded)))
        directory.extend(path_padded)
        directory.extend(struct.pack("<QQ16sI", ofs, size, md5, 0))
    if version == 2:
        # In v2, directory precedes file data; adjust file_base accordingly.
        file_base = 96 + len(directory)
        header = struct.pack("<4sIIIIIQ", b"GDPC", 2, 3, 5, 0, 2, file_base)
        header += b"\x00" * (96 - len(header))
        return header + bytes(directory) + bytes(data_blob)
    return header + bytes(data_blob) + bytes(directory)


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

    def test_triage_png_text_trailing_data_and_carve(self):
        def png_chunk(ctype: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
        idat = zlib.compress(b"\x00\xff\x00\x00")
        text_chunk = b"Hint\x00hidden_in_tEXt"
        archive = io.BytesIO()
        with ZipFile(archive, "w") as zf:
            zf.writestr("secret.txt", "cv{png_tail}")
        png_bytes = (
            b"\x89PNG\r\n\x1a\n"
            + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"tEXt", text_chunk)
            + png_chunk(b"IDAT", idat)
            + png_chunk(b"IEND", b"")
            + archive.getvalue()
        )
        path = self.write("trail.png", png_bytes)
        result = self.assert_result(self.run_cli("triage", "--exiftool", "exiftool", "--carve", path))
        row, = result["files"]
        self.assertEqual(row["png_text"]["Hint"], "hidden_in_tEXt")
        self.assertEqual(row["trailing_data"]["type_hint"], "zip")
        self.assertEqual(row["trailing_data"]["size_bytes"], len(archive.getvalue()))
        self.assertTrue(any(hit["type"] == "zip" for hit in row["carved"]))

    def test_triage_jpeg_trailing_data(self):
        jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9trailing_secret"
        path = self.write("photo.jpg", jpg)
        result = self.assert_result(self.run_cli("triage", path))
        row, = result["files"]
        self.assertEqual(row["trailing_data"]["type_hint"], "utf8-text")
        self.assertEqual(row["trailing_data"]["size_bytes"], len(b"trailing_secret"))

    def test_triage_apk_axml_and_member_preview(self):
        axml = _build_synthetic_axml(["manifest", "com.csc.demo", "cv{apk_manifest}"], utf8=True)
        buf = io.BytesIO()
        with ZipFile(buf, "w", compression=ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", b"dex\n035\x00")
        apk = self.write("app.apk", buf.getvalue())
        res = self.assert_result(self.run_cli("triage", "--find", "apk_manifest", "--member", "AndroidManifest.xml", apk))
        row, = res["files"]
        self.assertEqual(row["archive"]["subtype"], "apk")
        self.assertIn("cv{apk_manifest}", row["archive"]["manifest_strings"])
        self.assertIn("cv{apk_manifest}", row["member"]["axml_strings"])
        self.assertTrue(any(hit.get("source") == "AndroidManifest.xml" for hit in row["search"]["matches"]))

    def test_triage_godot_pck_standalone_and_embedded(self):
        pck = _build_synthetic_pck({"res://flag.gd": b"var flag = 'cv{godot_pck}'\n"}, version=3)
        pck_path = self.write("game.pck", pck)
        res = self.assert_result(self.run_cli("triage", "--member", "flag.gd", pck_path))
        row, = res["files"]
        self.assertEqual(row["type_hint"], "godot-pck")
        self.assertEqual(row["pck"]["member_count"], 1)
        self.assertIn("cv{godot_pck}", row["member"]["preview"])

        fake_elf = b"\x7fELF" + b"\x00" * 60
        trailer = struct.pack("<Q4s", len(pck), b"GDPC")
        emb_path = self.write("game.x86_64", fake_elf + pck + trailer)
        res2 = self.assert_result(self.run_cli("triage", "--member", "res://flag.gd", emb_path))
        row2, = res2["files"]
        self.assertEqual(row2["type_hint"], "elf")
        self.assertEqual(row2["embedded_pck"]["offset"], len(fake_elf))
        self.assertIn("cv{godot_pck}", row2["member"]["preview"])

        missing = self.assert_result(self.run_cli("triage", "--member", "missing.txt", pck_path), 1)
        self.assertIn("member_error", missing["files"][0])

    def test_triage_tar_gz_and_member(self):
        tgz_path = self.root / "bundle.tar.gz"
        with tarfile.open(tgz_path, "w:gz") as tf:
            payload = b"hello from tar"
            info = tarfile.TarInfo("notes/clue.txt")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        res = self.assert_result(self.run_cli("triage", "--member", "notes/clue.txt", tgz_path))
        row, = res["files"]
        self.assertEqual(row["archive"]["type"], "tar")
        self.assertEqual(row["member"]["preview"], "hello from tar")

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

        streams = self.assert_result(self.run_cli("capture", capture, "--mode", "streams"))
        self.assertEqual(streams["matched_streams"], 1)
        stream0 = self.assert_result(self.run_cli("capture", capture, "--mode", "streams", "--stream", "0"))
        self.assertIn("GET /note", stream0["payload"]["preview"])

    @unittest.skipUnless(shutil.which("tshark") and shutil.which("text2pcap"),
                         "TShark and text2pcap are required for capture integration")
    def test_capture_dns_and_credentials_modes(self):
        # Minimal DNS standard query for "flag.example" over UDP port 53.
        dns_query = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x04flag\x07example\x00\x00\x10\x00\x01"
        )
        dns_src = self.write("dns.txt", b"O\n000000  " + dns_query.hex(" ").encode() + b"\n")
        dns_pcap = self.root / "dns.pcapng"
        subprocess.run(["text2pcap", "-q", "-D", "-4", "192.0.2.1,198.51.100.2", "-u", "5353,53",
                        str(dns_src), str(dns_pcap)], check=True, capture_output=True, timeout=10)
        dns_res = self.assert_result(self.run_cli("capture", dns_pcap, "--mode", "dns"))
        self.assertEqual(dns_res["records"][0]["name"], "flag.example")

        auth_req = b"GET /admin HTTP/1.1\r\nHost: ex\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n"
        cred_src = self.write("cred.txt", b"O\n" + "\n".join(
            f"{i:06x}  {auth_req[i:i+16].hex(' ')}" for i in range(0, len(auth_req), 16)
        ).encode() + b"\n")
        cred_pcap = self.root / "cred.pcapng"
        subprocess.run(["text2pcap", "-q", "-D", "-4", "192.0.2.1,198.51.100.2", "-T", "50001,80",
                        str(cred_src), str(cred_pcap)], check=True, capture_output=True, timeout=10)
        cred_res = self.assert_result(self.run_cli("capture", cred_pcap, "--mode", "credentials"))
        self.assertEqual(cred_res["records"][0]["field"], "http.authorization")

    def test_usb_hid_keyboard_decoding(self):
        sys.path.insert(0, str(ROOT))
        from csc_toolkit.packets import decode_usb_hid_reports

        reports = [
            "0200060000000000",  # Shift+c -> C
            "0200060000000000",  # held key deduplicated
            "0000000000000000",  # release
            "0200160000000000",  # S
            "0200060000000000",  # C
            "02002f0000000000",  # {
            "00000b0000000000",  # h
            "00001b0000000000",  # x (typo)
            "00002a0000000000",  # Backspace
            "00000c0000000000",  # i
            "0200300000000000",  # }
        ]
        out = decode_usb_hid_reports(reports)
        self.assertEqual(out["text"], "CSC{hi}")
        self.assertEqual(out["raw_keys"], "CSC{hx<BS>i}")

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

    def test_decode_new_transforms_auto_xor_and_jwt(self):
        b32 = base64.b32encode(b"cv{b32}").decode("ascii").rstrip("=")
        res = self.assert_result(self.run_cli("decode", "--steps", "base32", b32))
        self.assertEqual(res["steps"][0]["preview"], "cv{b32}")

        gz = gzip.compress(b"hello_gz")
        gz_file = self.write("gz.bin", gz)
        res_gz = self.assert_result(self.run_cli("decode", "--steps", "gzip", "--file", gz_file))
        self.assertEqual(res_gz["steps"][0]["preview"], "hello_gz")
        truncated = self.write("truncated.gz", gz[:-8])
        broken_gz = self.assert_result(self.run_cli("decode", "--steps", "gzip", "--file", truncated), 2)
        self.assertIn("incomplete compressed stream", broken_gz["error"])

        # Auto unwrap: URL -> Base64 -> Hex -> ROT13 (with crib)
        inner = base64.b64encode(b"synt{nhgb}".hex().encode("ascii")).decode("ascii")
        res_auto = self.assert_result(self.run_cli("decode", "--auto", "--crib", "flag{", inner))
        self.assertEqual(res_auto["steps"][-1]["preview"], "flag{auto}")

        # XOR brute single-byte & repeating key with crib
        pt = b"CSC{this_is_a_known_plaintext_message}"
        ct_file = self.write("xor.bin", bytes(b ^ 0x5A for b in pt))
        res_xor = self.assert_result(self.run_cli("decode", "--xor-brute", "--crib", "CSC{", "--file", ct_file))
        self.assertEqual(res_xor["candidates"][0]["key_hex"], "5a")
        self.assertTrue(res_xor["candidates"][0]["crib_match"])

        rep_key = b"K3Y"
        ct_rep = self.write("xor_rep.bin", bytes(b ^ rep_key[i % 3] for i, b in enumerate(pt)))
        res_rep = self.assert_result(self.run_cli("decode", "--xor-brute", "--crib", "CSC{", "--file", ct_rep))
        self.assertEqual(res_rep["candidates"][0]["preview"], pt.decode("ascii"))

        # JWT inspection
        hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        pld = base64.urlsafe_b64encode(b'{"sub":"admin","role":"user"}').decode().rstrip("=")
        jwt_res = self.assert_result(self.run_cli("decode", "--jwt", f"{hdr}.{pld}."))
        self.assertEqual(jwt_res["header"]["alg"], "none")
        self.assertTrue(any("alg=none" in w for w in jwt_res["warnings"]))

    def test_sqlite_readonly_schema_table_and_find(self):
        db_path = self.root / "evidence.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, note TEXT)")
        conn.execute("INSERT INTO users (name, note) VALUES ('alice', 'normal'), ('bob', 'cv{sqlite_hit}')")
        conn.commit()
        conn.close()

        schema = self.assert_result(self.run_cli("sqlite", db_path))
        self.assertEqual(schema["tables"][0]["name"], "users")
        self.assertEqual(schema["tables"][0]["row_count"], 2)

        tbl = self.assert_result(self.run_cli("sqlite", db_path, "--table", "users", "--limit", 1))
        self.assertEqual(tbl["rows"][0]["name"], "alice")

        found = self.assert_result(self.run_cli("sqlite", db_path, "--find", "SQLITE_HIT"))
        self.assertEqual(found["hits"][0]["column"], "note")

        none_res = self.assert_result(self.run_cli("sqlite", db_path, "--find", "missing_token"), 1)
        self.assertEqual(none_res["hits"], [])

    def test_sqlite_wal_reads_uncheckpointed_rows_without_touching_evidence(self):
        db = self.root / "journal.db"
        writer = sqlite3.connect(db)
        try:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE notes (message TEXT)")
            writer.commit()
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.execute("INSERT INTO notes VALUES ('only in WAL')")
            writer.commit()
            wal = db.with_suffix(".db-wal")
            shm = db.with_suffix(".db-shm")
            before = {path: path.read_bytes() for path in (db, wal, shm)}
            result = self.assert_result(self.run_cli("sqlite", db, "--table", "notes"))
            self.assertEqual(result["rows"], [{"message": "only in WAL"}])
            self.assertEqual({path: path.read_bytes() for path in before}, before)
        finally:
            writer.close()

        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())
        self.assert_result(self.run_cli("sqlite", db))
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

    def test_rsa_attacks(self):
        # 1. Fermat close primes
        p, q = 1000000007, 1000000009
        n = p * q
        e = 65537
        m = int.from_bytes(b"hi", "big")
        c = pow(m, e, n)
        res_f = self.assert_result(self.run_cli("rsa", "-n", str(n), "-e", str(e), "-c", str(c)))
        self.assertEqual(res_f["attack"], "fermat")
        self.assertEqual(res_f["plaintext"]["preview"], "hi")

        # 2. Small-e root attack (m^3 < n, large well-separated primes so factoring doesn't run)
        p_e3, q_e3 = 1000000000000037, 2345678901234583
        n_big = p_e3 * q_e3
        m_small = int.from_bytes(b"cv{e3}", "big")
        c_small = pow(m_small, 3)
        res_e3 = self.assert_result(self.run_cli("rsa", "-n", hex(n_big), "-e", "3", "-c", str(c_small)))
        self.assertEqual(res_e3["attack"], "small-e")
        self.assertEqual(res_e3["plaintext"]["preview"], "cv{e3}")

        # 3. Wiener small-d attack (well-separated primes so Fermat doesn't trigger)
        p_w, q_w = 1000000000000037, 1500000000000013
        n_w = p_w * q_w
        phi_w = (p_w - 1) * (q_w - 1)
        d_w = 13
        e_w = pow(d_w, -1, phi_w)
        c_w = pow(m, e_w, n_w)
        res_w = self.assert_result(self.run_cli("rsa", "-n", str(n_w), "-e", str(e_w), "-c", str(c_w)))
        self.assertEqual(res_w["attack"], "wiener")
        self.assertEqual(res_w["plaintext"]["preview"], "hi")

        # 4. dp leak attack
        p_d, q_d = 1000000007, 1000000087
        n_d = p_d * q_d
        dp = pow(e, -1, p_d - 1)
        c_d = pow(m, e, n_d)
        res_dp = self.assert_result(self.run_cli("rsa", "-n", str(n_d), "-e", str(e), "--dp", str(dp), "-c", str(c_d)))
        self.assertEqual(res_dp["attack"], "dp-leak")
        self.assertEqual(res_dp["plaintext"]["preview"], "hi")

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

    def test_link_local_dry_run(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "link_local.py"), "--dry-run"],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("csc_toolkit.pth", proc.stdout)
        self.assertIn("ctf-evidence-teammate", proc.stdout)


if __name__ == "__main__":
    unittest.main()
