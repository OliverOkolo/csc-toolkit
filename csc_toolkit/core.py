"""Common terminal output and bounded local inputs."""

import os
import runpy
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryFile

ROOT = Path(__file__).resolve().parents[1]
_checkout_probe = ROOT / ".agents/skills/ctf-evidence-teammate/scripts/triage.py"
if _checkout_probe.is_file():
    _probe = runpy.run_path(str(_checkout_probe))
else:
    _probe = runpy.run_module("csc_toolkit._probe.triage")
open_regular = _probe["open_regular"]
inspect_file = _probe["inspect"]
classify_bytes = _probe["classify"]
MAX_FILES = _probe["MAX_FILES"]


@dataclass
class Result:
    data: dict
    lines: list[str]
    exit_code: int = 0


@dataclass
class ToolOutput:
    stdout: bytes
    stderr: bytes
    exit_code: int
    truncated: bool


def preview(value, limit: int = 160) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


def preview_bytes(data: bytes, limit: int) -> dict:
    head = data[:limit]
    try:
        sample = head.decode("utf-8")
        encoding = "utf8"
    except UnicodeDecodeError:
        sample = head.hex()
        encoding = "hex"
    return {"bytes": len(data), "preview": sample, "encoding": encoding, "truncated": len(data) > limit}


def visible(text: str) -> str:
    """Make attachment-supplied terminal control characters inert."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in text)


def read_small(path: Path, limit: int) -> bytes:
    with open_regular(path) as (stream, _):
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path}: input exceeds {limit:,} bytes")
    return data


def executable(name: str, override=None, windows_path=None) -> str:
    candidate = shutil.which(str(override or name))
    if candidate:
        return candidate
    if os.name == "nt" and windows_path and not override:
        for root in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            if base := os.environ.get(root):
                location = Path(base)
                if root == "LOCALAPPDATA":
                    location /= "Programs"
                candidate = shutil.which(str(location / windows_path))
                if candidate:
                    return candidate
    raise ValueError(f"cannot find {override or name}. Run the setup check or provide its executable path.")


def run_tool(argv, *, timeout=15, output_limit=65536) -> ToolOutput:
    # Spool to scratch so noisy native tools cannot exhaust process memory.
    with TemporaryFile() as stdout, TemporaryFile() as stderr:
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                  timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise ValueError(f"{Path(argv[0]).name} timed out after {timeout} seconds") from error
        stdout.seek(0)
        stderr.seek(0)
        data = stdout.read(output_limit + 1)
        details = stderr.read(2048)
    return ToolOutput(data[:output_limit], details, proc.returncode, len(data) > output_limit)


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise ValueError("expected a positive integer")
    return number


def row_limit(value: str) -> int:
    number = positive_int(value)
    if number > 20:
        raise ValueError("row limit must be between 1 and 20")
    return number
