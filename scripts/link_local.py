#!/usr/bin/env python3
"""Link csc-toolkit into user Python, ~/.local/bin, and local agent skill directories."""

from __future__ import annotations

import argparse
import os
import site
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_NAME = "ctf-evidence-teammate"
SKILL_SRC = REPO_ROOT / ".agents" / "skills" / SKILL_NAME


def agent_skill_targets(home: Path) -> list[tuple[str, Path, bool]]:
    """Return (label, symlink_path, applicable) for local AI agent harnesses."""
    return [
        ("Agent Skills", home / ".agents" / "skills" / SKILL_NAME, True),
        ("Claude Code", home / ".claude" / "skills" / SKILL_NAME, (home / ".claude").exists()),
        ("Codex", home / ".codex" / "skills" / SKILL_NAME, (home / ".codex").exists()),
        ("Antigravity", home / ".gemini" / "config" / "skills" / SKILL_NAME, (home / ".gemini").exists()),
        ("Pi", home / ".pi" / "agent" / "skills" / SKILL_NAME, (home / ".pi" / "agent").exists()),
        ("Hermes", home / ".hermes" / "skills" / SKILL_NAME, (home / ".hermes").exists()),
    ]


def cli_wrapper_source() -> str:
    return (
        "#!/usr/bin/env python3\n"
        "\"\"\"Global entrypoint for CSC Toolkit.\"\"\"\n\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        f"REPO_ROOT = Path({str(REPO_ROOT)!r})\n"
        "if str(REPO_ROOT) not in sys.path:\n"
        "    sys.path.insert(0, str(REPO_ROOT))\n\n"
        "from csc_toolkit.__main__ import main\n\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n"
    )


def ensure_pth(user_site: Path, dry_run: bool) -> None:
    pth_path = user_site / "csc_toolkit.pth"
    expected = f"{REPO_ROOT}\n"
    if dry_run:
        print(f"+ write {pth_path} -> {REPO_ROOT}")
        return
    user_site.mkdir(parents=True, exist_ok=True)
    if not pth_path.exists() or pth_path.read_text(encoding="utf-8") != expected:
        pth_path.write_text(expected, encoding="utf-8")
    print(f"OK      pth {pth_path} -> {REPO_ROOT}")


def ensure_cli_script(bin_dir: Path, dry_run: bool) -> None:
    if os.name == "nt":
        print("SKIP    cli wrapper (Windows uses python -m csc_toolkit via user-site .pth)")
        return
    script_path = bin_dir / "csc-toolkit"
    content = cli_wrapper_source()
    if dry_run:
        print(f"+ write executable {script_path}")
        return
    bin_dir.mkdir(parents=True, exist_ok=True)
    if script_path.is_symlink():
        script_path.unlink()
    elif script_path.is_dir():
        raise ValueError(f"refusing to overwrite directory {script_path}")
    script_path.write_text(content, encoding="utf-8")
    script_path.chmod(0o755)
    print(f"OK      cli {script_path}")


def ensure_skill_symlink(label: str, dst: Path, dry_run: bool) -> None:
    if dry_run:
        print(f"+ symlink {dst} -> {SKILL_SRC}")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink():
        try:
            current = dst.resolve(strict=True)
        except OSError:
            current = None
        if current == SKILL_SRC.resolve():
            print(f"OK      {label}: {dst} -> {SKILL_SRC}")
            return
        dst.unlink()
    elif dst.exists():
        raise ValueError(f"{label}: {dst} exists and is not a symlink; move or remove it manually")
    dst.symlink_to(SKILL_SRC, target_is_directory=True)
    print(f"OK      {label}: {dst} -> {SKILL_SRC}")


def run_check(home: Path, user_site: Path) -> int:
    ok = True
    pth_path = user_site / "csc_toolkit.pth"
    if pth_path.is_file() and str(REPO_ROOT) in pth_path.read_text(encoding="utf-8").splitlines():
        print(f"OK      pth {pth_path}")
    else:
        print(f"MISSING pth {pth_path}")
        ok = False

    clean_env = dict(os.environ)
    clean_env.pop("PYTHONPATH", None)
    probe_dir = tempfile.gettempdir()

    mod_proc = subprocess.run(
        [sys.executable, "-m", "csc_toolkit", "--help"],
        cwd=probe_dir,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if mod_proc.returncode == 0:
        print(f"OK      python -m csc_toolkit (from {probe_dir})")
    else:
        print(f"MISSING python -m csc_toolkit ({mod_proc.stderr.strip() or mod_proc.returncode})")
        ok = False

    if os.name != "nt":
        cli_path = home / ".local" / "bin" / "csc-toolkit"
        if cli_path.is_file() and os.access(cli_path, os.X_OK):
            cli_proc = subprocess.run(
                [str(cli_path), "--help"],
                cwd=probe_dir,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if cli_proc.returncode == 0:
                print(f"OK      csc-toolkit {cli_path}")
            else:
                print(f"MISSING csc-toolkit execution failed ({cli_proc.stderr.strip()})")
                ok = False
        else:
            print(f"MISSING csc-toolkit {cli_path}")
            ok = False

    expected_skill = (SKILL_SRC / "SKILL.md").resolve()
    for label, dst, applicable in agent_skill_targets(home):
        if not applicable:
            continue
        skill_md = dst / "SKILL.md"
        if dst.is_symlink() and skill_md.is_file() and skill_md.resolve() == expected_skill:
            print(f"OK      {label} skill {dst}")
        else:
            print(f"MISSING {label} skill {dst}")
            ok = False

    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print actions without modifying files")
    mode.add_argument("--check", action="store_true", help="verify global package, CLI, and skill links")
    args = parser.parse_args(argv)

    if not SKILL_SRC.is_dir() or not (SKILL_SRC / "SKILL.md").is_file():
        print(f"Error: skill source missing at {SKILL_SRC}", file=sys.stderr)
        return 2

    home = Path.home()
    user_site = Path(site.getusersitepackages())

    if args.check:
        return run_check(home, user_site)

    try:
        ensure_pth(user_site, args.dry_run)
        ensure_cli_script(home / ".local" / "bin", args.dry_run)
        for label, dst, applicable in agent_skill_targets(home):
            if applicable:
                ensure_skill_symlink(label, dst, args.dry_run)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
