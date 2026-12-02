# CSC Toolkit

Public workspace for Cyber Security Challenge preparation, offline evidence analysis, defensive checks, and team coordination.

## Install the tools

From the repo root, preview the install for your system, run it when ready, then check the executable paths. The check and preview do not install packages. Use the setup on a practice machine or where the event permits installs.

| System | Preview | Install | Verify |
|---|---|---|---|
| Windows PowerShell with WinGet | `.\scripts\setup-windows.ps1 -DryRun` | `.\scripts\setup-windows.ps1` | `.\scripts\setup-windows.ps1 -Check` in a fresh shell |
| macOS with Homebrew | `bash scripts/setup-macos.sh --dry-run` | `bash scripts/setup-macos.sh` | `bash scripts/setup-macos.sh --check` |
| Linux with pacman, APT or DNF | `bash scripts/setup-linux.sh --dry-run` | `bash scripts/setup-linux.sh` | `bash scripts/setup-linux.sh --check` |

| Tool | Use |
|---|---|
| Python and Git | Local helper scripts, small deterministic transforms, versioning and defensive diffs |
| ripgrep, jq and SQLite | Search targeted files, project JSON fields and query local structured records |
| ExifTool and 7-Zip | Read metadata and list archive contents |
| TShark | Read saved packet captures and return selected fields |
| `file` and `strings` on macOS and Linux | Inspect a file's format and printable strings |

- **Windows.** [Install or update WinGet](https://learn.microsoft.com/windows/package-manager/winget/) if needed. The setup uses exact [WinGet package IDs](https://github.com/microsoft/winget-pkgs), accepts their install terms, and may trigger an administrator prompt. The silent Wireshark installer provides TShark for saved captures without installing the Npcap driver. Call the paths printed by `-Check` with PowerShell's `&` operator if they are outside PATH. [WinGet install command](https://learn.microsoft.com/windows/package-manager/winget/install), [Wireshark Windows installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html)
- **macOS.** Install [Homebrew](https://brew.sh/) first. The [Wireshark formula](https://formulae.brew.sh/formula/wireshark) provides TShark. Homebrew [SQLite](https://formulae.brew.sh/formula/sqlite) is keg-only. Use the path shown by `--check` or run `export PATH="$(brew --prefix sqlite)/bin:$PATH"` in the shell where you start the agent.
- **Linux.** The script handles recent Arch-based systems, Debian/Ubuntu and Fedora. It can use `sudo` for package operations. On Ubuntu, enable Universe if the named packages are unavailable. On Arch-based systems, use a current package database from normal full system maintenance. The script uses the existing database and runs no system-wide upgrade. [Debian TShark package](https://packages.debian.org/stable/tshark), [Fedora Wireshark CLI](https://packages.fedoraproject.org/pkgs/wireshark/wireshark-cli/), [Arch package maintenance](https://wiki.archlinux.org/title/System_maintenance#Partial_upgrades_are_unsupported)

## Evidence commands

Run `python3 -m csc_toolkit --help` from this checkout. On Windows use the Python 3.13+ executable shown by the setup check in place of `python3`. Each command has its own `--help` and accepts `--json` for agent or script use. Quote filenames and arguments that contain spaces.

| Command | Example arguments | What it checks |
|---|---|---|
| `triage` | `poster.jpg delivery.bin --find 'clue' --limit 5` | Identify named files, read selected image tags, list ZIP members and show exact byte offsets for printable matches. Add `--packets` to preview captured HTTP records. |
| `capture` | `trace.pcapng --path /note` or `trace.pcapng --frame 2 --body` | Pair saved HTTP/1.x requests and responses using frame references. Select a response frame to preview up to 1,024 body bytes. |
| `flag` | `--prefix cv --source notes.txt --line 2 'cv{sample}'` | Check exact format and literal occurrence. Use `--pointer 'frame 2'` to record evidence for review. A teammate submits it. |
| `logs` | `events.jsonl --account sam --successful-login` | Correlate by session ID and show event time and line number. Use `--id-field request_id` for another key and `--date YYYY-MM-DD` for times of day. Timestamps need an offset or `Z`. |
| `decode` | `--steps hex,rot13 7572797962` | Replay named transforms and show each intermediate result. Use `--strip-input` when removing a file's surrounding whitespace is intentional. |
| `handoff` | `poster --status verified --finding 'Sample clue' --source 'poster.jpg Comment' --check 'exiftool -Comment poster.jpg'` | Format three lines. Optionally use `--out` to save a new file in a local directory such as `.agent/`. |
| `restore-check` | `backup.conf restored.conf` | Hash and compare full files. Add `--unittest test_module.TestCase.test_name` to run an explicit test from a trusted checkout after the comparison passes. |

For example, `python3 -m csc_toolkit decode --steps hex,rot13 7572797962 --json` returns both intermediate values and a SHA-256 digest. Exit codes are **0** for a completed check, **1** for no match, incomplete evidence or a failed check, and **2** for invalid input or a tool error. Argument syntax errors use standard terminal diagnostics.

Triage samples at most 1 MiB for printable text and lists ZIPs up to 16 MiB. Capture results cover the first 100,000 input frames by default and show the first dissected HTTP message per frame. Use `--scan` and `--limit` to adjust coverage and display. The capture command uses TShark and the image metadata step uses ExifTool, with executable path overrides for custom installs. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html), [ExifTool manual](https://exiftool.org/exiftool_pod.html)

Run the synthetic CLI tests with `python3 -m unittest discover -s tests -v`. The capture integration test uses the installed `tshark` and `text2pcap` commands.

## CTF evidence teammate

Open this checkout in Codex and invoke `$ctf-evidence-teammate`. Other Agent Skills hosts can load the [skill directory](.agents/skills/ctf-evidence-teammate/). The built-in triage helper uses Python 3 on Linux and macOS and Python 3.13+ on Windows.

> Use $ctf-evidence-teammate to identify the supplied file, verify the requested clue, and give me a reproducible three-line handoff.

The skill handles local files, saved captures and logs, and defensive review of supplied code. The [competition briefing and research notes](.agents/skills/ctf-evidence-teammate/references/competition-and-evaluation.md) cover tool permissions and how to measure a run.
