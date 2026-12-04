# CSC Toolkit

Public workspace for Cyber Security Challenge preparation, offline evidence analysis, defensive checks, and team coordination.

## Link globally across agents (offline)

Link `csc-toolkit` into your Python user site-packages, `~/.local/bin/csc-toolkit`, and all local agent skill directories (`~/.agents/skills`, Claude Code `~/.claude/skills`, Codex `~/.codex/skills`, Antigravity `~/.gemini/config/skills`, Pi, and Hermes):

```bash
python3 scripts/link_local.py --dry-run
python3 scripts/link_local.py
python3 scripts/link_local.py --check
```

Once linked, `csc-toolkit ...` and `python3 -m csc_toolkit ...` work from any working directory with zero third-party Python dependencies.

## Install the external tools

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

Run `csc-toolkit --help` (or `python3 -m csc_toolkit --help`). On Windows use the Python 3.13+ executable shown by the setup check in place of `python3`. Each command has its own `--help` and accepts `--json` for agent or script use. Quote filenames and arguments that contain spaces.

| Command | Example arguments | What it checks |
|---|---|---|
| `triage` | `poster.jpg app.apk game.pck --carve --member res://main.gd --find 'clue'` | Identify files, image chunks/trailing data past `IEND`/`FFD9`, ZIP/APK (`AXML` strings), tar, Godot `.pck` / embedded PCK, carved offsets, and printable matches. |
| `capture` | `trace.pcapng --mode http\|dns\|credentials\|streams\|usb-hid` | Pair HTTP/1.x exchanges (`--path`, `--frame --body`), dump DNS records, harvest cleartext auth, list/follow TCP streams (`--stream N`), or decode USB HID keystrokes. |
| `flag` | `--prefix cv --source notes.txt --line 2 'cv{sample}'` | Check exact format and literal occurrence. Use `--pointer 'frame 2'` to record evidence for review. A teammate submits it. |
| `logs` | `events.jsonl --account sam --successful-login` | Correlate by session ID and show event time and line number. Use `--id-field request_id` for another key and `--date YYYY-MM-DD` for times of day. Timestamps need an offset or `Z`. |
| `decode` | `--steps hex,rot13 7572797962` or `--auto` / `--xor-brute` / `--jwt` | Replay transforms (`hex`, `base64`, `base64url`, `base32`, `base85`, `ascii85`, `url`, `html`, `rot13`, `caesar:N`, `binary`, `reverse`, `zlib`, `gzip`, `xor:KEY`), unwrap layers, score XOR keys, or inspect JWTs. |
| `sqlite` | `evidence.db` or `evidence.db --table users` / `--find 'CSC{'` | Open SQLite databases strictly read-only to list schemas/row counts, preview rows, or search across all tables. |
| `rsa` | `-n N -e E -c C` | Recover textbook RSA keys/plaintexts using given factors/totient/`d`, `--dp` leak, small primes, Fermat close primes, small-$e$ roots, and Wiener's attack. |
| `handoff` | `poster --status verified --finding 'Sample clue' --source 'poster.jpg Comment' --check 'exiftool -Comment poster.jpg'` | Format three lines. Optionally use `--out` to save a new file in a local directory such as `.agent/`. |
| `restore-check` | `backup.conf restored.conf` | Hash and compare full files. Add `--unittest test_module.TestCase.test_name` to run an explicit test from a trusted checkout after the comparison passes. |

Exit codes are **0** for a completed check, **1** for no match, incomplete evidence or a failed check, and **2** for invalid input or a tool error.

For SQLite evidence in WAL mode, keep the database and its matching `-wal` file together in a frozen capture. The toolkit stages those files in scratch space before querying so SQLite can manage its temporary sidecars there. [SQLite write-ahead log](https://www.sqlite.org/wal.html#the_wal_file)

Triage samples at most 1 MiB for printable text and inspects archives/carving up to 16 MiB (images up to 32 MiB). Capture results cover the first 100,000 input frames by default. The capture command uses TShark and the image metadata step uses ExifTool, with executable path overrides for custom installs. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html), [ExifTool manual](https://exiftool.org/exiftool_pod.html)

Run the CLI test suite with `python3 -m unittest discover -s tests -v`. The capture integration tests use the installed `tshark` and `text2pcap` commands.

## CTF evidence teammate

Run `python3 scripts/link_local.py` so Claude Code, Codex, Antigravity, Pi, and Hermes can load `ctf-evidence-teammate` from any folder, or open this checkout directly and invoke `$ctf-evidence-teammate`. Other Agent Skills hosts can load the [skill directory](.agents/skills/ctf-evidence-teammate/).

> Use $ctf-evidence-teammate to identify the supplied file, verify the requested clue, and give me a reproducible three-line handoff.

The skill handles local files, saved captures, logs, databases, encodings, textbook RSA, and defensive review of supplied code. The [competition briefing and research notes](.agents/skills/ctf-evidence-teammate/references/competition-and-evaluation.md) cover tool permissions and how to measure a run.
