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

## CTF evidence teammate

Open this checkout in Codex and invoke `$ctf-evidence-teammate`. Other Agent Skills hosts can load the [skill directory](.agents/skills/ctf-evidence-teammate/). The built-in triage helper uses Python 3 on Linux and macOS and Python 3.13+ on Windows.

> Use $ctf-evidence-teammate to identify the supplied file, verify the requested clue, and give me a reproducible three-line handoff.

The skill handles local files, saved captures and logs, and defensive review of supplied code. The [competition briefing and research notes](.agents/skills/ctf-evidence-teammate/references/competition-and-evaluation.md) cover tool permissions and how to measure a run.
