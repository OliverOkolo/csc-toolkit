# Files, metadata, containers and encodings

Start with the requested clue. Treat a prefix signature as a type hint and confirm it with a format-aware reader. Use `csc-toolkit triage --json FILE...` (or the bundled probe `scripts/triage.py`) for unknown inputs and `file` if it returns `unknown`. Preserve the originals and record the field, byte offset or archive member supporting the result. [NIST forensic guidance](https://www.nist.gov/publications/guide-integrating-forensic-techniques-incident-response), [file manual](https://github.com/file/file/blob/master/doc/file.man)

## Pick one check

| Evidence | First check | Verify |
|---|---|---|
| Odd extension, PNG/JPEG tail, or wrapped container | `csc-toolkit triage --carve -- "$input"` | Check `trailing_data` (past PNG `IEND` / JPEG `FFD9`), `png_text`, and `carved` offsets. |
| Metadata field named in the prompt | `exiftool -s -FileType -Comment "$input"` | Quote the requested tag and distinguish similarly named tags. Use `./` for names starting with `-`. |
| Clue in a text file | `rg -n -m 12 --max-columns 240 -F -- "$needle" "$input"` | Check the exact line and surrounding context if needed. Exit 1 means no match. |
| A printable clue in a static binary | `strings -a -t x -- "$input" \| rg -m 12 --max-columns 240 -F -- "$needle"` | Return the hexadecimal start offset of the printable sequence. Leave the binary unexecuted. |
| ZIP, APK, tar, or Godot `.pck` / embedded PCK | `csc-toolkit triage -- "$input"` | Inspect `members`, APK `manifest_strings`, or PCK paths, then preview one file with `--member NAME`. |
| Other supported archive | `7z l "$input"` (or `7zz l "$input"`) | Inspect the entry listing before choosing a member to read. Cap the listing before returning it. |

These commands use existing local tools. Cap a long metadata value before it reaches agent context and state that it was clipped. Use the full exact value only when needed to answer the task.

For a ZIP, APK, tar, or Godot PCK, prefer reading one member via `csc-toolkit triage "$input" --member NAME --preview-bytes 1024`. For Godot game challenges needing full GDScript decompilation, use `GDRETools` (`gdsdecomp`) when installed, or `jadx`/`apktool` for Android APKs. Keep bulk extraction out of the normal route.

## Encodings, XOR, JWT and RSA

- **Explicit recipe:** `csc-toolkit decode --steps hex,base64,rot13 VALUE` (supports `hex`, `base64`, `base64url`, `base32`, `base85`, `ascii85`, `url`, `html`, `rot13`, `caesar:N`, `binary`, `reverse`, `zlib`, `gzip`, `xor:KEY`).
- **Auto unwrap:** `csc-toolkit decode --auto [--crib TEXT] VALUE` peels up to 6 unambiguous encoding layers and reports each stage plus SHA-256.
- **XOR brute-force:** `csc-toolkit decode --xor-brute [--crib TEXT] --file cipher.bin` scores all 256 single-byte keys and crib-aligned repeating keys.
- **JWT inspection:** `csc-toolkit decode --jwt TOKEN` decodes header/payload JSON and flags `alg=none`, `HS*`, `kid`, or `jku`/`x5u` risks.
- **Textbook RSA:** `csc-toolkit rsa -n N -e E -c C` checks given factors, small primes, Fermat close primes, small-$e$ integer roots, Wiener's small-$d$ attack, and `--dp` leaks.

**Done** when the result is tied to the requested tag, line, member, byte range or reproducible transformation.
