# Files, metadata and encodings

Start with the requested clue. Treat a prefix signature as a type hint and confirm it with a format-aware reader. Use the bundled probe for unknown inputs and `file` where available if it returns `unknown`. Its JSON lines identify inputs by argument position, read at most 4,096 bytes per file and omit file contents and names. It accepts up to 12 paths per run. On Windows use ordinary paths on a local drive. Preserve the originals and record the field, byte offset or archive member supporting the result. [NIST forensic guidance](https://www.nist.gov/publications/guide-integrating-forensic-techniques-incident-response), [file manual](https://github.com/file/file/blob/master/doc/file.man)

## Pick one check

| Evidence | First check | Verify |
|---|---|---|
| Odd extension or opaque bytes | `file -b -- "$input"` | Read the format with the appropriate tool. An unknown prefix may be a wrapper. |
| Metadata field named in the prompt | `exiftool -s -FileType -Comment "$input"` | Quote the requested tag and distinguish similarly named tags. Use relative paths beginning `./` for filenames that start with a dash. |
| Clue in a text file | `rg -n -m 12 --max-columns 240 -F -- "$needle" "$input"` | Check the exact line and surrounding context if needed. Exit 1 means no match. |
| A printable clue in a static binary | `strings -a -t x -- "$input" \| rg -m 12 --max-columns 240 -F -- "$needle"` | Return the hexadecimal start offset of the printable sequence. Leave the binary unexecuted. |
| ZIP signature or known ZIP | `python3 -m zipfile -l "$input" \| head -n 20` | Read the named member from the archive. Directory entries and wrapper text can be decoys. |
| Other supported archive | `7z l "$input"` (or `7zz l "$input"`) | Inspect the entry listing before choosing a member to read. Cap the listing before returning it. |

These commands use existing local tools. Cap a long metadata value before it reaches agent context and state that it was clipped. Use the full exact value only when needed to answer the task. [ExifTool command-line documentation](https://exiftool.org/exiftool_pod.html), [ripgrep](https://github.com/BurntSushi/ripgrep), [GNU strings](https://sourceware.org/binutils/docs/binutils/strings.html), [Python zipfile](https://docs.python.org/3/library/zipfile.html)

For a ZIP, prefer reading one member through `ZipFile.open()` with a byte limit. Check the advertised uncompressed size, then enforce an actual read limit. Treat duplicate member names as ambiguous until a directory entry is identified. Keep bulk extraction out of the normal route.

For an encoding puzzle, let the prompt and observed alphabet choose the first transform. Use `bytes.fromhex` for hex or Python's `base64.b64decode(value, validate=True)` for standard Base64. Record each transform and why the result fits the next step. Keep the bytes when UTF-8 decoding fails. For a longer recipe, use a local CyberChef build and record the recipe as steps the next teammate can reproduce. [Python base64](https://docs.python.org/3/library/base64.html), [GCHQ CyberChef](https://github.com/GCHQ/CyberChef)

**Done** when the result is tied to the requested tag, line, member, byte range or reproducible transformation.
