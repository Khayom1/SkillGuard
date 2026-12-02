# Advanced features

All advanced features remain **offline** and **never execute** scanned content.

## Bounded filesystem discovery

Filesystem traversal uses asynchronous directory handles instead of materializing an unbounded directory listing. Entries are sorted only after a directory has been read completely within the configured budget, preserving deterministic processing for directories that fit. Directory entries, report paths, and integrity-manifest paths use locale-independent UTF-16 code-unit ordering so generated output does not vary with the host locale.

- `--max-entries` defaults to `100000` directory entries across all filesystem roots in one CLI scan invocation
- The configurable hard maximum is `1000000` entries
- `--max-files` and `--max-directories` are also shared across positional scan paths; supported ZIP text members consume the shared `--max-files` budget
- `--max-total-bytes` defaults to `134217728` bytes (128 MiB) across filesystem and ZIP text inputs in one scan; its configurable hard maximum is `536870912` bytes (512 MiB)
- ZIP archives retain a separate 32 MiB per-archive uncompressed ceiling; the global scan byte budget is shared across multiple archives and filesystem paths
- `--max-depth` applies independently to each filesystem root
- The limits apply to normal scans and integrity lock creation/verification
- If a directory exceeds the remaining budget, its partial listing is discarded, the directory and remaining paths are reported as skipped, and the scan/lock operation remains incomplete

Do not use `--allow-skipped` to treat an entry-limited scan as complete.

## Public API input limits

Filesystem collection, direct analyzer APIs, and the public frontmatter parser share a 1 MiB UTF-8 and 100,000-line input ceiling per file. Analyzer APIs may lower these limits with `maxBytes` and `maxLines` but cannot raise the hard maxima. Byte or line truncation is reported explicitly and keeps analysis incomplete, including for a single very long line. `parseFrontmatter()` rejects oversized input before splitting it into lines and returns `truncated: true` without a partial body.

## Safe ZIP ingestion

```bash
skillguard ./skill-bundle.zip
```

- Path traversal (`../`) and absolute paths are rejected
- Windows-ambiguous path segments are skipped: trailing dots/spaces, reserved device names (including names with extensions), alternate data stream colons, and characters forbidden in Win32 filenames. This prevents names such as `.. /file.txt` from becoming traversal after Windows path normalization
- Symlink entries are rejected
- Entry count, compressed sizes, and actual decompressed output per member and across the whole archive are bounded, even if ZIP size metadata is understated; output emitted before a member fails or exceeds its cap is still charged to the archive-wide budget
- Ambiguous end-of-central-directory signatures, unsupported multi-disk/ZIP64 metadata, and inconsistent central-directory bounds are rejected
- Local headers must match central-directory names, flags, methods, and declared sizes; overlapping local records and member data crossing into the central directory are rejected
- Filenames marked as UTF-8 are decoded strictly; malformed UTF-8 and non-ASCII legacy names without the UTF-8 flag are rejected rather than silently mis-decoded
- Member paths are normalized for slash direction, dot segments, and Unicode NFC; duplicate paths, case-insensitive lowercase-normalized collisions, and file/directory prefix collisions reject the archive as ambiguous
- Malformed ZIP extra-field records and Unicode Path (0x7075) extra fields are rejected so extractor-specific filename overrides cannot make scanned paths differ from extracted paths
- Each text member's actual decompressed length and CRC-32 are checked against ZIP metadata before it is returned; mismatches are reported as skipped input
- CRC-32 is a ZIP consistency check, not cryptographic authentication; it does not establish archive provenance or protect against an attacker who can recompute the checksum.
- Members are inflated in memory only; nothing is written to disk
- Binary members are skipped

## Data-flow heuristics (SG022)

For `.js` / `.ts` / `.jsx` / `.tsx` / `.py` files, SkillGuard tracks simple assignments from `process.env`, `os.environ`, and secret-like expressions to network or execution sinks (`fetch`, `requests`, `subprocess`, `eval`, …).

This is **not** a full AST or inter-procedural analyzer. Treat findings as review signals.

## Baseline suppression

Create a baseline after human review:

```bash
skillguard baseline create ./my-skill --reason "Reviewed 2026-11-12" --output .skillguard-baseline.json
```

Apply it on later scans:

```bash
skillguard ./my-skill --baseline .skillguard-baseline.json
```

Matching is exact on the unambiguous JSON tuple `ruleId + file + line + message`. Suppressed findings appear in the report under `suppressed` when using JSON. Creating a new baseline requires at least one supported file and a complete scan; any skipped item makes the command fail without writing or replacing the output. An existing baseline is not applied when creating a new one.

Baseline documents are limited to 8 MiB and 20,000 accepted entries. UTF-8 field lengths are checked before serialization (including bounded rule IDs, file paths, messages, reasons, and authors). The loader, writer, and direct apply API enforce the same entry and field limits. An oversized or malformed document is rejected, and a failed write leaves any existing baseline unchanged. Schema version 1 accepts only plain enumerable data fields from its documented schema; unknown keys, accessors, inherited required fields, and non-enumerable fields are rejected.

## Custom rule packs

YARA-inspired offline JSON packs:

```bash
skillguard ./my-skill --pack ./packs/example-extra.json
```

Schema:

```json
{
  "schemaVersion": 1,
  "name": "my-pack",
  "rules": [
    {
      "id": "PACK.EXAMPLE",
      "severity": "high",
      "message": "Description",
      "pattern": "\\bexample\\b",
      "flags": "i"
    }
  ]
}
```

## Custom rule pack limits

Rule packs are limited to 2 MiB per JSON file, 50 rules per pack, 10 loaded packs, 100 combined rules, 512 characters per pattern, and 16 KiB of combined pattern source. Rule IDs must be unique and cannot reuse built-in IDs. Only unique `i`, `m`, `s`, and `u` flags are accepted; stateful `g`/`y` flags, lookarounds, backreferences, nested quantified groups, quantified alternations, and multiple unbounded quantifiers are rejected. This is a conservative backtracking-risk filter, not a proof that every accepted regular expression has linear runtime.

## Report provenance and Markdown

Content-hash provenance is capped at 2,000 files. JSON, text, Markdown, and SARIF outputs expose whether the list was truncated and how many file hashes were omitted; this is distinct from the scan's own skipped-file count.

JSON and Markdown reports include `provenance`:

- scanner version and scan time
- SHA-256 of each inspected text
- local Git commit and ref when a `.git` directory or in-root gitdir pointer is present

SkillGuard reads those files through bounded no-follow access. Gitdir pointers are followed only when their targets resolve within the directory containing the pointer; external targets and symlinked metadata files are ignored. It does not run `git` and it does not contact a remote.

```bash
skillguard ./my-skill --format markdown --output review.md
skillguard ./my-skill --format json --output report.json
```

## Report output safety

Finding and skipped-item fields are normalized before report rendering. Recognized credential patterns are redacted, terminal, bidirectional, and Unicode line/paragraph separators are made visible, and report paths are bounded. Markdown output escapes untrusted inline text and uses code fences that cannot be closed by a snippet containing backticks. SARIF includes metadata for custom rule IDs as well as built-in rules. Formatter entry points also enforce each caller-supplied report's declared finding limit and propagate truncation reasons, so excess findings cannot be rendered as a complete scan.

Redaction is pattern-based: it cannot identify every arbitrary secret format or guarantee that all sensitive data is removed. Review reports before sharing them externally.

## Local MCP server

```bash
skillguard mcp
```

Exposes tools over stdio JSON-RPC (MCP-compatible framing):

- `skillguard_scan`
- `skillguard_verify`
- `skillguard_lock`

Configure your agent host to run `skillguard mcp` as a local MCP server. No network egress is performed by the server itself.

- Start the server with its working directory set to the workspace containing the skill bundles; scan inputs must resolve inside that directory and the final input path cannot be a symbolic link.
- Integrity lock and verification paths are relative to the selected skill directory and cannot escape it. The lock output's parent directory must already exist.
- MCP stdio uses one newline-delimited JSON-RPC message per line. The server accepts legacy Content-Length-framed input as a compatibility extension, but always emits standard newline-delimited responses. Incoming and outgoing messages are limited to 16 MiB; compatibility headers are limited to 8 KiB. Responses are written sequentially with stdout backpressure handling, and tool calls are processed sequentially to avoid overlapping filesystem operations.
