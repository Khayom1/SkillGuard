# Changelog

Version headings record source milestones. A version listed here or printed by the CLI does not by itself indicate a GitHub release or an npm publication. See the [README quick start](README.md#quick-start) for how to verify the source version.

All notable changes to SkillGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixes
- Restore CLI execution through npm-linked commands. Previously, the linked command could exit successfully without printing a version or producing a report.

### Improvements
- Include the documented safe example, integration examples, README illustration and citation metadata in the package. Match the citation version format required by the release workflow.
- Use locale-independent UTF-16 code-unit ordering for directory enumeration, finding paths, and integrity-lock entries to keep generated output reproducible across host locales.

### Security
- Bound per-file and scan-wide findings (10,000 default; 20,000 hard maximum), per-file analysis lines (100,000), direct analyzer/frontmatter input bytes (1 MiB UTF-8 per file), SG022 output, and custom-pack regex evaluation/character work; direct frontmatter parsing enforces the same line ceiling. Truncation is explicit in JSON, text, Markdown, and SARIF; incomplete analysis exits 2 even with `--allow-skipped`, and baseline creation refuses truncated scans.
- Make Unicode line/paragraph separators, Arabic Letter Mark, soft hyphen, and deprecated bidi format controls visible in findings and report output.
- Restrict local Git provenance reads to in-root gitdir targets and no-follow metadata files so untrusted .git pointers cannot read outside paths.
- Refuse to create a baseline from an empty or incomplete scan, and use an unambiguous tuple key so delimiter-containing paths or messages cannot suppress unrelated findings.
- Enforce a shared 8 MiB baseline size limit, a 20,000-entry ceiling, and bounded UTF-8 field lengths across baseline creation, writing, loading, and direct application; validate before serialization and preserve existing output on rejection.
- Report the 2,000-file provenance hash cap and exact omitted-file count in JSON, text, Markdown, and SARIF outputs.
- Bound custom rule packs by file size, rule count, pattern length and aggregate size; reject duplicate/reserved IDs, stateful regex flags, lookarounds, backreferences, and common catastrophic-backtracking patterns, including nested quantified groups, quantified alternations, and multiple unbounded quantifiers.
- Normalize and redact data-flow, custom-pack, caller-supplied finding, skipped-item, and provenance path fields before reporting; escape Markdown content and include custom rule metadata in SARIF.
- Bound aggregate text bytes retained across filesystem and ZIP scan inputs (128 MiB default, 512 MiB hard maximum) to prevent many individually small files or archives from exhausting memory.
- Confine MCP scan inputs to the server working directory and lock/verify paths to the selected skill root; cap MCP message sizes and serialize tool calls to prevent unbounded buffering and overlapping filesystem operations.
- Write CLI reports, baselines, and MCP integrity locks without following final-component symlinks; atomically replace existing writable regular outputs, preserve their permission bits, refuse read-only targets, and reject output paths that alias scanned files, baseline/pack inputs, or integrity locks.
- Stream filesystem directory enumeration through bounded directory handles; share file, unique-directory, and entry budgets across multi-path scans and integrity lock operations, apply the file budget to ZIP text members, discard partial directory listings on exhaustion, and preserve fail-closed incomplete-scan reporting.
- Bound actual ZIP decompression output per member and across the archive, including bytes emitted by failed or oversized members, even when ZIP metadata understates uncompressed sizes; read archives through checked regular-file descriptors.
- Reject ambiguous ZIP end-of-central-directory signatures and inconsistent central-directory bounds so archive comments or malformed metadata cannot make a non-empty archive appear empty.
- Validate local ZIP headers against central-directory metadata, reject overlapping member records and data ranges that cross into the central directory, and report traversal directory entries.
- Verify each decompressed ZIP member's actual byte length and CRC-32 against its metadata; count decompressed bytes toward archive limits even when integrity validation rejects a member.
- Reject malformed UTF-8 ZIP names, unsupported non-ASCII legacy names, duplicate paths after separator/dot/Unicode normalization, case-insensitive path collisions, file/directory path collisions, malformed extra-field records, and Unicode Path extra fields that could override filenames during extraction.
- Skip ZIP member paths that are ambiguous on Windows, including trailing dots/spaces, reserved device basenames, Win32-forbidden characters, and alternate data stream colons.

### Fixes
- Restore the SG022 data-flow analyzer's shared budget imports so CLI, MCP, and public data-flow calls do not fail at runtime.
- Enforce declared finding limits and truncation metadata when raw caller-supplied reports are normalized for text, Markdown, or SARIF, preventing a capped report from being rendered as complete.
- Emit newline-delimited JSON-RPC responses on MCP stdio as required by the protocol; retain Content-Length-framed input only as a compatibility extension, cap outgoing responses, and respect stdout backpressure.
- Reject malformed JSON-RPC parameter shapes and non-object MCP tool arguments with protocol-level invalid-params responses.
- Accept valid YAML block-scalar indentation/chomping indicators and preserve indented `---` content inside frontmatter descriptions.

### Detection
- **SG020 tightened** — flags a mixed-script token, not an ordinary bilingual line
- **Multilingual overrides** — Russian, Tajik, Spanish and Chinese instruction-override and prompt-extraction patterns
- **Evidence fields** — every finding carries `confidence: heuristic` and an `evidence` label. These are not probabilities
- **SG018** — Multi-stage download-then-execute chains across a sliding line window
- **SG019** — Dangerous MCP / agent tool declarations (shell, filesystem write, network)
- **SG020** — Homoglyph / confusable Unicode mixed into Latin instruction text
- **SG021** — Unverified remote package installs (pip/npm from URL, streamed installers)
- **SG022** — Lightweight secret-to-sink data-flow heuristics for JS/TS/Python
- Stronger secret patterns: JWT-like tokens, Azure secret assignments, LLM provider key assignments
- SG011 extended with Discord/Telegram webhook exfiltration endpoints

### Features
- **Report provenance** — scanner version, scan time, SHA-256 of inspected text, and the local Git commit when `.git` is present. No network and no `git` process
- **Markdown reports** — `--format markdown` for review notes
- **Pre-commit script** — `scripts/pre-commit.sh` for skill repositories
- **MCP uses the full analyzer** — `skillguard mcp` now includes SG022 and the same core rules as the CLI
- **SBOM** — `sbom.cdx.json` (CycloneDX, zero runtime dependencies)
- **Integration examples** — Claude, Cursor and Codex MCP config samples
- **Safe ZIP ingestion** — offline, bounded, path-traversal safe, in-memory text members only
- **Baseline suppression** — `skillguard baseline create` + `--baseline` with auditable accepted findings
- **Custom rule packs** — offline JSON packs (`--pack`), example in `packs/example-extra.json`
- **Local MCP server** — `skillguard mcp` exposes `skillguard_scan`, `skillguard_verify`, `skillguard_lock`

### Notes
- Core path remains zero-dependency and never executes scanned content
- Version remains **0.3.0** until an explicit release is cut

## [0.3.0] — 2026-11-12

### Added
- Enterprise-grade project governance and professional documentation
- Author identity standardized (Khayom Abdurahmonov / github.com/Khayom1)

## [0.2.0] — 2026-11-11

### Detection
- SG016, SG017 and expanded secret/prompt coverage

## [0.1.0]

- Initial public MVP foundation
