# Security Policy

## Supported source versions

The current development line identifies itself as `0.3.0`. It includes [unreleased changes](CHANGELOG.md#unreleased). Report the exact commit SHA as well as the CLI version. These source labels do not establish that a stable package has been published.

| Source line | Support |
| --- | --- |
| 0.3.x | Current development line; fixes are applied here first |
| 0.2.x | Security fixes only during the transition to 0.3 |
| Earlier | Unsupported |

## Reporting a Vulnerability

**Do not open a public GitHub issue for an undisclosed security vulnerability.**

1. Check the [Security tab](https://github.com/Khayom1/SkillGuard/security). If **Report a vulnerability** is available, use that private form.
2. Otherwise, use a verified private contact listed by the [maintainer](https://github.com/Khayom1), if available. If there is no private channel, ask only for a reporting address. Do not include details, attachments or logs in a public request.

When reporting, please include:

- Affected version(s)
- A clear description of the issue and its security impact
- Minimal, safe steps to reproduce (no live credentials or destructive payloads)
- Any suggested remediation if known

You should receive an acknowledgment within a reasonable timeframe. We will keep you informed of the progress toward a fix and coordinated disclosure.

## Scope

SkillGuard is a local, offline-first, rule-based static analyzer for AI agent skill bundles. Its security model is described in detail in the [Threat Model](docs/THREAT_MODEL.md).

### In scope

- Defects that allow the scanner itself to execute untrusted skill content
- Path traversal, symlink, or filesystem boundary bypasses during scanning or locking
- Integrity lock or verification weaknesses that could produce false "unchanged" results
- Issues that cause the tool to silently skip high-risk content while reporting a complete scan
- Credential or secret leakage introduced by the scanner itself

### Out of scope

- False negatives or false positives in detection rules (these are tracked as functional issues)
- Security properties of third-party agent runtimes that load skills after scanning
- The safety of a skill that receives a clean report (a clean report is never a certification)
- Network or LLM-assisted analysis features (none exist in the default offline path)

## Security Design Principles

SkillGuard is built around the following non-negotiable constraints:

1. **Never execute untrusted content** — scanned scripts and skills are never run, imported, or evaluated.
2. **Offline by default** — the core scanner makes no network requests and requires no API keys.
3. **Bounded and explicit** — file count, size, depth, and directory limits are enforced; incomplete scans are reported and fail closed by default.
4. **Explainable findings** — every alert carries a stable rule ID, severity, location, and human-readable reason.
5. **Integrity as a first-class control** — SHA-256 locks and verification are provided so reviewed bundles can be pinned.

## Coordinated Disclosure

We follow responsible disclosure practices. Once a fix is available, we will publish a security advisory and release notes. Credit will be given to reporters who wish to be acknowledged, unless they prefer to remain anonymous.

## Additional Resources

- [Threat Model](docs/THREAT_MODEL.md)
- [Architecture](docs/architecture.md)
- [Detection Rules](docs/rules.md)
- Maintainer: [Khayom Abdurahmonov](https://github.com/Khayom1)
