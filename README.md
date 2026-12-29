<div align="center">

<img src="assets/skillguard-showcase.svg" alt="SkillGuard — offline security scanner for AI agent skill bundles" width="100%">

# SkillGuard

**Inspect before you trust.**

Offline, explainable security and quality auditing for AI agent skills.

Review a skill's instructions, scripts, configuration and supporting files before installing it. SkillGuard examines the bundle without executing its contents, flags recognizable risks, and tells you when its inspection is incomplete.

[![MIT License](https://img.shields.io/badge/license-MIT-65d6b4?style=flat-square)](LICENSE)
[![Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square)](package.json)
[![Zero runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-4f9bdb?style=flat-square)](package.json)
[![CI](https://img.shields.io/github/actions/workflow/status/Khayom1/SkillGuard/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Khayom1/SkillGuard/actions/workflows/ci.yml)
[![Source version 0.3.0](https://img.shields.io/badge/source-0.3.0-blue?style=flat-square)](CHANGELOG.md)

[Quick start](#quick-start) · [Features](#features) · [Reports](#reports) · [GitHub Action](#github-action) · [Integrity](#integrity) · [Documentation](#documentation)

</div>

---

## Why SkillGuard?

AI agent skills are more than documentation. They can contain instructions, executable scripts and configuration that influence what an agent does. A review of the skill bundle before installation helps make that trust decision deliberate.

| Private by default | Transparent by design | Built for review |
| --- | --- | --- |
| The core scanner needs no API key, network access or runtime dependencies. | Findings identify a rule, severity, source location and reason. | Human-readable and machine-readable reports, CI thresholds and integrity verification. |

**SkillGuard never runs, imports or evaluates the skill content it scans.** It is a heuristic security control, not proof that a skill is safe.

## Quick start

Use the reviewed [Khayom1/SkillGuard source checkout](https://github.com/Khayom1/SkillGuard). Node.js 22 with current security updates is recommended for new users; the package declares Node.js 18 or newer as its minimum. No package installation is needed for this example.

```bash
git clone https://github.com/Khayom1/SkillGuard.git
cd SkillGuard
git rev-parse HEAD
node src/cli.js --version
node src/cli.js examples/safe-skill --no-color
```

Expected output for the [bundled benign example](examples/safe-skill/SKILL.md), shown here from source version 0.3.0:

```text
SkillGuard Security audit
100/100  Grade A  ·  1 files  ·  0 findings
Critical 0  High 0  Medium 0  Low 0  ·  0 skipped  ·  complete

No findings matched SkillGuard rules.

Note: SkillGuard is rule-based static analysis, not proof that a skill is safe or malicious.
```

The example exits with code 0. It demonstrates the scanner, not a guarantee about other skills.

**Distribution status:** `skillguard-ai` is the package name in [package.json](package.json). Source version 0.3.0 includes [unreleased changes](CHANGELOG.md#unreleased); version output does not establish an npm publication or a GitHub release. Record your checkout SHA with any reported results. Examples here use the source command. The bare `skillguard` command applies only after installing this reviewed checkout; similarly named packages or executables are not a substitute. Run `node src/cli.js --help` from the checkout. Help examples use the installed command name; replace it with `node src/cli.js` when working directly from source.

## Features

| Capability | What it means |
| --- | --- |
| Bundle inspection | Inspect an explicitly selected local file, directory or supported ZIP archive. ZIP handling is bounded and does not extract files to disk. |
| 22 built-in rule families | Review recognizable instruction override, risky permission, Unicode, metadata, unsafe command and supply-chain patterns. See the [rule reference](docs/rules.md). |
| Coverage reporting | Skipped inputs and truncated analysis appear in the report. Limits on files, bytes, directories, entries, depth and findings bound the work. |
| Review controls | Choose a severity threshold, use an independently reviewed baseline, or load bounded offline custom rule packs. |
| Report formats | Terminal text, Markdown, JSON and SARIF 2.1.0. |
| Local integrity checks | Record SHA-256 file digests and permission modes; identify files added, removed or changed since review. |
| Developer integration | A GitHub Action, Node.js API and documented local integrations. |

## Reports

Use the same benign example to explore report formats or inspect the available options:

```bash
node src/cli.js examples/safe-skill --format json
node src/cli.js examples/safe-skill --format markdown
node src/cli.js examples/safe-skill --format sarif
node src/cli.js --help
```

The JSON example returns these selected summary fields:

```json
{
  "summary": {
    "filesScanned": 1,
    "complete": true,
    "skipped": 0,
    "findings": 0
  }
}
```

This is an excerpt, not the complete report. A full report also includes findings, scan limits and provenance. The score is a prioritization aid, not a security probability.

| Scan exit code | Meaning |
| --- | --- |
| `0` | No finding meets the selected failure threshold and no disallowed incompleteness occurred. |
| `1` | At least one finding meets the failure threshold. |
| `2` | An invalid argument, scan/report error or incomplete scan prevented normal success. |

The default failure threshold is `high`. A skipped input makes the scan incomplete by default. An explicit `--allow-skipped` can permit success for reviewed omissions, but the report still records incompleteness; analysis truncation still fails. Baseline creation rejects incomplete and truncated scans.

The `--output FILE` option saves reports to a separate destination instead of stdout. It cannot overwrite a scanned input or reserved artifact. For example, from the source root:

```bash
node src/cli.js examples/safe-skill --format json --output review.json
```

A relative output path starts from your current working directory, not the scanned directory. A successful scan of this example writes the file without a separate confirmation on stdout. Choose a fresh filename to preserve an earlier report. See [advanced features](docs/advanced.md) for review baselines, custom packs and scan limits.

**Languages:** Command-line help and human-readable reports are currently in English. A [Spanish quickstart for the source checkout](https://github.com/Khayom1/SkillGuard/blob/85db34e80b68649b888032a632ae4a2ae1eb2765/QUICKSTART.es.md) explains the existing English CLI and bundled example. It is a guide, not a translated CLI or a promise that the guide is included in the npm package. Additional human-facing translations are planned; machine-readable rule identifiers and report fields remain canonical.

## GitHub Action

Add a workflow to a repository of skills to review changes automatically. The example below pins SkillGuard to a specific reviewed source revision; review that revision before adopting it.

```yaml
name: Skill security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - uses: Khayom1/SkillGuard@97bb9e1cfe8123ee5e260b0098bbe655041fac99
        with:
          path: ./skills
          fail-on: high
          sarif-file: skillguard.sarif
          upload-sarif: 'false'
```

The Action uses Node from the caller's PATH; this example selects the maintained Node.js 22 line. Its SkillGuard commit corresponds to the nine-job CI run linked below, which exercised the local composite on the bundled benign example, not this remote-reference workflow. Review and update the pin deliberately. The checkout and setup-node version references above are mutable; pin those separately to reviewed full commits for a fully pinned caller.

After input validation, the Action can write a fresh SARIF report in the runner workspace, even with upload disabled. It refuses existing output targets; a validation or write error may leave no report. A workspace file alone is neither a retained workflow artifact nor a Code Scanning upload. Keep upload off until report freshness and coverage, report visibility, and repository settings are independently reviewed.

See [GitHub Action documentation](docs/github-action.md) for inputs, output destinations and production guidance.

## Integrity

A scan answers what the analyzer found **now**. An integrity lock answers whether the reviewed file set has changed **since then**.

SkillGuard's `lock` and `verify` commands record and compare regular-file SHA-256 digests and permission modes within the configured limits. Symbolic links are not followed; incomplete lock creation is rejected. Use integrity verification before installation or deployment after independent review. An unsigned lock is not an authenticated attestation.

## Verification and limitations

The [CI run for source revision `97bb9e1`](https://github.com/Khayom1/SkillGuard/actions/runs/51229104045) completed all nine Node.js 18, 20 and 22 jobs across Linux, Windows and macOS. This is hosted test evidence for that revision, not a claim that every environment or skill is supported.

**Current source evidence:** [main CI 51839809682](https://github.com/Khayom1/SkillGuard/actions/runs/51839809682) for `f3047aeaf932749c2a45a45a8b20554f11e1430e` recorded eight successful jobs and a cancelled Node 22/macOS job. Cancellation is not a passing check or evidence of a test assertion failure. Do not rely on a displayed rating when zero files were inspected; the reviewed CLI exits 2 for this condition.

See the [benchmark guide](docs/benchmark.md) for synthetic regression checks and the [release checklist](docs/release.md) for artifact verification. Synthetic cases are not evidence of real-world detection accuracy.

A clean report does **not** prove a skill is safe. The scanner's bounded static heuristics can produce false positives and miss risks. It is not an execution sandbox, antivirus engine, formal verifier or safety certification. Human review and other security controls remain important.

## Documentation

| Start here | Go deeper |
| --- | --- |
| [Architecture](docs/architecture.md) | [Threat model](docs/THREAT_MODEL.md) |
| [Detection rules](docs/rules.md) | [Rule authoring](docs/rule-authoring.md) |
| [Advanced features](docs/advanced.md) | [Developer integrations](docs/integrations.md) |
| [GitHub Action](docs/github-action.md) | [Benchmark](docs/benchmark.md) |
| [Release checklist](docs/release.md) | [Changelog](CHANGELOG.md) |
| [Roadmap](docs/ROADMAP.md) | [Competitive landscape (2026-11-12 snapshot)](docs/competitive-landscape.md) |

The dated competition snapshot predates the current ZIP, Markdown and reviewed-baseline support. See **Features** and the advanced guide for current source capabilities.

## Contributing

Contributions that make scans more explainable, reduce false positives, improve reproducibility or strengthen safe local operation are welcome.

Please read the [contributing guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md). For vulnerabilities, follow the [security policy](SECURITY.md). See [support](SUPPORT.md) for help.

## License

SkillGuard is available under the [MIT License](LICENSE).

---

<div align="center">

Created and maintained by **[Khayom Abdurahmonov](https://github.com/Khayom1)** · [Authors](AUTHORS)

[Repository](https://github.com/Khayom1/SkillGuard) · [VEYROST](https://veyrost.com/) · [Profile](https://khayom1.github.io/Khayom1/)

*Inspect the skill. Understand the risk. Keep control.*

</div>
