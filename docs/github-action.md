# GitHub Action

SkillGuard provides a composite GitHub Action that runs the offline scanner and optionally uploads a SARIF report to GitHub Code Scanning.

## Basic usage

Add a workflow such as `.github/workflows/skillguard.yml`:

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

The pinned SkillGuard source revision is the same source verified by [CI run 51229104045](https://github.com/Khayom1/SkillGuard/actions/runs/51229104045): nine successful jobs, including a Node.js 22 Ubuntu local composite scan of the bundled benign example. This does not verify remote-reference execution or a published release. The Action relies on the caller's Node on PATH, so explicitly select a maintained Node.js release. Review each upgrade, including the checkout and setup-node actions: the version tags in the example are mutable references.

## Local reports and Code Scanning

The example uses the default workspace-relative `skillguard.sarif` and explicitly disables uploads. The report is written locally when validation and scanning/report writing succeed; a report may also be written when findings fail the chosen threshold. A workspace file is not automatically retained after a hosted job. For retention, a separate owner-approved artifact step is needed, with a fresh report path, reviewed contents and access/retention settings. None is configured in this example.

GitHub Code Scanning is a different external destination. The Action exposes `upload-sarif` (default false); enabling it would require explicit `security-events: write`. Keep it off unless you have independently verified that the report is from this invocation, the scan coverage is acceptable, and the repository permissions and report visibility meet your policy. The current upload condition checks opt-in and file existence, not freshness or completeness; simply finding a preexisting file after a failed validation is not adequate proof. No upload-enabled sample is provided.


## Inputs

| Input          | Default            | Description |
|----------------|--------------------|-------------|
| `path`         | `.`                | Skill directory or file to scan |
| `fail-on`      | `high`             | Severity threshold that fails the job (`critical`, `high`, `medium`, `low`, `none`) |
| `upload-sarif` | `false`            | Upload the generated SARIF report to GitHub Code Scanning |
| `sarif-file`   | `skillguard.sarif` | Relative `.sarif` output path inside the workspace |

The Action may write a report even when upload is disabled. If you set a nested output path such as `reports/skillguard.sarif`, create the parent directory before the Action runs and choose a filename that does not already exist. The Action does not overwrite a workspace file.

## Production recommendations

- Pin SkillGuard to a reviewed full 40-character commit SHA from the canonical repository, not a moving branch or tag. Review the current source and CI before updating; a source commit is not evidence of a released package.
- Keep uploads disabled unless fresh invocation provenance, scan coverage, report contents and the repository’s Code Scanning configuration have been reviewed. A failed validation does not authorize publication of earlier report bytes.
- Keep the action’s permissions minimal. Only request `security-events: write` when SARIF upload is required.
- Treat a failed SkillGuard job as a signal that requires human review of the findings, not as automatic proof of malice.
