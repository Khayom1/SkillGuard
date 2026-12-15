# Release checklist

**Publishing a GitHub Release starts the npm publish workflow.** Do not publish a Release to test the workflow. A branch, pull request or local package does not publish to npm.

## Verify the candidate

Use a clean checkout of the exact candidate commit. Record the commit, Node.js and npm versions, and the CI run for that revision. Confirm the version in `package.json`, the quoted `version` in `CITATION.cff`, the changelog entry, security support table and README agree. Verify the proposed tag is `v` followed by the package version and does not already exist.

Run these checks from the repository root (Bash). They create an isolated local install, not a registry release:

```bash
set -eu
git rev-parse HEAD
test -z "$(git status --porcelain)"
node --version
npm --version
npm run verify
work=$(mktemp -d)
archive=$(npm pack --ignore-scripts --silent --pack-destination "$work")
tar -tzf "$work/$archive"
npm install --offline --ignore-scripts --no-audit --no-fund --prefix "$work/consumer" "$work/$archive"
bin="$work/consumer/node_modules/.bin/skillguard"
test "$("$bin" --version)" = "$(node -p "require('./package.json').version")"
"$bin" "$work/consumer/node_modules/skillguard-ai/examples/safe-skill" --format json
```

- Check the [expected summary](../README.md#quick-start) and the exit code. Inspect the archive for missing documentation, examples and license files, unexpected private material or unrelated fixtures. Delete only the temporary directory you created when finished.
- Require passing [CI](https://github.com/Khayom1/SkillGuard/actions/workflows/ci.yml) on the same SHA. A clean local package is not evidence of registry access or publication.

## Before authorizing publication

1. Confirm the package name, owner and publishing rights directly with npm. An empty registry lookup does not prove ownership or availability. If the first publication needs account setup or approval, stop for the maintainer.
2. Verify [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) for GitHub Actions: owner `Khayom1`, repository `SkillGuard`, workflow `publish.yml`, no environment unless the workflow declares one. Check the runner's actual Node.js and npm versions against npm's current requirements (at least Node.js 22.14.0 and npm 11.5.1). Selecting Node.js 22 alone does not verify the npm version.
3. Review the [publish workflow](https://github.com/Khayom1/SkillGuard/blob/main/.github/workflows/publish.yml) at the candidate commit. Verify the tagged checkout, read-only contents permission, OIDC permission and provenance settings. Do not put credentials in source, logs or a pull request.
4. Stop if any check is missing. Obtain explicit maintainer approval for the exact commit, version, package and public release.

## After approval only

Publish the GitHub Release against the verified tag and commit. The workflow checks the tag and citation against package metadata and runs `npm publish --provenance --access public`. The package's `prepublishOnly` runs tests, syntax checks and the synthetic benchmark.

Check the workflow outcome, registry version, integrity and provenance against the source commit before announcing availability. If the workflow fails, check the registry before retrying: a GitHub Release and an npm publication are separate outcomes. Never overwrite a published version.

Maintainer: [Khayom Abdurahmonov](https://github.com/Khayom1).
