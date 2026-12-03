# Releasing

Releases use [release-please](https://github.com/googleapis/release-please) through the shared
workflow of `datacrew-space/ci-workflows` (its `docs/release.md` explains the details). A release is a
git tag and a GitHub release. Pushing a `v*.*.*` tag, whether release-please made it or a person pushed
it, runs `.github/workflows/release-wheel.yml`. Its first step after checkout fails the run unless the
tagged commit is an ancestor of `origin/main`, so a tag on an unreviewed branch publishes nothing. The
workflow then builds
the wheel and publishes it to the gated private index (`private/crew-auth/` in the `datacrew-packages` R2
bucket, served at `https://datacrew.space/packages/private/crew-auth/`). Downloading a build needs a `dc_`
token with the `packages-private` entitlement. The source repository may be public; the build is not
anonymous.

## How a release happens

1. Pull requests are squash-merged to `main` with a Conventional Commits title.
2. `.github/workflows/release.yml` runs on that push. It opens or updates one release PR that bumps the
   version and writes `CHANGELOG.md`.
3. Merging the release PR creates the tag (`vX.Y.Z`) and the GitHub release. Publishing starts only if
   the tag was made with `RELEASE_PLEASE_TOKEN` (see below): a tag created with the default `GITHUB_TOKEN`
   starts no other workflow, so `release-wheel.yml` would not run.

`fix:` bumps the patch version and `feat:` the minor version. Before 1.0 a breaking change (`feat!:`)
bumps the minor version too (`bump-minor-pre-major`). `docs`, `chore`, `ci`, `test`, `style` and
`refactor` commits alone open no release PR.

## One version in three places

The release PR changes these together, and `tests/test_release_config.py` fails when they disagree:

| File | Holds |
|---|---|
| `.release-please-manifest.json` | the last released version |
| `pyproject.toml` | the package version |
| `uv.lock` | the package's own entry, so `uv lock --check` still passes on the release PR |

## The first release, 0.4.0

The manifest says `0.4.0`, which tells release-please that 0.4.0 is already released. No tag exists yet,
so the owner creates it once, after the pull request that holds this version is merged to `main`:

```bash
git tag v0.4.0 <sha of that commit on main>
git push origin v0.4.0
gh release create v0.4.0 --title v0.4.0 --notes-file CHANGELOG.md --verify-tag
```

From then on release-please bumps from it: the next `fix:` proposes 0.4.1 and the next `feat:` 0.5.0.
This follows the "repository that already releases" case of the shared docs. It has not been rehearsed
here; if the first release PR lists the whole history, add `"bootstrap-sha": "<sha of the v0.4.0 commit>"`
to `release-please-config.json` and remove it again after that release PR merges.

## What only the owner can set

- Repository variable `CI_RUNS_ON`: a JSON runner label such as `["self-hosted","linux"]`. The shared
  release workflow has no GitHub-hosted fallback, so while the variable is unset the `release` job is
  skipped (not failed) and no release PR appears. The workflow never runs on pull requests, so fork
  code does not reach that runner.
- Repository secrets `PACKAGES_R2_ACCOUNT_ID`, `PACKAGES_R2_ACCESS_KEY_ID` and
  `PACKAGES_R2_SECRET_ACCESS_KEY`: an R2 API token with Object Read and Write on `datacrew-packages`.
  Without them `release-wheel.yml` fails at the publish step.
- Repository secret `RELEASE_PLEASE_TOKEN` (REQUIRED for automatic publishing): a fine-grained token
  limited to this repository with contents, pull requests and issues set to read and write. Tags made
  with the default `GITHUB_TOKEN` start no other workflow, so without it the tag publishes nothing and
  the release PR starts no checks (close and reopen it to start them; push the tag by hand to publish).
  Never merge past missing checks. The token's owner must be listed in `trusted-actors` in
  `release-wheel.yml`, or the job falls back to a GitHub-hosted runner.
- A tag ruleset restricting who can create `v*.*.*` tags (recommended). The workflow already refuses a
  tag whose commit is not on `main`, but anyone with write access can still publish the current `main`
  head, or an older commit of it, by pushing such a tag, because the publish secrets are available to the
  tag run. Restrict the pattern to the owner and the release token.
- Settings, Actions, General: allow GitHub Actions to create and approve pull requests.
- Branch protection: require `ci-ok` and `title / title`.

An agent never sets a secret, a variable or a repository setting.
