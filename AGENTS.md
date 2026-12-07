# AGENTS.md

Parent repo: `datacrew-space/app-baseline`. Read its [`AGENTS.md`](https://github.com/datacrew-space/app-baseline/blob/main/AGENTS.md)
before setting up or changing CI, CI agents or tickets.

crew-auth verifies datacrew `dc_` JWTs and RFC 9068 access tokens. Users and examples are in
[README.md](README.md); this file is for coding agents working in the repository.

## Map

- `src/crew_auth/verify.py`: `Verifier` and `verify_datacrew_token`.
- `src/crew_auth/issuers.py`: `IssuerConfig` and `datacrew_issuer`.
- `src/crew_auth/jwks.py`, `active_jti.py`: key-set and active-`jti` caches, plus the module-level
  names the README lists as supported (some start with an underscore; they are API).
- `src/crew_auth/constants.py`: every wire-level value, in one place.
- `src/crew_auth/__init__.py`: the public names, each re-exported with `X as X`.
- `tests/`: one file per area. `test_public_api.py` checks the exports, `test_release_config.py` checks
  that the version files agree.
- `docs/releasing.md`: how releases work and what only the owner can set.

## Invariants

- Verification fails closed: when in doubt, refuse the token.
- Wire names never change: issuer, `dc_` prefix, `at+jwt`, key-set and active-`jti` URLs, claim names.
- The underscore names in the README table (`_doc`, `_fetched_at`, `_fetch_jwks`, `_active_jti`,
  `_fetch_active_jti`, `_reset_cache_for_tests`) are supported API. Do not rename or remove them.
- Python floor is 3.13.
- `ruff-base.toml` is a byte-identical copy of the shared file. Do not edit it. Repository rules go in
  `ruff.toml`; its grandfathered table may only shrink.
- Do not edit the version by hand. release-please bumps `pyproject.toml` and `uv.lock` together with
  `.release-please-manifest.json`; `tests/test_release_config.py` fails if they differ.
- Raise specific exceptions. No function-local imports.
- Pin every `uses:` and `tooling-ref` of `ci-workflows` to one commit, and bump them together.

## Commands

```
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv lock --check
uvx pre-commit run --all-files
```

## Secrets in tests and docs

- Throwaway key pairs and `example.com` addresses only. Never paste a real token, key or personal
  detail into a test, a doc or a commit message.
- If a real secret ever appears in output, say so, and do not copy it into a file.

## Releases

Release-please opens a release PR from Conventional Commits on `main`; merging it tags and creates a
GitHub release. Pushing the tag also runs `release-wheel.yml`, which publishes the wheel to the gated
private package index (owner ruling, 2026-12-03). See [docs/releasing.md](docs/releasing.md). Commit and PR
titles use `feat`, `fix`, `docs`, `chore`, `ci`, `test`, `refactor`, `perf`, `build`, `style` or
`revert`; a hook checks commits and `pr-title.yml` checks the PR title.

## Do not

- Skip hooks (`--no-verify`) or edit `ruff-base.toml`.
- Publish anywhere but `private/crew-auth/` (the gated index), or add a self-hosted runner for pull request
  jobs: pull requests from forks must never reach one.
- Set repository secrets, variables or settings. The owner does that; see `docs/releasing.md`.
- Change library behaviour in a docs or CI change. Report a bug instead.
- Add `pull_request_target` to any workflow.
