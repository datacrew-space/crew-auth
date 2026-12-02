# Contributing

Thanks for helping. This is a security-sensitive library, so changes are reviewed carefully and small
pull requests are easiest to review.

## Set up

You need Python 3.13 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

Install the git hooks once per clone: `uvx pre-commit install --hook-type pre-commit --hook-type commit-msg`.

## Rules

- Add a test for every change. A bug fix starts with a failing test that reproduces it.
- Verification must fail closed: when in doubt, refuse the token.
- Wire-level names are a compatibility contract with the token issuer and must not change: the issuer
  value, the `dc_` token prefix, the `at+jwt` type, the key-set and manifest URLs and the claim names.
  The underscore-prefixed module names listed in the README are supported API.
- `ruff-base.toml` is a copy of a shared file; do not edit it. Add repository rules to `ruff.toml`.
- Use a Conventional Commits title for your pull request (`fix: ...`, `feat: ...`).
- Pull requests from forks run tests on GitHub-hosted runners only and have no access to secrets.
- Never put real tokens, keys or personal data in tests. Use throwaway key pairs and `example.com`
  addresses.

## Security issues

Report them privately; see [SECURITY.md](SECURITY.md).
