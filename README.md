# crew-auth

Verification for datacrew `dc_` JWTs and RFC 9068 access tokens, in one small
library: JWKS signature, `iss`, `aud`, `exp` and scope checks, plus an
active-`jti` revocation check for `dc_` credentials. It can also verify tokens
from other issuers you configure.

- Python 3.13 or newer. Dependencies: `pyjwt[crypto]` and `httpx`.
- Framework-agnostic and synchronous. From an async handler, call it with
  `asyncio.to_thread`.
- Import name: `crew_auth`. Distribution name: `crew-auth`.

## Install

This repository is public, so you can install from source without a token:

```
uv pip install "crew-auth @ git+https://github.com/datacrew-space/crew-auth"
```

Pin a tag or commit (`...crew-auth@<ref>`) for reproducible builds. The gated index below is for datacrew
deployments that already hold an entitlement; outside users do not need it.

### From the gated private index

Builds are served from the gated private index at datacrew.space. Downloading needs a `dc_` token whose
subject holds the `packages-private` entitlement (or a site admin). Keep the token in the environment, never
in a committed file.

```
uv pip install crew-auth --index "https://__token__:${DC_TOKEN}@datacrew.space/packages/private/"
```

The `__token__:${DC_TOKEN}@` URL form puts the token in the command line, so it can end up in shell history,
process listings and CI logs. Prefer the `UV_INDEX_*` environment variables below where you can.

`--index` (not `--index-url`) keeps PyPI for dependencies, because the private index does not proxy it. Do not
use `--extra-index-url`: it invites dependency confusion.

or with uv in `pyproject.toml` (an explicit index serves this package only):

```toml
[[tool.uv.index]]
name = "datacrew-private"
url = "https://datacrew.space/packages/private/"
explicit = true

[tool.uv.sources]
crew-auth = { index = "datacrew-private" }
```

Credentials for that index: `UV_INDEX_DATACREW_PRIVATE_USERNAME=__token__` and
`UV_INDEX_DATACREW_PRIVATE_PASSWORD` set to the `dc_` token (it needs the `packages-private` entitlement).

This package replaces `dc-auth` (import `dc_auth`, now retired). Change the import to `crew_auth`. Wire formats
(issuer, token prefix, JWKS and manifest URLs, claim names) are unchanged, so
tokens verify exactly as before.

## Usage

```python
from crew_auth import (
    verify_datacrew_token,
    TokenInvalidError,
    TrustStoreUnavailableError,
)

try:
    claims = verify_datacrew_token(
        token,  # raw "dc_<jwt>" wire-format string
        audience="https://api.example.com",
        required_scope="mcp",  # str, iterable of str, or None for "no requirement"
    )
except TokenInvalidError:
    ...  # the token itself is bad — treat as an ordinary 401
except TrustStoreUnavailableError:
    ...  # JWKS or active-jti manifest unreachable and never cached — 503-shaped

claims.email   # str
claims.sub     # str
claims.scope   # list[str]
claims.jti     # str
claims.exp     # int | None — None for no-expiry service tokens
```

`verify_datacrew_token()` is the package's single public entry point. It is
**framework-agnostic** — no web-framework dependency lives here. Wrap this call
in your own dependency or middleware, offloading it with `asyncio.to_thread`
from an async handler.

## Delegated tokens (mdrag `dcd_`)

`DelegatedTokenClient` gets, refreshes and checks a delegated `dcd_` token from mdrag. It is sync, has a
deadline on every call (`timeout`, default 5 s), and raises a named `DelegatedTokenError` subclass for each
refusal. The token is a `DelegatedToken` whose `repr` is redacted; read it with `reveal()`.

```python
from crew_auth import DelegatedTokenClient

with DelegatedTokenClient("https://mdrag.example.com", app_credential) as client:
    token = client.exchange(user_dc_token, actor="agent-1", agent_run_id="run-1")
    who = client.whoami(token)  # AnonymousCallerError for the anonymous record, never a user
    token = client.refresh(token)  # DelegatedTokenRefreshExpiredError once the window has closed
```

## Trusting other issuers (multi-issuer)

`verify_datacrew_token()` verifies against one built-in entry: datacrew.space.
To trust a configured set of issuers instead, build a `Verifier`:

```python
from crew_auth import IssuerConfig, Verifier

verifier = Verifier([
    IssuerConfig(
        issuer="https://auth.example.com",            # exact `iss` value
        jwks_url="https://auth.example.com/.well-known/jwks.json",
        audience="https://blog.example.com",          # str or tuple of str
        active_jti_url=None,                          # optional, see below
    ),
])
claims = verifier.verify(token, required_scope="read")
claims.issuer, claims.user_id, claims.email_verified
```

To trust datacrew.space next to another issuer, use `datacrew_issuer()` instead
of copying its URLs. It returns the built-in entry (issuer, JWKS URL, active-`jti`
manifest, and its email-in-`sub` setting) for your audience, and refuses an empty
audience:

```python
from crew_auth import IssuerConfig, Verifier, datacrew_issuer

verifier = Verifier([
    datacrew_issuer(audience="https://blog.example.com"),
    IssuerConfig(issuer="https://auth.example.com", jwks_url="https://auth.example.com/.well-known/jwks.json",
                 audience="https://blog.example.com"),
])
```

How it works:

- The token's `iss` is read unverified, **only** to choose the entry. Keys,
  audience and manifest then come from that entry alone, and the signature,
  `iss`, `aud` and `exp` are verified against it. A `kid` is looked up only in
  the named issuer's key set, never across issuers; an `iss` that is not in the
  set is refused (`reason="untrusted_issuer"`) before any network call.
- The entry takes a **JWKS URL**. OIDC discovery is not performed.
- JWKS and active-`jti` caches are **per issuer**, each with
  stale-while-revalidate and fail-closed cold-cache behaviour. One issuer being
  down does not affect another.
- `active_jti_url` is optional. With it, `dc_` credentials from that issuer are
  accepted and checked against its manifest, exactly as for datacrew.space.
  Without it, access tokens verify with no manifest fetch, and a `dc_`
  credential from that issuer is refused (`reason="credential_not_accepted"`),
  so revocation for agents and API keys cannot be configured away. Access
  tokens never consult a manifest, for any issuer.
- `VerifiedClaims` carries `issuer`, `user_id` and `email_verified`.
  `user_id` is the access token's `sub` (except as described next). A `sub` that is blank, equals the
  `email` claim, or contains `@` is refused (`reason="missing_user_id"`),
  because an email address is not an immutable id. For a `dc_` credential,
  `user_id` is `sub`, falling back to the `email` claim when `sub` is absent. `email_verified` is `True`
  only when the token carries a literal `email_verified: true`.
- **`user_id` for datacrew.space (0.4.0, behaviour change).** On entries with
  `user_id_claim=True` (the built-in `DATACREW_ISSUER`, and so
  `datacrew_issuer()`), a valid `user_id` claim becomes `claims.user_id`, for
  access tokens and `dc_` credentials. `claims.sub` stays the raw subject (an
  email today), so a consumer migrating stored keys can read both.
  - A claim that is blank, padded, not a string, or an email (including a
    fullwidth `@`, or equal to the `email` claim) is refused with
    `reason="invalid_user_id"`. A JSON `null` counts as absent.
  - If `sub` is not an email and differs from the claim, the token is refused
    the same way. An email `sub` beside the claim is the normal datacrew shape.
  - Without the claim, a datacrew token keeps verifying, with no planned
    cut-off; `user_id` is `sub` as before. Resolve its owner's id by lookup;
    crew-auth makes no lookup call.
  - `claims.user_id_immutable` (default `False`, last field) is `True` only
    when the id is known to be immutable: it came from a valid claim; or the
    entry has `user_id_claim`, there is no claim and an access token's `sub` is
    not an email (datacrew mints that only for OIDC code-flow tokens, where
    `sub` is the `user_id`); or an access token from an entry without
    `allow_email_subject`. `dc_` credentials without the claim, an email `sub`,
    and entries with only `allow_email_subject` are `False`.
  - `user_id_claim` is off by default and independent of `allow_email_subject`:
    other entries, including custom ones with `allow_email_subject=True`, ignore
    a `user_id` claim. `user_id` is not namespaced by issuer, so key on
    `(issuer, user_id)`.
- `allow_email_subject=True` on an entry waives the email-as-`sub` refusal.
  The built-in datacrew.space entry sets it, because today's datacrew.space
  access tokens carry the email in `sub`. Leave it off for any other issuer.
- A `Verifier` needs at least one entry, no duplicate `issuer`, and an
  non-empty `audience` on each (the exported `DATACREW_ISSUER` has none, so pass
  your own entry); otherwise `IssuerConfigurationError` is raised at
  construction.

## Credential store

`crew_auth.credentials` reads a credential at the moment it is needed, from a store chosen by config. It is
read-only: there is no `put`, and `CredentialStores.put` raises `CredentialStoreReadOnlyError`. Nothing is
cached (only the Infisical access token is held until it nears expiry), and there is no fallback to another
store, an environment variable or a file.

```python
from crew_auth.credentials import CredentialRef, CredentialStores, get_sync

config = {  # the parsed `credentials` section of your config.yaml; all of it is non-secret
    "stores": {
        "default": {
            "plugin": "infisical",
            "settings": {
                "api_url": "https://infisical.example.com",
                "environment": "prod",
                "project_slug": "my-project",  # or project_id; exactly one
            },
            "allowed_prefixes": ["/my-app/"],
        }
    }
}
stores = CredentialStores.from_config(config)  # raises CredentialStoreConfigError on bad config
ref = CredentialRef(store="default", path="/my-app/slack", key="BOT_TOKEN")
token = await stores.get(ref)  # SecretValue: str() and repr() print [REDACTED]
token.reveal()  # the only way to read the value
await stores.exists(ref)  # True or False, never the value
get_sync(stores, ref)  # for boot scripts; raises RuntimeError inside a running event loop
```

- `allowed_prefixes` is checked before any plugin is called. A path outside it, or with an empty, `.` or
  `..` segment, raises `CredentialPathNotAllowedError`.
- Errors, all under `CredentialError`: `CredentialNotFoundError`, `CredentialAccessDeniedError` (a 403 means
  the caller cannot see the credential, not that it is absent), `CredentialStoreUnavailableError` (timeout,
  network error, 5xx), `CredentialPathNotAllowedError`, `CredentialStoreReadOnlyError` and
  `CredentialStoreConfigError`.
- Plugins: `infisical` (universal-auth machine identity from `INFISICAL_CLIENT_ID` and
  `INFISICAL_CLIENT_SECRET`, the only values read from the environment; `timeout_seconds` defaults to 10) and
  `memory` (settings `{"values": {"/path": {"KEY": "value"}}}`, for tests). Add your own with
  `register_plugin(name, factory)` or the entry-point group `crew_auth.credential_stores`.
- The live Infisical test is skipped unless `CREW_AUTH_LIVE_INFISICAL=1` (see `tests/credentials/`).

## What it verifies

In order:

1. Wire format: `dc_` prefix required; legacy opaque `dc_<64hex>` tokens
   (no JWT segments) are rejected without ever touching the network.
2. RS256 signature against a JWKS key matching the token's `kid` (one forced
   JWKS refresh on a `kid` miss).
3. `iss == "https://datacrew.space"` (for `verify_datacrew_token`); `aud`
   intersects the caller-supplied `audience`.
4. `exp`, if present, must not be expired (60s leeway). Tokens that omit
   `exp` entirely — no-expiry service (machine-to-machine) tokens — skip
   this check.
5. `scope` must include every scope in `required_scope`.
6. `jti` must be present and a member of the active-`jti` manifest published
   by the issuer. A
   `jti` absent from (or unknown to) that manifest is rejected — fail
   closed, same as a bad signature.

## Two-cache design

Two independently-cacheable trust stores, each in-process, thread-safe, and
**stale-while-revalidate**:

| Store | TTL | Source | Fail-closed behavior when never cached |
|---|---|---|---|
| JWKS (`crew_auth.jwks`), one per issuer | 1h | `.well-known/jwks.json` | raises `TrustStoreUnavailableError` |
| Active-`jti` manifest (`crew_auth.active_jti`), one per issuer that configures one | 5min | `.well-known/dc-active-jti.json` | raises `TrustStoreUnavailableError` |

Both are stale-while-revalidate: a refresh failure
while a cached copy already exists serves that stale copy (with the caller
none the wiser beyond a slightly-stale keyset/revocation list). The
active-`jti` manifest gets a shorter TTL than JWKS (5min vs 1h) because
revocation needs to propagate fast — matching the `Cache-Control:
max-age=300` the manifest endpoint itself is served with, versus JWKS's
`max-age=3600`.

One behavior is deliberately strict: if the
active-`jti` manifest has **never** been successfully fetched (cold start,
no cache to fall back on), verification hard-fails rather than defaulting to
"no data to check against, so accept." Silently treating "we don't know
what's revoked yet" as "nothing is revoked" would defeat the point of the
check. JWKS has the same cold-cache failure mode — same shape, same reasoning.

## Supported module-level names

`verify_datacrew_token` uses a built-in datacrew.space entry whose caches live
at module level. These names are supported (consumers and contract checks depend on them), so
they will not be removed in a patch or minor release:

| Module | Names |
| --- | --- |
| `crew_auth.jwks` | `JWKS_URL`, `JWKS_CACHE_TTL_SECONDS`, `_doc`, `_fetched_at`, `_fetch_jwks`, `get_jwks(force=)`, `_reset_cache_for_tests()` |
| `crew_auth.active_jti` | `ACTIVE_JTI_URL`, `ACTIVE_JTI_CACHE_TTL_SECONDS`, `_active_jti`, `_fetched_at`, `_fetch_active_jti`, `get_active_jti(force=)`, `_reset_cache_for_tests()` |

They are read at call time: reassigning a URL, monkeypatching a `_fetch_*`
function or seeding `_doc` / `_active_jti` takes effect on the next verify.
A `Verifier` you build yourself keeps its own caches and ignores all of them.

Not supported: `get_jwks`, `get_active_jti` and `_key_for` are no longer
re-exported from `crew_auth.verify` (patch the `_fetch_*` functions above), and
replacing `jwks._lock` / `active_jti._lock` has no effect. Any exception from a
patched `_fetch_*` is treated as a failed refresh, as in 0.2.0 (stale copy
served, or `TrustStoreUnavailableError` when cold).

## Exceptions

- `DatacrewAuthError` — base class; carries a short machine-readable
  `.reason` string.
- `TokenInvalidError` — the token itself is bad (format, signature, claims,
  scope, or revoked/unknown `jti`). Treat like any other auth failure.
- `TrustStoreUnavailableError` — JWKS or active-jti manifest unreachable and
  never cached. A service-side fault, not evidence of a bad token; callers
  may want to map this to a distinct status (e.g. 503) rather than folding
  it into ordinary 401s.

## Constants

`JWT_ISSUER`, `JWKS_URL`, `ACTIVE_JTI_URL`, and friends (the default datacrew.space
entry's values; the verification path itself reads only configuration) live in
`crew_auth/constants.py` as named constants, not scattered magic strings, so a
contract check against an issuer's mint side has one obvious place to look.

## Testing

```bash
uv sync
uv run pytest
```

Tests generate throwaway local RS256 keypairs and replace the HTTP boundary
(`httpx.get`, or the caches' `fetch`) — no real network call and no credentials.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). To contribute, see
[CONTRIBUTING.md](CONTRIBUTING.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).
