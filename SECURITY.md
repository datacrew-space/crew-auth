# Security policy

crew-auth verifies authentication tokens, so a flaw in it can let a bad token through.

## Reporting a vulnerability

Do not open a public issue or pull request for a suspected vulnerability. Report it privately through
GitHub's "Report a vulnerability" button on this repository's Security tab (private vulnerability
reporting). Include the crew-auth version, a description of the problem and, if you can, a minimal
token or test case that shows it. Never include a real credential: use a throwaway key pair.

We aim to acknowledge a report within a few working days and to tell you what we decide.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: token verification (signature, `iss`, `aud`, `exp`, scope, `jti` revocation, `user_id`
handling), key-set and manifest caching, and fail-closed behaviour. Out of scope: weaknesses in the
issuer's minting service, or in how an application uses the verified claims.
