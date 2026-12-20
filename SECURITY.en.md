[한국어](SECURITY.md) | **English**

# Security Policy

## Supported versions

Security fixes go into `main` and the latest release. Older releases are not patched separately, so update to the latest release.

## Reporting a vulnerability

Do not open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/KonnaCoffe/sumunjang/security/advisories/new) and include:

- The affected version or commit
- How to reproduce it (for example the request sent, the client or engine used, and the relevant part of the server configuration, without secrets)
- The expected impact (for example reaching a target the policy should block, signing in without MFA, or reading another user's session or vault)

The most sensitive areas of Sumunjang are SSO (PKCE, `redirect_uri` and origin checks, tokens and session cookies), policy computation (deny by default),
mesh control and relay, the forwarding rules on exit nodes, the client's privileged service `mesh-agent` and its IPC, and self-update signing.

We reply within a week. When the fix is released, we credit the reporter in the security advisory unless they prefer not to be named.
