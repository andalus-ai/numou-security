# Numou Security — Agent Guidance

## Capability ownership
- Security owns credential policy and verification, authentication enforcement, MFA, sessions, authorization, security audit and Vault.
- Identity owns canonical identity subjects and profile data. Never create duplicate person/user identity records here.
- Core/Tenancy owns tenant lifecycle, membership and verified tenant context contracts.
- Business modules own business resource semantics and consume Security policy contracts.
- Tenant membership is not an implicit application role.

## Credential safety
- Never persist or log raw passwords, encoded password hashes, bearer tokens, session identifiers or MFA secrets in application logs.
- Password hashes are opaque values. Use adaptive password hashing, safe verification and rehash-on-success for outdated parameters.
- Preserve legacy hash compatibility during migration; never assume all existing hashes use one algorithm or parameter set.
- Do not bulk-rehash without the user's password or force resets as a migration shortcut.
- Keep credential persistence behind Security-owned ports and ensure replacement is atomic and auditable.

## Architecture
- Keep domain and SPI contracts framework-independent.
- Keep crypto implementations and persistence in adapters.
- Do not introduce dependencies from Security into Identity.
- Keep tenant context verified and fail closed on malformed identity claims.
- Add tests for malformed, missing, legacy and upgrade-required credentials.

## Verification
- Read module POMs and relevant contracts before editing.
- Run narrow tests then the Maven reactor when dependencies are available.
- Report only observed build/CI outcomes; never claim unrun checks passed.
