# Authentication hardening contract

## Trust boundary

`RequestSecurityFilter` is not a JWT verifier. It consumes a `JsonWebToken` and `SecurityIdentity` populated by Quarkus OIDC. Every consuming application must configure a trusted OIDC/JWT provider and enforce signature, issuer, audience, expiration and not-before validation before protected resources execute.

The adapter then validates the identity claims it uses:

- `sub` must be present and non-blank.
- The configured user-id and active-tenant claims, when present, must be valid UUID values.
- The configured tenant-membership claim, when present, must be a collection containing only valid UUID values.
- Malformed values fail closed with a generic 401 response; they are never silently treated as missing.
- Tenant selection still passes through `TenantGuard`; a client-supplied tenant header is not an authentication credential.

## Consumer configuration checklist

1. Configure an explicit OIDC `auth-server-url` / issuer and client or service audience appropriate to the deployment.
2. Require authentication on every protected route. Do not assume registering the adapter alone protects endpoints.
3. Configure the issuer's user-id, active-tenant and tenant-membership claim names to match the token contract.
4. Set `numou.security.trust-forwarded-for=true` only behind a trusted proxy that overwrites inbound forwarding headers.
5. Ensure logs and telemetry never include raw tokens, passwords, authorization headers or session cookies.

## Scope and follow-up

Identity owns credential records and password hashing. Security consumes verified authentication results and enforces request policy; it must not create a parallel credential database. Subsequent M1 work should add credential-verifier contracts, migration-safe password-hash upgrades, session lifecycle and MFA/federation policy without taking ownership of Identity's user records.
