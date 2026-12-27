# Opaque Capability Credentials

## Ownership and use cases

This capability issues opaque bearer credentials for narrowly scoped operations such as public survey respondent sessions, password-reset flows, upload grants and time-limited delegated actions. It is not a replacement for authenticated user/service principals, OAuth/OIDC access tokens, password credentials or Vault secrets.

A capability credential is a delegated grant, not a tenant membership or general-purpose principal. The consuming capability remains responsible for checking its domain state (for Survey, the parent distribution link, publication version, grant scopes, quota and session state).

## Token and persistence model

- The public token form is `<credential-id>.<secret>`; the UUID reference is an index, not a secret.
- The secret is exactly 32 bytes from a CSPRNG, encoded as unpadded base64url (43 characters).
- Return the bearer token once. The caller must deliver it over a protected channel and must never log or persist it in application records, events, analytics or URLs.
- Persist only the credential ID, tenant ID, resource type/ID, namespaced purpose, 32-byte keyed digest, digest-key version, issue/expiry timestamps and optional revocation timestamp.
- The digest is HMAC-SHA-256 (or stronger) using a managed key. Bind the digest input to the credential ID, tenant, purpose, resource type and resource ID as well as the secret. Use an unambiguous, versioned canonical encoding; do not concatenate ambiguous user strings without length-prefixing or a canonical serializer.
- Never store the raw token, raw secret, or HMAC key. Do not use password KDFs for random high-entropy tokens.

## Resolution and revocation

1. Parse the bounded token shape and extract the opaque credential ID and secret.
2. Fetch metadata by both trusted tenant ID and credential ID.
3. Require exact expected tenant/resource/purpose binding, active status and unexpired lifetime.
4. Recompute the digest using the row's stored key version and compare in constant time.
5. Perform a final repository `confirmUsable` operation that serializes with revoke. This is the resolution linearization point: a resolve linearized before revoke may complete; after revoke commits, later resolves must fail.
6. Return only the opaque reference and validated metadata, never the bearer secret.

Invalid, expired, revoked, unknown, wrong-purpose, wrong-resource and wrong-tenant tokens produce the same public failure. Internal diagnostics must not reveal which check failed.

Revocation is tenant-scoped and idempotent. The repository must serialize it with `confirmUsable`; PostgreSQL implementations should lock the same row and use a consistent lock order. The outbox stores only the opaque credential reference and purpose, never the presented token.

## Key rotation

Each record stores the digest key version used at issuance. Resolution recomputes with that exact retained key version. New credentials use the active version. Retain old verification keys until every credential issued under them has expired or been revoked, then retire them through the managed key provider's rotation process. Never silently fall back to an unversioned key or accept a digest produced by an unknown key.

## Current milestone status

M2.17 introduces the domain, SPI and application modules and their contracts. The application service enforces bounded token syntax, one-time token return, purpose/resource binding, expiry policy, digest verification, constant-time comparison, and a final atomic lifecycle check.

Not yet implemented in this milestone:
- CSPRNG and managed HMAC key-provider adapters.
- PostgreSQL repository, schema migration, tenant-scoped constraints and transactional row-lock semantics.
- Quarkus CDI/runtime wiring and metrics.
- Integration tests against PostgreSQL, key rotation infrastructure and clean-room published-artifact verification.
- Survey's concrete `CredentialMaterialPort` adapter.

Therefore these contracts are not yet a production-ready credential provider. Do not enable Survey respondent endpoints or any other capability-credential consumer until the adapters and integration tests are complete.

## Implementation reconciliation notice

The current repository contains both the older `security-domain/security-spi` capability credential API and the newer dedicated `security-capability-credential-*` modules. The existing PostgreSQL adapter still implements the older API; the dedicated application service has no PostgreSQL adapter. The models are not yet consolidated. See [M2.18 implementation reconciliation audit](M2.18-CAPABILITY-CREDENTIAL-IMPLEMENTATION-RECONCILIATION.md) before extending either path. In particular, neither current path provides atomic single-use consumption suitable for principal-subject binding.
