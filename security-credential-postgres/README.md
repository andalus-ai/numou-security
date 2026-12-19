# PostgreSQL capability credential adapter

This adapter implements the Security-owned `CapabilityCredentialPort` using PostgreSQL and the host Hibernate Reactive session.

- Raw bearer secrets are generated with 32 random bytes and returned once.
- Only HMAC-SHA-256 digests and key versions are persisted.
- `CapabilityCredentialKeyProvider` supplies the active key and bounded verification key set from deployment-managed key material.
- Resolve is tenant-, purpose-, resource-, status- and expiry-scoped.
- Revoke is idempotent and locks the credential row before changing lifecycle state.

The key provider must return defensive copies of keys. Keep prior verification keys only for the maximum lifetime of credentials issued under those versions, then retire them. Configure the provider as a required CDI bean; do not supply an insecure default or development key.

Migration V203 is located under `db/migration/security-credentials` and must be included in the host application's reviewed migration locations. Do not expose raw bearer credentials in logs, telemetry, URLs or persistence.

This first adapter increment does not yet establish cross-node resolve/revoke linearization or production key rotation operations. Concurrency and key-rotation integration tests are required before production enablement.
