# Opaque Capability Credentials

## Purpose

Capability credentials are short-lived bearer secrets that grant a narrowly scoped operation without creating a tenant membership or general user principal. Examples include survey respondent grants, invitation links and one-time workflow capabilities.

This contract is separate from password credentials and Vault secrets:

- Password credentials authenticate a user or service principal.
- Vault secrets are recoverable values encrypted for authorized reveal.
- Capability credentials are non-recoverable bearer secrets; Security stores only a keyed digest.

## Contract

The domain types and `CapabilityCredentialPort` define the shared boundary:

- `CapabilityCredentialBinding` binds a credential to tenant, purpose, resource type, resource id and expiry.
- `CapabilityCredentialReference` is an internal opaque identifier and is never accepted as proof of possession.
- `IssuedCapabilityCredential` returns the raw secret once, defensively copies it and redacts it from `toString()`.
- `issue` must use a CSPRNG with at least 256 bits of entropy.
- `resolve` must verify digest, tenant, purpose, resource type, resource id, active state and expiry as one security decision.
- `revoke` is idempotent and scoped by tenant, purpose and reference.

The raw secret is a minimum of 43 characters to accommodate an unpadded base64url encoding of 32 random bytes. The caller must clear mutable secret arrays after delivery or resolution.

## Persistence and cryptography requirements

A production adapter must:

1. Generate 32 or more random bytes using the platform CSPRNG.
2. Encode the secret using an unambiguous URL-safe representation.
3. Persist only a keyed HMAC digest, never a plain hash or reversible ciphertext.
4. Store a digest key version and support a bounded overlap during key rotation.
5. Enforce unique digest identity and tenant/purpose/resource binding.
6. Make resolve-versus-revoke race-safe; a credential revoked before the resolution linearization point must not resolve.
7. Apply expiry and revocation checks in the same authoritative persistence operation.
8. Make revocation idempotent and safe across retries.
9. Avoid logging raw secrets, presented credentials, digests or full credential-bearing URLs.
10. Apply rate limits and abuse controls at the edge and credential resolution boundary.

Key material must come from the deployment's managed secret/key provider. Do not reuse Vault's recoverable-secret storage as the bearer-token lookup table.

## Integration guidance

Consuming capabilities must create bindings from trusted server-side state. A client may present a bearer secret but must not choose or override its tenant, purpose, resource or expiry. The consumer should persist only the returned reference.

For Numou Survey, the intended mapping is:

- purpose: `SURVEY_RESPONDENT_GRANT` or `SURVEY_DISTRIBUTION_LINK`;
- resource type: `SURVEY_RESPONDENT_GRANT` or `SURVEY_DISTRIBUTION_LINK`;
- resource id: the persisted grant/link identifier;
- tenant: the tenant loaded from the persisted grant/link;
- expiry: no later than the grant/link expiry.

Survey's existing `CredentialMaterialPort` remains an application-specific adapter boundary until a concrete Security adapter is implemented and wired. No Survey runtime should claim shared credential issuance or revocation is active merely because this SPI exists.

## Delivery sequence

1. Domain and SPI contract (this change).
2. PostgreSQL keyed-digest adapter, key-version rotation and concurrency tests.
3. Quarkus/CDI wiring and rate-limit integration.
4. Survey adapter implementing its `CredentialMaterialPort` using this shared port.
5. Cross-repository integration tests for issuance, resolution, expiry, parent revocation and retry-safe revocation.
