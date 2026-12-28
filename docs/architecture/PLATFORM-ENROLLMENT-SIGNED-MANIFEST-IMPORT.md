# Signed platform enrollment manifest import

## Security model

Platform-principal enrollment is a controlled offline bootstrap operation. The importer is not an HTTP endpoint, tenant API, or self-service registration flow.

A manifest is a typed, versioned payload plus a detached Ed25519 signature. The signature covers deterministic canonical bytes with the domain separator `NUMOU-PLATFORM-ENROLLMENT-MANIFEST-V1`. Canonicalization includes schema version, key ID, target environment, nonce, full-precision timestamps, evidence reference and every enrollment field in required deterministic order.

The import path:
1. Resolve the manifest key ID from the deployment-owned `PlatformEnrollmentManifestTrustPort`. Public keys are never accepted from the manifest.
2. Verify Ed25519 signature, exact target environment, issued-at clock skew and expiry. The maximum manifest validity is seven days.
3. Calculate SHA-256 over the canonical signed payload.
4. Persist the manifest ledger row and all enrollment rows in one PostgreSQL transaction.
5. For every enrollment, persist PENDING state, sequence-1 REGISTERED event, audit evidence and outbox event in that same transaction.
6. Commit only when every row succeeds.

An enrollment is always imported as PENDING. A signed manifest cannot silently activate a principal or grant access.

## Payload constraints

- Schema version: 1.
- Signatures: detached Ed25519, exactly 64 bytes.
- Signer: deployment-pinned key ID resolved by a trusted key provider.
- Environment: exact configured environment match.
- Nonce: unique per environment; replay key is `environment:nonce`.
- Maximum 500 enrollment entries.
- Enrollment entries must be sorted by enrollment UUID; enrollment and principal IDs must be unique within the manifest.
- Issuer/subject pair must be unique within the manifest; subject is case-sensitive and never normalized.
- Audiences must be unique, nonblank and sorted.
- Timestamps are encoded as epoch seconds plus nanoseconds to avoid sub-millisecond signature ambiguity.

## Replay and transaction semantics

- Same environment + nonce + same SHA-256: return `IDENTICAL_REPLAY` without new writes.
- Same environment + nonce + different SHA-256: reject.
- Reuse of a digest under another nonce: reject through the global digest uniqueness constraint.
- Existing issuer/subject or principal ID collision: reject and roll back the entire manifest.
- Failure in enrollment, lifecycle event, audit or outbox persistence: roll back the manifest ledger and every preceding row.

The manifest import ledger is immutable. Imported count is written at insert time; no post-import update is required.

## Operational trust requirements

The implementation supplies a trust SPI, not a production trust store. Deployment must:
- pin Ed25519 public keys outside the application database and outside the manifest itself;
- scope keys to permitted environments and validity windows;
- rotate keys with explicit overlap and revocation policy;
- protect the private signing key in an offline/HSM-backed process;
- invoke the importer from a controlled deployment job with operator authorization and immutable job logs;
- provision separate least-privilege database roles for registry lookup and bootstrap import;
- prevent tenant workloads from writing global enrollment, audit, manifest or outbox tables.

No private key, bearer token, JWT, secret or credential material is stored in the manifest or registry.

## Not yet provided

- Concrete trust-store implementation and signer key provisioning/rotation.
- A CLI/job that parses a wire format and invokes the typed importer.
- Database role/grant provisioning and deployment integration.
- Two-person request/approval workflow for lifecycle activation, suspension and revocation.
- Dedicated token validation adapter that resolves an ACTIVE enrollment and creates scoped `VerifiedPlatformPrincipalContext`.
- End-to-end authorization proof: active enrollment alone must still deny without an exact active PlatformGrant.

Until those gates are implemented, the platform principal context remains absent by default and all platform authorization remains fail-closed.
