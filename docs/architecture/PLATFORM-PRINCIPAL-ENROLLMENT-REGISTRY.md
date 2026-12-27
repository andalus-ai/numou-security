# Platform principal enrollment registry

## Purpose and boundary

The Security-owned global enrollment registry binds one exact external identity (`issuer`, `subject`) to one persisted Security `PrincipalId`. It is an authentication eligibility allowlist, not an authorization grant and not a tenant membership.

The registry is separate from:
- Identity's canonical Person/Organization subjects and legacy application user IDs;
- tenant-scoped workload registrations;
- the global platform grant store.

The HUMAN-only request filter remains unchanged. No token claim, group, role, tenant absence, or caller-supplied principal ID can create platform identity.

## Domain contract

`PlatformPrincipalEnrollment` contains:
- immutable enrollment and Security principal identifiers;
- exact issuer and case-sensitive subject strings;
- explicitly allowed audiences;
- required authentication-strength policy reference;
- lifecycle status, effective/expiry window and optimistic version;
- non-secret evidence reference.

Issuer/subject normalization is intentionally not performed in the domain or PostgreSQL adapter. A deployment may apply an issuer-specific canonicalization policy before the exact values enter the registry; it must never lowercase an OIDC subject by default.

The SPI currently exposes read-only exact lookup. It is deliberately not an enrollment mutation API. The trusted authentication adapter must validate cryptographic signature, issuer, audience, token type, time claims, authorized client and authentication strength before calling this lookup. It must then require ACTIVE status and the effective window, and construct the platform context using the database-resolved PrincipalId.

## Persistence

Migration `V207__security_platform_principal_enrollments.sql` creates global tables without tenant IDs or tenant RLS:
- `security_platform_principal_enrollment`: unique issuer/subject and principal bindings, immutable policy fields, controlled lifecycle transition and no physical deletion;
- `security_platform_principal_enrollment_event`: append-only lifecycle evidence;
- `security_platform_enrollment_manifest_import`: manifest digest and idempotency ledger for the future offline importer;
- `security_platform_principal_enrollment_outbox`: transactional event publication records.

The module's PostgreSQL repository is read-only and executes blocking JDBC work on Mutiny's worker pool. Tenant application roles must not receive direct table privileges. Production deployment must provision distinct least-privilege read and bootstrap-import database roles.

## Bootstrap and lifecycle status

The migration provides storage for a signed, versioned, environment-bound manifest import and its replay keys. It does not yet implement signature verification, trusted signer configuration, importer command, transaction orchestration, lifecycle event/outbox writes, or database-role provisioning. No runtime endpoint can enroll or activate a principal in this change.

Until the importer and dedicated platform authentication adapter are implemented and tested, `CurrentPlatformPrincipalContextPort` must remain empty by default and platform authorization must deny.

## Next gates

1. Implement offline signed-manifest verification with pinned signer trust, environment binding, digest and replay protection.
2. Import enrollment + initial REGISTERED event + audit + outbox atomically; exact replay is a no-op and key/digest mismatch is rejected.
3. Add lifecycle application service for activation, suspension and revocation with two-person approval and immutable event history.
4. Implement a dedicated token-validation adapter and scoped context propagation; keep HUMAN request filtering unchanged.
5. Add PostgreSQL concurrency, rollback, privilege and replay tests.
6. Prove active enrollment without an exact active PlatformGrant still denies, and revoked enrollment cannot authorize even if a grant remains.

## Readiness

This is a domain/SPI/schema/read-only repository foundation. It is not a production platform authentication feature. No bootstrap keys, default platform principal, tenant fallback, or authorization grant is introduced.
