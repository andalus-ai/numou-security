# Platform principal enrollment registry

## Purpose and boundary

The Security-owned global enrollment registry binds one exact external identity (`issuer`, `subject`) to one persisted Security `PrincipalId`. It is an authentication eligibility allowlist, not an authorization grant and not a tenant membership.

The registry is separate from Identity's canonical Person/Organization subjects and legacy application user IDs, tenant-scoped workload registrations, and the global platform grant store. The HUMAN-only request filter remains unchanged. No token claim, group, role, tenant absence, or caller-supplied principal ID can create platform identity.

## Domain and persistence

The domain model preserves exact issuer and case-sensitive subject values, allowed audiences, required authentication strength, lifecycle status, effective/expiry window and optimistic version. No OIDC subject lowercasing or implicit canonicalization occurs.

Migration `V207__security_platform_principal_enrollments.sql` creates global records without tenant IDs or tenant RLS, append-only lifecycle/audit evidence, an immutable manifest replay ledger, and an outbox. The PostgreSQL repository provides exact read-only issuer/subject lookup on Mutiny's worker pool.

## Authentication boundary

A future dedicated platform authentication adapter must validate token signature, issuer, audience, token type, time claims, authorized client and authentication strength before exact enrollment lookup. It must require ACTIVE status and the effective window, then create scoped platform context using the database-resolved PrincipalId.

The enrollment SPI is read-only. The HUMAN request filter must not be expanded to accept PLATFORM or SERVICE principals. Platform enrollment establishes identity eligibility only; exact active PlatformGrant authorization remains a separate required decision.

## Bootstrap

The signed offline manifest verifier/importer is described in [Signed platform enrollment manifest import](PLATFORM-ENROLLMENT-SIGNED-MANIFEST-IMPORT.md). It verifies a detached Ed25519 signature using deployment-pinned trust, binds the payload to an exact environment, limits validity to seven days, protects nonce/digest replay, and atomically writes PENDING enrollment records, REGISTERED events, audit and outbox entries.

The import adapter is not a public endpoint. Concrete trust-store provisioning, a CLI/job, database role provisioning, and two-person lifecycle administration remain deployment gates.

## Readiness

This is an enrollment registry and offline import foundation, not a production platform authentication feature. No bootstrap key, default platform principal, tenant fallback or authorization grant is introduced. Until the dedicated token adapter and platform grant chain are completed, `CurrentPlatformPrincipalContextPort` remains empty by default and platform authorization denies.
