# Explicit Principal Kind and Tenant Resolution Boundary

## Decision

Security principal kind is explicit and independent from tenant membership:

- `HUMAN`: interactive human identity; tenant selection must be proven by authoritative membership.
- `SERVICE`: non-human workload identity; it must enter through the verified workload identity path and cannot use the interactive HTTP tenant resolver.
- `PLATFORM`: explicit platform actor; platform provenance must be established by a separate trusted server-side boundary. A platform kind is not an authorization grant.

An empty membership set never implies platform authority. Tenant membership and service tenant binding are different relationships.

## Implementation in this milestone

- Added `PrincipalKind` to the Security domain principal.
- Kept the three-argument Principal constructor source-compatible, but it now defaults to HUMAN, including for an empty membership set.
- Added explicit `Principal.human`, `Principal.service`, and `Principal.platform` factories.
- `Principal.isPlatformPrincipal()` now checks explicit kind.
- `TenantGuard` requires HUMAN membership for token claims and workspace headers.
- `TenantGuard` rejects SERVICE principals; workload verification must happen through `ServiceExecutionIdentityVerifierPort` and a dedicated service execution path.
- `TenantGuard` permits PLATFORM only when a verified token tenant claim is present and any tenant header matches it.
- `RequestSecurityFilter` explicitly creates HUMAN principals and rejects any non-USER `numou_principal_type` claim. It does not convert an HTTP claim into SERVICE or PLATFORM authority.

## Compatibility and migration

The old three-argument constructor remains source-compatible but intentionally changes the meaning of an empty membership set from implicit PLATFORM to HUMAN. This is a security hardening change.

Any legitimate platform actor construction must migrate to `Principal.platform(...)` and must be called only after a trusted platform identity boundary. Do not mechanically replace all empty-membership constructors with the platform factory.

Any service actor must be created only after `ServiceExecutionIdentityService` successfully verifies an opaque credential against server-selected tenant and audience. The `Principal.service(...)` factory alone does not authenticate a workload.

Identity's existing `PrincipalType.USER/SERVICE` projection remains a separate application contract. Its SERVICE value is not accepted by the interactive Security request filter. The follow-up Identity integration must guard membership resolution so SERVICE is never coerced to legacy `UserId`.

## Explicit non-goals

- No JWT issuer/verifier or workload-provider adapter.
- No automatic bridge from `ServiceExecutionIdentity` into request-scoped `CurrentSecurity`.
- No service role/scope-to-policy mapping.
- No platform token claim mapping or public platform login path.
- No Identity or Core/Tenancy code/schema changes.

## Verification

Unit tests cover empty-membership HUMAN denial, explicit PLATFORM behavior, SERVICE rejection from interactive tenant resolution, HUMAN membership selection, mismatched tenant claims, and malformed tenant headers. Maven/CI results must be reported separately.
