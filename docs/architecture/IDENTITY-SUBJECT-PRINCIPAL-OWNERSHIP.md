# Identity Subject and Security Principal Ownership Boundary

## Status

M18 architecture clarification. This document records the current ownership boundary and integration constraints. It does not approve or implement a principal-to-subject binding, tenant membership migration, or a new public contract artifact.

## Capability ownership

| Concept | Owner | Meaning |
|---|---|---|
| Canonical Person / Organization subject | Identity | A real-world person or organization represented in Numou's canonical identity model. |
| Person / Organization profile, contacts, addresses and external identity references | Identity | Descriptive and contact data attached to a canonical subject. |
| Authentication Principal and PrincipalId | Security | A security actor authenticated or otherwise verified by Security. |
| Credentials, authenticators, sessions, authentication results and authorization decisions | Security | Proof of access and enforcement state; not canonical identity data. |
| Verified HTTP request identity and verified service execution identity | Security | Trusted execution context established through Security-controlled verification. |
| Tenant lifecycle and membership | Core / Tenancy | Tenant membership and its subject/actor lifecycle. Membership is not a credential or an authorization grant. |
| Business roles such as customer, employee, supplier, merchant or driver | Owning business capability | A relationship or role in a business domain, not an intrinsic property of a Person or Security Principal. |

## Identifier distinctions

Keep these identifiers semantically distinct unless an explicit, audited mapping contract says otherwise:

- Identity `SubjectId`: canonical Person or Organization identity.
- Security `PrincipalId`: authenticated or verified security principal.
- Credential subject / authenticator identifiers: credential-provider or credential-store identity.
- Legacy Identity `UserId`: legacy account/user model; not automatically a Person subject or Security principal.
- OIDC issuer and `sub`: external federation identifier; not a Numou canonical subject ID.
- Core/Tenancy membership subject reference: identifies who holds membership.
- Actor reference: identifies who performed a membership lifecycle operation.

Equality of UUID values, matching handles, email addresses, phone numbers, names or OIDC claims is not proof that two identifiers refer to the same governed entity.

## Integration rules

1. Security owns principal creation, authentication, principal lifecycle, verification and principal-to-subject association lifecycle if that association is adopted.
2. Identity publishes canonical subject semantics. Consumers should depend on a small, versioned subject-reference contract, not Identity's aggregate implementation or persistence model.
3. Core/Tenancy owns membership state and its subject reference. A membership subject is not the actor who invited, accepted, suspended, reactivated or removed that member.
4. Security's verified request context is authoritative for HTTP actor identity only after authentication and tenant resolution. Never use a display handle, Foundation actor string, raw command field, header or unverified claim as an authoritative actor ID.
5. Security's trusted service execution identity is a separate non-HTTP trust path. Its verified service identity must not be silently converted into a human Principal, a tenant membership, or a platform principal.
6. A principal-to-subject binding, if required, must define cardinality, purpose, provenance/evidence, tenant scope, rebind and revocation semantics, audit, event versioning and idempotent consumers before implementation.
7. Do not automatically link principals and subjects by UUID, username, email, phone, display name or OIDC `sub`. Ambiguous or unsupported legacy records must remain unresolved for governed remediation.
8. Tenant membership does not itself grant application roles or resource permissions. Normal Security authorization and domain ownership checks remain mandatory.

## Existing Security contracts

- `Principal` and `PrincipalId` remain Security-owned.
- `VerifiedPrincipalContext` and `CurrentPrincipalContextPort` expose verified request context to consumers.
- `ServiceExecutionIdentity` and `ServiceExecutionIdentityVerifierPort` define a separate verified workload identity path.
- The trusted service identity contract explicitly does not automatically bridge workloads into the current Principal model until service-principal authorization semantics are explicit.

See [Trusted Service Execution Identity](TRUSTED-SERVICE-EXECUTION-IDENTITY.md) for verifier requirements and production gaps.

## Required decisions before implementation

- Security: whether human and service principals share one principal abstraction or require explicit principal kinds; service-principal authorization semantics; binding cardinality and lifecycle.
- Identity: the minimal stable subject-reference contract and artifact/release topology.
- Core/Tenancy: the exact semantics and migration path for legacy `UserRef`; supported human and machine membership subject kinds; authoritative actor contract for HTTP and background operations.
- Platform composition: mapping adapter ownership, transaction/outbox guarantees, event contracts and cross-repository compatibility tests.

Until these decisions are approved, preserve existing identifiers and data. Do not add speculative Java types, database columns, migrations, automatic linking, or cross-capability dependencies.
