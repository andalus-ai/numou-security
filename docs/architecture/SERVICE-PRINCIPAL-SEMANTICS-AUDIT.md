# Service Principal Semantics — Source Audit (M1.3d.2.3)

## Status and scope

This is a source-backed audit only. It deliberately does not change the public Principal constructor, authorization behavior, token mapping, persistence, or service-identity bridge. The current model is too coupled for an enum-only change to be safe.

Audited current `main` sources:
- `security-domain/.../authorization/Principal.java`
- `security-domain/.../authorization/AccessRequest.java`
- `security-domain/.../authorization/SecurityContext.java`
- `security-application/.../context/TenantGuard.java`
- `security-application/.../authorization/DefaultAuthorizationService.java`
- `security-application/.../authz/AuthorizationService.java`
- `security-adapter/.../adapter/RequestSecurityFilter.java`
- `security-adapter/.../adapter/CurrentPrincipalContextAdapter.java`
- `security-spi/.../context/VerifiedPrincipalContext.java`
- `security-application/.../authz/RolePermissionMatrix.java`
- `AGENTS.md` and the M1.3d.2.2 service-identity contract.

## Findings

### 1. Principal kind is implicit and unsafe

`Principal` currently contains only `id`, `handle`, and `tenantIds`. Its `isPlatformPrincipal()` method returns true whenever `tenantIds` is empty. This conflates at least three distinct states:
- a human with no tenant memberships,
- a platform operator/service identity,
- a workload whose verified tenant binding is intentionally not represented as human membership.

The existing test `shouldRecognizePlatformPrincipalWhenNoTenantsAssigned` makes this inference part of the current public behavior. Changing it requires an explicit compatibility and migration decision, not merely adding an enum.

### 2. Request tenant resolution embeds the same assumption

`TenantGuard.resolve` accepts a validated token tenant claim when the principal has an empty membership set. When memberships are non-empty, the claim must be in the membership set. This is a platform-principal escape hatch based on absence of memberships, not on a verified principal kind or platform authority.

The HTTP filter currently constructs only the legacy three-field Principal from JWT subject, user ID, and tenant-membership claims. There is no trusted principal-kind claim contract, issuer-specific mapping, or distinct service ingress path here. A caller-controlled or merely present claim must not be sufficient to assign SERVICE or PLATFORM kind.

### 3. AccessRequest and policy ports assume one principal shape

`AccessRequest` embeds a full `Principal` and selected `TenantId`. The policy SPI resolves permissions for that principal and tenant. Resource authorization receives the same request. There is no typed distinction between human membership, workload tenant binding, delegated actor, or platform operator.

The new `ServiceExecutionIdentity` verifies a workload principal ID, tenant binding, audience and scopes, but its documentation correctly says it is not authorization. It currently has no safe adapter into `Principal` or `AccessRequest`.

### 4. Two SecurityContext models carry Principal

The application request context stores Principal, selected tenant, roles and request metadata. The domain authorization context stores Principal, tenant, authentication metadata and effective permissions. The SPI `VerifiedPrincipalContext` also exposes Principal plus tenant. All three currently assume the same principal representation; adding service kind must define which contexts may carry service actors and how provenance is preserved.

### 5. Role mapping is not suitable as the service authorization model

`RolePermissionMatrix` maps token role/group strings to broad resource/action permissions. The request policy adapter derives permissions from verified request roles. Workload delegated scopes must not be copied into these human role strings or treated as tenant membership. A service-specific policy path must bind issuer, service principal, audience, tenant, action/resource and delegated scope without granting human roles.

### 6. Identity ownership and persistence must be resolved

AGENTS states Identity owns canonical users, principals, profiles and organization identity; Security owns authentication/authorization enforcement and credentials. The Security repository currently has a Principal value object in the authorization domain and the request filter synthesizes it from token claims. Before changing Principal's shape, audit the Identity repository's canonical principal identifiers, user/service-account model, persistence schema, token issuer mapping, and all cross-repository consumers. Do not create a second principal registry in Security.

### 7. Compatibility is a security requirement

Existing constructors and tests encode empty-membership platform semantics. A migration must not silently convert existing human users, system actors, or integrations. Existing human authorization behavior needs characterization tests before introducing SERVICE and (if still required) PLATFORM as explicit kinds.

## Recommended target model

Do not make `tenantIds.isEmpty()` a privilege signal. Model identity kind explicitly and keep tenant relationships distinct:

- `HUMAN`: human subject; tenant membership is resolved from authoritative membership data/verified identity mapping.
- `SERVICE`: workload/service subject; tenant binding is established by the verified service credential and is not inserted into human membership.
- `PLATFORM`: explicit platform operator or platform workload identity, issued only by a separately trusted authority and subject to explicit platform policy. It must never be inferred from empty memberships.

The exact enum/type location remains open pending Identity contract audit. Prefer an immutable principal identity reference plus a typed actor descriptor if Identity already owns principal kind. Avoid duplicating Identity's canonical aggregate in Security.

For service authorization, preserve verified provenance in a dedicated context/subject type. The authorization request should distinguish actor kind and include trusted audience/delegation context where required. Workload scopes are an additional constraint, never a grant by themselves. Apply tenant RBAC, resource-level policy, and domain ownership checks as usual.

## Required implementation sequence

1. **Identity contract audit:** inspect canonical principal/user/service-account types, persistence and token issuance/mapping. Identify whether service principals are first-class Identity entities or Security workload subjects.
2. **Characterization tests:** lock current human membership, multi-tenant selection, platform operator, and malformed/missing claim behavior. Specifically test that an empty-membership HUMAN cannot gain platform access.
3. **Domain model:** add explicit actor/principal kind without breaking persisted identifiers or public SPI constructors; decide whether PLATFORM remains a kind or separate authority.
4. **Tenant resolution:** require HUMAN membership for human requests; require verified service tenant binding for SERVICE; require explicit platform authority for PLATFORM. No generic empty-membership bypass.
5. **Authorization:** add explicit service policy evaluation with issuer/audience/scope constraints. Do not map scopes to human roles. Ensure instance authorization and resource-type requirements remain mandatory.
6. **Adapters:** add a service execution context bridge only after verifier and authorization policy are configured; keep HTTP human request mapping separate.
7. **Migration:** define versioned token claim and persisted-data migration, compatibility window, telemetry, rollback, and rejection behavior.
8. **End-to-end tests:** OIDC human request, multi-tenant user, service-to-service, scheduler, message consumer, wrong tenant/audience, unknown service, revoked identity, and platform boundary. Run downstream consumer build.

## Acceptance criteria

- No code path grants platform behavior because tenant memberships are empty.
- Human behavior is unchanged for valid existing memberships and role mappings.
- Service tenant binding is never represented as human membership.
- A service identity cannot acquire platform privileges by choosing an empty membership set, tenant claim, handle, or role string.
- Platform authority is explicit, trusted, audience-bound and separately testable.
- Service scopes constrain authorization but do not replace RBAC, resource authorization or domain ownership.
- No duplicate principal registry or identity aggregate is introduced in Security.
- All supported SPI and persistence compatibility paths are tested.

## Separate verification issue found in prior milestone

The GitHub Actions run for M1.3d.2.2 PR #64 reported:
- Security Maven Topology: success.
- Clean-room Core-to-Security consumer build: failure during compilation of `DefaultAuthorizationService`.
- Exact compiler error: ambiguous constructor delegation at line 36 between the `ResourceAuthorizationPort` and CDI `Instance<ResourceAuthorizationPort>` overloads.

This is a pre-existing blocker on PR #64 and must be fixed and rerun before treating M1.3d.2.2 as verified. It is recorded here so the next implementation does not build on an assumed-green base.


## Cross-repository Identity contract review

A follow-up read of current `andalus-ai/numou-identity` main changes the implementation assumptions:

- Identity already defines an application-level `Principal` with `PrincipalType.USER` and `PrincipalType.SERVICE`. Its shape includes optional `UserId`, subject, username, display name, global roles and attributes. This is not the Security domain `Principal` and must not be copied or imported into Security domain.
- Identity's `OidcCurrentPrincipalAdapter` reads the `numou_principal_type` claim, defaults an absent claim to USER, requires `numou_user_id` for USER, and requires a UUID subject for SERVICE. This is an Identity-side request projection, not proof that the Security `ServiceExecutionIdentityVerifierPort` has verified a workload credential or that service scopes/audience are enforced.
- Identity has a persisted `ServiceAccountEntity` with tenant ID, code, name, status, revoked timestamp and optimistic version, plus a separate service-account role entity. This is an existing tenant-owned service-account model that must be audited before Security introduces another service principal registry or lifecycle.
- Identity's own AGENTS and M13/M14 decisions say Security owns principals and authentication lifecycle; Identity owns canonical Person/Organization subjects and profiles; Core/Tenancy owns tenant membership. Security's current AGENTS statement that Identity owns "principals" is stale and conflicts with both Identity guidance and Security's own `security-domain Principal` implementation.
- Identity's `IdentityTenantMembershipAdapter` maps Security Principal UUID to legacy Identity `UserId` and calls membership lookup. That mapping is not valid for a service principal and currently has no explicit type guard in the adapter. It must fail closed for SERVICE until Core/Tenancy and Security agree on service membership semantics.
- Identity's M13/M14/M15/M16 documents already cover canonical subject references, Security-owned principal-to-subject binding, and Core/Tenancy membership actor IDs. Reuse those decisions; do not restart or duplicate the subject-binding design in this milestone.

### Revised implementation decision

Do not add a second `PrincipalType` enum or service-account aggregate to Security without a compatibility review. First reconcile the two principal projections and the existing service-account lifecycle:
1. Establish the canonical Security principal-kind contract and map Identity's USER/SERVICE projection to it through a versioned SPI, not a domain dependency.
2. Determine whether Identity's service account is the authoritative service subject/tenant binding or whether it is an administrative record that provisions a separately authenticated workload identity.
3. Require cryptographically verified workload identity and audience/scope checks before using a service account as an execution actor; a `numou_principal_type=SERVICE` claim alone is insufficient.
4. Prevent `IdentityTenantMembershipAdapter` from treating service principal IDs as `UserId` until the membership actor contract is explicitly defined.
5. Correct Security AGENTS ownership wording in a separate implementation PR and align it with Identity M13-M16.

This cross-repository review was source inspection only. No Identity or Security runtime code was changed.
