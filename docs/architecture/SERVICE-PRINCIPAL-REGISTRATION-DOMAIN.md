# M1.3d.2.7a — Service Principal Registration Domain and SPI

## Scope

This milestone establishes the Security-owned domain model and persistence port for workload registrations. It does not implement database persistence, credential issuance, a workload verifier, or a production authorization adapter.

## Ownership

Security owns the lifecycle of authenticated principals and their service registrations. Identity remains the owner of canonical people and organizations; it must not be used as a substitute registry for machine principals. Finance and other capabilities remain owners of their own resources and resource-level authorization predicates.

## Domain model

### ServicePrincipalRegistration

The aggregate binds one Security `PrincipalId` to one tenant, a stable service name, one exact trusted issuer, an allow-list of audiences, server-owned capability grants, effective/expiry bounds, lifecycle status and optimistic version.

The repository contract requires one registration per `(tenant_id, principal_id)`. Principal ID is the stable identity key; service name is descriptive and is not a substitute for principal identity.

### ServiceCapabilityGrant

A grant maps one exact delegated scope to one `ActionType` and one resource type. Wildcards and prefix matching are intentionally absent. A grant is not a resource-instance grant.

Registration matching requires exact principal, tenant, service name, issuer and trusted expected audience, plus active registration and identity validity. Only then can a delegated scope match an exact action/resource type.

### Lifecycle

- New registrations begin ACTIVE, but are usable only inside their effective interval and before expiry.
- ACTIVE may transition to SUSPENDED and SUSPENDED may transition to ACTIVE.
- REVOKED is terminal. A revoked registration cannot be reactivated or have its grants changed.
- Repeated operations that make no state change are idempotent.
- Every actual state/grant change increments the aggregate version.
- Transition timestamps cannot move backwards. Persistence adapters must additionally enforce optimistic concurrency using the expected version.

## Repository SPI

`ServicePrincipalRegistrationRepositoryPort` defines atomic insert-if-absent, tenant-scoped lookup by principal, tenant-scoped lookup by registration ID, and tenant-scoped optimistic replacement.

Every adapter query/update must include tenant scope. Uniqueness must be enforced by the database, not by a prior read. A failed insert-if-absent must not be treated as successful registration; the caller must fetch and compare the existing record. Replacement must use a compare-and-set update on the expected version.

## Security invariants

- Registration lookup uses verified `PrincipalId` and trusted tenant context, never a caller-supplied registration ID.
- Expected audience is selected by trusted server-side deployment/transport configuration.
- Issuer, audience, tenant, principal and service name must all match exactly.
- Identity scopes are delegated claims, not policy. Only a matching server-owned grant maps a scope to an action/resource type.
- The aggregate does not decide concrete resource ownership. The service policy adapter must delegate resource checks and collection predicates to the owning capability.
- Registration availability, verifier, policy and audit failures must never become an allow.
- Human authorization, tenant membership, role mappings and Identity's legacy service-account role tables are not used by this path.

## Deferred work

1. PostgreSQL schema and adapter with unique `(tenant_id, principal_id)`, tenant-scoped reads, optimistic version update and transactional lifecycle audit/outbox.
2. Application service for registration creation, grant changes, suspension, reactivation and revocation, using trusted administrative authorization.
3. Service policy adapter that resolves the registration and delegates resource ownership.
4. Concrete workload verifier and trusted ingress integration.

## Required persistence tests for the next milestone

- Concurrent insert-if-absent creates at most one registration for a tenant/principal.
- Identical principal IDs in different tenants do not leak or overwrite one another.
- Every read/update is tenant-scoped.
- Stale expected versions cannot overwrite newer state.
- Concurrent revoke and grant/update cannot resurrect a revoked registration.
- Duplicate and conflicting registration attempts are distinguishable.
- Registration changes and audit/outbox evidence commit atomically.
- Database unavailability fails closed.

## Verification boundary

This change adds pure domain types, domain tests and a Mutiny repository SPI. No persistence schema or adapter is present yet. Do not claim durable registration or production service authorization until the PostgreSQL adapter, application lifecycle and policy integration are implemented and tested.