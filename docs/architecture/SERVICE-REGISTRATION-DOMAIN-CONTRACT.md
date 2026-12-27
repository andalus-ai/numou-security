# M1.3d.2.7a — Service Registration Domain Contract

## Scope
This milestone adds only the Security-owned domain contract and repository SPI for workload registration. It does not add a database schema, CDI adapter, verifier, issuer, policy evaluator or production service access.

## Ownership
Security owns service-principal registration and lifecycle. Identity legacy service-account tables and its human role/policy adapter are not reused. Finance and other capabilities retain ownership of resource resolution and domain-specific ownership checks.

## Aggregate
ServiceRegistration binds one stable Security PrincipalId to exactly one tenant, one canonical service identifier and trusted issuer, an audience allow-list, explicit lifecycle state (ACTIVE, SUSPENDED, REVOKED), exact server-owned capability grants, and creation/update timestamps plus monotonic revision. No credential, bearer token, token digest or signing material is stored.

A capability is an exact (scope, action, resourceType) tuple. Wildcard scope/resource grants are rejected. A presented scope is necessary but insufficient: policy must also match verified principal, tenant, issuer, audience, service name, lifecycle state and requested action/resource type. Concrete resource ownership remains a separate required check.

Revocation is terminal. Suspension may be resumed, but a revoked registration cannot. Lifecycle changes increment revision and reject time regression.

## Repository SPI
ServiceRegistrationRepositoryPort defines tenant-scoped lookup by principal, create-if-absent semantics for the principal/tenant pair, and compare-and-set replacement by expected revision. Persistence must enforce these constraints transactionally, including concurrent creation, stale updates and revocation races. A false compare-and-set result is a concurrency conflict, not success.

## Deferred implementation gates
1. PostgreSQL schema and adapter with tenant-scoped uniqueness and optimistic concurrency.
2. Service policy evaluator that resolves registration and maps verified scopes to exact action/resource grants.
3. Resource-owner authorization and collection predicates.
4. Structured, durable decision audit.
5. Trusted credential verifier and ingress integration.

Until those gates are complete, this contract does not authorize workloads in production.
