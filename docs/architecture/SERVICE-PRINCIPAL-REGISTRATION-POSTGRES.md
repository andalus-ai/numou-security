# M1.3d.2.7b — Service Principal Registration PostgreSQL Persistence

## Ownership and dependency direction

Security owns the workload principal registration registry. The PostgreSQL adapter implements the Security SPI repository port and depends inward on Security Domain/SPI only. It does not depend on Identity, Finance, or another capability's persistence model.

Identity's legacy service-account tables are not reused. A Security registration references a Security PrincipalId; it does not create a Person, Organization, human membership, or human role.

## Relational model

- security_service_registration stores tenant/principal binding, service name, issuer, lifecycle, effective/expiry timestamps and optimistic version.
- Unique (tenant_id, principal_id) makes registration creation race-safe. A conflict returns false, never a false success.
- security_service_registration_audience stores exact audiences as normalized rows.
- security_service_registration_capability stores exact delegated-scope/action/resource-type tuples as normalized rows.
- Composite foreign keys include tenant_id; every repository lookup/update also has an explicit tenant predicate.
- PostgreSQL RLS uses transaction-local app.tenant_id. The adapter sets it from the trusted TenantId argument inside the transaction.
- security_service_registration_outbox stores metadata-only lifecycle events in the same transaction. It never stores bearer credentials, raw tokens, token digests or secret material.

## Transaction and concurrency guarantees

- Create uses INSERT ... ON CONFLICT (tenant_id, principal_id) DO NOTHING RETURNING. Child and outbox rows are written only after insert succeeds.
- Replace requires incoming version = expectedVersion + 1 and updates using tenant, registration ID and expected version predicates.
- Parent update, child-row replacement and outbox append share one JDBC transaction. SQL failure rolls back all writes.
- A stale update returns false and writes no child/outbox rows.
- A revoked registration cannot be updated or reactivated. The domain aggregate also makes REVOKED terminal.
- Mutiny work executes on the worker pool; JDBC does not run on an event-loop thread.

## Explicit limits

This adapter does not issue credentials, verify signatures/proofs, resolve resource-instance ownership, evaluate service policy, or publish outbox events. The outbox publisher/lease protocol and typed service authorization decision audit are separate milestones. Authorization must still fail closed when registration, verifier, policy or resource-owner checks are unavailable.

## Verification

Testcontainers integration tests cover aggregate round-trip, outbox atomicity, concurrent duplicate creation, same principal across distinct tenants, tenant-scoped lookup, stale optimistic update and revoked-row non-resurrection. Tests skip when Docker is unavailable; CI must run them with a working Docker service before production use.
