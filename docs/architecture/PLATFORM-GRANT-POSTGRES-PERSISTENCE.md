# Platform grant PostgreSQL persistence

## Scope

Migration `V206__security_platform_grants.sql` establishes the persistence model for explicit, global platform grants. It is intentionally independent of tenant membership, tenant identifiers, tenant RLS context and tenant-scoped audit tables.

This migration is a persistence foundation, not a grant-administration API and not evidence that platform authorization is production-enabled.

## Data model

- `security_platform_grant` stores the immutable grant binding: principal, permission, resource type, resource ID and half-open validity interval.
- Creation provenance is mandatory: trusted actor principal, issuer, authentication time, evidence reference, timestamp and reason.
- `security_platform_grant_event` is append-only and records the grant lifecycle with actor provenance and reason.
- Physical deletion is prohibited. Grant policy dimensions and creation provenance cannot be updated.
- The only permitted grant-row update is one-way revocation with exactly one version increment.

There is no tenant column. Do not add a synthetic tenant, use tenant membership as a platform grant, or route these rows through tenant-scoped audit storage.

## PostgreSQL adapter implementation

`PostgresPlatformGrantStore` implements `PlatformGrantStorePort` in the
`security-platform-grant-postgres` module. Its mutation API accepts a reason,
not an actor identity. The adapter obtains actor provenance from
`CurrentPlatformPrincipalContextPort` and rejects missing or non-platform
context. This keeps actor identity out of tenant-controlled commands.

Implemented behavior:
- Create the grant and its sequence-1 `GRANTED` event in one JDBC transaction.
- Revoke with optimistic version matching and append the sequence-2 `REVOKED`
  event in the same transaction.
- Exact four-dimensional lookup only.
- `SELECT ... FOR SHARE` holds matching grant row locks until the read
  transaction completes. Revocation uses a conflicting row update, defining
  the serialization order for overlapping checks and revocations.
- JDBC work runs on Mutiny's worker pool; no blocking JDBC work is run on an
  event-loop thread.

## Transaction contract and constraints

The adapter must:

1. Create the grant row and sequence-1 `GRANTED` event in one transaction.
2. Revoke with `UPDATE ... WHERE grant_id = ? AND version = ? AND revoked_at IS NULL`, then append sequence-2 `REVOKED` event in the same transaction.
3. Roll back the grant mutation if event insertion fails.
4. Evaluate exact principal/permission/resource-type/resource-ID tuples only.
5. Serialize lookup against revocation using a row lock in a transaction. Authorization checks are linearizable: an authorization operation overlapping a revocation may be ordered before it; a check begun after a committed revocation must not allow.
6. Never trust actor IDs, issuer, authentication time or evidence references supplied by a tenant request. Mutation provenance is derived by the adapter from the trusted platform execution context.

The schema currently constrains the initial lifecycle to one grant and one revocation event. Additional lifecycle states, suspension, expiry events or reactivation require an explicit versioned model change rather than silently widening this schema.

## Deployment controls

- Use a dedicated database role for the Security platform authorization adapter.
- Tenant application roles must have no direct SELECT, INSERT, UPDATE or DELETE privileges on these tables.
- The adapter must not expose raw store mutations to ordinary tenant endpoints.
- Backups, replication, migration execution and break-glass access must preserve the append-only history.
- Add database privilege tests and PostgreSQL Testcontainers tests before production use.

## Readiness gates

The store adapter is implemented, but this migration and adapter do not implement grant administration, decision audit, outbox publication or a trusted platform authentication boundary. Finance remains deny-by-default until those pieces and their concurrency/rollback tests are complete.
