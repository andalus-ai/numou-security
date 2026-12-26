# Principal subject binding PostgreSQL adapter

This module implements `PrincipalSubjectBindingRepositoryPort` using Hibernate Reactive Panache and the host application's reactive PostgreSQL session.

## Guarantees
- Every lookup and mutation is scoped by `tenant_id`.
- Active tuple uniqueness is enforced by a PostgreSQL partial unique index.
- Concurrent create attempts use `INSERT .. ON CONFLICT .. DO NOTHING RETURNING`; a loser returns the winning active binding.
- Revocation is a compare-and-set update on tenant, binding, principal, active state and expected version.
- Binding state, append-only audit evidence and outbox event are written in one database transaction.
- The database stores only Identity's verification reference, never the one-time proof.

## Host requirements
- Apply migration `V204__security_principal_subject_bindings.sql` through the host's module migration registration.
- Configure Hibernate Reactive against the same PostgreSQL database/schema.
- Dispatch `security_subject_binding_outbox` asynchronously with at-least-once delivery and consumer idempotency on `event_id`.
- The migration installs a database trigger that rejects UPDATE/DELETE on `security_subject_binding_audit`; runtime permissions should additionally grant only INSERT/SELECT.
- Apply tenant RLS policies in the host tenant-database integration. Application predicates remain mandatory even with RLS.

The adapter deliberately does not implement outbox leasing/publishing; it only guarantees atomic event capture.
