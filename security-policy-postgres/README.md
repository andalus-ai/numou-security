# Authorization Policy PostgreSQL Adapter

This module implements the Security-owned persistence contract for general
tenant authorization policy revisions.

## Responsibilities

- Persist immutable policy revisions and normalized policy rules.
- Implement `AuthorizationPolicyRepositoryPort.findEffective` using the
  highest non-DRAFT revision per tenant/policy identity.
- Preserve a prior published revision while a newer revision is still DRAFT.
- Suppress older revisions when a newer revision is PUBLISHED or REVOKED.
- Enforce optimistic lifecycle transitions: DRAFT → PUBLISHED → REVOKED.
- Append policy lifecycle evidence and outbox intent in the same transaction
  as the policy mutation.
- Apply tenant predicates and PostgreSQL row-level security using the
  transaction-local `app.tenant_id` setting.

## Consistency rules

A policy ID is tenant-scoped. Each revision is identified by
`(tenant_id, policy_id, revision)`. Rules are normalized into a child table
and immutable after insertion. A revision may only transition from DRAFT to
PUBLISHED or PUBLISHED to REVOKED; identity, name, timestamps of creation,
and rule content cannot be rewritten.

The effective read selects the latest non-DRAFT revision before checking
status and publication time. It deliberately does not fall back to an older
revision if the latest non-DRAFT revision is REVOKED or not yet effective.
This prevents stale grants from silently becoming active again.

## Runtime

The adapter uses JDBC on Mutiny's worker pool. Every operation opens a
tenant-bound transaction, sets `app.tenant_id` with transaction-local
`set_config`, and uses bound SQL parameters. Read operations use a
repeatable-read snapshot. Write operations use optimistic status/timestamp
conditions and commit lifecycle event plus outbox rows atomically.

Flyway migration: `V208__security_authorization_policy_revisions.sql`.

## Outbox

Each create/revision/publish/revoke operation appends an immutable lifecycle
event and inserts a matching row into
`security_authorization_policy_outbox` in the same transaction. A platform
outbox dispatcher may lease and publish those rows; it must update delivery
metadata only and must never rewrite the immutable event evidence.

## Validation

PostgreSQL Testcontainers tests cover revision precedence, draft/publish/revoke
semantics, tenant isolation, optimistic concurrency, immutable rule content,
and rollback when lifecycle evidence cannot be written.
