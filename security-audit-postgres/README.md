# Security PostgreSQL Audit Adapter

This module provides the PostgreSQL implementation of `security-spi`'s append-only `AuditPort`.

## Runtime contract

- `append` and `appendAll` persist immutable business audit records. Batch writes use one database transaction.
- `findByResource` reads in ascending audit ID order.
- Tenant isolation is enforced by PostgreSQL row-level security, not by caller-supplied SQL filters.
- The datasource/connection must be established by the trusted tenant context integration and set the PostgreSQL session variable `app.tenant_id` before invoking tenant-scoped reads.
- Application configuration should enable the migration location `db/migration` for this module.

## Migration compatibility

`V201__security_platform_audit.sql` is idempotent and safely adopts databases that already contain `platform_audit` from the historical Core reliability V100 migration and subsequent Event V103–V105 and Aggregate V200 migrations. Existing audit rows are retained. The historical Core migration is not rewritten because Flyway checksums of deployed migrations must remain stable.

New deployments should include this Security-owned migration with the Security persistence adapters. The Core reliability module continues to own only outbox, inbox and idempotency persistence.
