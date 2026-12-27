# Security Service Registration PostgreSQL Adapter

Implements the Security-owned ServicePrincipalRegistrationRepositoryPort.

The adapter uses explicit tenant predicates, transaction-local PostgreSQL RLS context, normalized audience/capability rows, optimistic version checks and a metadata-only transactional lifecycle outbox.

See ../docs/architecture/SERVICE-PRINCIPAL-REGISTRATION-POSTGRES.md for invariants and verification scope. This adapter does not issue or verify workload credentials and does not authorize resource instances.
