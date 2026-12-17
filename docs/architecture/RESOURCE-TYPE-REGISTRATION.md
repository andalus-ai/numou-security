# Capability-owned resource type registration

## Purpose

Authorization requirements differ by resource type. A tenant-wide permission can be sufficient for some legacy collection operations, while sensitive resources such as accounting ledgers require a resource-aware decision even when the request addresses a collection.

Security provides the registry mechanism; the capability that owns a resource declares its semantics.

## Contracts

- `ResourceTypeDefinition` is an immutable SPI value containing the stable resource type, owning capability, and `instanceScopeRequired` flag.
- `ResourceTypeDefinitionProvider` is implemented by trusted application wiring in the owning capability.
- `ResourceTypeRegistryPort` exposes read-only lookup to authorization services.
- `ResourceTypeRegistry` aggregates providers once during application initialization and rejects duplicate resource-type declarations.

The registry is not a tenant-managed policy store. Registrations are deployment-time capability metadata, not end-user grants.

## Decision behavior

1. Tenant-scoped RBAC is evaluated first. A denial short-circuits without invoking resource policy.
2. Every request naming a concrete resource ID requires `ResourceAuthorizationPort`, as established by the instance-authorization milestone.
3. For a registered resource type whose `instanceScopeRequired` flag is true, collection-level requests also require `ResourceAuthorizationPort`.
4. If the required resource evaluator is absent, Security denies the request.
5. An unregistered resource type retains existing collection-level RBAC compatibility. This is a migration boundary, not a recommended default for new capabilities.

The resource evaluator must constrain the principal to the requested resource or authorized subset. An allow decision for a collection must never be interpreted as permission to return every row in a tenant.

## Ownership and ledger integration

Finance owns the `accounting-ledger` resource and must contribute its registration through a Finance-owned provider (owner capability `finance`, `instanceScopeRequired=true`). Security must not embed Finance's resource catalog or query Finance persistence.

The Finance adapter must still:
- resolve the selected ledger inside the verified tenant;
- authorize the principal against that resolved ledger through Security;
- apply the same tenant and authorized-ledger scope to list, report, export, and detail queries;
- avoid exposing whether a cross-tenant ledger exists.

This PR supplies the public SPI and registry enforcement mechanism. The actual `accounting-ledger` provider belongs in the Finance integration milestone, where its CDI wiring and journal-read endpoints can be changed together.

## Configuration failure semantics

- A provider returning null, a null declaration, invalid identifiers, or blank owner capability is a startup configuration error.
- Two providers declaring the same resource type is a startup configuration error, even if their declarations are identical. There must be one accountable owner.
- A provider is trusted only because it is installed in application wiring. No HTTP or tenant-facing registration endpoint is provided.
- Registry absence does not turn an unknown type into a protected type. New protected capabilities must ship their provider before exposing the protected endpoints. Concrete instance requests remain protected independently of registration.

## Verification

Tests cover successful lookup, unknown lookup, malformed identifiers, blank owners, duplicate declarations, protected collection denial without an evaluator, protected collection allow through an evaluator, and backward-compatible unregistered collection RBAC.
