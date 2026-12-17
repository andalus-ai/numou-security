# Resource Authorization Requirement Policy

## Why this boundary exists

`DefaultAuthorizationService` previously treated `ResourceAuthorizationPort` as an optional enhancement. When no evaluator was installed, an RBAC allow became the final allow decision. That is unsafe for resources whose access depends on ownership, company/ledger scope, lifecycle state or other resource attributes.

The service now requires a trusted `ResourceAuthorizationRequirementPort` to classify a resource type after RBAC succeeds.

## Contract

- `isRequired(resourceType)` returns `false` only for resource types explicitly approved for RBAC-only authorization.
- Unknown, newly introduced, misspelled or unregistered resource types must return `true`.
- Company, ledger, fiscal-period and other ownership-sensitive resource types must return `true`.
- The requirement decision must come from trusted server-side configuration or policy storage. It must not inspect client-controlled request context to weaken a requirement.
- When the requirement policy is unavailable, authorization is denied.
- When resource authorization is required but no `ResourceAuthorizationPort` is available, authorization is denied.
- Failures from the requirement policy or evaluator remain failed authorization operations; they are never translated into an allow.

## Decision sequence

1. Resolve effective RBAC grants for the verified principal and tenant.
2. Evaluate membership and the action/resource permission. A denial stops here.
3. Resolve the resource-type requirement from the trusted requirement policy.
4. If and only if the resource type is explicitly RBAC-only, return the RBAC decision.
5. Otherwise invoke the resource evaluator. Missing evaluator means deny.

## Deployment and migration

This is a deliberate fail-closed compatibility change. Existing applications that relied on RBAC-only behavior must register a requirement-policy implementation and explicitly allowlist only resource types that have been reviewed as safe for RBAC-only checks. Do not add a permissive default implementation merely to restore old behavior.

Before enabling protected resources, each consuming application must provide:
- a requirement-policy implementation with unknown-type default `true`;
- a resource evaluator for every required resource type;
- tests proving company/ledger/fiscal-period ownership checks are enforced;
- CDI boot tests proving both policy beans are discoverable in the deployed Quarkus application.

This repository defines the neutral Security contract. It does not own Finance company, ledger or fiscal-period semantics; those facts must be supplied by the owning capability through the resource-policy adapter.
