# Service Authorization Boundary

## Purpose

Non-HTTP workload identity and authorization are a separate path from human request authorization. A verified workload must not be inserted into human tenant memberships, mapped to human roles, or passed through the human `AccessRequest` / `PolicyPort` path.

## Flow

1. A scheduler, message consumer or service-to-service adapter obtains an opaque workload credential.
2. The adapter selects the expected tenant and audience from trusted server-side registration/configuration or authenticated transport context. They must not come from message payloads or caller-controlled fields.
3. `ServiceExecutionIdentityService.verify` asks the configured `ServiceExecutionIdentityVerifierPort` to authenticate the credential and then checks exact tenant binding, audience and validity interval using its trusted Clock.
4. `ServiceAuthorizationService` creates a `ServiceAccessRequest` from the verified identity plus the requested action and resource.
5. `ServiceAuthorizationPolicyPort` evaluates service-specific policy and returns an explicit allow/deny decision.

## Policy adapter requirements

A production policy adapter must:

- Resolve service principal identity against authoritative service registration/policy; do not trust service name strings alone.
- Map delegated scopes to exact action/resource capabilities using server-owned policy. Never accept a caller-supplied required scope as the authorization decision.
- Enforce tenant ownership and resource-level authorization for concrete instances.
- Enforce collection query predicates independently; a collection allow is not permission to return every tenant row.
- Deny unknown services, audiences, action/resource combinations, missing scopes, missing resource policy and policy-store outages.
- Emit audit evidence with principal ID, service name, tenant, audience, token ID, action, resource and decision, never the credential.
- Avoid wildcard grants based solely on broad scope names.

The policy adapter is intentionally not implemented in this contract milestone. A default allow implementation would be unsafe.

## Important non-goals

- No conversion of workload scopes into human roles or groups.
- No reuse of human `PermissionEvaluator`, `PolicyPort` or `AccessRequest`.
- No automatic population of request-scoped `CurrentSecurity`.
- No scheduler, messaging, HTTP service-to-service, SPIFFE, cloud workload or JWT verifier adapter.
- No platform-principal behavior; SERVICE and PLATFORM remain distinct actor kinds.

## Production gates

Before production use, provide a concrete verifier and policy adapter with deployment-owned issuer/audience configuration, bounded credential lifetime, key rotation, revocation, replay protection, tenant-confusion tests, resource-ownership tests, audit guarantees, and end-to-end tests for each ingress adapter.
