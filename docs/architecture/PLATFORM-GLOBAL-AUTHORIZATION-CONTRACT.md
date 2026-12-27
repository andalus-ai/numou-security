# Platform/global authorization contract

## Problem

The standard registry and publication lifecycle are global reference data. They use the reserved persistence routing scope `system/reference-data`, not a customer tenant or ledger. The existing human authorization path requires verified tenant membership; inventing a customer tenant would create a false authorization boundary.

## Contract

The Security SPI exposes four explicit types:

- `VerifiedPlatformPrincipalContext`: authenticated platform actor provenance, including explicit PLATFORM kind, issuer, authentication time and evidence reference.
- `CurrentPlatformPrincipalContextPort`: read-only access to a context established by a dedicated trusted platform authentication boundary.
- `PlatformAccessRequest`: exact permission/resource tuple with no tenant field.
- `PlatformAuthorizationPort`: evaluates the tuple against explicit platform grants and returns the existing `AccessDecision`. Its implementation obtains actor identity internally from the trusted context port; callers cannot pass an actor context.

The platform context rejects HUMAN and SERVICE principals. Empty membership is never sufficient to create platform authority. The request accepts no tenant, role, grant, or caller-supplied current identity.

## Required implementation behavior

1. A deployment-specific trusted boundary authenticates the platform actor and supplies `VerifiedPlatformPrincipalContext`.
2. The authorization adapter verifies the context is the current server-established platform context; it must not trust a reconstructed context passed from an HTTP payload.
3. Authorization evaluates exact permission, resource type and resource ID. PLATFORM kind does not imply wildcard or global allow.
4. Missing context, unknown resource, missing grant and policy-store failure deny.
5. Decision evidence and security audit are durable according to the deployment's Security audit contract. Audit failure must not become allow.
6. Platform operations remain separate from human tenant RBAC and service-workload scope authorization.

## Finance integration boundary

Finance can implement `StandardPublicationAuthorizer` by obtaining the current platform context from `CurrentPlatformPrincipalContextPort` and calling `PlatformAuthorizationPort` with:

- permission: `accounting.standard.register`, `accounting.standard.issued`, etc.;
- resource type: `accounting-standard-release`;
- resource ID: the immutable release/version identifier.

Registration authorizes before starting the publication unit of work. A transition authorizes the requested target action, while the persistence unit of work independently locks the release and validates lifecycle/separation-of-duties facts. The actor ID from the verified context—not a command field—must be passed to persistence.

## Release gates

This contract does not create platform principals, authenticate them, store platform grants, or implement a policy evaluator. A concrete trusted platform authentication boundary and fail-closed grant evaluator remain deployment work. Finance must retain its deny-by-default authorizer until the adapter is wired and tested.

No tenant ID is fabricated and no tenant-scoped authorization path is weakened.
