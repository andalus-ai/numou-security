# Platform Grant Administration Governance

## Status

Design contract for the next implementation increment. This document does not enable grant administration and does not authorize any caller to invoke `PlatformGrantStorePort` directly.

The PostgreSQL store is currently a persistence primitive. Keep Finance and all other consumers deny-by-default until the gates below are implemented and verified.

## Security invariants

1. **No self-bootstrap.** A platform principal's kind or authenticated status is not a grant. A caller cannot create, approve, or extend its own platform authority.
2. **Trusted actor only.** Grantor and approver identities, issuer, authentication time, and evidence references come only from `VerifiedPlatformPrincipalContext` established by a dedicated trusted platform authentication boundary. They are never command fields.
3. **Two-person control.** Grant requestor and approver must be different immutable principal IDs. The approver must hold a separately provisioned, exact platform permission to approve grants. A requestor cannot approve their own request.
4. **Verified target.** A target principal must be resolved through a trusted principal-directory port and proven to be a PLATFORM principal. A UUID or caller assertion is not proof of principal kind.
5. **Exact scope.** Grants match the exact principal, permission, resource type, and resource ID. No wildcard, tenant fallback, implicit administrator, or broad resource inheritance.
6. **Bounded authority.** Grant commands require explicit validity windows, a reason, and evidence reference. Permanent grants require an explicit policy decision and stronger review; they are not inferred from a null expiry.
7. **Atomic history.** Request, approval, grant activation, immutable event history, audit evidence, and outbox publication must share a transaction or a rigorously defined transactional-outbox boundary. A partial success is forbidden.
8. **Revocation is independent.** Revocation must remain possible when approval infrastructure is degraded, but still requires a trusted platform actor with an explicit revoke permission and immutable reason/evidence.
9. **No direct store exposure.** Only the grant-administration application service may depend on the mutation methods of `PlatformGrantStorePort`. HTTP, RPC, tenant modules, and product modules must call the application boundary, never the adapter or store port directly.
10. **Fail closed.** Missing platform context, principal-directory failure, missing approval, authorization-store failure, audit/outbox failure, or ambiguous lifecycle state rejects the operation.

## Required lifecycle

The current V206 table models only `GRANTED -> REVOKED`. It cannot safely represent pending requests, approval, rejection, expiry, or re-approval. Do not overload `GRANTED` as a request or treat the current `create` method as an administrative workflow.

The next schema version must introduce a request aggregate with immutable lifecycle events:

```text
REQUESTED -> APPROVED -> ACTIVATED -> REVOKED
     |           |
     +-> REJECTED+
```

- `REQUESTED`: created by a verified platform requestor; not effective for authorization.
- `APPROVED`: approved by a different verified platform principal with a separately bootstrapped approval permission.
- `ACTIVATED`: grant row and authorization projection become effective atomically with audit and outbox records.
- `REJECTED`: terminal; no authorization effect.
- `REVOKED`: terminal for the activated grant; append-only history retained.

A request must bind the complete immutable grant tuple and validity window. Approval must bind the digest of that exact request so that changing any scope or date invalidates the approval.

## Bootstrap and trust boundary

Grant-administration permissions cannot be bootstrapped by the same grant-administration workflow they protect. Before enabling the workflow, define and implement one independently controlled bootstrap mechanism, for example a deployment-time, signed, reviewed platform-root grant imported by a dedicated migration/operational process. The bootstrap must be:

- out-of-band from tenant authentication and tenant membership;
- bound to a verified platform principal and exact permission/resource scope;
- evidence-backed, reviewable, and one-time or explicitly versioned;
- unavailable to ordinary application endpoints and runtime self-service;
- tested for replay, duplicate application, rollback, and unauthorized execution.

Do not invent a default administrator, seed a known principal, trust an environment variable as a principal identity, or silently allow all PLATFORM principals.

## Required ports and application boundary

The implementation should introduce narrow ports rather than leak infrastructure concerns:

- `PlatformPrincipalDirectoryPort`: resolves a principal and returns trusted principal kind/status; no caller-supplied kind assertion.
- `PlatformGrantRequestStorePort`: persists request state and append-only events with optimistic concurrency.
- `PlatformGrantAdministrationAuthorizationPort`: checks request/approve/revoke permissions using trusted platform context and exact scope.
- `PlatformGrantAuditPort` and outbox integration: reuse existing Security audit/event infrastructure after inspecting its actual transaction guarantees; do not create parallel audit stores.
- `PlatformGrantAdministrationService`: sole application use case for request, approve, reject, activate, and revoke. It derives actors from trusted context and orchestrates one unit of work.

The existing `PlatformGrantStorePort` should become an internal persistence dependency of this service, not a public endpoint contract. Keep the current PostgreSQL store's actor derivation as defense in depth; the service must not accept actor IDs.

## Implementation sequence and acceptance gates

1. Add the principal-directory SPI and a trusted implementation backed by the canonical Security principal source. Prove that non-platform, disabled, missing, and ambiguous principals are rejected.
2. Define the independent bootstrap process and exact initial administrative permission. Require operational review and immutable evidence.
3. Add the V207 request/approval lifecycle schema, immutable event triggers, digest binding, and idempotency constraints. Preserve V206 compatibility; do not rewrite historical grants.
4. Implement the application service and authorization checks. Ensure requestor != approver and that the approver's authority is not derived from the pending request.
5. Integrate audit and transactional outbox using existing Security infrastructure. Verify rollback across every write.
6. Add PostgreSQL integration tests for self-approval, forged target kind, bootstrap replay, exact-scope tampering, duplicate commands, concurrent approvals, expiry, revocation, and audit/outbox failure.
7. Wire endpoints only after the application service is complete. Add architecture tests that forbid endpoint/product modules from injecting the raw grant store.
8. Keep Finance's deny-by-default publication authorizer in place until a separately reviewed Finance adapter consumes the completed platform authorization contract.

## Explicit non-goals

- No automatic conversion of HUMAN or SERVICE principals into PLATFORM principals.
- No use of tenant roles, tenant memberships, or tenant-scoped audit tables for global platform authority.
- No wildcard permissions or implicit superuser role.
- No grant activation on request submission.
- No claim of production readiness from compilation or unit tests alone.
