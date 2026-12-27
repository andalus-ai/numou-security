# M1.3d.2.7 — Service Authorization Policy Ownership Audit

## Status

Read-only cross-repository source audit and implementation gate. This milestone does not add a service-account table, policy adapter, verifier, credential issuer, or production workload access.

## Executive decision

Security must own the authoritative service-principal registration and service-authorization policy boundary. The current implementation has the authentication and orchestration contracts, but it does not yet have an authoritative registration lookup or a production service policy adapter.

Do not implement the adapter by reusing Identity's legacy `service_accounts`, `service_account_roles`, `authorization_policies`, or human `IdentityPolicyAdapter`. Those structures do not currently form a complete, supported service-principal lifecycle or service-specific policy contract, and doing so would contradict the documented capability ownership.

## Cross-repository source findings

### Security

The current Security main branch provides:

- `ServiceExecutionIdentity`: verified assertion with principal ID, tenant, service name, issuer, audience, delegated scopes, token ID and validity interval.
- `ServiceExecutionIdentityVerifierPort`: verifier SPI contract; no concrete production verifier was found in the inspected Security source tree.
- `ServiceExecutionIdentityService`: verifies an opaque credential and enforces the expected tenant, audience and validity interval.
- `ServiceAuthorizationService` and `ServiceAuthorizationPolicyPort`: separate service authorization orchestration and policy SPI.
- `AuditPort` and a PostgreSQL audit adapter: append-only audit persistence exists, but its current `AuditEntry` schema is generic and does not provide typed service actor, issuer, audience, token ID, policy revision or decision-reason fields.

The missing piece is not another token-scope helper. It is a trusted registration/policy source that binds the verified principal to an enabled service registration and evaluates exact capabilities against tenant and resource ownership.

### Identity

Identity's current ownership guidance assigns canonical Person/Organization subjects and profiles to Identity, while Security owns principals, service accounts, authentication, authorization and security audit.

The inspected Identity tree contains legacy `ServiceAccountEntity` and `ServiceAccountRoleEntity` persistence classes and corresponding DDL in the historical `V1__identity_rbac.sql`. The inspected source tree does not contain a service-account domain aggregate, application use case, repository port or complete lifecycle adapter. The legacy schema also couples service-account roles to `tenant_roles`, which is a human tenant-role model.

Identity's `IdentityPolicyAdapter` implements the human `PolicyPort`: it requires tenant membership and maps a Security `PrincipalId` to legacy `UserId` before querying effective permissions. This is deliberately unsuitable for service principals and must not be reused by `ServiceAuthorizationPolicyPort`.

Identity's `authorization_policies` repository is keyed by tenant and permission code and belongs to its existing human authorization integration. It is not an authoritative service registration store and does not establish service principal status, issuer/audience binding, token revocation, or service-specific resource constraints.

The legacy Identity service-account tables should be treated as migration evidence only. They must not be extended or used as the production source of truth. Any future cleanup/migration must be coordinated with Security and must preserve existing data until an explicit migration plan is approved.

### Finance

Finance owns accounting resources and resource resolution, including company, ledger and fiscal-period semantics. Security owns the service actor and authorization decision. Finance must expose resource ownership/resolution through capability-owned ports and enforce tenant/company/ledger predicates at its own repository boundary.

A service authorization allow must not replace Finance's `AccountingScope` validation or ledger ownership checks. A valid service principal, tenant binding or delegated scope is not proof of access to a particular ledger or accounting period.

## Required target model

The following is a target contract, not an assertion that these types or persistence currently exist.

### Security-owned service registration

A registration must be resolved by stable Security `PrincipalId`, with at least:

- principal ID and immutable registration ID;
- tenant binding and allowed audience set;
- canonical service identifier/name as descriptive metadata, not as the sole lookup key;
- lifecycle state (enabled, suspended, revoked) and effective timestamps;
- allowed issuer/workload trust domain;
- server-owned capability grants, each bound to an exact action and resource type;
- registration revision for optimistic concurrency and audit correlation;
- credential/revocation linkage sufficient to reject revoked or disabled workloads.

Issuer, audience, tenant and service identity must agree between the verified assertion and authoritative registration. A name match or scope claim alone is insufficient.

### Server-owned capability policy

Policy must resolve a requested `ActionType` and resource type to an exact registered capability. It must:

1. require an enabled registration for the verified principal and tenant;
2. require exact audience and trusted issuer/workload binding;
3. require the relevant delegated scope to be present in the verified assertion;
4. map that scope to an exact action/resource capability using server-owned configuration or persisted policy;
5. call the resource owner's trusted policy/ownership boundary for concrete resources;
6. enforce collection predicates independently from a collection-level decision;
7. deny unknown, ambiguous, expired, revoked, disabled or mismatched registrations;
8. fail closed on policy-store, registration-store, audit or ownership-check failure.

Do not support implicit wildcard grants. If wildcard capabilities are ever needed, define explicit bounded semantics, review, audit and tests rather than interpreting broad scope strings as global access.

### Resource ownership integration

Security must not query Finance or other capability tables directly. The service policy adapter should call an explicit resource-authorization/ownership port owned by the resource capability or a shared SPI contract. The owner must resolve the resource under the verified tenant and apply its own query predicates.

For Finance, the service path must preserve the same company/ledger/period invariants as human access. Tenant membership and service tenant binding do not imply access to all accounting companies or ledgers.

### Audit requirements

The decision evidence should identify, without recording credentials:

- principal ID and service registration ID/revision;
- tenant, issuer, audience and token ID;
- action, resource type and resource ID (or an explicit collection marker);
- allow/deny result and stable reason code;
- policy/registration revision and correlation/trace ID;
- decision timestamp.

Never record raw bearer credentials, credential digests, private keys, signed assertions or unbounded caller-controlled claim blobs. Audit durability requirements must be explicit: a decision must not be reported as an allow if required audit evidence cannot be committed.

The current generic `AuditEntry` / `platform_audit` contract does not yet provide typed fields for all of this evidence. Before using it as the sole service-authorization audit record, define a versioned structured extension or a dedicated decision-evidence contract and ensure its write is durable and tenant-safe. Do not overload free-form `changes` text with security-critical fields.

## Recommended implementation sequence

1. **M1.3d.2.7a — Security service-registration domain and SPI:** define the Security-owned registration aggregate, repository/lookup port, lifecycle and revision semantics. Keep domain framework- and persistence-free.
2. **M1.3d.2.7b — Registration persistence:** implement a Security-owned PostgreSQL adapter with tenant-scoped constraints, optimistic concurrency, revocation serialization and migration tests.
3. **M1.3d.2.7c — Service policy evaluator:** implement exact server-owned scope-to-action/resource mapping, registration checks, resource-owner delegation and fail-closed behavior.
4. **M1.3d.2.7d — Decision audit evidence:** define structured decision evidence and transactional/outbox durability; avoid credential disclosure.
5. **M1.3d.2.8 — Trusted workload verifier:** choose and implement an issuer/provider integration (e.g. workload federation or SPIFFE-compatible trust) only after threat model, key rotation, replay/revocation and deployment trust configuration are specified.
6. **M1.3d.2.9 — Ingress integrations:** integrate schedulers, message consumers and service-to-service adapters using trusted tenant/audience configuration; test context isolation and retries.

These should remain independently reviewable. Do not combine a verifier, registration persistence and every ingress adapter into one large change.

## Required tests

- unknown principal, missing registration, disabled/revoked registration and stale registration revision deny;
- wrong tenant, issuer or audience deny before resource policy is called;
- token scopes absent from server-owned capability mapping do not authorize;
- caller cannot supply or override a required scope, tenant, audience or registration ID;
- scope/action/resource mismatch denies, including attempted wildcard expansion;
- concrete resource ownership is checked under verified tenant;
- collection authorization produces a query predicate/authorized scope and never a global tenant scan;
- resource owner outage, registration-store outage, policy-store outage and audit failure never become allow;
- duplicate registration and concurrent revoke/update are race-safe;
- credential/token ID is audited without recording the raw credential or digest;
- replay, expiry, clock skew and revocation behavior are covered by verifier-specific tests;
- human authorization behavior remains unchanged and service actors never pass through human membership or role mapping.

## Explicit non-goals

- No reuse of Identity's legacy service-account role model.
- No service scopes mapped to human roles or tenant role permissions.
- No use of Vault workload identity as the general workload identity.
- No Finance-specific ledger/company policy inside Security.
- No default allow, in-memory production registry or hard-coded development credential.
- No claim of production readiness until verifier, registration, policy, audit and ingress integration gates pass.

## Source review

Reviewed the current main branches of `numou-security`, `numou-identity` and `numou-finance`, including Security service identity and authorization contracts, Identity's ownership guidance and legacy service-account schema/entities, Identity's human policy adapter, Security's audit port/PostgreSQL adapter, and Finance's ledger authorization integration contract.

This was a source/documentation audit. No cross-repository runtime behavior, Maven build, database migration or production integration test was executed.
