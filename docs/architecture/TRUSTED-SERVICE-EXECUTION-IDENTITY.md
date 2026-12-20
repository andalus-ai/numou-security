# Trusted Service Execution Identity Contract

## Purpose and boundary

HTTP request identity and non-HTTP workload identity are separate trust paths. A scheduler, message consumer or service-to-service caller must not synthesize CurrentSecurity, copy tenant/actor claims from a payload, or reuse a request-scoped identity.

This milestone defines the framework-neutral contract for verifying an opaque workload credential. It does not ship a token issuer, JWT parser, cloud metadata adapter, scheduler integration or message-broker integration. Those require deployment-specific trust configuration and end-to-end verification.

## Contracts added

- ServiceExecutionCredential: opaque credential input. Its string representation is redacted. It is passed only to the verifier and must never be logged or persisted.
- ServiceExecutionIdentity: immutable verified identity claims: service principal ID, tenant binding, service name, issuer, audience, delegated scopes, token ID and validity interval.
- ServiceExecutionIdentityVerifierPort: SPI trust boundary. It verifies a credential against a server-selected expected tenant and audience and returns a verified identity or fails.
- ServiceExecutionIdentityService: application use case that calls the verifier and independently checks the exact tenant, audience, required scope and validity interval before returning an identity.

The verifier must use its own trusted clock. The caller cannot provide a timestamp to weaken expiry checks. The application service uses an injected trusted Clock for a second validity check.

## Mandatory verifier policy

A production implementation must:
1. Authenticate the credential using an explicitly configured trusted issuer or workload identity provider. Do not accept an issuer merely because it appears in the credential.
2. Validate cryptographic signature/proof and permitted algorithms or provider attestation.
3. Validate issuer, subject/service principal, expected audience, not-before and expiry.
4. Require the credential tenant binding to match the expected tenant selected by trusted server-side execution configuration.
5. Enforce a short, configured maximum token lifetime; a future issuedAt or expired credential is rejected.
6. Check token ID (jti) revocation and issuer/key rotation policy.
7. Bound claim sizes and delegated scopes; reject unknown or malformed security claims.
8. Fail closed on invalid credentials, unavailable revocation/policy infrastructure, malformed claims or verifier errors.

expectedTenantId and expectedAudience are trusted selectors. For scheduled tenant jobs they must come from protected job configuration/registration. For message consumers they must come from authenticated broker/consumer configuration or a separately verified event envelope—not from an arbitrary message field.

## Identity is not authorization

A verified workload identity proves which service is executing within a tenant and audience. Its scopes constrain delegated capability, but do not replace RBAC, resource authorization, tenant ownership, company/ledger ownership or domain invariants.

Do not automatically convert this identity into the existing Principal model yet. Principal.isPlatformPrincipal() currently treats an empty tenant-membership set as platform-level identity, while a workload's tenant binding is not necessarily human tenant membership. A safe authorization adapter needs an explicit service-principal kind and semantics before bridging into the existing AccessRequest path.

Do not copy workload claims into Foundation ExecutionContext and treat them as authorization evidence. Foundation remains neutral execution metadata.

## Existing Vault workload identity

VaultWorkloadIdentity and WorkloadIdentityResolverPort remain specific to Vault secret access policy. They must not become the general scheduler/messaging/service identity contract. The new Security identity is broader; Vault can later consume it through an explicit adapter while retaining its secret-specific authorization policy.

## Still required before production use

- A trusted issuer/verifier adapter (OIDC workload federation, SPIFFE/SPIRE, cloud workload identity or another explicitly selected provider).
- Issuer, audience, key rotation, revocation and maximum-lifetime configuration.
- Explicit service-principal semantics in authorization; no implicit mapping to human tenant membership or platform principal.
- Separate adapters and integration tests for scheduler, messaging and service-to-service ingress.
- Replay, expiry, tenant-confusion, wrong-audience, revoked-token, key-rotation and verifier-outage tests.
- Audit events that identify service principal, tenant, audience, token ID and action without logging the credential.
