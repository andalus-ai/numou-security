# Trusted Request Execution Context and Reactive Propagation

## Existing context model

The platform already has three distinct mechanisms:

- Foundation `ExecutionContext` is neutral metadata (tenant, actor, correlation, tracing, time, locale and attributes).
- Foundation `CurrentExecutionContext` is a `ThreadLocal` convenience holder. It is not a trusted identity source and must not be used as the authorization context in reactive request processing.
- Security `CurrentSecurity` is a request-scoped holder populated only after OIDC identity validation and tenant resolution in `RequestSecurityFilter`.

The Security application contract `SecurityContextProvider` existed, but its only request bridge lived in the Social Graph integration adapter. That made a cross-capability Security contract depend on an optional integration module outside the active release reactor.

## Changes in this milestone

The request bridge now lives in the core Security adapter:

- `CurrentRequestSecurityContextProvider` implements Security's application `SecurityContextProvider` for all consuming capabilities.
- `VerifiedExecutionContextProvider` projects the verified principal ID and tenant into Foundation's neutral `ExecutionContextProvider`.
- Both providers read only `CurrentSecurity`; they never reconstruct identity from headers, request bodies, token strings or generic execution attributes.
- Absence of a verified request context returns empty from the optional Security provider and throws from required accessors. The Foundation bridge throws; it does not return `ExecutionContext.empty()`, an anonymous actor or a synthetic system identity.

The old Social Graph-local provider was removed so applications do not discover two competing CDI implementations of the same Security contract.

## Reactive lifecycle rules

- Keep authenticated request identity in CDI `@RequestScoped` state associated with the active Quarkus request/Vert.x duplicated context.
- Read the request-scoped provider inside the active request execution. Do not capture a request-scoped identity in a singleton field, static field, executor task or detached callback.
- Do not copy verified identity into `CurrentExecutionContext` or another `ThreadLocal` to cross Mutiny thread switches.
- Mutiny/Quarkus request-context propagation must be verified with an integration test in the consuming Quarkus application; these unit tests only verify the provider mapping and fail-closed behavior.
- Do not assume arbitrary executors, detached subscriptions, messaging consumers or scheduled jobs inherit HTTP request context.

## Background and service execution

This milestone deliberately does not manufacture a background identity. A scheduled job, message consumer or service-to-service call without a verified request context fails closed through these providers.

A subsequent milestone must introduce an explicit trusted service-execution issuance boundary (service principal, tenant, allowed capability/action, issuer and expiry), with separate adapters for scheduler, messaging and service authentication. The identity must be issued from authenticated service configuration/credentials or a trusted workload identity, never from message headers or job payloads alone. It must have explicit lifetime, audience and revocation semantics.

## Verification still required

- Quarkus integration test with two interleaved reactive requests proving tenant/principal isolation across asynchronous Mutiny stages.
- Detached/background execution test proving request identity is absent.
- CDI boot test proving one unambiguous `SecurityContextProvider` and `ExecutionContextProvider` bean is available in a consuming application.
- End-to-end tests for scheduler, messaging and service-to-service identities before those paths are enabled.
