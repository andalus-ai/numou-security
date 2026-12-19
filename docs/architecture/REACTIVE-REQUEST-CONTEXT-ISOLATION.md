# Reactive Request Context Isolation

## What this test covers

`ReactiveRequestContextIsolationTest` boots the Quarkus adapter and establishes two independent CDI request contexts concurrently. Each context receives a different verified principal and tenant through the same request-scoped `CurrentSecurity` bean. Both executions then cross a Mutiny `emitOn` thread hop and resolve the application-scoped Security and Foundation context providers.

The assertions prove, within this Quarkus test runtime, that:
- each asynchronous continuation sees its own tenant and principal;
- the Security domain context and Foundation execution metadata agree;
- the two concurrent executions do not observe each other's request identity;
- after request-context termination, neither provider can read an identity.

The adapter now declares `quarkus-smallrye-context-propagation` explicitly. Context propagation is a runtime dependency of this request/reactive integration, not a property supplied by `ThreadLocal`.

## Limits of this test

This test activates CDI request contexts directly; it does not exercise the full HTTP OIDC filter, Vert.x duplicated-context lifecycle, reverse proxies, or real token validation. Consuming applications must still add an HTTP-level integration test that sends concurrent authenticated requests with distinct tenants and checks identity after REST/Mutiny asynchronous stages.

Arbitrary executors, detached subscriptions, scheduled jobs and message consumers remain outside the HTTP request trust boundary. They must not inherit request identity implicitly. Use an explicit trusted service execution identity for those paths.

## Failure semantics

A request-scoped provider accessed after its CDI request context ends must fail with `ContextNotActiveException`; it must never return a prior request's identity, an empty default actor or a synthetic system principal.
