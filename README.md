# Numou Security

Security is a reusable capability repository in the Numou platform.

## Scope

- Contextual authorization contracts and policy evaluation
- Authentication, credential verification and request-security adapters
- Append-only security audit contracts and adapters
- Vault domain, SPI, application and persistence/cryptographic adapters
- No Social Graph implementation is published by this repository; cross-capability authorization wiring belongs in a host composition layer

## Ownership boundaries

- Core (andalus-ai/numu) owns Foundation, tenant lifecycle/context, runtime and shared platform contracts.
- Identity (numou-identity) owns canonical identity subjects, profiles and organization identity.
- Security (this repository) owns credentials and credential lifecycle policy, authentication/authorization enforcement, security audit and the active Vault capability.
- Tenant membership is not an application role. Authorization must evaluate the authenticated subject, verified tenant context, resource, action and relevant policy context.
- This repository consumes Core and Identity contracts; Core must never depend on this repository.

## Maven

Parent: tech.kayys.numou:numou-parent:0.1.0-SNAPSHOT
Shared platform BOM: tech.kayys.numou:numou-bom:0.1.0-SNAPSHOT
Capability BOM: tech.kayys.numou:numou-security-bom:0.1.0-SNAPSHOT
Source package repository: https://maven.pkg.github.com/andalus-ai/numu
Publication target: https://maven.pkg.github.com/andalus-ai/numou-security

Configure Maven settings with environment-backed GitHub credentials. Never commit tokens.

## Build

```bash
mvn -B -ntp verify
```

A clean independent build requires the neutral parent, shared platform BOM and all consumed Core artifacts to be published and accessible. CI verifies the active reactor against a clean local Maven repository populated from the current Core source.

## Capability ownership

- Authentication: credential verification, password hashing and upgrade, MFA, sessions and federation security.
- Authorization: contextual RBAC/ABAC, permission and policy evaluation, resource/action decisions and enforcement contracts.
- Security audit: authentication, credential lifecycle and policy-decision security records.
- Vault: secret lifecycle, encrypted secret storage, cryptographic envelope operations and PostgreSQL persistence.
- Password hashing: Argon2id for new hashes; BCrypt remains available only as a legacy verification bridge during migration.
- Social Graph authorization composition is not part of the Security capability release.

Identity owns canonical subjects and profile records. Security owns credential policy and verification; the credential persistence boundary must be explicitly composed and migrated without duplicating identity subjects. Core (numu) owns tenant lifecycle and tenant context. Tenant membership is not an implicit role grant. Business audit facts remain owned by their business capabilities.

## Scope notes

The active Maven reactor and Security BOM contain only the supported Security and Vault capability modules. Two older secret-management source trees, vault-secret/ and vault-secret-cloud/, remain as migration references but are excluded from both the release reactor and BOM. Reintroduce their functionality only through active Vault contracts, with explicit dependency ownership, tenant isolation, tests and a clean-room consumer build. Do not delete these source trees as part of this boundary correction.

The social-graph-adapter/ source is likewise retained as a migration artifact but excluded from the active reactor and Security BOM. Re-enable it only after a separately owned Social Graph capability publishes versioned domain/application contracts; Security must not absorb Social Graph ownership.

## Password credential migration

- `numou-security-password-argon2` writes new Argon2id v1.3 hashes in PHC string format. Its initial baseline is 19 MiB memory, two iterations, one lane, a 16-byte random salt and a 32-byte output.
- The policy is configurable and must be benchmarked on production-class hardware. The initial baseline is aligned with the OWASP Password Storage Cheat Sheet; it is not a universal latency or capacity guarantee.
- `MigratingPasswordCredentialAdapter` writes Argon2id and verifies both Argon2id and the existing Identity jBCrypt `$2a$` format. A verified BCrypt hash is marked for upgrade.
- The adapter does not persist credentials or perform the upgrade itself. The application must replace the hash atomically at the authoritative credential persistence boundary after successful verification.
- Encoded Argon2 parameters are treated as untrusted input and bounded before derivation. This prevents an attacker-controlled stored hash from requesting unbounded memory or CPU.
- Bouncy Castle `bcprov-jdk18on` is pinned to 1.87 for the Argon2 implementation. Keep it current through dependency/security review.
- The jBCrypt compatibility adapter remains isolated and is not used for new hashes by the migrating adapter.

## Source provenance

Extracted from andalus-ai/numu/security/ at source commit 9bd74574796486a3b86312b28f589e30de347885. The source monorepo remains the compatibility reference until clean builds, consumer migration and release acceptance pass.
