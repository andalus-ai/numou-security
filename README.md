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
- Identity (numou-identity) owns canonical users, principals, profiles and organization identity.
- Security (this repository) owns credential policy/lifecycle, password verification, authentication/authorization enforcement, security audit and the active Vault capability.
- Tenant membership is not an application role. Authorization must evaluate the authenticated subject, verified tenant context, resource, action and relevant policy context.
- This repository consumes Core and Identity contracts; Core must never depend on this repository.

## Maven

Parent: tech.kayys.numou:numou-parent:0.1.0-SNAPSHOT
Shared platform BOM: tech.kayys.numou:numou-bom:0.1.0-SNAPSHOT
Capability BOM: tech.kayys.numou:numou-security-bom:0.1.0-SNAPSHOT
Source package repository: https://maven.pkg.github.com/andalus-ai/numu
Publication target: https://maven.pkg.github.com/andalus-ai/numou-security

Configure Maven settings so the neutral parent can be resolved before the project POM is read. Add a server and an active repository profile (substitute a suitable username and inject the token through an environment variable):

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>${env.GITHUB_ACTOR}</username>
      <password>${env.GITHUB_TOKEN}</password>
    </server>
  </servers>
  <profiles>
    <profile>
      <id>numou-packages</id>
      <repositories>
        <repository>
          <id>github</id>
          <url>https://maven.pkg.github.com/andalus-ai/numu</url>
        </repository>
      </repositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>numou-packages</activeProfile>
  </activeProfiles>
</settings>
```

The token needs package read access to the Core repository and package write access to this repository for publication. Never commit credentials.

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
- Credential persistence: Security owns password credential records in `security_password_credentials`; Identity retains only canonical subject/user records. The credential adapter uses the active Hibernate Reactive session so host unit-of-work transactions include user and credential writes.
- Social Graph authorization composition is not part of the Security capability release.

Identity owns canonical users, principals and profile records. Security owns credential policy and verification; credential record persistence must be migrated behind an explicitly owned Security persistence boundary without duplicating identity subjects. Core (`numu`) owns tenant lifecycle and tenant context. Tenant membership is not an implicit role grant. Business audit facts remain owned by their business capabilities.

## Build prerequisites

- Java 21.
- Published `tech.kayys.numou:numou-parent:0.1.0-SNAPSHOT` and Core platform BOM `tech.kayys.numou:numou-bom:0.1.0-SNAPSHOT`.
- Core Foundation and other platform contracts referenced by the active Security/Vault reactor.
- GitHub Packages read access to `andalus-ai/numu` and write access to this repository's package endpoint.

Configure credentials using environment-backed Maven settings; never commit tokens. A clean independent build is not accepted until the parent, Core BOM and all required Core artifacts resolve from GitHub Packages in a clean environment.

## Scope notes

The active Maven reactor and Security BOM contain only the supported Security and Vault capability modules. Two older secret-management source trees, `vault-secret/` and `vault-secret-cloud/`, remain in the repository as migration references but are deliberately excluded from both the release reactor and BOM. They currently use obsolete package/API contracts (including runtime secret-resolution and authorization types that are not supplied by this repository's active dependency graph), so they must not be compiled or published as supported artifacts. Reintroduce their functionality only through the active Vault contracts, with explicit dependency ownership, tenant isolation, tests and a clean-room consumer build. Do not delete these source trees as part of this boundary correction.

The `social-graph-adapter/` source is likewise retained as a migration artifact but excluded from the active reactor and Security BOM. Re-enable it only after a separately owned Social Graph capability publishes versioned domain/application contracts; Security must not absorb Social Graph ownership.

## Opaque capability credentials

The dedicated `numou-security-capability-credential-domain`, `-spi` and `-application` modules define reusable, tenant/resource/purpose-bound bearer credentials. They are distinct from password credentials and Vault secrets.

The contract returns bearer material once in an opaque `credential-id.secret` form and exposes the credential ID separately as the durable reference. Persistence stores only a 32-byte keyed digest, digest key version, tenant/resource binding, purpose, issue/expiry and revocation metadata. Digest computation is an infrastructure port and must use a managed, versioned HMAC-SHA-256 key; the digest input must bind the ID, tenant, purpose and resource. Old digest keys must remain available until every credential using them has expired or been revoked.

Resolution requires the exact expected tenant, purpose and resource, checks status and expiry, and compares digests in constant time. Invalid, expired, revoked and mismatched credentials return a uniform failure. Revocation is tenant-scoped and idempotent. Do not use password hashing, Vault reveal, JWTs or tenant membership as substitutes.

The current milestone establishes the public domain/SPI/application contracts only. The CSPRNG/HMAC implementation, PostgreSQL persistence adapter, concurrency guarantees, key-provider integration and clean-room consumer verification are follow-up implementation gates. Hosts must not enable capability-credential flows until those adapters are available and tested.

## Password credential migration

- `numou-security-password-argon2` writes new Argon2id v1.3 hashes in PHC string format. Its initial baseline is 19 MiB memory, two iterations, one lane, a 16-byte random salt and a 32-byte output.
- The policy is configurable and must be benchmarked on production-class hardware. The initial baseline is aligned with the OWASP Password Storage Cheat Sheet; it is not a universal latency or capacity guarantee.
- `MigratingPasswordCredentialAdapter` writes Argon2id and verifies both Argon2id and the existing Identity jBCrypt `$2a$` format. A verified BCrypt hash is marked for upgrade.
- The adapter does not persist credentials or perform the upgrade itself. The application must replace the hash atomically at the authoritative credential persistence boundary after successful verification.
- Encoded Argon2 parameters are treated as untrusted input and bounded before derivation. This prevents an attacker-controlled stored hash from requesting unbounded memory or CPU. Host applications must also rate-limit authentication attempts and cap concurrent KDF work on a bounded worker pool, never on a reactive event loop.
- Bouncy Castle `bcprov-jdk18on` is pinned to 1.87 for the Argon2 implementation. Keep it current through dependency/security review.
- The jBCrypt compatibility adapter remains isolated and is not used for new hashes by the migrating adapter.

## Password credential persistence

The Security capability exposes `PasswordCredentialStorePort` and the `numou-security-credential-postgres` adapter. The adapter persists one password credential per opaque subject UUID and uses optimistic compare-and-set for hash upgrades. It uses the caller's active Hibernate Reactive session; it does not start an independent transaction.

The schema migration is at `db/migration/security-credentials/V202__security_password_credentials.sql`. Configure Flyway to include the adapter's `db/migration/security-credentials` location. The schema migration is identity-neutral; host capabilities own any legacy-data backfill and removal of old columns. The Identity cutover must run its backfill after V202 and remove `identity_users.password_hash` only after validation.

Credential creation and Identity user creation must execute inside the same host UnitOfWork/session transaction. A rehash must call `replaceHashIfVersion` after successful verification; false means a concurrent credential change won and the stale replacement must be discarded.

## Source provenance

Extracted from andalus-ai/numu/security/ at source commit `9bd74574796486a3b86312b28f589e30de347885`. The source monorepo remains the compatibility reference until clean builds, consumer migration and release acceptance pass.
