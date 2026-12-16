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
- Security adapters: Quarkus request/security filters and replaceable credential-verification implementations. The BCrypt module is a compatibility adapter, not a declaration of the final password-hashing policy.
- Social Graph authorization composition is not part of the Security capability release.

Identity owns canonical subjects and profile records. Security owns credential policy and verification; the credential persistence boundary must be explicitly composed and migrated without duplicating identity subjects. Core (numu) owns tenant lifecycle and tenant context. Tenant membership is not an implicit role grant. Business audit facts remain owned by their business capabilities.

## Build prerequisites

- Java 21.
- Published tech.kayys.numou:numou-parent:0.1.0-SNAPSHOT and Core platform BOM tech.kayys.numou:numou-bom:0.1.0-SNAPSHOT.
- Core Foundation and other platform contracts referenced by the active Security/Vault reactor.
- GitHub Packages read access to andalus-ai/numu and write access to this repository's package endpoint.

Configure credentials using environment-backed Maven settings; never commit tokens. A clean independent build is not accepted until the parent, Core BOM and all required Core artifacts resolve from GitHub Packages in a clean environment.

## Scope notes

The active Maven reactor and Security BOM contain only the supported Security and Vault capability modules. Two older secret-management source trees, vault-secret/ and vault-secret-cloud/, remain in the repository as migration references but are deliberately excluded from both the release reactor and BOM. They currently use obsolete package/API contracts, so they must not be compiled or published as supported artifacts. Reintroduce their functionality only through the active Vault contracts, with explicit dependency ownership, tenant isolation, tests and a clean-room consumer build. Do not delete these source trees as part of this boundary correction.

The social-graph-adapter/ source is likewise retained as a migration artifact but excluded from the active reactor and Security BOM. Re-enable it only after a separately owned Social Graph capability publishes versioned domain/application contracts; Security must not absorb Social Graph ownership.

## Password compatibility adapter

numou-security-password-bcrypt preserves the existing Identity org.mindrot:jbcrypt BCrypt format ($2a$) and supports rehash decisions based on a configured minimum work factor. It does not move credential persistence, switch the Identity login path, bulk-rehash records or select the final password-hashing algorithm. Configure the work factor explicitly and calibrate it on production-class hardware before deployment. The jBCrypt API requires a transient immutable String; callers should still clear their mutable input arrays in a finally block, but must not assume this erases every in-memory copy.

## Source provenance

Extracted from andalus-ai/numu/security/ at source commit 9bd74574796486a3b86312b28f589e30de347885. The source monorepo remains the compatibility reference until clean builds, consumer migration and release acceptance pass.
