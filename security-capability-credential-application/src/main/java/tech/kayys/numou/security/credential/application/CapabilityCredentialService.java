package tech.kayys.numou.security.credential.application;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.credential.domain.*;
import tech.kayys.numou.security.credential.spi.CapabilityCredentialRepositoryPort;
import tech.kayys.numou.security.credential.spi.CredentialDigestPort;
import tech.kayys.numou.security.credential.spi.CredentialSecretGeneratorPort;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Issues, validates and revokes opaque capability credentials.
 * Raw bearer material is returned once and is never persisted by this service.
 */
public final class CapabilityCredentialService {
    private static final String SECRET_PATTERN = "[A-Za-z0-9_-]{43}";
    private final CapabilityCredentialRepositoryPort repository;
    private final CredentialSecretGeneratorPort secrets;
    private final CredentialDigestPort digests;
    private final Clock clock;
    private final Duration maximumLifetime;

    public CapabilityCredentialService(CapabilityCredentialRepositoryPort repository,
                                       CredentialSecretGeneratorPort secrets,
                                       CredentialDigestPort digests, Clock clock,
                                       Duration maximumLifetime) {
        this.repository = Objects.requireNonNull(repository, "repository is required");
        this.secrets = Objects.requireNonNull(secrets, "secrets is required");
        this.digests = Objects.requireNonNull(digests, "digests is required");
        this.clock = Objects.requireNonNull(clock, "clock is required");
        if (maximumLifetime == null || maximumLifetime.isNegative() || maximumLifetime.isZero())
            throw new IllegalArgumentException("maximumLifetime must be positive");
        this.maximumLifetime = maximumLifetime;
    }

    /** The token is returned exactly once; callers must deliver it securely and not log it. */
    public Uni<IssuedCapabilityCredential> issue(CredentialResource resource,
                                                   CredentialPurpose purpose,
                                                   Instant expiresAt) {
        Objects.requireNonNull(resource, "resource is required");
        Objects.requireNonNull(purpose, "purpose is required");
        Objects.requireNonNull(expiresAt, "expiresAt is required");
        Instant now = clock.instant();
        if (!expiresAt.isAfter(now) || expiresAt.isAfter(now.plus(maximumLifetime)))
            return Uni.createFrom().failure(new IllegalArgumentException("credential expiry is outside the allowed lifetime"));

        CapabilityCredentialId id = CapabilityCredentialId.generate();
        String secret = secrets.generateSecret();
        if (secret == null || !secret.matches(SECRET_PATTERN))
            return Uni.createFrom().failure(new IllegalStateException("secret generator must return 32-byte base64url material"));
        int keyVersion = digests.activeKeyVersion();
        if (keyVersion < 1) return Uni.createFrom().failure(new IllegalStateException("active digest key version must be positive"));
        CredentialDigest digest = digests.digest(secret, id.value().toString(), purpose, resource, keyVersion);
        CapabilityCredential credential = new CapabilityCredential(
                id, resource, purpose, digest, keyVersion, now, expiresAt, null);
        return repository.create(credential)
                .replaceWith(new IssuedCapabilityCredential(id, id.value() + "." + secret, expiresAt));
    }

    /** Resolves a bearer token only for the exact tenant, purpose and resource requested. */
    public Uni<ResolvedCapabilityCredential> resolve(String presentedToken,
                                                       CredentialResource expectedResource,
                                                       CredentialPurpose expectedPurpose) {
        Objects.requireNonNull(expectedResource, "expectedResource is required");
        Objects.requireNonNull(expectedPurpose, "expectedPurpose is required");
        ParsedToken token = parse(presentedToken);
        return repository.find(expectedResource.tenantId(), token.id())
                .flatMap(found -> {
                    CapabilityCredential credential = found.orElseThrow(InvalidCapabilityCredentialException::new);
                    Instant now = clock.instant();
                    if (!credential.usableAt(now)
                            || !credential.resource().equals(expectedResource)
                            || !credential.purpose().equals(expectedPurpose))
                        return Uni.createFrom().failure(new InvalidCapabilityCredentialException());
                    CredentialDigest actual = digests.digest(token.secret(), token.id().value().toString(),
                            credential.purpose(), credential.resource(), credential.digestKeyVersion());
                    if (!MessageDigest.isEqual(actual.value(), credential.digest().value()))
                        return Uni.createFrom().failure(new InvalidCapabilityCredentialException());
                    return repository.confirmUsable(expectedResource.tenantId(), credential.id(), now)
                            .flatMap(stillUsable -> {
                                if (!stillUsable)
                                    return Uni.createFrom().failure(new InvalidCapabilityCredentialException());
                                return Uni.createFrom().item(new ResolvedCapabilityCredential(
                                        credential.id(), credential.resource(), credential.purpose(),
                                        credential.issuedAt(), credential.expiresAt()));
                            });
                });
    }

    /** Internal trusted revocation by tenant-scoped reference; repeated calls are idempotent. */
    public Uni<Boolean> revoke(UUID tenantId, CapabilityCredentialId id) {
        Objects.requireNonNull(tenantId, "tenantId is required");
        Objects.requireNonNull(id, "id is required");
        return repository.revoke(tenantId, id, clock.instant());
    }

    private ParsedToken parse(String value) {
        if (value == null || value.length() > 100 || value.indexOf('.') < 1
                || value.indexOf('.') != value.lastIndexOf('.'))
            throw new InvalidCapabilityCredentialException();
        int separator = value.indexOf('.');
        try {
            CapabilityCredentialId id = CapabilityCredentialId.of(UUID.fromString(value.substring(0, separator)));
            String secret = value.substring(separator + 1);
            if (!secret.matches(SECRET_PATTERN)) throw new InvalidCapabilityCredentialException();
            return new ParsedToken(id, secret);
        } catch (IllegalArgumentException invalid) {
            throw new InvalidCapabilityCredentialException();
        }
    }

    private record ParsedToken(CapabilityCredentialId id, String secret) {}

    public record IssuedCapabilityCredential(CapabilityCredentialId reference, String token, Instant expiresAt) {
        public IssuedCapabilityCredential {
            Objects.requireNonNull(reference, "reference is required");
            Objects.requireNonNull(token, "token is required");
            Objects.requireNonNull(expiresAt, "expiresAt is required");
        }
        @Override public String toString() {
            return "IssuedCapabilityCredential[reference=" + reference + ", token=REDACTED, expiresAt=" + expiresAt + "]";
        }
    }

    public record ResolvedCapabilityCredential(CapabilityCredentialId reference, CredentialResource resource,
                                               CredentialPurpose purpose, Instant issuedAt, Instant expiresAt) {}

}
