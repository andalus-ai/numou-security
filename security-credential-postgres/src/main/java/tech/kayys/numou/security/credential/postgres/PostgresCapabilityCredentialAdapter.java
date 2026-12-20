package tech.kayys.numou.security.credential.postgres;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import tech.kayys.numou.security.domain.capability.*;
import tech.kayys.numou.security.spi.port.CapabilityCredentialKeyProvider;
import tech.kayys.numou.security.spi.port.CapabilityCredentialPort;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

@ApplicationScoped
public class PostgresCapabilityCredentialAdapter implements CapabilityCredentialPort {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String HMAC = "HmacSHA256";
    private final CapabilityCredentialKeyProvider keys;

    public PostgresCapabilityCredentialAdapter(CapabilityCredentialKeyProvider keys) {
        this.keys = Objects.requireNonNull(keys);
    }

    @Override
    public Uni<IssuedCapabilityCredential> issue(CapabilityCredentialBinding binding) {
        Objects.requireNonNull(binding, "binding is required");
        Instant now = Instant.now();
        if (!binding.expiresAt().isAfter(now))
            return Uni.createFrom().failure(new IllegalArgumentException("expiry must be in the future"));
        int version = keys.currentKeyVersion();
        byte[] key = requireKey(keys.verificationKeys(), version);
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        byte[] encoded = Base64.getUrlEncoder().withoutPadding().encode(random);
        char[] secret = new char[encoded.length];
        for (int i = 0; i < encoded.length; i++) secret[i] = (char) (encoded[i] & 0xff);
        Arrays.fill(encoded, (byte) 0);
        Arrays.fill(random, (byte) 0);
        byte[] digest;
        try { digest = digest(key, secret); }
        finally { Arrays.fill(key, (byte) 0); }
        CapabilityCredentialReference reference = CapabilityCredentialReference.generate();
        return Panache.withTransaction(() -> Panache.getSession().chain(session -> {
            CapabilityCredentialEntity row = new CapabilityCredentialEntity();
            row.reference = reference.value();
            row.tenantId = binding.tenantId();
            row.purpose = binding.purpose();
            row.resourceType = binding.resourceType();
            row.resourceId = binding.resourceId();
            row.keyVersion = version;
            row.secretDigest = digest.clone();
            row.expiresAt = binding.expiresAt();
            row.createdAt = now;
            return session.persist(row).replaceWith(new IssuedCapabilityCredential(reference, secret, binding.expiresAt()));
        })).eventually(() -> {
            Arrays.fill(digest, (byte) 0);
            return Uni.createFrom().voidItem();
        });
    }

    @Override
    public Uni<Optional<CapabilityCredentialReference>> resolve(char[] presentedSecret, UUID tenantId,
            String purpose, String resourceType, String resourceId, Instant now) {
        Objects.requireNonNull(presentedSecret);
        Objects.requireNonNull(tenantId);
        Objects.requireNonNull(now);
        Map<Integer, byte[]> verificationKeys = keys.verificationKeys();
        List<Map.Entry<Integer, byte[]>> orderedKeys = new ArrayList<>(verificationKeys.entrySet());
        List<byte[]> digests = new ArrayList<>();
        try {
            for (var entry : verificationKeys.entrySet()) {
                byte[] key = entry.getValue().clone();
                try { digests.add(digest(key, presentedSecret)); }
                finally { Arrays.fill(key, (byte) 0); }
            }
        } catch (Exception e) {
            digests.forEach(d -> Arrays.fill(d, (byte) 0));
            verificationKeys.values().forEach(k -> Arrays.fill(k, (byte) 0));
            return Uni.createFrom().failure(e);
        }
        verificationKeys.values().forEach(k -> Arrays.fill(k, (byte) 0));
        return Panache.withTransaction(() -> Panache.getSession().chain(session -> {
            Uni<Optional<CapabilityCredentialReference>> lookup = Uni.createFrom().item(Optional.empty());
            for (int index = 0; index < orderedKeys.size(); index++) {
                final int keyVersion = orderedKeys.get(index).getKey();
                final byte[] candidate = digests.get(index).clone();
                lookup = lookup.flatMap(found -> {
                    if (found.isPresent()) return Uni.createFrom().item(found);
                    return session.createSelectionQuery("""
                            from CapabilityCredentialEntity c
                            where c.tenantId = :tenant and c.purpose = :purpose
                              and c.resourceType = :resourceType and c.resourceId = :resourceId
                              and c.keyVersion = :keyVersion and c.secretDigest = :digest
                              and c.revokedAt is null and c.expiresAt > :now
                            """, CapabilityCredentialEntity.class)
                            .setParameter("tenant", tenantId).setParameter("purpose", purpose)
                            .setParameter("resourceType", resourceType).setParameter("resourceId", resourceId)
                            .setParameter("keyVersion", keyVersion).setParameter("digest", candidate)
                            .setParameter("now", now).getSingleResultOrNull()
                            .map(row -> Optional.ofNullable(row).map(r -> new CapabilityCredentialReference(r.reference)));
                });
            }
            return lookup;
        })).eventually(() -> {
            digests.forEach(d -> Arrays.fill(d, (byte) 0));
            return Uni.createFrom().voidItem();
        });
    }

    @Override
    public Uni<Void> revoke(UUID tenantId, String purpose, CapabilityCredentialReference reference, Instant revokedAt) {
        Objects.requireNonNull(tenantId); Objects.requireNonNull(reference); Objects.requireNonNull(revokedAt);
        return Panache.withTransaction(() -> Panache.getSession().chain(session ->
                session.find(CapabilityCredentialEntity.class, reference.value(), LockModeType.PESSIMISTIC_WRITE)
                        .flatMap(row -> {
                            if (row == null || !row.tenantId.equals(tenantId) || !row.purpose.equals(purpose))
                                return Uni.createFrom().voidItem();
                            if (row.revokedAt == null) row.revokedAt = revokedAt;
                            return session.flush();
                        }).replaceWithVoid()));
    }

    private static byte[] requireKey(Map<Integer, byte[]> keys, int version) {
        byte[] key = keys.get(version);
        if (key == null || key.length < 32) throw new IllegalStateException("active HMAC key unavailable or too short");
        return key.clone();
    }

    private static byte[] digest(byte[] key, char[] secret) throws Exception {
        byte[] input = new byte[secret.length];
        for (int i = 0; i < secret.length; i++) {
            if (secret[i] > 0x7f) throw new IllegalArgumentException("credential must be ASCII");
            input[i] = (byte) secret[i];
        }
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(input);
        } finally { Arrays.fill(input, (byte) 0); }
    }
}
