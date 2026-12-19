package tech.kayys.numou.security.credential.postgres;

import io.quarkus.hibernate.reactive.panache.PanacheEntityBase;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/** Stores only keyed digests; bearer secrets are never persisted. */
@Entity
@Table(name = "security_capability_credentials",
       uniqueConstraints = @UniqueConstraint(name = "uq_capability_credential_digest",
               columnNames = {"key_version", "secret_digest"}))
public class CapabilityCredentialEntity extends PanacheEntityBase {
    @Id @Column(name = "credential_reference", nullable = false, updatable = false)
    public UUID reference;
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;
    @Column(name = "purpose", nullable = false, updatable = false, length = 64)
    public String purpose;
    @Column(name = "resource_type", nullable = false, updatable = false, length = 64)
    public String resourceType;
    @Column(name = "resource_id", nullable = false, updatable = false, length = 256)
    public String resourceId;
    @Column(name = "key_version", nullable = false, updatable = false)
    public int keyVersion;
    @Column(name = "secret_digest", nullable = false, updatable = false, length = 32)
    public byte[] secretDigest;
    @Column(name = "expires_at", nullable = false, updatable = false)
    public Instant expiresAt;
    @Column(name = "created_at", nullable = false, updatable = false)
    public Instant createdAt;
    @Column(name = "revoked_at")
    public Instant revokedAt;
}
