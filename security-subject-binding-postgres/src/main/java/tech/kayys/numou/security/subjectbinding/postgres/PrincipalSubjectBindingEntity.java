package tech.kayys.numou.security.subjectbinding.postgres;

import io.quarkus.hibernate.reactive.panache.PanacheEntityBase;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_principal_subject_bindings")
public class PrincipalSubjectBindingEntity extends PanacheEntityBase {
    @Id
    @Column(name = "binding_id", nullable = false, updatable = false)
    public UUID id;
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;
    @Column(name = "principal_id", nullable = false, updatable = false)
    public UUID principalId;
    @Column(name = "subject_id", nullable = false, updatable = false)
    public UUID subjectId;
    @Column(name = "subject_type", nullable = false, updatable = false, length = 24)
    public String subjectType;
    @Column(name = "verification_reference", nullable = false, updatable = false, length = 256)
    public String verificationReference;
    @Column(name = "verified_at", nullable = false, updatable = false)
    public Instant verifiedAt;
    @Column(name = "created_at", nullable = false, updatable = false)
    public Instant createdAt;
    @Column(name = "revoked_at")
    public Instant revokedAt;
    @Column(name = "version", nullable = false)
    public long version;
}
