package tech.kayys.numou.security.platform.principal.postgres;

import io.smallrye.mutiny.Uni;
import io.smallrye.mutiny.infrastructure.Infrastructure;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.authorization.PlatformPrincipalEnrollment;
import tech.kayys.numou.security.domain.authorization.PlatformPrincipalEnrollmentStatus;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.spi.port.PlatformPrincipalEnrollmentRepositoryPort;

import javax.sql.DataSource;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** Read-only exact-match lookup for the trusted platform authentication boundary. */
@ApplicationScoped
public class PostgresPlatformPrincipalEnrollmentRepository
        implements PlatformPrincipalEnrollmentRepositoryPort {
    private final DataSource dataSource;

    @Inject
    public PostgresPlatformPrincipalEnrollmentRepository(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource is required");
    }

    @Override
    public Uni<Optional<PlatformPrincipalEnrollment>> findByIssuerAndSubject(String issuer, String subject) {
        String exactIssuer = required(issuer, "issuer");
        String exactSubject = required(subject, "subject");
        return Uni.createFrom().item(() -> find(exactIssuer, exactSubject))
                .runSubscriptionOn(Infrastructure.getDefaultWorkerPool());
    }

    private Optional<PlatformPrincipalEnrollment> find(String issuer, String subject) {
        String sql = """
                SELECT enrollment_id, principal_id, issuer, subject, allowed_audiences,
                       required_authentication_strength, status, effective_at, expires_at,
                       evidence_ref, version
                FROM security_platform_principal_enrollment
                WHERE issuer = ? AND subject = ?
                """;
        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, issuer);
            statement.setString(2, subject);
            try (ResultSet rows = statement.executeQuery()) {
                if (!rows.next()) return Optional.empty();
                PlatformPrincipalEnrollment enrollment = map(rows);
                if (rows.next()) {
                    throw new IllegalStateException("issuer/subject enrollment uniqueness invariant violated");
                }
                return Optional.of(enrollment);
            }
        } catch (SQLException exception) {
            throw new IllegalStateException("Unable to resolve platform principal enrollment", exception);
        }
    }

    private static PlatformPrincipalEnrollment map(ResultSet row) throws SQLException {
        Array audienceArray = row.getArray("allowed_audiences");
        List<String> audiences;
        try {
            String[] values = (String[]) audienceArray.getArray();
            audiences = List.copyOf(Arrays.asList(values));
        } finally {
            audienceArray.free();
        }
        Timestamp expires = row.getTimestamp("expires_at");
        return new PlatformPrincipalEnrollment(
                row.getObject("enrollment_id", java.util.UUID.class),
                PrincipalId.of(row.getObject("principal_id", java.util.UUID.class)),
                row.getString("issuer"),
                row.getString("subject"),
                audiences,
                row.getString("required_authentication_strength"),
                PlatformPrincipalEnrollmentStatus.valueOf(row.getString("status")),
                row.getTimestamp("effective_at").toInstant(),
                expires == null ? null : expires.toInstant(),
                row.getString("evidence_ref"),
                row.getLong("version"));
    }

    private static String required(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (value.isBlank()) throw new IllegalArgumentException(name + " cannot be blank");
        return value;
    }
}
