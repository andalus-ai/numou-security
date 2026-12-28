package tech.kayys.numou.security.platform.principal.postgres;

import io.smallrye.mutiny.Uni;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import org.postgresql.ds.PGSimpleDataSource;
import tech.kayys.numou.security.domain.authorization.PlatformPrincipalEnrollmentStatus;
import tech.kayys.numou.security.spi.port.PlatformPrincipalEnrollmentRepositoryPort;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers(disabledWithoutDocker = true)
class PostgresPlatformPrincipalEnrollmentRepositoryTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private static PGSimpleDataSource dataSource;
    private static PlatformPrincipalEnrollmentRepositoryPort repository;

    @BeforeAll
    static void setUp() throws Exception {
        dataSource = new PGSimpleDataSource();
        dataSource.setURL(POSTGRES.getJdbcUrl());
        dataSource.setUser(POSTGRES.getUsername());
        dataSource.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        repository = new PostgresPlatformPrincipalEnrollmentRepository(dataSource);

        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement("""
                     INSERT INTO security_platform_principal_enrollment
                     (enrollment_id, principal_id, issuer, subject, allowed_audiences,
                      required_authentication_strength, status, effective_at, expires_at,
                      evidence_ref, created_at, version)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                     """)) {
            statement.setObject(1, UUID.fromString("00000000-0000-0000-0000-000000000101"));
            statement.setObject(2, UUID.fromString("00000000-0000-0000-0000-000000000201"));
            statement.setString(3, "https://issuer.example");
            statement.setString(4, "CaseSensitiveSubject");
            statement.setArray(5, connection.createArrayOf("text", new String[]{"numou-platform"}));
            statement.setString(6, "phishing-resistant");
            statement.setString(7, PlatformPrincipalEnrollmentStatus.ACTIVE.name());
            statement.setTimestamp(8, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")));
            statement.setTimestamp(9, null);
            statement.setString(10, "evidence:enrollment-101");
            statement.setTimestamp(11, Timestamp.from(Instant.parse("2026-01-01T00:00:00Z")));
            statement.executeUpdate();
        }
    }

    @Test
    void resolvesExactIssuerAndCaseSensitiveSubject() {
        var result = repository.findByIssuerAndSubject("https://issuer.example", "CaseSensitiveSubject")
                .await().indefinitely();
        assertTrue(result.isPresent());
        assertEquals(UUID.fromString("00000000-0000-0000-0000-000000000201"),
                result.orElseThrow().principalId().value());
        assertEquals(List.of("numou-platform"), result.orElseThrow().allowedAudiences());
    }

    @Test
    void doesNotResolveUnknownOrCaseChangedSubject() {
        assertTrue(repository.findByIssuerAndSubject("https://issuer.example", "casesensitivesubject")
                .await().indefinitely().isEmpty());
        assertTrue(repository.findByIssuerAndSubject("https://other-issuer.example", "CaseSensitiveSubject")
                .await().indefinitely().isEmpty());
    }
}
