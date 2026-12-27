package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Permission;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.policy.*;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.*;
import tech.kayys.numou.security.spi.query.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ResourceQueryAuthorizationServiceTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final Principal PRINCIPAL = Principal.of(
            PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc")), "operator", TENANT);
    private static final String RESOURCE_TYPE = "accounting-ledger";

    @Test
    void requiresRestrictedScopeForInstanceScopedResourceTypes() {
        var service = service(ResourceQueryScopeKind.TENANT, true, true, 50, NOW.plusSeconds(60));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void issuesScopeOnlyWhenOwnerScopeAndGeneralPolicyBothAllow() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(60));
        var scope = service.authorize(command()).await().indefinitely();
        assertEquals(TENANT, scope.tenantId());
        assertEquals(PRINCIPAL.id(), scope.principalId());
        assertEquals(ResourceQueryScopeKind.RESTRICTED, scope.kind());
    }

    @Test
    void rejectsScopeForDifferentTenantOrPrincipal() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(60), true);
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void rejectsPageSizeAboveScopeMaximum() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 10, NOW.plusSeconds(60));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void rejectsExpiredScope() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW);
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void tenantScopeIsAcceptedOnlyForResourceTypesWithoutInstanceScopeRequirement() {
        var service = service(ResourceQueryScopeKind.TENANT, true, true, 50, NOW.plusSeconds(60), false, false);
        var scope = service.authorize(command()).await().indefinitely();
        assertEquals(ResourceQueryScopeKind.TENANT, scope.kind());
    }

    @Test
    void rejectsScopeLifetimeLongerThanFiveMinutes() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(301));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void policyNoMatchDoesNotIssueScope() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, false, false, 50, NOW.plusSeconds(60));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt) {
        return service(kind, policyAllows, ownerScopeValid, maxPageSize, expiresAt, false, true);
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt,
            boolean mismatchedScope) {
        return service(kind, policyAllows, ownerScopeValid, maxPageSize, expiresAt, mismatchedScope, true);
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt,
            boolean mismatchedScope,
            boolean instanceScopeRequired) {
        var verified = new VerifiedPrincipalContext(PRINCIPAL, TENANT);
        CurrentPrincipalContextPort current = () -> Optional.of(verified);
        ResourceTypeRegistryPort registry = type -> Optional.of(
                new ResourceTypeDefinition(RESOURCE_TYPE, "finance", instanceScopeRequired));
        ResourceQueryScopeProviderPort provider = (context, resourceType, action, pageSize) -> {
            var tenant = mismatchedScope ? TenantId.of(UUID.randomUUID()) : context.tenantId();
            var principal = mismatchedScope ? PrincipalId.of(UUID.randomUUID()) : context.principal().id();
            var actualKind = ownerScopeValid ? kind : ResourceQueryScopeKind.TENANT;
            return Uni.createFrom().item(new ResourceQueryScope(
                    UUID.randomUUID(), tenant, principal, resourceType, "finance", action, actualKind, maxPageSize, expiresAt));
        };
        var policies = policyAllows ? List.of(policy(PolicyEffect.ALLOW)) : List.<AuthorizationPolicy>of();
        PolicyEvaluationService policyService = new PolicyEvaluationService(
                current,
                ignored -> Uni.createFrom().item(Set.of()),
                (tenant, at) -> Uni.createFrom().item(policies),
                record -> Uni.createFrom().voidItem(),
                new PolicyEvaluator(),
                Clock.fixed(NOW, ZoneOffset.UTC));
        return new ResourceQueryAuthorizationService(
                current, registry, provider, policyService, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static AuthorizationPolicy policy(PolicyEffect effect) {
        var rule = new PolicyRule(UUID.randomUUID(), effect,
                PolicySubject.principal(PRINCIPAL.id().value().toString()),
                Permission.of(RESOURCE_TYPE, "read"),
                PolicyResource.resourceType(RESOURCE_TYPE), NOW.minusSeconds(60), null);
        return AuthorizationPolicy.draft(UUID.randomUUID(), TENANT, "query-reader",
                List.of(rule), NOW.minusSeconds(60)).publish(NOW.minusSeconds(30));
    }

    private static ResourceQueryAuthorizationCommand command() {
        return new ResourceQueryAuthorizationCommand(RESOURCE_TYPE, ActionType.READ, 25);
    }
}
