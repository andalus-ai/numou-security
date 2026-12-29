package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.authorization.ResourceTypeDefinition;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.*;
import tech.kayys.numou.security.spi.query.*;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class ResourceQueryAuthorizationServiceTest {
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final TenantId TENANT = TenantId.of(UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    private static final Principal PRINCIPAL = Principal.of(
            PrincipalId.of(UUID.fromString("cccccccc-cccc-cccc-cccc-cccccccccccc")), "operator", TENANT);
    private static final String RESOURCE_TYPE = "accounting-ledger";

    @Test
    void requiresRestrictedOwnerScopeForInstanceScopedResourceTypes() {
        var service = service(ResourceQueryScopeKind.TENANT, true, true, 50, NOW.plusSeconds(60));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void issuesCombinedScopeOnlyWhenPolicyAndOwnerScopesAllow() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(60));
        var result = service.authorize(command()).await().indefinitely();
        assertEquals(TENANT, result.resourceScope().tenantId());
        assertEquals(PRINCIPAL.id(), result.resourceScope().principalId());
        assertEquals(ResourceQueryScopeKind.RESTRICTED, result.resourceScope().kind());
        assertTrue(result.policyScope().typeWideAllow());
        assertTrue(result.policyScope().deniedResourceIds().contains("ledger-blocked"));
    }

    @Test
    void rejectsOwnerScopeForDifferentTenantOrPrincipal() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(60), true, false);
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void rejectsPolicyScopeForDifferentTenantOrPrincipal() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(60), false, true);
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void rejectsPageSizeAboveOwnerScopeMaximum() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 10, NOW.plusSeconds(60));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void rejectsExpiredOwnerScope() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW);
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void tenantScopeIsAcceptedOnlyForResourceTypesWithoutInstanceScopeRequirement() {
        var service = service(ResourceQueryScopeKind.TENANT, true, true, 50, NOW.plusSeconds(60), false, false, false);
        var result = service.authorize(command()).await().indefinitely();
        assertEquals(ResourceQueryScopeKind.TENANT, result.resourceScope().kind());
    }

    @Test
    void rejectsScopeLifetimeLongerThanFiveMinutes() {
        var service = service(ResourceQueryScopeKind.RESTRICTED, true, true, 50, NOW.plusSeconds(301));
        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
    }

    @Test
    void policyDenyDoesNotCreateOwnerScope() {
        var ownerScopeCreated = new AtomicBoolean(false);
        var service = service(ResourceQueryScopeKind.RESTRICTED, false, true, 50,
                NOW.plusSeconds(60), false, false, true, ownerScopeCreated);

        assertThrows(SecurityException.class,
                () -> service.authorize(command()).await().indefinitely());
        assertFalse(ownerScopeCreated.get());
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt) {
        return service(kind, policyAllows, ownerScopeValid, maxPageSize, expiresAt,
                false, false, true, new AtomicBoolean());
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt,
            boolean mismatchedOwnerScope,
            boolean mismatchedPolicyScope) {
        return service(kind, policyAllows, ownerScopeValid, maxPageSize, expiresAt,
                mismatchedOwnerScope, mismatchedPolicyScope, true, new AtomicBoolean());
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt,
            boolean mismatchedOwnerScope,
            boolean mismatchedPolicyScope,
            boolean instanceScopeRequired) {
        return service(kind, policyAllows, ownerScopeValid, maxPageSize, expiresAt,
                mismatchedOwnerScope, mismatchedPolicyScope, instanceScopeRequired, new AtomicBoolean());
    }

    private static ResourceQueryAuthorizationService service(
            ResourceQueryScopeKind kind,
            boolean policyAllows,
            boolean ownerScopeValid,
            int maxPageSize,
            Instant expiresAt,
            boolean mismatchedOwnerScope,
            boolean mismatchedPolicyScope,
            boolean instanceScopeRequired,
            AtomicBoolean ownerScopeCreated) {
        var verified = new VerifiedPrincipalContext(PRINCIPAL, TENANT);
        CurrentPrincipalContextPort current = () -> Optional.of(verified);
        ResourceTypeRegistryPort registry = type -> Optional.of(
                new ResourceTypeDefinition(RESOURCE_TYPE, "finance", instanceScopeRequired));

        PolicyQueryScopeProviderPort policyProvider = (context, resourceType, action) -> {
            if (!policyAllows) {
                return Uni.createFrom().failure(new SecurityException("policy deny"));
            }
            var tenant = mismatchedPolicyScope ? TenantId.of(UUID.randomUUID()) : context.tenantId();
            var principal = mismatchedPolicyScope ? PrincipalId.of(UUID.randomUUID()) : context.principal().id();
            return Uni.createFrom().item(new PolicyQueryScope(
                    UUID.randomUUID(), tenant, principal, resourceType, action,
                    true, Set.of(), Set.of("ledger-blocked"), expiresAt));
        };

        ResourceQueryScopeProviderPort ownerProvider = (context, resourceType, action, pageSize) -> {
            ownerScopeCreated.set(true);
            var tenant = mismatchedOwnerScope ? TenantId.of(UUID.randomUUID()) : context.tenantId();
            var principal = mismatchedOwnerScope ? PrincipalId.of(UUID.randomUUID()) : context.principal().id();
            var actualKind = ownerScopeValid ? kind : ResourceQueryScopeKind.TENANT;
            return Uni.createFrom().item(new ResourceQueryScope(
                    UUID.randomUUID(), tenant, principal, resourceType, "finance", action,
                    actualKind, maxPageSize, expiresAt));
        };

        return new ResourceQueryAuthorizationService(
                current, registry, policyProvider, ownerProvider, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ResourceQueryAuthorizationCommand command() {
        return new ResourceQueryAuthorizationCommand(RESOURCE_TYPE, ActionType.READ, 25);
    }
}
