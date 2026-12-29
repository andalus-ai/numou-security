package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.spi.context.PlatformAccessRequest;
import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPlatformPrincipalContextPort;
import tech.kayys.numou.security.spi.port.PlatformAuthorizationPort;
import tech.kayys.numou.security.spi.port.PlatformGrantStorePort;
import java.time.Clock;
import java.util.Objects;

/** Exact-match platform authorization. No tenant fallback or implicit PLATFORM allow. */
@ApplicationScoped
public class DefaultPlatformAuthorizationService implements PlatformAuthorizationPort {
    private final CurrentPlatformPrincipalContextPort contextPort;
    private final PlatformGrantStorePort grantStore;
    private final Clock clock;
    @Inject
    public DefaultPlatformAuthorizationService(CurrentPlatformPrincipalContextPort contextPort, PlatformGrantStorePort grantStore) {
        this(contextPort, grantStore, Clock.systemUTC());
    }
    DefaultPlatformAuthorizationService(CurrentPlatformPrincipalContextPort contextPort, PlatformGrantStorePort grantStore, Clock clock) {
        this.contextPort = Objects.requireNonNull(contextPort);
        this.grantStore = Objects.requireNonNull(grantStore);
        this.clock = Objects.requireNonNull(clock);
    }
    @Override public Uni<AccessDecision> authorize(PlatformAccessRequest request) {
        Objects.requireNonNull(request, "request cannot be null");
        final VerifiedPlatformPrincipalContext context;
        try { context = contextPort.require(); }
        catch (RuntimeException unavailable) { return Uni.createFrom().item(AccessDecision.deny("Verified platform context is unavailable")); }
        var principal = context.principal();
        if (!principal.isPlatformPrincipal()) return Uni.createFrom().item(AccessDecision.deny("Actor is not a platform principal"));
        var now = clock.instant();
        return grantStore.findApplicable(principal.id(), request.permission(), request.resourceType(), request.resourceId(), now)
                .map(grants -> grants.stream().anyMatch(grant -> grant.effectiveAt(now))
                        ? AccessDecision.allow("An exact active platform grant permits this action")
                        : AccessDecision.deny("No exact active platform grant permits this action"))
                .onFailure().recoverWithItem(AccessDecision.deny("Platform policy store is unavailable"));
    }
}
