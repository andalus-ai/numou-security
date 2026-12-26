package tech.kayys.numou.security.application.context;

import tech.kayys.numou.security.domain.authentication.ServiceExecutionCredential;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;
import tech.kayys.numou.security.spi.port.ServiceExecutionIdentityVerifierPort;

import java.time.Clock;
import java.util.Objects;
import java.util.UUID;

import io.smallrye.mutiny.Uni;

/**
 * Application use case for authenticating a non-HTTP workload before it enters
 * a protected tenant/audience execution path.
 *
 * <p>The expected tenant and audience must be selected by trusted server-side
 * configuration or authenticated transport context, never by payload fields.
 */
public final class ServiceExecutionIdentityService {

    private final ServiceExecutionIdentityVerifierPort verifier;
    private final Clock clock;

    public ServiceExecutionIdentityService(ServiceExecutionIdentityVerifierPort verifier, Clock clock) {
        this.verifier = Objects.requireNonNull(verifier, "verifier is required");
        this.clock = Objects.requireNonNull(clock, "clock is required");
    }

    /**
     * Verifies the opaque credential and additionally enforces the exact
     * tenant, audience, scope and validity interval before returning identity.
     */
    public Uni<ServiceExecutionIdentity> verify(
            ServiceExecutionCredential credential,
            UUID expectedTenantId,
            String expectedAudience) {
        Objects.requireNonNull(credential, "credential is required");
        Objects.requireNonNull(expectedTenantId, "expectedTenantId is required");
        if (expectedAudience == null || expectedAudience.isBlank()) {
            throw new IllegalArgumentException("expectedAudience is required");
        }

        return verifier.verify(credential, expectedTenantId, expectedAudience)
                .onItem().ifNull().failWith(() -> new ServiceExecutionIdentityRejectedException())
                .flatMap(identity -> identity.tenantId().equals(expectedTenantId)
                                && identity.audience().equals(expectedAudience)
                                && identity.isValidAt(clock.instant())
                        ? Uni.createFrom().item(identity)
                        : Uni.createFrom().failure(new ServiceExecutionIdentityRejectedException()));
    }

    public Uni<ServiceExecutionIdentity> verifyAndRequireScope(
            ServiceExecutionCredential credential,
            UUID expectedTenantId,
            String expectedAudience,
            String requiredScope) {
        if (requiredScope == null || requiredScope.isBlank()) {
            throw new IllegalArgumentException("requiredScope is required");
        }
        return verify(credential, expectedTenantId, expectedAudience)
                .flatMap(identity -> identity.scopes().contains(requiredScope)
                        ? Uni.createFrom().item(identity)
                        : Uni.createFrom().failure(new ServiceExecutionIdentityRejectedException()));
    }
}
