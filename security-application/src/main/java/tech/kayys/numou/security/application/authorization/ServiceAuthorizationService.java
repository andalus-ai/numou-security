package tech.kayys.numou.security.application.authorization;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.application.context.ServiceExecutionIdentityService;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionCredential;
import tech.kayys.numou.security.domain.authorization.AccessDecision;
import tech.kayys.numou.security.domain.authorization.ServiceAccessRequest;
import tech.kayys.numou.security.domain.valueobject.ActionType;
import tech.kayys.numou.security.spi.port.ServiceAuthorizationPolicyPort;

import java.util.Objects;
import java.util.UUID;

/**
 * Non-HTTP workload authorization orchestration.
 *
 * <p>Tenant and audience arguments must be selected by trusted server-side
 * execution configuration, not by message payloads or caller-controlled
 * request fields. The policy port owns scope-to-action mapping and resource
 * ownership checks.
 */
public final class ServiceAuthorizationService {

    private final ServiceExecutionIdentityService identityService;
    private final ServiceAuthorizationPolicyPort policyPort;

    public ServiceAuthorizationService(
            ServiceExecutionIdentityService identityService,
            ServiceAuthorizationPolicyPort policyPort) {
        this.identityService = Objects.requireNonNull(identityService, "identityService is required");
        this.policyPort = Objects.requireNonNull(policyPort, "policyPort is required");
    }

    public Uni<AccessDecision> authorize(
            ServiceExecutionCredential credential,
            UUID trustedTenantId,
            String trustedAudience,
            ActionType action,
            String resourceType,
            String resourceId) {
        Objects.requireNonNull(action, "action is required");
        return identityService.verify(credential, trustedTenantId, trustedAudience)
                .flatMap(identity -> policyPort.authorize(
                        new ServiceAccessRequest(identity, action, resourceType, resourceId)));
    }
}
