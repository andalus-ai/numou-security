package tech.kayys.numou.security.adapter;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tech.kayys.numou.foundation.application.context.ActorId;
import tech.kayys.numou.foundation.application.context.ExecutionContext;
import tech.kayys.numou.foundation.application.context.ExecutionContextProvider;
import tech.kayys.numou.foundation.domain.tenant.TenantId;

/**
 * Projects the verified request identity into Foundation's neutral execution
 * metadata. This provider is intentionally request-bound: it never synthesizes
 * a system actor or anonymous context when no verified identity is present.
 */
@ApplicationScoped
public class VerifiedExecutionContextProvider implements ExecutionContextProvider {

    private final CurrentSecurity current;

    @Inject
    public VerifiedExecutionContextProvider(CurrentSecurity current) {
        this.current = current;
    }

    @Override
    public ExecutionContext current() {
        var security = current.require();
        return ExecutionContext.builder()
                .tenantId(TenantId.of(security.tenantId()))
                .actorId(ActorId.of(security.principal().id().toString()))
                .build();
    }
}
