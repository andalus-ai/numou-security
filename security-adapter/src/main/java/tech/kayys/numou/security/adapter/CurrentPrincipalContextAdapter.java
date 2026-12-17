package tech.kayys.numou.security.adapter;

import jakarta.enterprise.context.ApplicationScoped;
import tech.kayys.numou.foundation.domain.tenant.TenantId;
import tech.kayys.numou.security.spi.context.VerifiedPrincipalContext;
import tech.kayys.numou.security.spi.port.CurrentPrincipalContextPort;

import java.util.Optional;

/**
 * Exposes the already-verified request context through the public Security SPI.
 * It deliberately does not inspect tokens, headers, or the Foundation request holder.
 */
@ApplicationScoped
public class CurrentPrincipalContextAdapter implements CurrentPrincipalContextPort {

    private final CurrentSecurity currentSecurity;

    public CurrentPrincipalContextAdapter(CurrentSecurity currentSecurity) {
        this.currentSecurity = currentSecurity;
    }

    @Override
    public Optional<VerifiedPrincipalContext> current() {
        return currentSecurity.current()
                .map(context -> new VerifiedPrincipalContext(
                        context.principal(),
                        TenantId.of(context.tenantId())));
    }
}
