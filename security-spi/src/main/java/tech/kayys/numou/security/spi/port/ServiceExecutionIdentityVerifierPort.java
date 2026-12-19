package tech.kayys.numou.security.spi.port;

import io.smallrye.mutiny.Uni;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionCredential;
import tech.kayys.numou.security.domain.authentication.ServiceExecutionIdentity;

import java.util.UUID;

/**
 * Trust boundary for scheduler, messaging and service-to-service credentials.
 *
 * <p>Implementations authenticate the credential with a configured trusted
 * issuer/workload provider and enforce signature or proof validation, issuer,
 * audience, not-before/expiry, token revocation, tenant binding and a bounded
 * maximum credential lifetime. They must use their own trusted Clock; callers
 * cannot supply a time that weakens expiry checks.
 *
 * <p>{@code expectedTenantId} and {@code expectedAudience} must come from
 * trusted server-side execution configuration or authenticated transport
 * context. They must never be copied from an untrusted job payload or message
 * header. Invalid credentials, policy failures and infrastructure failures
 * must fail the Uni; they must never return a partially trusted identity.
 *
 * <p>Verification authenticates a workload identity only. Callers must still
 * apply Security authorization and resource ownership policies for each
 * requested action.
 */
public interface ServiceExecutionIdentityVerifierPort {

    Uni<ServiceExecutionIdentity> verify(
            ServiceExecutionCredential credential,
            UUID expectedTenantId,
            String expectedAudience);
}
