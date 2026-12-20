package tech.kayys.numou.security.application.context;

import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.authorization.PrincipalKind;

import java.util.UUID;

/**
 * Resolves the tenant for an interactive HUMAN request or an explicitly
 * trusted PLATFORM request. SERVICE actors must use the workload identity
 * execution path and are never resolved from ordinary HTTP tenant claims.
 */
public final class TenantGuard {

    private TenantGuard() { }

    public static TenantResolution resolve(Principal principal, UUID tokenTenantClaim, String headerTenant) {
        if (principal == null) {
            return new TenantResolution.Rejected("principal is missing");
        }
        if (principal.kind() == PrincipalKind.SERVICE) {
            return new TenantResolution.Rejected("service identity requires verified workload execution context");
        }

        final UUID header;
        try {
            header = headerTenant == null || headerTenant.isBlank() ? null : UUID.fromString(headerTenant.trim());
        } catch (IllegalArgumentException e) {
            return new TenantResolution.Rejected("malformed tenant header");
        }

        if (principal.kind() == PrincipalKind.PLATFORM) {
            if (tokenTenantClaim == null) {
                return new TenantResolution.Rejected("platform principal requires a verified tenant claim");
            }
            if (header != null && !header.equals(tokenTenantClaim)) {
                return new TenantResolution.Rejected("tenant header does not match token tenant");
            }
            return new TenantResolution.Resolved(tokenTenantClaim);
        }

        if (tokenTenantClaim != null) {
            if (!principal.isMemberOf(tokenTenantClaim)) {
                return new TenantResolution.Rejected("token tenant claim not in principal memberships");
            }
            if (header != null && !header.equals(tokenTenantClaim)) {
                return new TenantResolution.Rejected("tenant header does not match token tenant");
            }
            return new TenantResolution.Resolved(tokenTenantClaim);
        }
        if (header != null) {
            return principal.isMemberOf(header)
                    ? new TenantResolution.Resolved(header)
                    : new TenantResolution.Rejected("principal is not a member of requested tenant");
        }
        if (principal.tenantIds().size() == 1) {
            return new TenantResolution.Resolved(principal.tenantIds().iterator().next().value());
        }
        return new TenantResolution.Rejected("tenant not specified and not inferable");
    }
}
