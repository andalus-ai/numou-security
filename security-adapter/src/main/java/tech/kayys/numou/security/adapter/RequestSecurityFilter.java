package tech.kayys.numou.security.adapter;

import io.quarkus.security.identity.SecurityIdentity;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;
import org.eclipse.microprofile.jwt.JsonWebToken;
import org.jboss.logging.Logger;
import org.jboss.logging.MDC;
import tech.kayys.numou.foundation.adapter.context.CorrelationContext;
import tech.kayys.numou.foundation.adapter.context.RequestContextHolder;
import tech.kayys.numou.security.application.context.SecurityContext;
import tech.kayys.numou.security.application.context.TenantGuard;
import tech.kayys.numou.security.application.context.TenantResolution;
import tech.kayys.numou.security.application.problem.Problem;
import tech.kayys.numou.security.domain.authorization.Principal;
import tech.kayys.numou.security.domain.identifier.PrincipalId;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;

/**
 * Turns an authenticated HUMAN user token into a verified request SecurityContext.
 * Service workloads and platform actors must use their separate trusted execution
 * boundaries; this interactive request filter never promotes a JWT claim into
 * SERVICE or PLATFORM authority.
 */
@Provider
@Priority(Priorities.AUTHENTICATION + 100)
public class RequestSecurityFilter implements ContainerRequestFilter {

    private static final Logger LOG = Logger.getLogger(RequestSecurityFilter.class);
    public static final String TENANT_HEADER = "X-Tenant-Id";
    private static final String PRINCIPAL_TYPE_CLAIM = "numou_principal_type";

    @Inject
    SecurityIdentity identity;
    @Inject
    JsonWebToken token;
    @Inject
    RequestContextHolder holder;
    @Inject
    CurrentSecurity current;
    @Inject
    SecurityConfig config;
    @Context
    HttpServerRequest request;

    @Override
    public void filter(ContainerRequestContext ctx) {
        final String path = "/" + ctx.getUriInfo().getPath();
        if (config.security().protectedPrefixes().stream().noneMatch(path::startsWith)) {
            return;
        }
        if (identity.isAnonymous()) {
            ctx.abortWith(ProblemResponses.of(new Problem(401, "unauthenticated", "Unauthenticated", "Authentication is required.", null)));
            return;
        }
        final Principal principal;
        final UUID claimedTenant;
        try {
            principal = principal();
            claimedTenant = uuidClaim(config.security().tenantClaim());
        } catch (IllegalArgumentException invalidClaims) {
            LOG.warnf("JWT identity claims rejected correlationId=%s", CorrelationContext.getCorrelationId());
            ctx.abortWith(ProblemResponses.of(new Problem(401, "unauthenticated", "Unauthenticated",
                    "A valid authenticated identity is required.", null)));
            return;
        }
        final var resolution = TenantGuard.resolve(principal, claimedTenant, ctx.getHeaderString(TENANT_HEADER));

        if (resolution instanceof TenantResolution.Rejected rejected) {
            LOG.warnf("Tenant resolution rejected principal=%s reason=%s correlationId=%s",
                    principal.id(), rejected.reason(), CorrelationContext.getCorrelationId());
            ctx.abortWith(ProblemResponses.of(new Problem(403, "forbidden", "Forbidden", "You are not allowed to do that.", null)));
            return;
        }
        final UUID tenant = ((TenantResolution.Resolved) resolution).tenantId();
        final var security = new SecurityContext(principal, tenant, token.getGroups(), clientIp());
        current.set(security);
        holder.verifiedTenant(tenant.toString());
        holder.actor(principal.handle());
        MDC.put("tenantId", tenant.toString());
        MDC.put("principalId", principal.id().toString());
    }

    static void requireHumanPrincipalType(Object typeClaim) {
        if (typeClaim != null && !"USER".equalsIgnoreCase(typeClaim.toString())) {
            throw new IllegalArgumentException(
                    "non-human principal is not accepted by the interactive request filter");
        }
    }

    private Principal principal() {
        requireHumanPrincipalType(token.getClaim(PRINCIPAL_TYPE_CLAIM));
        final String subject = JwtClaimValues.requiredSubject(token.getSubject());
        final UUID claimedId = uuidClaim(config.security().userIdClaim());
        final UUID id = claimedId != null
                ? claimedId
                : UUID.nameUUIDFromBytes(("sub:" + subject).getBytes(StandardCharsets.UTF_8));
        final Set<UUID> tenants = JwtClaimValues.tenantMemberships(
                token.getClaim(config.security().tenantsClaim()), config.security().tenantsClaim());
        final Object preferredUsername = token.getClaim("preferred_username");
        final String handle = preferredUsername == null || preferredUsername.toString().isBlank()
                ? subject
                : preferredUsername.toString();
        final Set<tech.kayys.numou.foundation.domain.tenant.TenantId> tenantIds = tenants.stream()
                .map(tech.kayys.numou.foundation.domain.tenant.TenantId::of)
                .collect(java.util.stream.Collectors.toSet());
        return Principal.human(PrincipalId.of(id), handle, tenantIds);
    }

    private UUID uuidClaim(String name) {
        return JwtClaimValues.optionalUuid(token.getClaim(name), name);
    }

    private String clientIp() {
        if (config.security().trustForwardedFor()) {
            final String xff = request.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                return xff.split(",")[0].trim();
            }
        }
        return request.remoteAddress() == null ? "" : request.remoteAddress().host();
    }
}
