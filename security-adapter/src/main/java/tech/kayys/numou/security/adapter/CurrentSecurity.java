package tech.kayys.numou.security.adapter;

import jakarta.enterprise.context.RequestScoped;
import tech.kayys.numou.security.application.context.SecurityContext;

import java.util.Optional;

/** The verified {@link SecurityContext} of the current request; empty until the security filter has run. */
@RequestScoped
public class CurrentSecurity {

    private SecurityContext context;

    void set(SecurityContext context) {
        this.context = context;
    }

    /** Returns the verified request context when the authentication filter has established one. */
    public Optional<SecurityContext> current() {
        return Optional.ofNullable(context);
    }

    /** @throws IllegalStateException if called outside an authenticated, tenant-resolved request */
    public SecurityContext require() {
        return current().orElseThrow(() ->
                new IllegalStateException("No authenticated security context on this request"));
    }
}
