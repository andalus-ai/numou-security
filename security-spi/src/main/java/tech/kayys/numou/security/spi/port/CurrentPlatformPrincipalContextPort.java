package tech.kayys.numou.security.spi.port;

import tech.kayys.numou.security.spi.context.VerifiedPlatformPrincipalContext;
import java.util.Optional;

/** Read-only access to a platform actor authenticated by a dedicated trusted boundary. */
public interface CurrentPlatformPrincipalContextPort {
    /** Empty outside the trusted platform execution boundary. */
    Optional<VerifiedPlatformPrincipalContext> current();
    /** Returns the verified context or fails closed. */
    default VerifiedPlatformPrincipalContext require() {
        return current().orElseThrow(() -> new IllegalStateException(
                "No verified platform principal context is available"));
    }
}
